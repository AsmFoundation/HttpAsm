; =============================================================================
; tls/config.asm - TLS 1.3's configurations, a server's (httpasm_tls13_server_config) and a
; client's (httpasm_tls13_client_config, 4d): each checked once, and what every connection would
; otherwise work out again made once: the Certificate message (RFC 9846 4.5.1) built from the
; chain, the signature schemes the key makes (4.3.3), the library's default groups and suites,
; and the sizes a connection needs. The two configurations share their fields' layout up to
; .memory (asserted below), so the routines both inits call (ha_tls_config_lists,
; ha_tls_config_chain, ha_tls_key_schemes, ha_tls_key_signature_length) take either, and the
; engine's shared routines read either.
;
; The key's schemes:
;   rsaEncryption   rsa_pss_rsae_sha256/384/512, each when the modulus holds RSASSA-PSS's
;                   encoding with a salt of the hash's length (emLen >= 2 hLen + 2, RFC 8017
;                   9.1.1): all three from 1040 bits up
;   id-RSASSA-PSS   rsa_pss_pss_* likewise, only for the hash its parameters bind (any when they
;                   are absent) and only when their salt length, a minimum for a key (RFC 4055
;                   3.1), is at most the hash's length (TLS's salt, 4.3.3)
;   P-256/384/521   ecdsa_secp256r1_sha256 / secp384r1_sha384 / secp521r1_sha512 (4.3.3 binds
;                   each curve to its hash)
;   Ed25519, Ed448  ed25519, ed448
;
; A delegated credential (4f3, RFC 9345), in either configuration: its presence checked with
; the protocols (ha_tls_config_names: .dc with .dc_length and .dc_key, or none of them), a second
; Certificate message built right after the first in the caller's buffer, the leaf's entry
; carrying the credential (ha_tls_config_chain), and the credential validated as a peer would,
; the clock aside (ha_tls_config_dc: tls/delegated.asm's ha_tls_dc_check, then .dc_key the
; credential's key's half and a maker of its dc_cert_verify_algorithm): .dc_expiry and
; .dc_schemes out. A configuration that takes the peer's credentials (HTTPASM_TLS_DELEGATED_
; CREDENTIALS, a server's; HTTPASM_TLS_CLIENT_DELEGATED_CREDENTIALS, a client's) needs a clock:
; a credential's whole point is its expiry.
;
; Validation (6f), in either configuration (its fields after .reserved4, at one offset in both):
; tls/verify.asm's ha_tls_config_verify judges them - a trust store with a clock (and a server's
; with client authentication's flags), the bound, the flags, the policies - and answers the room
; a connection validates in, which the memory counts after the other spans.
;
; The sizes (output_min), each what the largest exchange queues before the caller takes any of
; it:
;   a server's: a HelloRetryRequest and its change_cipher_spec, then the ServerHello with the
;     largest share the groups make, then the flight (EncryptedExtensions and a
;     CertificateRequest with room for the extensions 4c4 and 4f add, the Certificate, a
;     CertificateVerify of the key's largest signature, Finished) in records as small as a
;     client's record_size_limit may make them (64: 63 octets of content each), with their
;     overhead, and the alert reserve;
;   a client's: the larger of its first ClientHello (its shares) and a second one (the largest
;     share a retry may name, or the first's shares again, with a cookie of TE_COOKIE_MAX), and
;     the change_cipher_spec; then its flight or a post-handshake answer, the larger (a
;     Certificate with a context of 255 octets, a CertificateVerify of the key's largest
;     signature, Finished), in records of 63 octets of content (record_size_limit, 4f), with
;     their overhead; a KeyUpdate's record and the alert reserve.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "tls/engine.inc"

extern ha_tls_ech_config_read
extern ha_tls_ech_nsk
extern httpasm_hpke_public_key

extern httpasm_certificate_read
extern httpasm_public_key_read
extern httpasm_private_key_matches
extern ha_tls_kex_share_length
extern ha_tls_kex_client_length
extern ha_tls_alpn_check                    ; (4f: tls/names.asm)
extern ha_tls_dc_check                      ; (4f3: tls/delegated.asm)
extern ha_tls_dc_read
extern ha_tls_compress_room                 ; (4g: tls/compression.asm)
extern ha_tls_compress_chain
extern ha_tls_config_verify                 ; (6f: tls/verify.asm)
extern httpasm_ocsp_response_read           ; (7c: asn1/ocsp.asm - our staples judged at init)

CF_CERT         equ 0                               ; an httpasm_certificate
CF_PUBLIC       equ httpasm_certificate_size        ; the leaf's httpasm_public_key
CF_BUFFER       equ (CF_PUBLIC + httpasm_public_key_size + 15) / 16 * 16   ; the caller's buffer
CF_CAPACITY     equ CF_BUFFER + 8                   ; its octets
CF_LENGTH       equ CF_CAPACITY + 8                 ; the Certificate message's octets so far
CF_ROOM         equ CF_LENGTH + 8                   ; (4g) the messages' octets, while the
                                                    ; compressed ones' room is measured
CF_RESPONSE     equ CF_ROOM + 8                     ; (7c) an httpasm_ocsp_response: each staple read
CF_FRAME        equ CF_RESPONSE + httpasm_ocsp_response_size    ; (the return address and five
                                                    ; pushes are 48 octets: a frame of a multiple
                                                    ; of 16 keeps rsp 16-aligned at the calls)
    times -(CF_FRAME % 16 != 0) db 0

CF_EXTENSIONS   equ 80                              ; EncryptedExtensions' and CertificateRequest's
                                                    ; room each (4c4, 4f; 4g's compress_certificate
                                                    ; in a request: TE_COMPRESS_OFFER_MAX; 7c's
                                                    ; status_request: TE_STATUS_ASK_LENGTH; 8b's
                                                    ; signed_certificate_timestamp:
                                                    ; TE_SCT_OFFER_LENGTH), ALPN's name besides (a
                                                    ; ClientHello's 4f extensions are counted whole)
    times -(TE_REQUEST_LEGACY_LENGTH + TE_DC_OFFER_LENGTH + TE_STATUS_ASK_LENGTH + TE_SCT_OFFER_LENGTH + TE_COMPRESS_OFFER_MAX > 4 + 1 + 2 + CF_EXTENSIONS) db 0
                                                    ; (the largest request we make fits its room)
CF_CONTEXT      equ 255                             ; a post-handshake request's context at most
                                                    ; (certificate_request_context<0..2^8-1>)

section .rodata
align 2
; The library's group order: post-quantum hybrid first where the client sent its share (Chrome
; and Firefox do), then the classical curves by cost, then the hybrids NIST's curves make, then
; the finite fields (slowest: offered last). A client's default shares are its first two: the
; hybrid and x25519, as those browsers send.
cf_groups:
    dw HTTPASM_TLS_GROUP_X25519MLKEM768, HTTPASM_TLS_GROUP_X25519, HTTPASM_TLS_GROUP_SECP256R1
    dw HTTPASM_TLS_GROUP_X448, HTTPASM_TLS_GROUP_SECP384R1, HTTPASM_TLS_GROUP_SECP521R1
    dw HTTPASM_TLS_GROUP_SECP256R1MLKEM768, HTTPASM_TLS_GROUP_SECP384R1MLKEM1024
    dw HTTPASM_TLS_GROUP_FFDHE2048, HTTPASM_TLS_GROUP_FFDHE3072, HTTPASM_TLS_GROUP_FFDHE4096
    dw HTTPASM_TLS_GROUP_FFDHE6144, HTTPASM_TLS_GROUP_FFDHE8192
CF_GROUPS       equ ($ - cf_groups) / 2
cf_suites:
    dw HTTPASM_TLS_AES_128_GCM_SHA256, HTTPASM_TLS_AES_256_GCM_SHA384
    dw HTTPASM_TLS_CHACHA20_POLY1305_SHA256
CF_SUITES       equ ($ - cf_suites) / 2

; static checks (a TIMES of -1 stops the assembly; of 0 emits nothing): every field the two
; configurations share sits at the same offset, and they are the same size, so a routine reading
; one reads the other
%macro CF_SAME 1
    times -(httpasm_tls13_client_config.%1 != httpasm_tls13_server_config.%1) db 0
%endmacro
    CF_SAME key
    CF_SAME random
    CF_SAME random_context
    CF_SAME groups
    CF_SAME group_count
    CF_SAME suites
    CF_SAME suite_count
    CF_SAME flags
    CF_SAME max_message
    CF_SAME certificate
    CF_SAME certificate_length
    CF_SAME schemes
    CF_SAME output_min
    CF_SAME memory
    CF_SAME time                                    ; (4e: ha_tls_now reads either)
    CF_SAME time_context
    CF_SAME keylog                                  ; (4f: the engine's key log and the
    CF_SAME keylog_context                          ; protocols are either role's)
    CF_SAME alpn
    CF_SAME alpn_length
    CF_SAME dc                                      ; (4f3: either role's credential)
    CF_SAME dc_length
    CF_SAME dc_key
    CF_SAME dc_expiry
    CF_SAME dc_schemes
    CF_SAME compression                             ; (4g: tls/compression.asm reads either
    CF_SAME compressed                              ; role's algorithms and messages)
    CF_SAME compressed_lengths
    CF_SAME stapled                                 ; (7c: the variants' layout, either role's)
    CF_SAME trust                                   ; (6f: tls/verify.asm reads either role's
    CF_SAME chain_max                               ; validation fields)
    CF_SAME verify_flags
    CF_SAME policies
    CF_SAME policies_length
    CF_SAME crls                                    ; (7a: revocation, read by tls/verify.asm too)
    CF_SAME revocation
    CF_SAME reserved6
    CF_SAME ocsp                                    ; (7c: our staples, either role's - the
    CF_SAME ocsp_lengths                            ; chain's builder reads them)
    CF_SAME verify                                  ; (7d3: tls/verify.asm calls either role's
    CF_SAME verify_context                          ; search, and sizes its room)
    CF_SAME verify_room
    CF_SAME ct_logs                                 ; (8b: tls/verify.asm judges either role's
    CF_SAME ct_log_count                            ; peer's SCTs by them)
    CF_SAME ct_policy
    CF_SAME scts                                    ; (8c: the chain's builder sends either
    CF_SAME scts_length                             ; role's own)
    times -(httpasm_tls13_client_config_size != httpasm_tls13_server_config_size) db 0

section .text

; -----------------------------------------------------------------------------
; int httpasm_tls13_server_config_init(httpasm_tls13_server_config *config,
;                                      const uint8_t *const *chain, const size_t *lengths,
;                                      size_t count, uint8_t *buffer, size_t capacity)
;   Checks a server's configuration and fills its "out" fields (the C header says what each
;   holds), and gives the ticket fields left 0 their defaults (a lifetime of 7,200 s, 2 tickets
;   after a full handshake and 1 after a resumed one). Returns 0; -1 for no key or random source,
;   no chain, a list over its bound, a group or suite the engine lacks, a max_message under 512,
;   a flag the engine does not know, a key that makes no TLS 1.3 signature, one of the ticket
;   store's callbacks without the other, ticket keys or a store without a clock, a lifetime over
;   seven days, a ticket count over HTTPASM_TLS_TICKETS_MAX, or max_early_data without a replay
;   filter or a store (RFC 9846 8), protocols (4f) that are not a ProtocolNameList's contents
;   (ha_tls_alpn_check; a length without a list or a list without a length), a reserved field
;   not zero (a field of a later library, which this one would not honor), HTTPASM_TLS_DELEGATED_
;   CREDENTIALS without a clock, or a delegated credential (4f3) that is not one the leaf could
;   have delegated to .dc_key (ha_tls_config_dc: a .dc without .dc_length or .dc_key, or with them
;   and invalid, expiring at or past the leaf's notAfter, its key not .dc_key's or not making its
;   scheme), a .compression bit RFC 8879 does not define (4g), or (6f) validation's fields apart
;   (ha_tls_config_verify: a store without client authentication or a clock, a bound past
;   HTTPASM_CHAIN_MAX, unknown flags, policies that are not OBJECT IDENTIFIERs, fields set
;   without a store); -2 for a certificate that does
;   not parse, one over 2^24 - 1 octets, or a leaf whose key is not config->key's; -3 when buffer
;   is too small (config->certificate_length then holds the octets needed: both messages' with a
;   credential, and with .compression the room its encoders' bounds ask for the compressed
;   ones). With an SNI callback (4f) a connection's memory holds the peer-chain span whatever the
;   flags (the configuration it may switch to can ask for a client certificate). With
;   .compression (4g) init runs the encoders: about 88 KiB of stack (tests/native/stack.c
;   measures 89,840 octets). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_tls13_server_config_init:function (httpasm_tls13_server_config_init.end - httpasm_tls13_server_config_init)
align 16
httpasm_tls13_server_config_init:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 8                          ; (six pushes + 8: rsp 16-aligned at the calls)
    mov     rbx, rdi                        ; the configuration
    mov     r12, rsi                        ; the chain
    mov     r13, rdx                        ; its lengths
    mov     r14, rcx                        ; its count
    mov     r15, r8                         ; the buffer
    mov     rbp, r9                         ; its capacity
    mov     eax, -1
    cmp     qword [rbx + httpasm_tls13_server_config.key], 0
    je      .done
    cmp     qword [rbx + httpasm_tls13_server_config.random], 0
    je      .done
    test    r14, r14
    jz      .done
    ; ---- groups, suites, max_message
    call    ha_tls_config_lists
    test    eax, eax
    jnz     .done
    ; ---- the flags: only the ones the engine knows (a caller asking for a behavior this
    ; library lacks is told so, not served without it; M3 step 9: TLS13_ONLY, TLS 1.2 refused -
    ; or TLS12_ONLY, TLS 1.3 passed over: never both, and never beside ECH keys, which are TLS
    ; 1.3's alone - a server that cannot speak it could only reject every ECH offer)
    test    dword [rbx + httpasm_tls13_server_config.flags], ~(HTTPASM_TLS_CLIENT_AUTH_REQUEST | HTTPASM_TLS_CLIENT_AUTH_REQUIRE | HTTPASM_TLS_SERVER_GROUP_ORDER | HTTPASM_TLS_LEGACY_PKCS1 | HTTPASM_TLS_DELEGATED_CREDENTIALS | HTTPASM_TLS_CLIENT_AUTH_POST | HTTPASM_TLS_STATUS_REQUEST | HTTPASM_TLS_CT_SOFT | HTTPASM_TLS_TLS13_ONLY | HTTPASM_TLS_TLS12_ONLY | HTTPASM_TLS_QUIC | HTTPASM_TLS_NO_ALT_SVC)
    jnz     .refused
    ; (M4 step 3) QUIC: TLS 1.3 alone (RFC 9001 4.2: never TLS12_ONLY), protocols required (8.1:
    ; ALPN is how QUIC agrees on its application), and no post-handshake authentication (4.4-5:
    ; a server MUST NOT use it - CLIENT_AUTH_POST asks for nothing else). Nor NO_ALT_SVC: an answer over HTTP/3 offers no HTTP/3 in any case
    test    dword [rbx + httpasm_tls13_server_config.flags], HTTPASM_TLS_QUIC
    jz      .quic_known
    test    dword [rbx + httpasm_tls13_server_config.flags], HTTPASM_TLS_TLS12_ONLY | HTTPASM_TLS_CLIENT_AUTH_POST | HTTPASM_TLS_NO_ALT_SVC
    jnz     .refused
    cmp     qword [rbx + httpasm_tls13_server_config.alpn], 0
    je      .refused
.quic_known:
    test    dword [rbx + httpasm_tls13_server_config.flags], HTTPASM_TLS_TLS12_ONLY
    jz      .versions_known
    test    dword [rbx + httpasm_tls13_server_config.flags], HTTPASM_TLS_TLS13_ONLY
    jnz     .refused
    cmp     qword [rbx + httpasm_tls13_server_config.ech_key_count], 0
    jne     .refused
.versions_known:
    ; (4f3) taking a client's credential needs a clock to judge its expiry by
    test    dword [rbx + httpasm_tls13_server_config.flags], HTTPASM_TLS_DELEGATED_CREDENTIALS
    jz      .flags_set
    cmp     qword [rbx + httpasm_tls13_server_config.time], 0
    je      .refused
.flags_set:
    ; ---- tickets (4e): the store's two callbacks together or neither; a clock with any ticket
    ; source (a ticket's age is judged by it); the lifetime within seven days (4.7.1); the
    ; counts within our bound; 0-RTT only behind a replay filter or the caller's own store (RFC
    ; 9846 8: at most once per instance - single use is the store's to keep)
    mov     rax, [rbx + httpasm_tls13_server_config.ticket_store]
    mov     rcx, [rbx + httpasm_tls13_server_config.ticket_take]
    test    rax, rax
    setnz   dl
    test    rcx, rcx
    setnz   dh
    cmp     dl, dh
    jne     .refused                        ; one callback without the other
    or      rax, [rbx + httpasm_tls13_server_config.ticket_keys]
    jz      .tickets_none
    cmp     qword [rbx + httpasm_tls13_server_config.time], 0
    je      .refused                        ; tickets without a clock
.tickets_none:
    mov     eax, [rbx + httpasm_tls13_server_config.ticket_lifetime]
    test    eax, eax
    jnz     .lifetime_given
    mov     dword [rbx + httpasm_tls13_server_config.ticket_lifetime], HTTPASM_TLS_TICKET_LIFETIME_DEFAULT
    jmp     .lifetime_set
.lifetime_given:
    cmp     eax, HTTPASM_TLS_TICKET_LIFETIME_MAX
    ja      .refused
.lifetime_set:
    movzx   eax, byte [rbx + httpasm_tls13_server_config.tickets]
    test    eax, eax
    jnz     .tickets_given
    mov     byte [rbx + httpasm_tls13_server_config.tickets], 2
    jmp     .tickets_set
.tickets_given:
    cmp     eax, HTTPASM_TLS_TICKETS_MAX
    ja      .refused
.tickets_set:
    movzx   eax, byte [rbx + httpasm_tls13_server_config.tickets_resumed]
    test    eax, eax
    jnz     .resumed_given
    mov     byte [rbx + httpasm_tls13_server_config.tickets_resumed], 1
    jmp     .resumed_set
.resumed_given:
    cmp     eax, HTTPASM_TLS_TICKETS_MAX
    ja      .refused
.resumed_set:
    cmp     dword [rbx + httpasm_tls13_server_config.max_early_data], 0
    je      .early_set
    cmp     qword [rbx + httpasm_tls13_server_config.replay], 0
    jne     .early_set
    cmp     qword [rbx + httpasm_tls13_server_config.ticket_store], 0
    je      .refused                        ; 0-RTT with nothing that stops its replays
.early_set:
    ; ---- 4f: the protocols and the reserved fields (both roles' shared check)
    call    ha_tls_config_names
    test    eax, eax
    jnz     .refused
    ; ---- 4f5: the ECH keys and the retry configs (RFC 9849 7), against max_message
    call    ha_tls_config_ech
    test    eax, eax
    jnz     .refused
    ; ---- 6f: the validation's fields (a trust store with client authentication and a clock,
    ; the bound, the flags, the policies) and the room a connection validates in, kept in the
    ; frame's spare qword until the sizes are made (0: no store)
    xor     esi, esi                        ; a server's
    call    ha_tls_config_verify
    test    rax, rax
    js      .refused
    mov     [rsp], rax
    ; ---- the chain: each certificate read, the leaf's key the configuration's, the message built
    ; (two with a credential)
    mov     rdi, r12
    mov     rsi, r13
    mov     rdx, r14
    mov     rcx, r15
    mov     r8, rbp
    call    ha_tls_config_chain
    test    eax, eax
    jnz     .done                           ; (-2 or -3)
    ; ---- 4f3: the credential, against the leaf (chain[0])
    mov     rsi, [r12]
    mov     rdx, [r13]
    mov     ecx, HTTPASM_TLS_DELEGATION_SERVER
    call    ha_tls_config_dc
    test    eax, eax
    jnz     .refused
    ; ---- the schemes the key makes
    mov     rsi, [rbx + httpasm_tls13_server_config.key]
    call    ha_tls_key_schemes
    test    rax, rax
    jz      .refused                        ; none: the key cannot sign a TLS 1.3 handshake
    mov     [rbx + httpasm_tls13_server_config.schemes], rax
    ; ---- the sizes a connection needs, and (6f) the validation's room among its spans (a
    ; multiple of 64: the memory stays rounded)
    call    .sizes
    mov     rax, [rsp]
    add     [rbx + httpasm_tls13_server_config.memory], rax
    xor     eax, eax
    jmp     .done
.refused:
    mov     eax, -1
.done:
    add     rsp, 8
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; .sizes: the configuration's output_min and memory (the file's header says what output_min
; holds). Calls leaves only: clobbers rax, rcx, rdx, rsi, rdi, r8, r9, r10.
.sizes:
    ; the largest share the groups make
    xor     r8d, r8d
    xor     edx, edx
.share:
    movzx   edi, word [rbx + httpasm_tls13_server_config.groups + rdx * 2]
    call    ha_tls_kex_share_length         ; (the table tls/server.asm sizes a ServerHello from)
    cmp     r8d, eax
    cmovb   r8d, eax
    inc     edx
    cmp     edx, [rbx + httpasm_tls13_server_config.group_count]
    jb      .share
    ; the key's largest signature (4f3: or the credential key's, the larger)
    mov     rsi, [rbx + httpasm_tls13_server_config.key]
    call    ha_tls_key_signature_length
    mov     r9d, eax
    mov     rsi, [rbx + httpasm_tls13_server_config.dc_key]
    test    rsi, rsi
    jz      .signature_sized
    call    ha_tls_key_signature_length
    cmp     r9d, eax
    cmovb   r9d, eax
.signature_sized:
    ; the flight's plaintext: EncryptedExtensions (4f: with ALPN's one name, 255 octets at most,
    ; and its 7 octets of framing), CertificateRequest, Certificate (4f3: the credential's, the
    ; larger: its extension's 4 octets and the credential besides; 7c: its stapled twin, larger
    ; still by .stapled - 0 without responses; 8c: its SCT twin, larger still by the list's
    ; extension - 4 octets and the list, checked by ha_tls_config_chain before this), CertificateVerify,
    ; Finished
    mov     rax, [rbx + httpasm_tls13_server_config.certificate_length]
    cmp     qword [rbx + httpasm_tls13_server_config.dc], 0
    je      .certificate_sized
    add     rax, [rbx + httpasm_tls13_server_config.dc_length]
    add     rax, 4
.certificate_sized:
    add     rax, [rbx + httpasm_tls13_server_config.stapled]
    cmp     qword [rbx + httpasm_tls13_server_config.scts], 0
    je      .scts_sized
    add     rax, [rbx + httpasm_tls13_server_config.scts_length]
    add     rax, 4
.scts_sized:
    add     rax, 4 + 2 + CF_EXTENSIONS + 7 + 255    ; EncryptedExtensions
    cmp     qword [rbx + httpasm_tls13_server_config.ech_key_count], 0
    je      .ee_sized
    add     rax, 4                          ; (4f5) encrypted_client_hello's retry configs
    add     rax, [rbx + httpasm_tls13_server_config.ech_retry_length]
.ee_sized:
    test    dword [rbx + httpasm_tls13_server_config.flags], HTTPASM_TLS_QUIC
    jz      .ee_transported
    add     rax, 4 + HTTPASM_TLS_QUIC_PARAMS_MAX    ; (M4 step 3) our transport parameters at most
.ee_transported:
    add     rax, 4 + 1 + 2 + CF_EXTENSIONS  ; CertificateRequest
    lea     rax, [rax + r9 + 4 + 2 + 2]     ; CertificateVerify
    add     rax, 4 + 48                     ; Finished
    ; its records' overhead (header, type, tag) at the smallest records a client may ask for: a
    ; record_size_limit of 64 (RFC 8449 4) leaves 63 octets of content to a record, so any valid
    ; client's flight fits
    mov     r10, rax
    lea     rax, [rax + 62]
    xor     edx, edx
    mov     ecx, 63
    div     rcx                             ; the records
    imul    rax, rax, HTTPASM_TLS_RECORD_HEADER + 1 + HTTPASM_TLS_TAG
    add     rax, r10
    ; then the HelloRetryRequest's record (93) and change_cipher_spec's (6), the ServerHello's
    ; (95, the share, and pre_shared_key's 6), the alert reserve and a KeyUpdate's record (27)
    lea     r10, [rax + r8 + 93 + 6 + 95 + 6 + TE_ALERT_RESERVE + 27]
    cmp     qword [rbx + httpasm_tls13_server_config.ech_key_count], 0
    je      .retry_sized
    add     r10, 12                         ; (4f5) the retry's encrypted_client_hello (7.2.1)
.retry_sized:
    ; the tickets the client's Finished sends (4e), the flight long taken by then: each a
    ; NewSessionTicket of 26 octets and its identity (a sealed ticket's, or the most a store's
    ; may be), in 63-octet records like the flight; the larger count, the reserve and a
    ; KeyUpdate's record; output_min is the larger of the two peaks, rounded up
    mov     eax, HTTPASM_TLS_TICKET_LENGTH + 26
    cmp     qword [rbx + httpasm_tls13_server_config.ticket_store], 0
    je      .ticket_sized
    mov     eax, HTTPASM_TLS_IDENTITY_MAX + 26
.ticket_sized:
    mov     r9d, eax
    add     eax, 62
    xor     edx, edx
    mov     ecx, 63
    div     ecx
    imul    eax, eax, HTTPASM_TLS_RECORD_HEADER + 1 + HTTPASM_TLS_TAG
    add     eax, r9d                        ; one ticket's records
    movzx   ecx, byte [rbx + httpasm_tls13_server_config.tickets]
    movzx   edx, byte [rbx + httpasm_tls13_server_config.tickets_resumed]
    cmp     ecx, edx
    cmovb   ecx, edx
    imul    eax, ecx
    add     eax, TE_ALERT_RESERVE + 27
    cmp     rax, r10
    cmovb   rax, r10
    ; (M3 step 9) TLS 1.2's peaks, unless the configuration speaks TLS 1.3 alone - each with the
    ; alert reserve, by tls/server12.asm's own measures (tls/engine.inc's TE12_*): a full flight
    ; (the ServerHello with our SCT list, the Certificate - its TLS 1.2 form no longer than the
    ; plain message -, the CertificateStatus within .stapled, the ServerKeyExchange, a
    ; CertificateRequest and ServerHelloDone; a record header a 2^14 octets), an abbreviated one,
    ; and a full one's last flight (the ticket, our ChangeCipherSpec and Finished)
    test    dword [rbx + httpasm_tls13_server_config.flags], HTTPASM_TLS_TLS13_ONLY
    jnz     .tls12_sized
    mov     rcx, [rbx + httpasm_tls13_server_config.certificate_length]
    add     rcx, [rbx + httpasm_tls13_server_config.stapled]
    add     rcx, [rbx + httpasm_tls13_server_config.scts_length]
    add     rcx, TE12_HELLO + TE12_EXCHANGE + TE12_REQUEST_ROOM
    mov     rdx, rcx
    shr     rdx, 14
    lea     rdx, [rdx * 4 + rdx + HTTPASM_TLS_RECORD_HEADER]
    lea     rcx, [rcx + rdx + TE_ALERT_RESERVE]
    cmp     rax, rcx
    cmovb   rax, rcx
    mov     ecx, TE12_RESUMED_FLIGHT + TE_ALERT_RESERVE
    cmp     rax, rcx
    cmovb   rax, rcx
    mov     ecx, TE12_TAIL + TE_ALERT_RESERVE
    cmp     rax, rcx
    cmovb   rax, rcx
.tls12_sized:
    add     rax, 63
    and     rax, -64
    mov     [rbx + httpasm_tls13_server_config.output_min], rax
    ; memory: the reassembly span (max_message), with client authentication - in the handshake or
    ; only after it (_POST: the post-handshake answer's chain needs the span as much) - or an SNI
    ; callback (4f), whose configurations may ask for it - the peer-chain span (max_message
    ; again: server_init's split), and output_min, rounded to 16
    mov     ecx, [rbx + httpasm_tls13_server_config.max_message]
    add     rax, rcx
    test    dword [rbx + httpasm_tls13_server_config.flags], HTTPASM_TLS_CLIENT_AUTH_REQUEST | HTTPASM_TLS_CLIENT_AUTH_REQUIRE | HTTPASM_TLS_CLIENT_AUTH_POST
    jnz     .peer_span
    cmp     qword [rbx + httpasm_tls13_server_config.sni], 0
    je      .rounded
.peer_span:
    add     rax, rcx
.rounded:
    ; (4f5) with ECH keys, the ECH span: the HPKE context and two max_message areas
    cmp     qword [rbx + httpasm_tls13_server_config.ech_key_count], 0
    je      .ech_sized
    lea     rax, [rax + rcx * 2 + ES_SERVER]
.ech_sized:
    ; (M4 step 3) a QUIC configuration's connections carry the QUIC span (tls/engine.inc's QS_*)
    test    dword [rbx + httpasm_tls13_server_config.flags], HTTPASM_TLS_QUIC
    jz      .quic_sized
    add     rax, QS_SIZE
.quic_sized:
    add     rax, 15
    and     rax, -16
    mov     [rbx + httpasm_tls13_server_config.memory], rax
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_tls13_client_config_init(httpasm_tls13_client_config *config,
;                                      const uint8_t *const *chain, const size_t *lengths,
;                                      size_t count, uint8_t *buffer, size_t capacity)
;   Checks a client's configuration and fills its "out" fields (the C header says what each
;   holds). The key and the chain go together: both (client authentication: the Certificate
;   message built, the leaf matched to the key, its schemes) or neither (certificate 0, schemes
;   0: a CertificateRequest is then declined). Returns 0; -1 for no random source, a key without
;   a chain or a chain without a key, a list over its bound, a group or suite the engine lacks, a
;   share_count over the groups' count or TE_SHARES_MAX, a flag the engine does not know, a
;   max_message under 512 or one that cannot hold the shares' private parts (the peer-chain
;   span keeps them until the ServerHello: the first hello's together, and each group's alone,
;   since a retry may name any), a key that makes no TLS 1.3 signature, protocols (4f) that are
;   not a ProtocolNameList's contents, a reserved field not zero, lists so long that the
;   largest ClientHello would not fit one record (2^14 octets: the protocols' list is what can
;   make it so; with HTTPASM_TLS_CLIENT_ECH, 4f5, the hello that goes is the outer one - twice
;   the inner and 1,024 octets at most, in as many records as it takes - and a max_message under
;   the inner hello and 1,024 is what is refused),
;   HTTPASM_TLS_CLIENT_DELEGATED_CREDENTIALS without a clock, or a delegated
;   credential (4f3: .dc) without a key and chain, or one the leaf could not have delegated to
;   .dc_key (ha_tls_config_dc), a .compression bit RFC 8879 does not define (4g), or (6f)
;   validation's fields apart (ha_tls_config_verify: a store without a clock, a bound past
;   HTTPASM_CHAIN_MAX, unknown flags, policies that are not OBJECT IDENTIFIERs, fields set
;   without a store); -2 for a
;   certificate that does not parse, one over 2^24 - 1 octets, or a leaf whose key is not
;   config->key's; -3 when buffer is too small (config->certificate_length then holds the octets
;   needed: both messages' with a credential, and with .compression the compressed ones' room).
;   A share_count of 0 becomes 2 (1 with one group). With .compression and a chain (4g) init
;   runs the encoders: about 88 KiB of stack. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_tls13_client_config_init:function (httpasm_tls13_client_config_init.end - httpasm_tls13_client_config_init)
align 16
httpasm_tls13_client_config_init:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 8                          ; (six pushes + 8: rsp 16-aligned at the calls)
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, rdx
    mov     r14, rcx
    mov     r15, r8
    mov     rbp, r9
    mov     eax, -1
    cmp     qword [rbx + httpasm_tls13_client_config.random], 0
    je      .done
    ; a key with its chain, or neither (a chain alone proves nothing: no key signs for it)
    cmp     qword [rbx + httpasm_tls13_client_config.key], 0
    je      .no_key
    test    r14, r14
    jz      .done
    jmp     .lists
.no_key:
    test    r14, r14
    jnz     .done
.lists:
    call    ha_tls_config_lists
    test    eax, eax
    jnz     .done
    test    dword [rbx + httpasm_tls13_client_config.flags], ~(HTTPASM_TLS_CLIENT_POST_AUTH | HTTPASM_TLS_CLIENT_TICKET_REQUEST | HTTPASM_TLS_CLIENT_DELEGATED_CREDENTIALS | HTTPASM_TLS_CLIENT_ECH | HTTPASM_TLS_CLIENT_EXACT_CLOCK | HTTPASM_TLS_STATUS_REQUEST | HTTPASM_TLS_CT_SOFT | HTTPASM_TLS_TLS13_ONLY | HTTPASM_TLS_QUIC)
    jnz     .refused                        ; (M3 step 9: TLS13_ONLY, TLS 1.2 not offered)
    ; (M4 step 3) QUIC: protocols required (RFC 9001 8.1), and no post_handshake_auth offered
    ; (4.4-5: no QUIC server may ask, and a client treats a request as PROTOCOL_VIOLATION)
    test    dword [rbx + httpasm_tls13_client_config.flags], HTTPASM_TLS_QUIC
    jz      .quic_known
    test    dword [rbx + httpasm_tls13_client_config.flags], HTTPASM_TLS_CLIENT_POST_AUTH
    jnz     .refused
    cmp     qword [rbx + httpasm_tls13_client_config.alpn], 0
    je      .refused
.quic_known:
    ; (4f3) taking a server's credential needs a clock to judge its expiry by
    test    dword [rbx + httpasm_tls13_client_config.flags], HTTPASM_TLS_CLIENT_DELEGATED_CREDENTIALS
    jz      .flags_set
    cmp     qword [rbx + httpasm_tls13_client_config.time], 0
    je      .refused
.flags_set:
    ; ---- 4f: the protocols offered and the reserved fields (both roles' shared check)
    call    ha_tls_config_names
    test    eax, eax
    jnz     .refused
    ; (4f5) .reserved5: the server's ECH keys' place, zero in a client's
    mov     rax, [rbx + httpasm_tls13_client_config.reserved5]
    or      rax, [rbx + httpasm_tls13_client_config.reserved5 + 8]
    or      rax, [rbx + httpasm_tls13_client_config.reserved5 + 16]
    or      rax, [rbx + httpasm_tls13_client_config.reserved5 + 24]
    jnz     .refused
    ; ---- 6f: the validation's fields (a trust store with a clock, the bound, the flags, the
    ; policies) and the room a connection validates in, kept in the frame's spare qword until the
    ; sizes are made (0: no store)
    mov     esi, 1                          ; a client's
    call    ha_tls_config_verify
    test    rax, rax
    js      .refused
    mov     [rsp], rax
    ; ---- the shares: share_count of the list's first groups
    mov     eax, [rbx + httpasm_tls13_client_config.share_count]
    test    eax, eax
    jnz     .shares_given
    mov     eax, 2                          ; the default: the hybrid and x25519 in our order
    cmp     dword [rbx + httpasm_tls13_client_config.group_count], 2
    jae     .shares_set
    mov     eax, 1
.shares_set:
    mov     [rbx + httpasm_tls13_client_config.share_count], eax
    jmp     .shares_checked
.shares_given:
    cmp     eax, TE_SHARES_MAX
    ja      .refused
    cmp     eax, [rbx + httpasm_tls13_client_config.group_count]
    ja      .refused
.shares_checked:
    ; their private parts live in the peer-chain span (max_message octets) until the ServerHello
    call    .privates                       ; -> r8 = the first hello's, r9 = any one group's most
    mov     eax, [rbx + httpasm_tls13_client_config.max_message]
    cmp     r8, rax
    ja      .refused
    cmp     r9, rax
    ja      .refused
    ; ---- our certificate, when there is a key
    cmp     qword [rbx + httpasm_tls13_client_config.key], 0
    je      .anonymous
    mov     rdi, r12
    mov     rsi, r13
    mov     rdx, r14
    mov     rcx, r15
    mov     r8, rbp
    call    ha_tls_config_chain
    test    eax, eax
    jnz     .done                           ; (-2 or -3)
    mov     rsi, [r12]                      ; (4f3: our credential, against our leaf)
    mov     rdx, [r13]
    mov     ecx, HTTPASM_TLS_DELEGATION_CLIENT
    call    ha_tls_config_dc
    test    eax, eax
    jnz     .refused
    mov     rsi, [rbx + httpasm_tls13_client_config.key]
    call    ha_tls_key_schemes
    test    rax, rax
    jz      .refused                        ; none: the key cannot answer a CertificateRequest
    mov     [rbx + httpasm_tls13_client_config.schemes], rax
    jmp     .sized
.anonymous:
    cmp     qword [rbx + httpasm_tls13_client_config.dc], 0
    jne     .refused                        ; (4f3) a credential needs the leaf that delegates it
    cmp     qword [rbx + httpasm_tls13_client_config.ocsp], 0
    jne     .refused                        ; (7c) staples need the chain they speak of
    mov     rax, [rbx + httpasm_tls13_client_config.scts]
    or      rax, [rbx + httpasm_tls13_client_config.scts_length]
    jnz     .refused                        ; (8c) so do SCTs (or a length without its list)
    xor     eax, eax
    mov     [rbx + httpasm_tls13_client_config.dc_expiry], rax
    mov     [rbx + httpasm_tls13_client_config.dc_schemes], rax
    mov     [rbx + httpasm_tls13_client_config.certificate], rax
    mov     [rbx + httpasm_tls13_client_config.certificate_length], rax
    mov     [rbx + httpasm_tls13_client_config.schemes], rax
    mov     [rbx + httpasm_tls13_client_config.stapled], rax      ; (7c: no stapled variant)
    mov     [rbx + httpasm_tls13_client_config.compressed], rax   ; (4g: nothing of ours to
    mov     [rbx + httpasm_tls13_client_config.compressed_lengths], rax       ; compress; the
    mov     [rbx + httpasm_tls13_client_config.compressed_lengths + 8], rax   ; algorithms still
    mov     [rbx + httpasm_tls13_client_config.compressed_lengths + 16], rax  ; take a server's;
    mov     [rbx + httpasm_tls13_client_config.compressed_lengths + 24], rax  ; 7c: twelve
    mov     [rbx + httpasm_tls13_client_config.compressed_lengths + 32], rax  ; uint32s;
    mov     [rbx + httpasm_tls13_client_config.compressed_lengths + 40], rax  ; 8c: twenty-four)
%assign k 48
%rep 6
    mov     [rbx + httpasm_tls13_client_config.compressed_lengths + k], rax
%assign k k + 8
%endrep
    times -(HTTPASM_TLS_COMPRESSED_MESSAGES != 24) db 0   ; (the twelve stores above cover them)
.sized:
    call    .sizes                          ; -> eax = 0, or -1: a hello past one record
    test    eax, eax
    jnz     .done
    mov     rax, [rsp]                      ; (6f) the validation's room among the spans (a
    add     [rbx + httpasm_tls13_client_config.memory], rax   ; multiple of 64: still rounded)
    xor     eax, eax
    jmp     .done
.refused:
    mov     eax, -1
.done:
    add     rsp, 8
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; .privates: -> r8 = the private parts of the first share_count groups' shares together (the
; first hello's), r9 = the most any one group of the list takes (a retry's), r10 = the shares'
; octets in the first hello together, r11 = the largest share any one group makes. Calls a leaf:
; clobbers rax, rcx, rdx, rsi, rdi.
.privates:
    xor     r8d, r8d
    xor     r9d, r9d
    xor     r10d, r10d
    xor     r11d, r11d
    xor     esi, esi                        ; the group's place
.private_next:
    movzx   edi, word [rbx + httpasm_tls13_client_config.groups + rsi * 2]
    call    ha_tls_kex_client_length        ; -> eax = its share's octets, edx = its private parts'
    cmp     r9d, edx
    cmovb   r9d, edx
    cmp     r11d, eax
    cmovb   r11d, eax
    cmp     esi, [rbx + httpasm_tls13_client_config.share_count]
    jae     .private_later                  ; past the first hello's
    add     r8d, edx
    lea     r10d, [r10 + rax + 4]           ; (each KeyShareEntry's group and length too)
.private_later:
    inc     esi
    cmp     esi, [rbx + httpasm_tls13_client_config.group_count]
    jb      .private_next
    ret

; .sizes: output_min and memory (the file's header says what output_min holds) -> eax = 0, or -1
; when the largest ClientHello this configuration could build would not fit one record (2^14
; octets: the hello goes out as one plaintext record; 4f's protocol list is what can make it so).
; Calls leaves only: clobbers rax, rcx, rdx, rsi, rdi, r8-r11.
.sizes:
    call    .privates                       ; (r10: the first hello's shares, r11: the largest)
    ; a ClientHello's octets but its shares: the record's header, the message's, legacy_version,
    ; random, the session id, the suites, compression, the extensions' length, supported_versions
    ; (7), supported_groups (6 + the list), key_share's headers (6), signature_algorithms (28),
    ; post_handshake_auth (4), psk_key_exchange_modes (6), ticket_request (6), early_data (4),
    ; pre_shared_key with a session's ticket of TE_SESSION_TICKET_MAX and its binder (63 and the
    ; ticket: 4e), 4f's server_name with the longest name (9 + 253), record_size_limit (6) and
    ; ALPN with the configuration's list (6 + the list, when there is one), 4f3's
    ; delegated_credential, 7c's status_request, 8b's signed_certificate_timestamp and 4g's
    ; compress_certificate when configured
    mov     eax, [rbx + httpasm_tls13_client_config.suite_count]
    mov     ecx, [rbx + httpasm_tls13_client_config.group_count]
    lea     rax, [rax * 2 + HTTPASM_TLS_RECORD_HEADER + 4 + 2 + 32 + 1 + 32 + 2 + 2 + 2]
    lea     rax, [rax + rcx * 2 + 7 + 6 + 6 + 28 + 4]
    add     rax, 6 + 6 + 4 + 63 + TE_SESSION_TICKET_MAX
    add     rax, 9 + HTTPASM_TLS_SERVER_NAME_MAX + 6
    mov     ecx, [rbx + httpasm_tls13_client_config.alpn_length]
    test    ecx, ecx
    jz      .alpn_sized
    lea     rax, [rax + rcx + 6]
.alpn_sized:
    ; 4f3's delegated_credential (ha_tls_dc_offer), when we take a server's credential
    test    dword [rbx + httpasm_tls13_client_config.flags], HTTPASM_TLS_CLIENT_DELEGATED_CREDENTIALS
    jz      .offer_sized
    add     rax, TE_DC_OFFER_LENGTH
.offer_sized:
    ; (7c) status_request, when we ask for the server's staples
    test    dword [rbx + httpasm_tls13_client_config.flags], HTTPASM_TLS_STATUS_REQUEST
    jz      .status_sized
    add     rax, TE_STATUS_OFFER_LENGTH
.status_sized:
    ; (8b) signed_certificate_timestamp, empty, when we judge a server's SCTs
    cmp     qword [rbx + httpasm_tls13_client_config.ct_logs], 0
    je      .sct_sized
    add     rax, TE_SCT_OFFER_LENGTH
.sct_sized:
    ; 4g's compress_certificate (tls/compression.asm's ha_tls_compress_offer), when we take a
    ; server's Certificate compressed
    cmp     dword [rbx + httpasm_tls13_client_config.compression], 0
    je      .compress_sized
    add     rax, TE_COMPRESS_OFFER_MAX
.compress_sized:
    ; (M3 step 9) TLS 1.2 offered beside 1.3 (no TLS13_ONLY; ECH, which drops it, makes the hello
    ; no larger for it): its suites (two twins a suite of ours), supported_versions' second
    ; version, ec_point_formats, extended_master_secret, renegotiation_info, session_ticket's head
    ; and three more schemes (tls/client.asm's measure: 27 octets and the twins) - a TLS 1.2
    ; session's ticket goes where a TLS 1.3 one's PSK would (counted above, the larger)
    test    dword [rbx + httpasm_tls13_client_config.flags], HTTPASM_TLS_TLS13_ONLY | HTTPASM_TLS_QUIC
    jnz     .tls12_hello_sized
    mov     ecx, [rbx + httpasm_tls13_client_config.suite_count]
    lea     rax, [rax + rcx * 4 + 27]
.tls12_hello_sized:
    ; (M4 step 3) QUIC's transport parameters at most (their extension in record_size_limit's
    ; place, which stays counted above: a measure, not a layout)
    test    dword [rbx + httpasm_tls13_client_config.flags], HTTPASM_TLS_QUIC
    jz      .transport_sized
    add     rax, 4 + HTTPASM_TLS_QUIC_PARAMS_MAX
.transport_sized:
    ; the second hello's shares: one of the largest, or the first's again (a cookie-only retry),
    ; the larger, with the cookie's extension (4 + 2 + TE_COOKIE_MAX); it is larger than the first
    ; hello's whatever its shares
    lea     rcx, [r11 + 4]
    cmp     rcx, r10
    cmovb   rcx, r10
    lea     rax, [rax + rcx + 4 + 2 + TE_COOKIE_MAX]
    ; (4f5) with ECH: the inner hello's encrypted_client_hello (5); the ECH span's areas
    ; (max_message each) hold the inner hello with 1,024 octets to spare (its encoding's padding
    ; and tag, the first outer extension's head and enc: ha_tls_ech_outer); and what goes out is
    ; the outer hello, twice the inner's and 1,024 at most (the public_name, the extension's head
    ; and enc, EncodedClientHelloInner) - or a GREASE hello, which is less
    test    dword [rbx + httpasm_tls13_client_config.flags], HTTPASM_TLS_CLIENT_ECH
    jz      .ech_sized
    add     rax, 5
    mov     ecx, [rbx + httpasm_tls13_client_config.max_message]
    lea     rdx, [rax + 1024]
    cmp     rdx, rcx
    ja      .too_long                       ; areas too small for the inner hello
    lea     rax, [rax * 2 + 1024]
    ; that many octets go in records of 2^14 (ha_tls_out_split: the outer hello, or a GREASE
    ; one, may span them - RFC 9846 5.1), each its header
    lea     rcx, [rax + HTTPASM_TLS_PLAINTEXT_MAX - 1]
    shr     rcx, 14
    lea     rcx, [rcx + rcx * 4]
    add     rax, rcx
    jmp     .hello_sized
.ech_sized:
    ; one record holds it (its content, the message, 2^14 octets at most) - (M4 step 3) on QUIC
    ; one chunk (TE_QUIC_HELLO_MAX: CRYPTO data has no record to fit, ha_tls_out_split's QUIC rule)
    mov     ecx, HTTPASM_TLS_RECORD_HEADER + HTTPASM_TLS_PLAINTEXT_MAX
    test    dword [rbx + httpasm_tls13_client_config.flags], HTTPASM_TLS_QUIC
    jz      .hello_bound
    mov     ecx, HTTPASM_TLS_RECORD_HEADER + TE_QUIC_HELLO_MAX
.hello_bound:
    cmp     rax, rcx
    ja      .too_long
.hello_sized:
    add     rax, 6                          ; (+ change_cipher_spec's record)
    mov     r10, rax                        ; the hello's room
    ; the flight or a post-handshake answer: Certificate (ours, or an empty one) with a 255-octet
    ; context, CertificateVerify of the key's largest signature, Finished
    mov     rax, [rbx + httpasm_tls13_client_config.certificate_length]
    test    rax, rax
    jnz     .certified
    mov     eax, 4 + 1 + 3                  ; an empty Certificate
.certified:
    cmp     qword [rbx + httpasm_tls13_client_config.dc], 0
    je      .credential_sized
    add     rax, [rbx + httpasm_tls13_client_config.dc_length]   ; (4f3: the credential's message,
    add     rax, 4                                               ; the larger)
.credential_sized:
    add     rax, [rbx + httpasm_tls13_client_config.stapled]     ; (7c: its stapled twin, larger
                                                                 ; still; 0 without responses)
    cmp     qword [rbx + httpasm_tls13_client_config.scts], 0
    je      .client_scts_sized
    add     rax, [rbx + httpasm_tls13_client_config.scts_length]  ; (8c: its SCT twin, larger still
    add     rax, 4                                                ; by the list's extension)
.client_scts_sized:
    add     rax, CF_CONTEXT
    xor     r9d, r9d
    mov     rsi, [rbx + httpasm_tls13_client_config.key]
    test    rsi, rsi
    jz      .verified                       ; no key: no CertificateVerify
    push    rax
    call    ha_tls_key_signature_length
    mov     r9d, eax
    mov     rsi, [rbx + httpasm_tls13_client_config.dc_key]
    test    rsi, rsi
    jz      .client_signature_sized
    call    ha_tls_key_signature_length     ; (4f3: the credential's key's, the larger)
    cmp     r9d, eax
    cmovb   r9d, eax
.client_signature_sized:
    pop     rax
    lea     rax, [rax + r9 + 4 + 2 + 2]     ; CertificateVerify
.verified:
    add     rax, 4 + 48                     ; Finished
    ; its records' overhead at 63 octets of content to a record (see the server's .sizes)
    mov     r9, rax
    lea     rax, [rax + 62]
    xor     edx, edx
    mov     ecx, 63
    div     rcx
    imul    rax, rax, HTTPASM_TLS_RECORD_HEADER + 1 + HTTPASM_TLS_TAG
    add     rax, r9
    ; with the hello's room, a KeyUpdate's record (27) and the alert reserve, rounded up
    lea     rax, [rax + r10 + 27 + TE_ALERT_RESERVE + 63]
    and     rax, -64
    mov     [rbx + httpasm_tls13_client_config.output_min], rax
    ; memory: the reassembly span and the peer-chain span (max_message each: client_init's
    ; split), with ECH (4f5) the ECH span (its head and three max_message areas), and
    ; output_min, rounded to 16
    mov     ecx, [rbx + httpasm_tls13_client_config.max_message]
    lea     rax, [rax + rcx * 2]
    test    dword [rbx + httpasm_tls13_client_config.flags], HTTPASM_TLS_CLIENT_ECH
    jz      .memory_summed
    lea     rax, [rax + rcx * 2 + ES_CLIENT]
    add     rax, rcx
.memory_summed:
    ; (M4 step 3) a QUIC configuration's connections carry the QUIC span (tls/engine.inc's QS_*)
    test    dword [rbx + httpasm_tls13_client_config.flags], HTTPASM_TLS_QUIC
    jz      .quic_summed
    add     rax, QS_SIZE
.quic_summed:
    add     rax, 15
    and     rax, -16
    mov     [rbx + httpasm_tls13_client_config.memory], rax
    xor     eax, eax
    ret
.too_long:
    mov     eax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_config_ech: rbx = a server configuration (max_message set) -> eax = 0, or -1: keys
;   without a retry list or a retry list without keys, more than HTTPASM_TLS_ECH_KEYS_MAX keys or
;   none behind a count (a NULL array), a key whose config is not one usable ECHConfig exactly
;   (ha_tls_ech_config_read: version 0xfe0d, a KEM and a suite of ours, a public_name 6.1.7
;   takes, no mandatory extension we lack - the octets past it refused too), whose config and
;   "tls ech" || 0 do not fit the ECH span's area A (max_message), whose private key is not Nsk
;   octets or not its public key's half (httpasm_hpke_public_key's answer compared), a retry list
;   that is not an ECHConfigList (a uint16 length, the rest whole ECHConfigs, 4 octets at least:
;   httpasm_tls13_ech's syntax) or does not fit EncryptedExtensions (HTTPASM_TLS_ECH_RETRY_MAX).
;   Keys the configuration's own memory: read at every hello naming their config_id. Called from
;   an aligned body (its pushes realign); keeps rbx, r12-r15.
; -----------------------------------------------------------------------------
CE_FIELDS       equ 0                       ; ha_tls_ech_config_read's (EC_SIZE)
CE_PUBLIC       equ EC_SIZE                 ; the public key derived (133 at most)
CE_INDEX        equ CE_PUBLIC + 144
CE_FRAME        equ (CE_INDEX + 8 + 15) / 16 * 16 + 8   ; (two pushes + this: rsp 16-aligned at the calls)

global ha_tls_config_ech:function hidden (ha_tls_config_ech.end - ha_tls_config_ech)
align 16
ha_tls_config_ech:
    push    rbp
    push    r12
    sub     rsp, CE_FRAME
    mov     rcx, [rbx + httpasm_tls13_server_config.ech_key_count]
    mov     rdx, [rbx + httpasm_tls13_server_config.ech_retry_length]
    test    rcx, rcx
    jnz     .keys
    test    rdx, rdx
    jnz     .bad                            ; a retry list without keys: nothing would send it
    cmp     qword [rbx + httpasm_tls13_server_config.ech_keys], 0
    jne     .bad                            ; (keys given, none counted: a caller's slip)
    cmp     qword [rbx + httpasm_tls13_server_config.ech_retry], 0
    jne     .bad
    xor     eax, eax
    jmp     .done
.keys:
    cmp     rcx, HTTPASM_TLS_ECH_KEYS_MAX
    ja      .bad
    cmp     qword [rbx + httpasm_tls13_server_config.ech_keys], 0
    je      .bad
    ; ---- the retry list: an ECHConfigList whole, within EncryptedExtensions' bound
    mov     rsi, [rbx + httpasm_tls13_server_config.ech_retry]
    test    rsi, rsi
    jz      .bad
    cmp     rdx, 2 + 4
    jb      .bad
    cmp     rdx, HTTPASM_TLS_ECH_RETRY_MAX
    ja      .bad
    movzx   eax, word [rsi]
    xchg    al, ah
    add     rax, 2
    cmp     rax, rdx
    jne     .bad
    add     rdx, rsi                        ; the end
    add     rsi, 2
.retry_config:
    cmp     rsi, rdx
    je      .retry_read
    lea     rax, [rsi + 4]
    cmp     rax, rdx
    ja      .bad
    movzx   ecx, word [rsi + 2]
    xchg    cl, ch
    add     rax, rcx
    cmp     rax, rdx
    ja      .bad
    mov     rsi, rax
    jmp     .retry_config
.retry_read:
    ; ---- each key: its config, its fit, its private key's half
    mov     qword [rsp + CE_INDEX], 0
.key:
    mov     rcx, [rsp + CE_INDEX]
    cmp     rcx, [rbx + httpasm_tls13_server_config.ech_key_count]
    jae     .good
    shl     rcx, 5                          ; (httpasm_tls_ech_key: 32 octets)
    add     rcx, [rbx + httpasm_tls13_server_config.ech_keys]
    mov     rbp, rcx
    mov     rsi, [rbp + httpasm_tls_ech_key.config]
    mov     rdx, [rbp + httpasm_tls_ech_key.config_length]
    test    rsi, rsi
    jz      .bad
    lea     rax, [rdx + 8]
    mov     ecx, [rbx + httpasm_tls13_server_config.max_message]
    cmp     rax, rcx
    ja      .bad                            ; "tls ech" || 0 || ECHConfig past area A
    lea     rdi, [rsp + CE_FIELDS]
    call    ha_tls_ech_config_read
    test    eax, eax
    jnz     .bad
    cmp     dword [rsp + CE_FIELDS + EC_USABLE], 0
    jne     .bad                            ; one a client would ignore: ours to fix
    mov     rax, [rsp + CE_FIELDS + EC_LENGTH]
    cmp     rax, [rbp + httpasm_tls_ech_key.config_length]
    jne     .bad                            ; octets past the one config
    mov     eax, [rsp + CE_FIELDS + EC_KEM]
    call    ha_tls_ech_nsk
    cmp     rax, [rbp + httpasm_tls_ech_key.key_length]
    jne     .bad
    cmp     qword [rbp + httpasm_tls_ech_key.key], 0
    je      .bad
    mov     edi, [rsp + CE_FIELDS + EC_KEM]
    mov     rsi, [rbp + httpasm_tls_ech_key.key]
    lea     rdx, [rsp + CE_PUBLIC]
    call    httpasm_hpke_public_key
    test    eax, eax                        ; (declassified there: a key out of range)
    jnz     .bad
    HA_DECLASSIFY_MEM rsp + CE_PUBLIC, 133  ; (a public key: compared with the published one)
    lea     rsi, [rsp + CE_PUBLIC]
    mov     rdi, [rsp + CE_FIELDS + EC_KEY]
    mov     rcx, [rsp + CE_FIELDS + EC_KEY_LENGTH]
    repe    cmpsb
    jne     .bad                            ; the private key is not the config's key's half
    inc     qword [rsp + CE_INDEX]
    jmp     .key
.good:
    xor     eax, eax
    jmp     .done
.bad:
    mov     eax, -1
.done:
    add     rsp, CE_FRAME
    pop     r12
    pop     rbp
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_config_names: rbx = a configuration (either role's: the fields both have, 4f) -> eax = 0,
;   or -1 for protocols that are not a ProtocolNameList's contents (a list without a length, a
;   length without a list, or ha_tls_alpn_check's refusal), a delegated credential's fields
;   apart (4f3: .dc without .dc_length of 1 to HTTPASM_TLS_DC_MAX and .dc_key, or either of
;   those without .dc), a .compression bit past HTTPASM_TLS_COMPRESS_ALL (4g: an algorithm RFC
;   8879 does not define), (7c) .ocsp without .ocsp_lengths or the lengths without the responses
;   (each response is ha_tls_config_chain's to judge: it knows the chain's count; .stapled, where
;   .reserved4 was, is init's out field), or in a build assembled with HTTPASM_NO_KEYLOG a key log
;   callback (tls/keylog.asm). (4f5's ECH fields are each role's init's: the server's keys, the
;   client's .reserved5.) A leaf: clobbers rax, rcx, rdx, rsi.
; -----------------------------------------------------------------------------
global ha_tls_config_names:function hidden (ha_tls_config_names.end - ha_tls_config_names)
align 16
ha_tls_config_names:
    mov     rsi, [rbx + httpasm_tls13_server_config.alpn]
    mov     edx, [rbx + httpasm_tls13_server_config.alpn_length]
    test    rsi, rsi
    jnz     .listed
    test    edx, edx
    jnz     .bad                            ; a length without a list
    jmp     .reserved
.listed:
    sub     rsp, 8
    call    ha_tls_alpn_check               ; (a length of 0 fails it: under 2 octets)
    add     rsp, 8
    test    eax, eax
    jnz     .bad
.reserved:
%ifdef HTTPASM_NO_KEYLOG
    ; a build without the key log (RFC 9850 1.1's conditional compilation) refuses one: its
    ; binaries cannot log keys whatever their callers set
    cmp     qword [rbx + httpasm_tls13_server_config.keylog], 0
    jne     .bad
%endif
    ; 4f3: a credential with its octets and its key, or none of the three
    mov     rax, [rbx + httpasm_tls13_server_config.dc_length]
    cmp     qword [rbx + httpasm_tls13_server_config.dc], 0
    jne     .credential
    or      rax, [rbx + httpasm_tls13_server_config.dc_key]
    jnz     .bad
    jmp     .reserved_fields
.credential:
    dec     rax
    cmp     rax, HTTPASM_TLS_DC_MAX - 1
    ja      .bad                            ; 0 (dec: 2^64 - 1) or past HTTPASM_TLS_DC_MAX
    cmp     qword [rbx + httpasm_tls13_server_config.dc_key], 0
    je      .bad
.reserved_fields:
    ; 4g: certificate compression's algorithms, the three RFC 8879 defines alone (a bit of a later
    ; document's would be an algorithm this library would offer and cannot decode)
    test    dword [rbx + httpasm_tls13_server_config.compression], ~HTTPASM_TLS_COMPRESS_ALL
    jnz     .bad
    ; (7c) our staples: the responses and their lengths together, or neither - a half would be
    ; read as nothing, and its caller meant something
    cmp     qword [rbx + httpasm_tls13_server_config.ocsp], 0
    sete    cl
    cmp     qword [rbx + httpasm_tls13_server_config.ocsp_lengths], 0
    sete    dl
    cmp     cl, dl
    jne     .bad
    xor     eax, eax
    ret
.bad:
    mov     eax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_config_lists: rbx = a configuration (a server's or a client's: the fields both share):
;   the groups given each checked against the engine's (cf_groups) and none given twice, or the
;   library's order put in when none are; the suites likewise (RFC 9846 9.1's three AEAD
;   suites); max_message 0 made HTTPASM_TLS_MESSAGE_DEFAULT, or a given one held to 512 at least
;   -> eax = 0, or -1 (the configuration then partly filled: init failed, and the caller says
;   so). A leaf: clobbers rax, rcx, rdx, rsi, rdi.
; -----------------------------------------------------------------------------
global ha_tls_config_lists:function hidden (ha_tls_config_lists.end - ha_tls_config_lists)
align 16
ha_tls_config_lists:
    ; ---- groups: the library's order when none are given; each one the engine has
    mov     ecx, [rbx + httpasm_tls13_server_config.group_count]
    test    ecx, ecx
    jnz     .groups_given
    lea     rsi, [rel cf_groups]
    lea     rdi, [rbx + httpasm_tls13_server_config.groups]
    mov     ecx, CF_GROUPS
    rep     movsw
    mov     dword [rbx + httpasm_tls13_server_config.group_count], CF_GROUPS
    jmp     .suites
.groups_given:
    cmp     ecx, HTTPASM_TLS_GROUPS_MAX
    ja      .refused
    xor     edx, edx
    xor     edi, edi                        ; the groups seen, a bit per cf_groups index
.group_check:
    movzx   eax, word [rbx + httpasm_tls13_server_config.groups + rdx * 2]
    call    .group_index                    ; -> rax = its index in cf_groups, or -1
    test    rax, rax
    js      .refused
    ; a group given twice is refused: the list is what supported_groups (the client's hello, the
    ; server's EncryptedExtensions) carries, whose named_group_list MUST NOT hold one twice
    ; (RFC 9846 4.3.7), and a client sharing it twice would send key_share entries a server
    ; must refuse (4.3.8)
    bts     edi, eax
    jc      .refused
    inc     edx
    cmp     edx, [rbx + httpasm_tls13_server_config.group_count]
    jb      .group_check
.suites:
    ; ---- suites: likewise
    mov     ecx, [rbx + httpasm_tls13_server_config.suite_count]
    test    ecx, ecx
    jnz     .suites_given
    lea     rsi, [rel cf_suites]
    lea     rdi, [rbx + httpasm_tls13_server_config.suites]
    mov     ecx, CF_SUITES
    rep     movsw
    mov     dword [rbx + httpasm_tls13_server_config.suite_count], CF_SUITES
    jmp     .message
.suites_given:
    cmp     ecx, 4
    ja      .refused
    xor     edx, edx
.suite_check:
    movzx   eax, word [rbx + httpasm_tls13_server_config.suites + rdx * 2]
    sub     eax, HTTPASM_TLS_AES_128_GCM_SHA256
    cmp     eax, HTTPASM_TLS_CHACHA20_POLY1305_SHA256 - HTTPASM_TLS_AES_128_GCM_SHA256
    ja      .refused                        ; (0x1301-0x1303: RFC 9846 9.1's three AEAD suites)
    inc     edx
    cmp     edx, [rbx + httpasm_tls13_server_config.suite_count]
    jb      .suite_check
.message:
    mov     eax, [rbx + httpasm_tls13_server_config.max_message]
    test    eax, eax
    jnz     .message_given
    mov     dword [rbx + httpasm_tls13_server_config.max_message], HTTPASM_TLS_MESSAGE_DEFAULT
    xor     eax, eax
    ret
.message_given:
    cmp     eax, 512
    jb      .refused
    xor     eax, eax
    ret
.refused:
    mov     eax, -1
    ret

; .group_index: eax = a NamedGroup -> rax = its index in cf_groups, or -1. A leaf: clobbers rcx
; and rsi (rdi is the caller's: .group_check keeps the groups seen there).
.group_index:
    lea     rsi, [rel cf_groups]
    xor     ecx, ecx
.group_scan:
    cmp     ax, [rsi + rcx * 2]
    je      .group_found
    inc     ecx
    cmp     ecx, CF_GROUPS
    jb      .group_scan
    mov     rax, -1
    ret
.group_found:
    mov     eax, ecx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_config_chain: rbx = a configuration (either role's), rdi = the chain (pointers to DER
;   certificates, the leaf first), rsi = their lengths, rdx = their count (1 at least), rcx = the
;   caller's buffer, r8 = its capacity: each certificate read (httpasm_certificate_read), the
;   leaf's public key matched to config->key (httpasm_private_key_matches), and the Certificate
;   message (4.5.1: header, an empty certificate_request_context, each entry its cert_data and no
;   extensions) built into the buffer: config->certificate and ->certificate_length; with a
;   delegated credential (4f3: .dc, its fields already checked by ha_tls_config_names) a second
;   message right after it, the same but for the leaf's entry, whose extensions carry
;   delegated_credential (RFC 9345 4.1.1-5#1: the end-entity's CertificateEntry) - at
;   .certificate + .certificate_length, .certificate_length + 4 + .dc_length octets; (7c) with
;   responses (.ocsp, one per certificate or 0), the stapled twins after them - each entry's
;   extensions carrying its response's status_request, the credential's twin's leaf the
;   credential's extension first (.stapled: the octets they add; ha_tls_config_variant has the
;   layout); (8c) with our SCT list (.scts), the SCT twins of each variant made after them -
;   variants 4 to 7, each its twin's entries with signed_certificate_timestamp carrying the list
;   last in the leaf's extensions; then (4g) the CompressedCertificate messages after them
;   (tls/compression.asm's ha_tls_compress_chain: .compressed, .compressed_lengths) -> eax = 0;
;   -2 for a certificate
;   that does not parse or is over 2^24 - 1 octets, a message body over a uint24 (the others'
;   included), a leaf whose key is not the configuration's, or (7c) a staple not to send: a
;   length without its response, a response of no octets or past HTTPASM_TLS_STAPLE_MAX, the
;   leaf's beside a credential past the entry's extensions<0..2^16-1>, or one that does not read
;   as a successful OCSPResponse (httpasm_ocsp_response_read: a client must refuse what does
;   not), or (8c) an SCT list not to send - a length without its list, under 3 or past 65,537
;   octets, a length other than its octets', a SerializedSCT empty or past it, or the leaf's
;   extensions past a uint16 beside the credential and the leaf's staple; -3 when the buffer is
;   too small for the messages and the
;   compressed ones' room - each enabled algorithm's encoder bound for each message, as
;   ha_tls_compress_room counts it (config->certificate_length then holds the octets needed, the
;   buffer untouched: the encoders' bounds, so a buffer of that many always does). Calls the
;   encoders with .compression: about 88 KiB of stack. Clobbers the caller-saved registers;
;   rbx kept.
; -----------------------------------------------------------------------------
global ha_tls_config_chain:function hidden (ha_tls_config_chain.end - ha_tls_config_chain)
align 16
ha_tls_config_chain:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, CF_FRAME
    mov     r12, rdi                        ; the chain
    mov     r13, rsi                        ; its lengths
    mov     r14, rdx                        ; its count
    mov     [rsp + CF_BUFFER], rcx
    mov     [rsp + CF_CAPACITY], r8
    ; ---- the chain: each certificate read; the leaf's key the configuration's
    xor     r15d, r15d                      ; the certificate
    mov     qword [rsp + CF_LENGTH], 4 + 1 + 3      ; the message's octets: header, context, list
.certificate:
    mov     rdx, [r13 + r15 * 8]
    cmp     rdx, 0x00FFFFFF
    ja      .bad_chain                      ; cert_data<1..2^24-1> (4.5.1)
    lea     rdi, [rsp + CF_CERT]
    mov     rsi, [r12 + r15 * 8]
    call    httpasm_certificate_read
    test    eax, eax
    jnz     .bad_chain
    mov     rax, [r13 + r15 * 8]
    add     rax, 3 + 2                      ; the entry: its length, the DER, no extensions
    add     [rsp + CF_LENGTH], rax
    test    r15, r15
    jnz     .next_certificate
    lea     rdi, [rsp + CF_PUBLIC]          ; the leaf: its public key, the private key's half
    mov     rsi, [rsp + CF_CERT + httpasm_certificate.spki]
    mov     rdx, [rsp + CF_CERT + httpasm_certificate.spki_length]
    call    httpasm_public_key_read
    test    eax, eax
    js      .bad_chain
    mov     rdi, [rbx + httpasm_tls13_server_config.key]
    lea     rsi, [rsp + CF_PUBLIC]
    call    httpasm_private_key_matches
    test    eax, eax
    jnz     .bad_chain
.next_certificate:
    inc     r15
    cmp     r15, r14
    jb      .certificate
    ; ---- the Certificate message, built into the buffer
    mov     rax, [rsp + CF_LENGTH]
    lea     rcx, [rax - 4]
    cmp     rcx, 0x00FFFFFF
    ja      .bad_chain                      ; the message's body over a uint24
    mov     [rbx + httpasm_tls13_server_config.certificate_length], rax
    ; (4f3) with a credential, the second message's room too: the first's octets, the
    ; extension's 4 and the credential's, its body within a uint24 as well
    mov     rdx, rax
    cmp     qword [rbx + httpasm_tls13_server_config.dc], 0
    je      .room
    mov     r9, [rbx + httpasm_tls13_server_config.dc_length]
    lea     r10, [rcx + r9 + 4]             ; the second's body
    cmp     r10, 0x00FFFFFF
    ja      .bad_chain
    lea     rdx, [rax + rax + 4]
    add     rdx, r9                         ; both messages' octets
.room:
    mov     [rsp + CF_ROOM], rdx
    ; ---- (7c) our staples: each certificate's response, if it has one, judged - 1 to
    ; HTTPASM_TLS_STAPLE_MAX octets, read as a successful OCSPResponse (a server must not staple
    ; what a client must refuse: RFC 6066 8's "not satisfactory"), and beside a credential on
    ; the leaf the two extensions within the entry's extensions<0..2^16-1> - their
    ; status_requests' octets (8 of header, type and length, and the response's) summed into
    ; .stapled, and the stapled twins' octets into the room
    xor     eax, eax
    mov     [rbx + httpasm_tls13_server_config.stapled], rax
    cmp     qword [rbx + httpasm_tls13_server_config.ocsp], 0
    je      .unstapled
    xor     r15d, r15d                      ; the certificate
.staple:
    mov     rax, [rbx + httpasm_tls13_server_config.ocsp]
    mov     rsi, [rax + r15 * 8]            ; its response (0: none)
    mov     rax, [rbx + httpasm_tls13_server_config.ocsp_lengths]
    mov     rdx, [rax + r15 * 8]
    test    rsi, rsi
    jnz     .staple_given
    test    rdx, rdx
    jnz     .bad_chain                      ; a length without its response
    jmp     .staple_next
.staple_given:
    lea     rax, [rdx - 1]
    cmp     rax, HTTPASM_TLS_STAPLE_MAX - 1
    ja      .bad_chain                      ; no octets (dec: 2^64 - 1), or past the bound
    test    r15, r15
    jnz     .staple_read
    cmp     qword [rbx + httpasm_tls13_server_config.dc], 0
    je      .staple_read
    mov     rax, [rbx + httpasm_tls13_server_config.dc_length]
    lea     rax, [rax + rdx + 4 + 8]        ; the leaf's extensions in the credential's twin
    cmp     rax, 0xFFFF
    ja      .bad_chain                      ; both past a uint16
.staple_read:
    lea     rdi, [rsp + CF_RESPONSE]
    call    httpasm_ocsp_response_read
    test    eax, eax
    jnz     .bad_chain                      ; not an OCSPResponse
    cmp     dword [rsp + CF_RESPONSE + httpasm_ocsp_response.status], HTTPASM_OCSP_SUCCESSFUL
    jne     .bad_chain                      ; an error status (tryLater ...): no status in it
    mov     rax, [rbx + httpasm_tls13_server_config.ocsp_lengths]
    mov     rax, [rax + r15 * 8]
    add     rax, 8                          ; its status_request: type, length, status_type,
    add     [rbx + httpasm_tls13_server_config.stapled], rax   ; the uint24 length, the response
.staple_next:
    inc     r15
    cmp     r15, r14
    jb      .staple
    ; the twins: variant 2 (the Certificate message's), and 3 (the credential's) with one - each
    ; body within a uint24, and their octets in the room
    mov     rax, [rbx + httpasm_tls13_server_config.stapled]
    test    rax, rax
    jz      .unstapled                      ; responses for none: no twin
    add     rax, [rbx + httpasm_tls13_server_config.certificate_length]
    lea     rcx, [rax - 4]
    cmp     rcx, 0x00FFFFFF
    ja      .bad_chain
    add     [rsp + CF_ROOM], rax
    cmp     qword [rbx + httpasm_tls13_server_config.dc], 0
    je      .unstapled
    add     rax, [rbx + httpasm_tls13_server_config.dc_length]
    add     rax, 4
    lea     rcx, [rax - 4]
    cmp     rcx, 0x00FFFFFF
    ja      .bad_chain
    add     [rsp + CF_ROOM], rax
.unstapled:
    ; ---- (8c) our SCT list, sent as it is: a SignedCertificateTimestampList's shape - 3 to
    ; 65,537 octets, its 2-octet length the octets after it, each SerializedSCT one octet at least
    ; and within it (RFC 6962 3.3: a peer's xc_sct ends the handshake decode_error over another) -
    ; then the leaf's extensions where they are most, beside the credential's extension and the
    ; leaf's staple, within a uint16; each SCT twin's body within a uint24 and its octets in the
    ; room (the twin of each variant made, 0 to 3)
    mov     rsi, [rbx + httpasm_tls13_server_config.scts]
    mov     rdx, [rbx + httpasm_tls13_server_config.scts_length]
    test    rsi, rsi
    jnz     .scts_given
    test    rdx, rdx
    jnz     .bad_chain                      ; a length without its list
    jmp     .scts_done
.scts_given:
    lea     rax, [rdx - 3]
    cmp     rax, 65537 - 3
    ja      .bad_chain                      ; under 3 octets (the sub wraps), or past the most
    movzx   eax, word [rsi]
    xchg    al, ah                          ; the list's octets
    add     rax, 2
    cmp     rax, rdx
    jne     .bad_chain
    lea     r8, [rsi + rdx]                 ; its end
    add     rsi, 2
.sct_item:
    cmp     rsi, r8
    jae     .sct_items_read
    mov     rax, r8
    sub     rax, rsi                        ; the list's octets left
    cmp     rax, 2
    jb      .bad_chain
    movzx   ecx, word [rsi]
    xchg    cl, ch                          ; the item's octets
    test    ecx, ecx
    jz      .bad_chain                      ; SerializedSCT<1..2^16-1>
    sub     rax, 2
    cmp     rcx, rax
    ja      .bad_chain                      ; past the list
    lea     rsi, [rsi + rcx + 2]
    jmp     .sct_item
.sct_items_read:
    lea     rax, [rdx + 4]                  ; the list's extension
    cmp     qword [rbx + httpasm_tls13_server_config.dc], 0
    je      .sct_beside_staple
    add     rax, [rbx + httpasm_tls13_server_config.dc_length]
    add     rax, 4                          ; and the credential's
.sct_beside_staple:
    mov     rcx, [rbx + httpasm_tls13_server_config.ocsp]
    test    rcx, rcx
    jz      .sct_leaf_sized
    cmp     qword [rcx], 0
    je      .sct_leaf_sized                 ; (the leaf has no response of its own)
    mov     rcx, [rbx + httpasm_tls13_server_config.ocsp_lengths]
    add     rax, [rcx]
    add     rax, 8                          ; and its status_request
.sct_leaf_sized:
    cmp     rax, 0xFFFF
    ja      .bad_chain                      ; the leaf's extensions<0..2^16-1>
    xor     r15d, r15d                      ; the variant each twin doubles (0 to 3)
.sct_twin_room:
    mov     eax, r15d
    or      eax, 4
    mov     rdi, rbx
    call    ha_tls_config_variant           ; -> rdx = the twin's octets (0: not made)
    test    rdx, rdx
    jz      .sct_twin_next
    lea     rcx, [rdx - 4]
    cmp     rcx, 0x00FFFFFF
    ja      .bad_chain                      ; its body over a uint24
    add     [rsp + CF_ROOM], rdx
.sct_twin_next:
    inc     r15d
    cmp     r15d, 4
    jb      .sct_twin_room
.scts_done:
    ; (4g) and the CompressedCertificate messages' room after them: each enabled algorithm's
    ; encoder bound for each variant made (ha_tls_config_variant's: 0 without compression)
    call    ha_tls_compress_room
    add     rax, [rsp + CF_ROOM]
    mov     rdx, rax
    cmp     rdx, [rsp + CF_CAPACITY]
    ja      .small_both                     ; the buffer cannot hold them
    mov     rcx, [rbx + httpasm_tls13_server_config.certificate_length]
    sub     rcx, 4                          ; the first message's body (the room's call took rcx)
    mov     rdi, [rsp + CF_BUFFER]
    mov     [rbx + httpasm_tls13_server_config.certificate], rdi
    mov     edx, ecx                        ; the body's length
    bswap   edx
    mov     dl, HTTPASM_TLS_CERTIFICATE     ; (bswap put the uint24 in octets 1-3: octet 0 the type)
    mov     [rdi], edx
    mov     byte [rdi + 4], 0               ; certificate_request_context: empty (4.5.1)
    lea     edx, [rcx - 4]                  ; certificate_list's length
    bswap   edx
    shr     edx, 8
    mov     [rdi + 5], dx                   ; its three octets, big-endian
    shr     edx, 16
    mov     [rdi + 7], dl
    add     rdi, 8
    xor     r15d, r15d
.entry:
    mov     rcx, [r13 + r15 * 8]
    mov     edx, ecx
    bswap   edx
    shr     edx, 8                          ; cert_data's length: three octets, big-endian
    mov     [rdi], dx
    shr     edx, 16
    mov     [rdi + 2], dl
    add     rdi, 3
    mov     rsi, [r12 + r15 * 8]
    rep     movsb
    mov     word [rdi], 0                   ; extensions: none (4c; status_request and SCTs: 4f)
    add     rdi, 2
    inc     r15
    cmp     r15, r14
    jb      .entry
    ; ---- 4f3: the credential's message after it (rdi: right there), the first's octets copied
    ; with the leaf entry's extensions in place of its empty ones
    cmp     qword [rbx + httpasm_tls13_server_config.dc], 0
    je      .built
    mov     rsi, [rbx + httpasm_tls13_server_config.certificate]
    mov     rax, [rbx + httpasm_tls13_server_config.certificate_length]
    mov     r9, [rbx + httpasm_tls13_server_config.dc_length]
    lea     edx, [rax + r9]                 ; the body: the first's (its octets less 4) + 4 + dc
    bswap   edx
    mov     dl, HTTPASM_TLS_CERTIFICATE
    mov     [rdi], edx
    mov     byte [rdi + 4], 0               ; the empty context
    lea     edx, [rax + r9 - 4]             ; certificate_list: the first's (less 8) + 4 + dc
    bswap   edx
    shr     edx, 8
    mov     [rdi + 5], dx
    shr     edx, 16
    mov     [rdi + 7], dl
    add     rdi, 8
    mov     rcx, [r13]                      ; the leaf's entry: its length and DER, as the first's
    add     rcx, 3
    add     rsi, 8
    rep     movsb
    lea     eax, [r9 + 4]                   ; its extensions: delegated_credential (34) alone
    xchg    al, ah
    mov     [rdi], ax
    mov     word [rdi + 2], 0x2200          ; (34, big-endian)
    mov     eax, r9d
    xchg    al, ah
    mov     [rdi + 4], ax
    add     rdi, 6
    push    rsi                             ; (the first message's place after the leaf's DER)
    mov     rsi, [rbx + httpasm_tls13_server_config.dc]
    mov     rcx, r9
    rep     movsb
    pop     rsi
    add     rsi, 2                          ; past the first's empty extensions
    mov     rcx, [rbx + httpasm_tls13_server_config.certificate]
    add     rcx, [rbx + httpasm_tls13_server_config.certificate_length]
    sub     rcx, rsi                        ; the other entries, as they are
    rep     movsb
.built:
    ; ---- (7c) the stapled twins right after them (rdi: there) - variant 2, and with a
    ; credential variant 3: ha_tls_config_variant's layout (none without responses: on to the SCT
    ; twins, which a configuration may have without them)
    cmp     qword [rbx + httpasm_tls13_server_config.stapled], 0
    je      .sct_twins
    xor     ecx, ecx
    call    .stapled_message
    cmp     qword [rbx + httpasm_tls13_server_config.dc], 0
    je      .sct_twins
    mov     ecx, 1
    call    .stapled_message
.sct_twins:
    ; ---- (8c) the SCT twins after them (rdi: there) - variants 4 to 7, each of a variant made:
    ; ha_tls_config_variant's layout
    cmp     qword [rbx + httpasm_tls13_server_config.scts], 0
    je      .compress
    mov     r15d, 4
.sct_twin:
    mov     ecx, r15d
    call    .sct_message                    ; (nothing for a variant not made)
    inc     r15d
    cmp     r15d, 8
    jb      .sct_twin
.compress:
    ; (4g) the CompressedCertificate messages right after the last message (rdi: there), in the
    ; room just checked
    call    ha_tls_compress_chain
    xor     eax, eax
    jmp     .done
.small_both:
    mov     [rbx + httpasm_tls13_server_config.certificate_length], rdx
.small:
    mov     eax, -3
    jmp     .done
.bad_chain:
    mov     eax, -2
.done:
    add     rsp, CF_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret

; .stapled_message (7c): rdi = where, ecx = 1 for the credential's twin (variant 3; 0: the
; Certificate message's, variant 2), r12/r13/r14 = the chain, its lengths, its count -> the stapled
; message written there (rdi past it): its header, the empty context, the list's length, then
; each entry - cert_data as the plain message's, and its extensions: on the credential's twin's
; leaf delegated_credential (34) first, as variant 1's, then, for a certificate with a response,
; status_request (5) carrying a CertificateStatus - status_type ocsp (1), the response's uint24
; length and octets (RFC 6066 8, in TLS 1.3 an entry's extension: RFC 9846 4.5.1.1). The sizes
; are the ones the room's pass checked (each extension block within a uint16, each body within a
; uint24). A leaf (rbx and r12-r14 read): clobbers rax, rcx, rdx, rsi, r8-r11.
.stapled_message:
    mov     r11d, ecx                       ; the twin
    ; the message's octets: its unstapled twin's and .stapled
    mov     rax, [rbx + httpasm_tls13_server_config.certificate_length]
    add     rax, [rbx + httpasm_tls13_server_config.stapled]
    test    r11d, r11d
    jz      .sm_sized
    add     rax, [rbx + httpasm_tls13_server_config.dc_length]
    add     rax, 4                          ; (the credential's extension, as variant 1's)
.sm_sized:
    lea     edx, [rax - 4]                  ; the body
    bswap   edx
    mov     dl, HTTPASM_TLS_CERTIFICATE     ; (bswap put the uint24 in octets 1-3: octet 0 the type)
    mov     [rdi], edx
    mov     byte [rdi + 4], 0               ; certificate_request_context: empty (4.5.1)
    lea     edx, [rax - 8]                  ; certificate_list: the body less the context's octet
    bswap   edx                             ; and its own three
    shr     edx, 8
    mov     [rdi + 5], dx
    shr     edx, 16
    mov     [rdi + 7], dl
    add     rdi, 8
    xor     r8d, r8d                        ; the certificate
.sm_entry:
    mov     rcx, [r13 + r8 * 8]             ; cert_data: its uint24 length, then its DER
    mov     edx, ecx
    bswap   edx
    shr     edx, 8
    mov     [rdi], dx
    shr     edx, 16
    mov     [rdi + 2], dl
    add     rdi, 3
    mov     rsi, [r12 + r8 * 8]
    rep     movsb
    ; its extensions' octets: its response's status_request, and on the twin's leaf the
    ; credential's extension
    mov     rax, [rbx + httpasm_tls13_server_config.ocsp]
    mov     r9, [rax + r8 * 8]              ; the response (0: none)
    mov     rax, [rbx + httpasm_tls13_server_config.ocsp_lengths]
    mov     r10, [rax + r8 * 8]             ; its octets
    xor     eax, eax
    test    r9, r9
    jz      .sm_credential_octets
    lea     eax, [r10 + 8]
.sm_credential_octets:
    test    r11d, r11d
    jz      .sm_extensions
    test    r8, r8
    jnz     .sm_extensions
    mov     rdx, [rbx + httpasm_tls13_server_config.dc_length]
    lea     eax, [rax + rdx + 4]
.sm_extensions:
    xchg    al, ah
    mov     [rdi], ax                       ; extensions<0..2^16-1>: their octets
    add     rdi, 2
    test    r11d, r11d
    jz      .sm_staple
    test    r8, r8
    jnz     .sm_staple
    mov     word [rdi], 0x2200              ; delegated_credential (34, big-endian)
    mov     rcx, [rbx + httpasm_tls13_server_config.dc_length]
    mov     eax, ecx
    xchg    al, ah
    mov     [rdi + 2], ax
    add     rdi, 4
    mov     rsi, [rbx + httpasm_tls13_server_config.dc]
    rep     movsb
.sm_staple:
    test    r9, r9
    jz      .sm_next
    mov     word [rdi], 0x0500              ; status_request (5, big-endian)
    lea     eax, [r10 + 4]                  ; its data: status_type, the uint24 length, the response
    xchg    al, ah
    mov     [rdi + 2], ax
    mov     byte [rdi + 4], 1               ; CertificateStatusType ocsp (RFC 6066 8)
    mov     edx, r10d
    bswap   edx
    shr     edx, 8
    mov     [rdi + 5], dx                   ; OCSPResponse<1..2^24-1>: its length
    shr     edx, 16
    mov     [rdi + 7], dl
    add     rdi, 8
    mov     rsi, r9
    mov     rcx, r10
    rep     movsb
.sm_next:
    inc     r8
    cmp     r8, r14
    jb      .sm_entry
    ret

; .sct_message (8c): rdi = where, ecx = a variant 4 to 7 (ha_tls_config_variant's bits: 1 the
; credential's, 2 stapled, 4 the SCT list), r12/r13/r14 = the chain, its lengths, its count -> the
; SCT twin written there (rdi past it), or nothing when the variant is not made (its octets 0):
; its header, the empty context, the list's length, then each entry - cert_data as the plain
; message's, and its extensions: on the leaf delegated_credential (34) first with bit 1, as
; variant 1's; a response's status_request (5) where the certificate has one with bit 2, as
; .stapled_message writes it; and on the leaf signed_certificate_timestamp (18) last, carrying the
; list as it was given (RFC 6962 3.3.1; in TLS 1.3 the end entity's CertificateEntry: RFC 9846
; 4.5.1.1). The sizes are the ones the room's pass checked. Called from the body (rsp 8 off
; 16-aligned: the push realigns the helper's call); rbx and r12-r14 read: clobbers rax, rcx, rdx,
; rsi, r8-r11.
.sct_message:
    mov     r11d, ecx                       ; the variant (the helper clobbers rcx, r8, r9)
    push    rdi
    mov     eax, ecx
    mov     rdi, rbx
    call    ha_tls_config_variant           ; -> rdx = its octets (0: not made)
    pop     rdi
    test    rdx, rdx
    jz      .scm_done
    lea     eax, [rdx - 4]                  ; the body
    bswap   eax
    mov     al, HTTPASM_TLS_CERTIFICATE     ; (bswap put the uint24 in octets 1-3: octet 0 the type)
    mov     [rdi], eax
    mov     byte [rdi + 4], 0               ; certificate_request_context: empty (4.5.1)
    lea     eax, [rdx - 8]                  ; certificate_list: the body less the context's octet
    bswap   eax                             ; and its own three
    shr     eax, 8
    mov     [rdi + 5], ax
    shr     eax, 16
    mov     [rdi + 7], al
    add     rdi, 8
    xor     r8d, r8d                        ; the certificate
.scm_entry:
    mov     rcx, [r13 + r8 * 8]             ; cert_data: its uint24 length, then its DER
    mov     edx, ecx
    bswap   edx
    shr     edx, 8
    mov     [rdi], dx
    shr     edx, 16
    mov     [rdi + 2], dl
    add     rdi, 3
    mov     rsi, [r12 + r8 * 8]
    rep     movsb
    ; its extensions' octets: a response's status_request (bit 2, where it has one); on the leaf
    ; the credential's (bit 1) and the SCT list's
    xor     eax, eax
    xor     r9d, r9d                        ; the response (0: none, or not stapled)
    test    r11d, 2
    jz      .scm_leaf_octets
    mov     rcx, [rbx + httpasm_tls13_server_config.ocsp]   ; (a stapled twin: given at init)
    mov     r9, [rcx + r8 * 8]
    test    r9, r9
    jz      .scm_leaf_octets
    mov     rcx, [rbx + httpasm_tls13_server_config.ocsp_lengths]
    mov     r10, [rcx + r8 * 8]             ; its octets
    lea     eax, [r10 + 8]
.scm_leaf_octets:
    test    r8, r8
    jnz     .scm_extensions
    mov     rcx, [rbx + httpasm_tls13_server_config.scts_length]
    lea     eax, [rax + rcx + 4]
    test    r11d, 1
    jz      .scm_extensions
    mov     rcx, [rbx + httpasm_tls13_server_config.dc_length]
    lea     eax, [rax + rcx + 4]
.scm_extensions:
    xchg    al, ah
    mov     [rdi], ax                       ; extensions<0..2^16-1>: their octets
    add     rdi, 2
    test    r8, r8
    jnz     .scm_staple
    test    r11d, 1
    jz      .scm_staple
    mov     word [rdi], 0x2200              ; delegated_credential (34, big-endian)
    mov     rcx, [rbx + httpasm_tls13_server_config.dc_length]
    mov     eax, ecx
    xchg    al, ah
    mov     [rdi + 2], ax
    add     rdi, 4
    mov     rsi, [rbx + httpasm_tls13_server_config.dc]
    rep     movsb
.scm_staple:
    test    r9, r9
    jz      .scm_sct
    mov     word [rdi], 0x0500              ; status_request (5, big-endian)
    lea     eax, [r10 + 4]                  ; its data: status_type, the uint24 length, the response
    xchg    al, ah
    mov     [rdi + 2], ax
    mov     byte [rdi + 4], 1               ; CertificateStatusType ocsp (RFC 6066 8)
    mov     edx, r10d
    bswap   edx
    shr     edx, 8
    mov     [rdi + 5], dx                   ; OCSPResponse<1..2^24-1>: its length
    shr     edx, 16
    mov     [rdi + 7], dl
    add     rdi, 8
    mov     rsi, r9
    mov     rcx, r10
    rep     movsb
.scm_sct:
    test    r8, r8
    jnz     .scm_next
    mov     word [rdi], 0x1200              ; signed_certificate_timestamp (18, big-endian)
    mov     rcx, [rbx + httpasm_tls13_server_config.scts_length]
    mov     eax, ecx
    xchg    al, ah
    mov     [rdi + 2], ax                   ; its data: the list whole (2 + its octets: 65,537 at
    add     rdi, 4                          ; most - in the uint16 only below: 65,535 checked)
    mov     rsi, [rbx + httpasm_tls13_server_config.scts]
    rep     movsb
.scm_next:
    inc     r8
    cmp     r8, r14
    jb      .scm_entry
.scm_done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_config_variant (7c; 8c): rdi = a configuration (either role's) whose .certificate_length,
;   credential (.dc, .dc_length), .stapled and SCT list (.scts, .scts_length) are set, eax = a
;   variant 0 to 7 - its bits: 1 the credential's message (4f3), 2 stapled (7c), 4 with our SCT
;   list in the leaf's entry (8c); 0 the plain Certificate message -> rax = its place in the
;   buffer, as an offset from .certificate, and rdx = its octets; rdx = 0 (rax meaningless) for a
;   variant the configuration has not made: no chain (a client without a key: .certificate_length
;   0), or a bit set without what it carries (no credential, no response, no SCT list). A
;   variant's octets are the plain message's and what each of its bits adds (the credential's
;   extension: 4 and .dc_length; the staples: .stapled; the SCT list's extension: 4 and
;   .scts_length) - each added to an entry's extensions block, whose length field the plain
;   message already has. The layout ha_tls_config_chain writes: the variants made in variant
;   order, each where the last made one ends (so a variant's place is the sum of the octets of the
;   made ones before it). Needs no .certificate: the room's pass measures with it. (rdi, not rbx:
;   the engines call it with rbx the connection.) A leaf: clobbers rax, rcx, rdx, r8, r9; rdi kept.
; -----------------------------------------------------------------------------
global ha_tls_config_variant:function hidden (ha_tls_config_variant.end - ha_tls_config_variant)
align 16
ha_tls_config_variant:
    xor     edx, edx
    cmp     qword [rdi + httpasm_tls13_server_config.certificate_length], 0
    je      .done                           ; no chain: no message at all
    mov     r8d, eax                        ; the variant asked for
    xor     eax, eax                        ; its place: the octets of the made ones before it
    xor     r9d, r9d                        ; a variant before it
.before:
    cmp     r9d, r8d
    jae     .own
    call    .octets                         ; -> rdx: variant r9d's octets (0: not made)
    add     rax, rdx
    inc     r9d
    jmp     .before
.own:
    mov     r9d, r8d                        ; its own octets (0: not made), by the same reckoning
    jmp     .octets                         ; (its ret returns to our caller)
.done:
    ret

; .octets: rdi = the configuration, r9d = a variant (its bits as above) -> rdx = its octets, or 0
; when a bit asks for what the configuration does not have. rax and r8 kept. Clobbers rcx.
.octets:
    mov     rdx, [rdi + httpasm_tls13_server_config.certificate_length]
    test    r9d, 1
    jz      .octets_stapled
    cmp     qword [rdi + httpasm_tls13_server_config.dc], 0
    je      .octets_none                    ; the credential's message needs one
    mov     rcx, [rdi + httpasm_tls13_server_config.dc_length]
    lea     rdx, [rdx + rcx + 4]            ; delegated_credential: its header and the credential
.octets_stapled:
    test    r9d, 2
    jz      .octets_scts
    mov     rcx, [rdi + httpasm_tls13_server_config.stapled]
    test    rcx, rcx
    jz      .octets_none                    ; a stapled twin needs a response
    add     rdx, rcx                        ; every entry's status_request
.octets_scts:
    test    r9d, 4
    jz      .octets_done
    cmp     qword [rdi + httpasm_tls13_server_config.scts], 0
    je      .octets_none                    ; an SCT twin needs the list
    mov     rcx, [rdi + httpasm_tls13_server_config.scts_length]
    lea     rdx, [rdx + rcx + 4]            ; signed_certificate_timestamp: its header and the list
.octets_done:
    ret
.octets_none:
    xor     edx, edx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_config_dc: rbx = a configuration (either role's), rsi = its leaf's DER (chain[0], read by
;   ha_tls_config_chain), rdx = its octets, ecx = the credential's role (HTTPASM_TLS_DELEGATION_
;   SERVER for a server's configuration, _CLIENT for a client's) -> eax = 0 with .dc_expiry and
;   .dc_schemes filled (zeros without a credential), or -1: the credential is not one this leaf
;   delegated for that role (ha_tls_dc_check without a clock: its schemes, its key not
;   rsaEncryption, its expiry before the leaf's notAfter, the leaf's DelegationUsage and
;   digitalSignature, the delegation's signature), its key is not .dc_key's half
;   (httpasm_private_key_matches), or .dc_key does not make its dc_cert_verify_algorithm
;   (ha_tls_key_schemes: a curve, an RSASSA-PSS key's bound hash or salt, a modulus too small for
;   the hash). Whether it has expired is each handshake's question (a configuration outlives a
;   credential: the engines then leave it out). Clobbers the caller-saved registers; rbx kept.
; -----------------------------------------------------------------------------
CD_CERT         equ 0                                   ; the leaf (httpasm_certificate)
CD_KEY          equ (CD_CERT + httpasm_certificate_size + 15) / 16 * 16   ; its key
CD_DC_KEY       equ CD_KEY + httpasm_public_key_size    ; the credential's key
CD_READ         equ CD_DC_KEY + httpasm_public_key_size ; the credential's fields (DR_SIZE)
CD_CHECK        equ CD_READ + DR_SIZE                   ; its check (DK_SIZE)
CD_LEAF         equ CD_CHECK + DK_SIZE                  ; the leaf's DER, its octets
CD_LEAF_LENGTH  equ CD_LEAF + 8
CD_ROLE         equ CD_LEAF_LENGTH + 8
CD_FRAME        equ (CD_ROLE + 8 + 15) / 16 * 16        ; (one push + this: rsp 16-aligned)

global ha_tls_config_dc:function hidden (ha_tls_config_dc.end - ha_tls_config_dc)
align 16
ha_tls_config_dc:
    cmp     qword [rbx + httpasm_tls13_server_config.dc], 0
    jne     .credential
    xor     eax, eax
    mov     [rbx + httpasm_tls13_server_config.dc_expiry], rax
    mov     [rbx + httpasm_tls13_server_config.dc_schemes], rax
    ret
.credential:
    push    rbp
    HA_STACK_DOWN CD_FRAME, r11d            ; (past a page: touched a page at a time)
    mov     [rsp + CD_LEAF], rsi
    mov     [rsp + CD_LEAF_LENGTH], rdx
    mov     [rsp + CD_ROLE], ecx
    lea     rdi, [rsp + CD_CERT]
    call    httpasm_certificate_read        ; (read before by ha_tls_config_chain: cannot fail)
    test    eax, eax
    jnz     .bad
    lea     rdi, [rsp + CD_KEY]
    mov     rsi, [rsp + CD_CERT + httpasm_certificate.spki]
    mov     rdx, [rsp + CD_CERT + httpasm_certificate.spki_length]
    call    httpasm_public_key_read
    test    eax, eax
    js      .bad
    ; the credential as a peer checks it, the clock aside
    mov     rax, [rbx + httpasm_tls13_server_config.dc]
    mov     [rsp + CD_CHECK + DK_DC], rax
    mov     rax, [rbx + httpasm_tls13_server_config.dc_length]
    mov     [rsp + CD_CHECK + DK_DC_LENGTH], rax
    mov     rax, [rsp + CD_LEAF]
    mov     [rsp + CD_CHECK + DK_LEAF], rax
    mov     rax, [rsp + CD_LEAF_LENGTH]
    mov     [rsp + CD_CHECK + DK_LEAF_LENGTH], rax
    lea     rax, [rsp + CD_CERT]
    mov     [rsp + CD_CHECK + DK_CERT], rax
    lea     rax, [rsp + CD_KEY]
    mov     [rsp + CD_CHECK + DK_KEY], rax
    mov     qword [rsp + CD_CHECK + DK_NOW], DK_NO_TIME
    mov     eax, [rsp + CD_ROLE]
    mov     [rsp + CD_CHECK + DK_ROLE], eax
    lea     rdi, [rsp + CD_CHECK]
    call    ha_tls_dc_check
    test    eax, eax
    jnz     .bad
    ; its key: .dc_key's half, and a maker of its dc_cert_verify_algorithm
    lea     rdi, [rsp + CD_READ]
    mov     rsi, [rbx + httpasm_tls13_server_config.dc]
    mov     rdx, [rbx + httpasm_tls13_server_config.dc_length]
    call    ha_tls_dc_read                  ; (it read in the check: cannot fail)
    test    eax, eax
    jnz     .bad
    lea     rdi, [rsp + CD_DC_KEY]
    mov     rsi, [rsp + CD_READ + DR_SPKI]
    mov     rdx, [rsp + CD_READ + DR_SPKI_LENGTH]
    call    httpasm_public_key_read
    test    eax, eax
    js      .bad
    mov     rdi, [rbx + httpasm_tls13_server_config.dc_key]
    lea     rsi, [rsp + CD_DC_KEY]
    call    httpasm_private_key_matches
    test    eax, eax
    jnz     .bad
    mov     eax, [rsp + CD_READ + DR_SCHEME]
    call    ha_tls_scheme_bit
    test    eax, eax
    js      .bad
    mov     ebp, eax
    mov     rsi, [rbx + httpasm_tls13_server_config.dc_key]
    call    ha_tls_key_schemes
    bt      rax, rbp
    jnc     .bad
    ; what the engines read each handshake
    mov     rax, [rsp + CD_CHECK + DK_EXPIRY]
    mov     [rbx + httpasm_tls13_server_config.dc_expiry], rax
    mov     eax, [rsp + CD_READ + DR_ALGORITHM]
    shl     eax, 16
    or      eax, [rsp + CD_READ + DR_SCHEME]
    mov     [rbx + httpasm_tls13_server_config.dc_schemes], rax
    xor     eax, eax
    jmp     .done
.bad:
    mov     eax, -1
.done:
    add     rsp, CD_FRAME
    pop     rbp
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_key_schemes: rsi = a private key -> rax = its HTTPASM_TLS_SCHEME_BIT_* (the file's
;   header has the rules; 0: none, which init refuses). A leaf: clobbers rcx, rdx, rdi, r8, r9.
; -----------------------------------------------------------------------------
global ha_tls_key_schemes:function hidden (ha_tls_key_schemes.end - ha_tls_key_schemes)
align 16
ha_tls_key_schemes:
    xor     eax, eax
    mov     ecx, [rsi + httpasm_private_key.kind]
    cmp     ecx, HTTPASM_KEY_P256
    je      .p256
    cmp     ecx, HTTPASM_KEY_P384
    je      .p384
    cmp     ecx, HTTPASM_KEY_P521
    je      .p521
    cmp     ecx, HTTPASM_KEY_ED25519
    je      .ed25519
    cmp     ecx, HTTPASM_KEY_ED448
    je      .ed448
    xor     r9d, r9d                        ; the first bit: rsae's 0, pss's 3
    cmp     ecx, HTTPASM_KEY_RSA
    je      .rsa
    cmp     ecx, HTTPASM_KEY_RSA_PSS
    jne     .schemes_done
    mov     r9d, HTTPASM_TLS_SCHEME_BIT_RSA_PSS_PSS_SHA256
.rsa:
    ; emLen = ceil((modBits - 1) / 8) octets must hold 2 hLen + 2 (a salt of hLen)
    mov     edx, [rsi + httpasm_private_key.bits]
    add     edx, 6
    shr     edx, 3                          ; emLen
    xor     edi, edi                        ; the hash's place: 0, 1, 2
.rsa_hash:
    mov     r8d, edi
    shl     r8d, 4
    add     r8d, 32                         ; hLen: 32, 48, 64 (SHA-256, -384, -512)
    lea     ecx, [r8 * 2 + 2]
    cmp     edx, ecx
    jb      .rsa_next                       ; too short for this hash's encoding
    cmp     dword [rsi + httpasm_private_key.kind], HTTPASM_KEY_RSA_PSS
    jne     .rsa_take
    mov     ecx, [rsi + httpasm_private_key.pss_hash]
    test    ecx, ecx
    jz      .pss_salt                       ; any hash
    lea     ecx, [rcx - HTTPASM_HASH_SHA256]
    cmp     ecx, edi
    jne     .rsa_next                       ; bound to another hash
.pss_salt:
    mov     ecx, [rsi + httpasm_private_key.pss_salt]
    cmp     ecx, r8d
    ja      .rsa_next                       ; a minimum salt over TLS's
.rsa_take:
    lea     ecx, [r9 + rdi]
    bts     rax, rcx
.rsa_next:
    inc     edi
    cmp     edi, 3
    jb      .rsa_hash
    ret
.p256:
    mov     eax, 1 << HTTPASM_TLS_SCHEME_BIT_ECDSA_SECP256R1_SHA256
    ret
.p384:
    mov     eax, 1 << HTTPASM_TLS_SCHEME_BIT_ECDSA_SECP384R1_SHA384
    ret
.p521:
    mov     eax, 1 << HTTPASM_TLS_SCHEME_BIT_ECDSA_SECP521R1_SHA512
    ret
.ed25519:
    mov     eax, 1 << HTTPASM_TLS_SCHEME_BIT_ED25519
    ret
.ed448:
    mov     eax, 1 << HTTPASM_TLS_SCHEME_BIT_ED448
.schemes_done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_scheme_bit: eax = a SignatureScheme -> eax = its HTTPASM_TLS_SCHEME_BIT_* (the bit
;   ha_tls_key_schemes sets for a key that makes it), or -1 for one no key of ours makes (RFC
;   9963's legacy points, PKCS#1, SHA-1, anything else). For 4f3's delegated credentials (the
;   maker's algorithm, a configuration's dc_cert_verify_algorithm); the engines' own scheme
;   choices keep their local copies. A leaf: clobbers rdx.
; -----------------------------------------------------------------------------
global ha_tls_scheme_bit:function hidden (ha_tls_scheme_bit.end - ha_tls_scheme_bit)
align 16
ha_tls_scheme_bit:
    lea     edx, [rax - HTTPASM_TLS_SCHEME_RSA_PSS_RSAE_SHA256]
    cmp     edx, 2
    jbe     .rsae                           ; 0x0804-0x0806: bits 0-2
    lea     edx, [rax - HTTPASM_TLS_SCHEME_RSA_PSS_PSS_SHA256]
    cmp     edx, 2
    jbe     .pss                            ; 0x0809-0x080B: bits 3-5
    mov     edx, eax
    mov     eax, HTTPASM_TLS_SCHEME_BIT_ECDSA_SECP256R1_SHA256
    cmp     edx, HTTPASM_TLS_SCHEME_ECDSA_SECP256R1_SHA256
    je      .done
    mov     eax, HTTPASM_TLS_SCHEME_BIT_ECDSA_SECP384R1_SHA384
    cmp     edx, HTTPASM_TLS_SCHEME_ECDSA_SECP384R1_SHA384
    je      .done
    mov     eax, HTTPASM_TLS_SCHEME_BIT_ECDSA_SECP521R1_SHA512
    cmp     edx, HTTPASM_TLS_SCHEME_ECDSA_SECP521R1_SHA512
    je      .done
    mov     eax, HTTPASM_TLS_SCHEME_BIT_ED25519
    cmp     edx, HTTPASM_TLS_SCHEME_ED25519
    je      .done
    mov     eax, HTTPASM_TLS_SCHEME_BIT_ED448
    cmp     edx, HTTPASM_TLS_SCHEME_ED448
    je      .done
    mov     eax, -1
.done:
    ret
.rsae:
    mov     eax, edx
    ret
.pss:
    lea     eax, [rdx + HTTPASM_TLS_SCHEME_BIT_RSA_PSS_PSS_SHA256]
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_key_signature_length: rsi = a private key -> eax = the octets of its largest
;   CertificateVerify signature: an RSA modulus' octets, the curves' DER at its longest (a 0
;   octet before each scalar with its top bit set), EdDSA's fixed lengths. The sizes are what a
;   flight's room is reserved for. A leaf: clobbers rcx.
; -----------------------------------------------------------------------------
global ha_tls_key_signature_length:function hidden (ha_tls_key_signature_length.end - ha_tls_key_signature_length)
align 16
ha_tls_key_signature_length:
    mov     ecx, [rsi + httpasm_private_key.kind]
    mov     eax, 72                         ; P-256: 30 46 (02 21 00 r) (02 21 00 s)
    cmp     ecx, HTTPASM_KEY_P256
    je      .done
    mov     eax, 104                        ; P-384
    cmp     ecx, HTTPASM_KEY_P384
    je      .done
    mov     eax, 141                        ; P-521: 30 81 8a ...
    cmp     ecx, HTTPASM_KEY_P521
    je      .done
    mov     eax, 64
    cmp     ecx, HTTPASM_KEY_ED25519
    je      .done
    mov     eax, 114
    cmp     ecx, HTTPASM_KEY_ED448
    je      .done
    mov     eax, [rsi + httpasm_private_key.bits]
    add     eax, 7
    shr     eax, 3
.done:
    ret
.end:
