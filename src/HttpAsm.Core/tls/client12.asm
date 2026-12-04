; =============================================================================
; tls/client12.asm - TLS 1.2's client (M3 step 9c; RFC 5246 7.3 and 7.4, RFC 7627, RFC 8422, RFC
; 5746, RFC 5077, RFC 6066 8, RFC 6962 3.3.1, RFC 7301, RFC 8449, RFC 9846 4.2.3's downgrade
; sentinel): a ServerHello that chose TLS 1.2 over the TLS 1.3 we offered beside it
; (ha_tls12_client_hello, from tls/client.asm's ServerHello path when the hello carries no
; supported_versions and our hello offered TLS 1.2: T2_OFFERED), then the server's flight and ours
; (ha_tls12_client_message, from the engine's ha_tls_message whenever the connection is TLS
; 1.2's).
;
; What we hold the server to (docs/DESIGN.md step 9's decisions):
;   - the ServerHello: legacy_version 0x0303 (protocol_version: RFC 8996 refuses anything older);
;     no DOWNGRD\x01 or DOWNGRD\x00 at its random's end (RFC 9846 4.2.3-13: we offered TLS 1.3 -
;     a server that speaks it negotiated lower under attack: illegal_parameter); a suite we
;     offered (one of our TLS 1.3 suites' ECDHE twins) and null compression (illegal_parameter);
;     its extensions (the reader's HTTPASM_TLS_IN_SH12 column and their syntax) each one we sent
;     (unsupported_extension), extended_master_secret empty and renegotiation_info naming no
;     connection both present (RFC 7627 5.2, RFC 5746 3.4: handshake_failure - as our server
;     requires them), ec_point_formats holding uncompressed (RFC 8422 5.2: illegal_parameter), a
;     protocol we offered (RFC 7301: illegal_parameter), its record_size_limit bounding our
;     records (a value past TLS 1.2's 2^14 counted as 2^14: RFC 8449 4); our session id echoed
;     resumes the TLS 1.2 session we offered (RFC 5077 3.4) - and nothing else may echo it
;     (illegal_parameter: we offered no such session), nor resume under another suite;
;   - the server's Certificate (one certificate at least: decode_error), kept in the peer-chain
;     span in TLS 1.3's entry form - its ServerHello's SCT list in the leaf's entry, a
;     CertificateStatus's response put there as TLS 1.3's status_request when it comes (RFC 6066
;     8: or does not) - and judged as TLS 1.3's (tls/sign.asm's ha_tls_peer_leaf, with a trust
;     store tls/verify.asm's ha_tls_peer_validate, reference identity, staple and SCTs included);
;   - the ServerKeyExchange: a named curve among the groups we offered with ECDHE (X25519, X448,
;     the NIST curves) and a point of its length (illegal_parameter), signed under a scheme we
;     offered in TLS 1.2's terms (illegal_parameter) by a leaf key of the suite's kind (ECDHE_ECDSA:
;     an EC or EdDSA key; ECDHE_RSA: an RSA one - unsupported_certificate) over both randoms and
;     the parameters (decrypt_error: tls/sign.asm's ha_tls_verify_parts, HA_TLS12);
;   - a CertificateRequest (TLS 1.2's: types, schemes, authorities) once, before
;     ServerHelloDone (empty), each in its place (unexpected_message);
;   - a NewSessionTicket where the ServerHello announced one (RFC 5077 3.3), the server's
;     ChangeCipherSpec (the engine's receive), its Finished in constant time (decrypt_error).
;
; Our flight, at ServerHelloDone: our Certificate when asked - the configuration's chain in TLS
; 1.2's form, or none when we hold no key, our key's kind is not among the request's types, or no
; scheme of its list is one our key makes under SHA-256 or SHA-384 (EdDSA keys never: a TLS 1.2
; CertificateVerify signs the handshake's messages themselves, which are kept as running hashes);
; ClientKeyExchange (our share in the server's group, made by tls/kex.asm, private parts in
; .kex_private and wiped at once); the session hash and the extended master secret (RFC 7627 4);
; both record keys; our CertificateVerify over every message so far under the chosen scheme's
; hash (the transcript ran under both hashes from the hello while we held a key: T2_TWO_HASHES);
; our ChangeCipherSpec and Finished. An abbreviated handshake (RFC 5246 7.3's Figure 2: the
; session's master secret, new randoms) sends only its ChangeCipherSpec and Finished, after the
; server's.
;
; The session: the NewSessionTicket's ticket - copied into the peer-chain span after the chain
; (dropped past TE_SESSION_TICKET_MAX, or with no room: tickets are an offer) - made pending once
; the server's Finished proves it (the CONNECTED event's HTTPASM_TLS_EVENT_SESSION:
; httpasm_tls13_session_save's index 0, the master secret its PSK). A HelloRequest is never in the
; transcript (RFC 5246 7.4.1.1): ignored inside the handshake (7.4: "SHOULD be ignored"), answered
; after it by a warning no_renegotiation (RFC 5746 4.2) and reported (TM_RENEGOTIATION: NONE's
; HTTPASM_TLS_EVENT_RENEGOTIATION, which an HTTP/2 client makes a connection error), both counted
; among the records that bring nothing (TE_IGNORED_MAX).
;
; Constant time: the secrets go through tls/kex.asm, the PRF, the signer and the record layer;
; the Finished check is an OR of XORs with only its verdict declassified; the frames (the
; pre-master secret, hashes) are wiped before every return, .kex_private as soon as it is used.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "tls/engine.inc"

extern httpasm_tls_extensions_read
extern ha_tls_check_extensions
extern ha_tls_transcript_add
extern ha_tls_transcript_hash
extern ha_tls_transcript_digest
extern ha_tls_out_free
extern ha_tls_out_plain
extern ha_tls_out_record
extern ha_tls_out_split
extern ha_tls_kex_client_share
extern ha_tls_kex_client_secret
extern ha_tls_kex_client_length
extern ha_tls_peer_leaf
extern ha_tls_peer_validate
extern ha_tls_verify_parts
extern ha_tls_sign_parts
extern ha_tls_alpn_find
extern ha_tls_alpn_hash
extern ha_tls_keylog
extern ha_tls_now
extern ha_tls_config_variant
extern ha_tls_key_signature_length
extern ha_tls_request                       ; (tls/sign.asm: our 11 schemes, as our hellos list them)
extern httpasm_tls12_master_secret
extern httpasm_tls12_finished
extern httpasm_tls12_record_keys
extern httpasm_tls13_certificate_entry
extern httpasm_certificate_read
extern httpasm_public_key_read

; ha_tls12_client_hello's frame (rbp-based)
H2_EXT          equ 0                       ; the ServerHello's extensions (httpasm_tls_extensions)
H2_SWAP         equ (H2_EXT + httpasm_tls_extensions_size + 15) / 16 * 16   ; a transcript's copy
H2_FRAME        equ (H2_SWAP + httpasm_sha512_ctx_size + 15) / 16 * 16
                                            ; (five pushes + this: rsp 16-aligned at the calls)
    times -(H2_FRAME > 4032) db 0           ; (one subtraction takes it: HA_STACK_DOWN's rule)

; ha_tls12_client_message's frame (rbp-based; wiped before every return)
M2_CERT         equ 0                       ; the server's leaf (httpasm_certificate)
M2_KEY          equ (M2_CERT + httpasm_certificate_size + 15) / 16 * 16    ; its key
M2_EXT          equ (M2_KEY + httpasm_public_key_size + 15) / 16 * 16      ; its entry's extensions
M2_DATA         equ (M2_EXT + httpasm_tls_extensions_size + 15) / 16 * 16 ; its cert_data
M2_DATA_LENGTH  equ M2_DATA + 8
M2_JOB          equ M2_DATA_LENGTH + 8      ; a signing or verification job (SJ_SIZE: the larger)
M2_PARTS        equ M2_JOB + SJ_SIZE        ; the ServerKeyExchange's three parts (HA_PART each)
M2_HASH         equ M2_PARTS + 3 * HA_PART  ; a hash (64 at most)
M2_SECRET       equ M2_HASH + 64            ; the pre-master secret (66 at most: P-521's)
M2_MESSAGE      equ M2_SECRET + 80          ; a message built: a Finished (16), an alert (2)
M2_FLIGHT       equ M2_MESSAGE + 32         ; our flight's first octet, in the output
M2_SIGNATURE    equ M2_FLIGHT + 8           ; our CertificateVerify's signature's room left
M2_FRAME        equ (M2_SIGNATURE + 8 + 15) / 16 * 16   ; (five pushes + this: 16-aligned)
    times -(M2_FRAME > 4032) db 0
    times -(VJ_SIZE > SJ_SIZE) db 0         ; (one slot holds either job)
    ; the server's ECDHE point (a length octet and P-521's 133 at most), kept from its
    ; ServerKeyExchange to our ClientKeyExchange in TLS 1.3's traffic secrets' fields, short of
    ; .exporter
    times -(httpasm_tls13_connection.client_handshake + 1 + 133 > httpasm_tls13_connection.exporter) db 0
    ; (ha_tls_request's schemes run to its end: the count below is their octets / 2)
    times -((TE_REQUEST_LENGTH - TE_REQUEST_SCHEMES) != 22) db 0

section .rodata
c2_ccs:         db 1                        ; ChangeCipherSpec's one octet (RFC 5246 7.1)
; RFC 9846 4.2.3: a TLS 1.3 server's random ends so when it negotiates TLS 1.2 (01) or older (00)
c2_downgrade:   db 0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01   ; "DOWNGRD", 1

section .text

; -----------------------------------------------------------------------------
; ha_tls12_client_hello: rbx = a client connection whose hello offered TLS 1.2 (T2_OFFERED), no
;   retry behind it, rsi = the server's ServerHello (header and body) - one without
;   supported_versions, tls/client.asm's loose walk found - rdx = its octets -> eax = 0 with the
;   connection TLS 1.2's (T2_ON, the suite and its hash, the transcript through the ServerHello,
;   our shares' private parts wiped) and its state TC12_WAIT_CERT - or, our session resumed,
;   its keys made from the session's master secret and the state TC12_WAIT_TICKET or
;   TC12_WAIT_CCS - or minus an alert (the file's header has which). Clobbers the caller-saved
;   registers; rbx kept.
; -----------------------------------------------------------------------------
global ha_tls12_client_hello:function hidden (ha_tls12_client_hello.end - ha_tls12_client_hello)
align 16
ha_tls12_client_hello:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, H2_FRAME
    mov     rbp, rsp
    mov     r12, rsi                        ; the message
    mov     r13, rdx
    ; ---- the fixed fields (RFC 5246 7.4.1.3): legacy_version, random, session_id<0..32>,
    ; cipher_suite, compression_method, then an extensions block or nothing
    lea     rsi, [r12 + 4]                  ; the body
    lea     rcx, [r13 - 4]                  ; its octets
    cmp     rcx, 2 + 32 + 1
    jb      .decode
    movzx   eax, word [rsi]
    xchg    al, ah
    cmp     eax, 0x0303
    jne     .protocol_version               ; (RFC 8996: nothing older; 0x0304 without
                                            ;  supported_versions is no TLS 1.3 hello either)
    movzx   edx, byte [rsi + 34]            ; the session id's octets
    cmp     edx, 32
    ja      .decode
    lea     rax, [rdx + 35 + 3]
    cmp     rax, rcx
    ja      .decode                         ; (the suite and the compression method cut short)
    lea     r14, [rsi + 35 + rdx]           ; the suite
    ; the downgrade sentinel (RFC 9846 4.2.3-13): we offered TLS 1.3, so a TLS 1.3 server
    ; negotiated TLS 1.2 (01) or older (00) because someone took 1.3 out of our hello
    mov     rax, [rsi + 2 + 24]
    mov     r8, [rel c2_downgrade]
    cmp     rax, r8
    je      .illegal
    btc     r8, 56                          ; (the last octet 01 -> 00)
    cmp     rax, r8
    je      .illegal
    ; the server's random, kept: both randoms seed the key block (RFC 5246 6.3) and open what the
    ; ServerKeyExchange's signature covers (RFC 8422 5.4); public (it came in the clear)
    mov     [rbx + httpasm_tls13_connection.server_random + 24], rax
    mov     rax, [rsi + 2]
    mov     [rbx + httpasm_tls13_connection.server_random], rax
    mov     rax, [rsi + 2 + 8]
    mov     [rbx + httpasm_tls13_connection.server_random + 8], rax
    mov     rax, [rsi + 2 + 16]
    mov     [rbx + httpasm_tls13_connection.server_random + 16], rax
    ; the extensions: none (the body ends at the compression method), or a block filling the rest
    xor     eax, eax
    mov     [rbp + H2_EXT + httpasm_tls_extensions.present], rax
    mov     dword [rbp + H2_EXT + httpasm_tls_extensions.count], 0
    lea     rdi, [r14 + 3]                  ; past the suite and the compression method
    lea     r8, [rsi + rcx]                 ; the body's end
    cmp     rdi, r8
    je      .extensions_read
    lea     rax, [rdi + 2]
    cmp     rax, r8
    ja      .decode
    movzx   edx, word [rdi]
    xchg    dl, dh                          ; the block's octets
    lea     rax, [rdi + 2 + rdx]
    cmp     rax, r8
    jne     .decode                         ; (not the rest exactly)
    lea     rsi, [rdi + 2]                  ; read(ext, SH12, block, octets)
    mov     ecx, edx
    lea     rdi, [rbp + H2_EXT]
    mov     edx, HTTPASM_TLS_IN_SH12
    xchg    rsi, rdx                        ; (esi: the message's bit; rdx: the block)
    call    httpasm_tls_extensions_read
    test    eax, eax
    jnz     .answer
    lea     rdi, [rbp + H2_EXT]
    mov     esi, HTTPASM_TLS_IN_SH12
    call    ha_tls_check_extensions         ; (server_name, status_request empty; one protocol;
    test    eax, eax                        ;  record_size_limit's value; the SCT list's shape)
    jnz     .answer
.extensions_read:
    ; ---- the suite: one we offered (a TLS 1.3 suite of ours' twin) and null compression
    movzx   eax, word [r14]
    xchg    al, ah
    call    .twin13                         ; -> edx: its TLS 1.3 twin (0: none of the six)
    test    edx, edx
    jz      .illegal
    mov     rcx, [rbx + httpasm_tls13_connection.config]
    xor     r8d, r8d
.suite_ours:
    cmp     r8d, [rcx + httpasm_tls13_client_config.suite_count]
    jae     .illegal
    cmp     dx, [rcx + httpasm_tls13_client_config.suites + r8 * 2]
    je      .suite_found
    inc     r8d
    jmp     .suite_ours
.suite_found:
    cmp     byte [r14 + 2], 0
    jne     .illegal                        ; (we offered null alone)
    mov     r15d, edx                       ; (the twin: its hash below; the suite itself is kept
                                            ;  once the hello passed: httpasm_tls13_version reads
                                            ;  a suite without T2_ON as TLS 1.3's)
    ; ---- the extensions: each one we sent (RFC 5246 7.4.1.4: unsupported_extension), none of a
    ; type the table does not know (count: every present one is a known one)
    ; (a 64-bit mask: renegotiation_info is index 37 - every OR below takes rcx whole, as an OR
    ; into ecx would zero the high half and with it that bit)
    ; (supported_groups too, M3 step 9d: every hello of ours lists it - a server answering with it
    ; answers what we sent; no TLS 1.2 document defines it there, servers in the wild send it, and
    ; it is tolerated, unused, as BoringSSL does - tls/extensions.asm judges its syntax)
    mov     rcx, (1 << HTTPASM_TLS_EXT_EXTENDED_MASTER_SECRET) | (1 << HTTPASM_TLS_EXT_RENEGOTIATION_INFO) | (1 << HTTPASM_TLS_EXT_EC_POINT_FORMATS) | (1 << HTTPASM_TLS_EXT_SESSION_TICKET) | (1 << HTTPASM_TLS_EXT_RECORD_SIZE_LIMIT) | (1 << HTTPASM_TLS_EXT_SUPPORTED_GROUPS)
    cmp     byte [rbx + httpasm_tls13_connection.server_name], 0
    je      .sent_name
    or      rcx, 1 << HTTPASM_TLS_EXT_SERVER_NAME
.sent_name:
    mov     rax, [rbx + httpasm_tls13_connection.config]
    cmp     qword [rax + httpasm_tls13_client_config.alpn], 0
    je      .sent_alpn
    or      rcx, 1 << HTTPASM_TLS_EXT_ALPN
.sent_alpn:
    test    byte [rbx + httpasm_tls13_connection.staple], TS_ASKED
    jz      .sent_status
    or      rcx, 1 << HTTPASM_TLS_EXT_STATUS_REQUEST
.sent_status:
    test    byte [rbx + httpasm_tls13_connection.staple], TS_CT_ASKED
    jz      .sent_sct
    or      rcx, 1 << HTTPASM_TLS_EXT_SCT
.sent_sct:
    mov     rax, [rbp + H2_EXT + httpasm_tls_extensions.present]
    mov     rdx, rax
    not     rcx
    and     rdx, rcx                        ; present but not sent
    jnz     .unsupported_extension
    xor     ecx, ecx                        ; the present ones, counted (no POPCNT at the base tier)
.count:
    test    rax, rax
    jz      .counted
    lea     rdx, [rax - 1]
    and     rax, rdx
    inc     ecx
    jmp     .count
.counted:
    cmp     ecx, [rbp + H2_EXT + httpasm_tls_extensions.count]
    jne     .unsupported_extension          ; a type the table does not know: we sent none
    ; extended_master_secret, empty (RFC 7627 5.1), required (5.2: our policy, as our server's)
    bt      qword [rbp + H2_EXT + httpasm_tls_extensions.present], HTTPASM_TLS_EXT_EXTENDED_MASTER_SECRET
    jnc     .handshake_failure
    cmp     word [rbp + H2_EXT + httpasm_tls_extensions.length + HTTPASM_TLS_EXT_EXTENDED_MASTER_SECRET * 2], 0
    jne     .decode
    ; renegotiation_info required likewise (RFC 5746 4.1, RFC 9325 3.5: handshake_failure without
    ; it): renegotiated_connection<0..255> filling its data (decode_error otherwise), naming no
    ; connection - empty (3.4: handshake_failure for one of any length)
    bt      qword [rbp + H2_EXT + httpasm_tls_extensions.present], HTTPASM_TLS_EXT_RENEGOTIATION_INFO
    jnc     .handshake_failure
    movzx   ecx, word [rbp + H2_EXT + httpasm_tls_extensions.length + HTTPASM_TLS_EXT_RENEGOTIATION_INFO * 2]
    test    ecx, ecx
    jz      .decode                         ; (not even its length octet)
    mov     rax, [rbp + H2_EXT + httpasm_tls_extensions.data + HTTPASM_TLS_EXT_RENEGOTIATION_INFO * 8]
    movzx   edx, byte [rax]
    inc     edx
    cmp     edx, ecx
    jne     .decode                         ; (its length octet not the rest)
    cmp     ecx, 1
    jne     .handshake_failure              ; a connection named
    ; ec_point_formats, when sent: a list of one format at least filling the data, uncompressed
    ; among them (RFC 8422 5.2: illegal_parameter; its shape: decode_error)
    bt      qword [rbp + H2_EXT + httpasm_tls_extensions.present], HTTPASM_TLS_EXT_EC_POINT_FORMATS
    jnc     .points_known
    mov     rsi, [rbp + H2_EXT + httpasm_tls_extensions.data + HTTPASM_TLS_EXT_EC_POINT_FORMATS * 8]
    movzx   ecx, word [rbp + H2_EXT + httpasm_tls_extensions.length + HTTPASM_TLS_EXT_EC_POINT_FORMATS * 2]
    test    ecx, ecx
    jz      .decode
    movzx   eax, byte [rsi]
    test    eax, eax
    jz      .decode
    inc     eax
    cmp     eax, ecx
    jne     .decode
    dec     ecx
.point_next:
    inc     rsi
    cmp     byte [rsi], 0
    je      .points_known
    dec     ecx
    jnz     .point_next
    jmp     .illegal
.points_known:
    ; session_ticket, empty (RFC 5077 3.2): a NewSessionTicket follows (3.3)
    bt      qword [rbp + H2_EXT + httpasm_tls_extensions.present], HTTPASM_TLS_EXT_SESSION_TICKET
    jnc     .ticket_known
    cmp     word [rbp + H2_EXT + httpasm_tls_extensions.length + HTTPASM_TLS_EXT_SESSION_TICKET * 2], 0
    jne     .decode
    or      byte [rbx + httpasm_tls13_connection.tls12], T2_TICKET
.ticket_known:
    ; status_request (empty: the reader's check): a CertificateStatus may follow the Certificate
    bt      qword [rbp + H2_EXT + httpasm_tls_extensions.present], HTTPASM_TLS_EXT_STATUS_REQUEST
    jnc     .status_known
    or      byte [rbx + httpasm_tls13_connection.tls12], T2_STATUS
.status_known:
    ; record_size_limit (RFC 8449 4): the plaintext our records carry at most - TLS 1.2's 2^14 when
    ; it says more (4-p6#2: a server may answer what its version cannot carry)
    xor     eax, eax
    bt      qword [rbp + H2_EXT + httpasm_tls_extensions.present], HTTPASM_TLS_EXT_RECORD_SIZE_LIMIT
    jnc     .limited
    mov     rsi, [rbp + H2_EXT + httpasm_tls_extensions.data + HTTPASM_TLS_EXT_RECORD_SIZE_LIMIT * 8]
    movzx   eax, word [rsi]                 ; (the reader's check: 64 at least)
    xchg    al, ah
    mov     ecx, HTTPASM_TLS_PLAINTEXT_MAX
    cmp     eax, ecx
    cmova   eax, ecx
.limited:
    mov     [rbx + httpasm_tls13_connection.peer_limit], ax
    ; the protocol (RFC 7301 3.1): one we offered (illegal_parameter), kept with its hash
    mov     qword [rbx + httpasm_tls13_connection.alpn], 0
    bt      qword [rbp + H2_EXT + httpasm_tls_extensions.present], HTTPASM_TLS_EXT_ALPN
    jnc     .protocol_known
    mov     rsi, [rbp + H2_EXT + httpasm_tls_extensions.data + HTTPASM_TLS_EXT_ALPN * 8]
    add     rsi, 2                          ; the one name, its length octet first
    mov     rcx, [rbx + httpasm_tls13_connection.config]
    mov     rdi, [rcx + httpasm_tls13_client_config.alpn]
    mov     edx, [rcx + httpasm_tls13_client_config.alpn_length]
    call    ha_tls_alpn_find
    test    rax, rax
    jz      .illegal
    mov     [rbx + httpasm_tls13_connection.alpn], rax
.protocol_known:
    lea     rdi, [rbx + httpasm_tls13_connection.alpn_hash]
    mov     rsi, [rbx + httpasm_tls13_connection.alpn]
    call    ha_tls_alpn_hash                ; (zeros: none)
    ; ---- the version settled: TLS 1.2, this suite and its PRF hash; no ECH was offered beside it
    ; (client_init: T2_OFFERED), so httpasm_tls13_ech reports none (GREASE is no offer)
    movzx   eax, word [r14]
    xchg    al, ah
    mov     [rbx + httpasm_tls13_connection.suite], ax
    or      byte [rbx + httpasm_tls13_connection.tls12], T2_ON
    mov     byte [rbx + httpasm_tls13_connection.ech_state], HTTPASM_TLS_ECH_NONE + 1
    mov     byte [rbx + httpasm_tls13_connection.hash], HTTPASM_HASH_SHA256
    mov     byte [rbx + httpasm_tls13_connection.hash_length], 32
    cmp     r15d, HTTPASM_TLS_AES_256_GCM_SHA384
    jne     .hashed
    mov     byte [rbx + httpasm_tls13_connection.hash], HTTPASM_HASH_SHA384
    mov     byte [rbx + httpasm_tls13_connection.hash_length], 48
    ; the first hello ran under both hashes (.transcript SHA-256, .auth_base SHA-384:
    ; tls/client.asm): the suite's becomes .transcript, the other stays beside it in .auth_base
    lea     rdi, [rbp + H2_SWAP]
    lea     rsi, [rbx + httpasm_tls13_connection.transcript]
    mov     ecx, httpasm_sha512_ctx_size
    rep     movsb
    lea     rdi, [rbx + httpasm_tls13_connection.transcript]
    lea     rsi, [rbx + httpasm_tls13_connection.auth_base]
    mov     ecx, httpasm_sha512_ctx_size
    rep     movsb
    lea     rdi, [rbx + httpasm_tls13_connection.auth_base]
    lea     rsi, [rbp + H2_SWAP]
    mov     ecx, httpasm_sha512_ctx_size
    rep     movsb
.hashed:
    ; ---- resumption (RFC 5077 3.4): our session id echoed resumes the TLS 1.2 session we offered,
    ; under its own suite; an echo of an id we offered no session under is no resumption we asked
    ; for (illegal_parameter); anything else is a full handshake
    lea     rsi, [r12 + 4]
    cmp     byte [rsi + 34], 32
    jne     .full
    lea     rsi, [rsi + 35]
    lea     rdi, [rbx + httpasm_tls13_connection.session_id]
    mov     ecx, 32
    repe    cmpsb
    jne     .full
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_SESSION
    jz      .illegal
    mov     rax, [rbx + httpasm_tls13_connection.session]
    movzx   ecx, word [rax + CS_SUITE]
    cmp     cx, [rbx + httpasm_tls13_connection.suite]
    jne     .illegal
    or      dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    jmp     .settled
.full:
    ; a full handshake: a client certificate may be asked for, whose CertificateVerify signs
    ; under SHA-256 or SHA-384 - both transcripts run on while we hold a key (T2_TWO_HASHES)
    mov     rax, [rbx + httpasm_tls13_connection.config]
    cmp     qword [rax + httpasm_tls13_client_config.key], 0
    je      .settled
    or      byte [rbx + httpasm_tls13_connection.tls12], T2_TWO_HASHES
.settled:
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls_transcript_add
    ; our TLS 1.3 shares' private parts (the peer-chain span, until now) are done with: the span
    ; wiped whole for the chain to come
    mov     rdi, [rbx + httpasm_tls13_connection.peer]
    mov     rcx, [rbx + httpasm_tls13_connection.peer_capacity]
    xor     eax, eax
    rep     stosb
    ; the ServerHello's SCT list (RFC 6962 3.3.1), kept at the span's end until the Certificate
    ; puts it in the leaf's entry (the reader checked its shape; our hello asked for it)
    mov     word [rbx + httpasm_tls13_connection.sct_length], 0
    bt      qword [rbp + H2_EXT + httpasm_tls_extensions.present], HTTPASM_TLS_EXT_SCT
    jnc     .scts_kept
    movzx   ecx, word [rbp + H2_EXT + httpasm_tls_extensions.length + HTTPASM_TLS_EXT_SCT * 2]
    cmp     rcx, [rbx + httpasm_tls13_connection.peer_capacity]
    ja      .illegal                        ; (no room to keep it: past max_message)
    mov     [rbx + httpasm_tls13_connection.sct_length], cx
    mov     rdi, [rbx + httpasm_tls13_connection.peer]
    add     rdi, [rbx + httpasm_tls13_connection.peer_capacity]
    sub     rdi, rcx
    mov     rsi, [rbp + H2_EXT + httpasm_tls_extensions.data + HTTPASM_TLS_EXT_SCT * 8]
    rep     movsb
.scts_kept:
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    jnz     .abbreviated
    ; the session's master secret, if one was offered, is done with
    lea     rdi, [rbx + httpasm_tls13_connection.psk]
    xor     eax, eax
    mov     ecx, 48
    rep     stosb
    mov     dword [rbx + httpasm_tls13_connection.state], TC12_WAIT_CERT
    xor     eax, eax
    jmp     .answer

.abbreviated:
    ; ---- the abbreviated handshake (RFC 5246 7.3's Figure 2): the session's master secret (in
    ; .psk since client_init) and this handshake's randoms make both record keys (F.1.4); the
    ; session's facts carried (its validation: httpasm_tls13_peer_verified's 2); the server's
    ; ticket (renewed) and ChangeCipherSpec and Finished next
    lea     rdi, [rbx + httpasm_tls13_connection.secret]
    lea     rsi, [rbx + httpasm_tls13_connection.psk]
    mov     ecx, 48
    rep     movsb
    lea     rdi, [rbx + httpasm_tls13_connection.psk]
    xor     eax, eax
    mov     ecx, 48
    rep     stosb
    test    byte [rbx + httpasm_tls13_connection.resumed_flags], HTTPASM_TLS_TICKET_VERIFIED
    jz      .resumed_verified
    mov     byte [rbx + httpasm_tls13_connection.verified], 2
.resumed_verified:
    call    .keys
    mov     ecx, TC12_WAIT_CCS
    mov     edx, TC12_WAIT_TICKET
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_TICKET
    cmovnz  ecx, edx
    mov     [rbx + httpasm_tls13_connection.state], ecx
    xor     eax, eax
    jmp     .answer

.protocol_version:
    mov     eax, -HTTPASM_TLS_ALERT_PROTOCOL_VERSION
    jmp     .answer
.unsupported_extension:
    mov     eax, -HTTPASM_TLS_ALERT_UNSUPPORTED_EXTENSION
    jmp     .answer
.handshake_failure:
    mov     eax, -HTTPASM_TLS_ALERT_HANDSHAKE_FAILURE
    jmp     .answer
.illegal:
    mov     eax, -HTTPASM_TLS_ALERT_ILLEGAL_PARAMETER
    jmp     .answer
.decode:
    mov     eax, -HTTPASM_TLS_ALERT_DECODE_ERROR
.answer:
    ; the frame wiped (eax kept): a transcript's copy lived there
    mov     r12d, eax
    mov     rdi, rbp
    xor     eax, eax
    mov     ecx, H2_FRAME
    rep     stosb
    mov     eax, r12d
    add     rsp, H2_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret

; .twin13: eax = a TLS 1.2 suite -> edx = the TLS 1.3 suite of the same AEAD and PRF hash (our
; hellos offer each TLS 1.3 suite's twins), 0 for a code of none of the six. A leaf: clobbers edx.
.twin13:
    mov     edx, HTTPASM_TLS_AES_128_GCM_SHA256
    cmp     eax, HTTPASM_TLS_ECDHE_ECDSA_AES_128_GCM_SHA256
    je      .twin13_done
    cmp     eax, HTTPASM_TLS_ECDHE_RSA_AES_128_GCM_SHA256
    je      .twin13_done
    mov     edx, HTTPASM_TLS_AES_256_GCM_SHA384
    cmp     eax, HTTPASM_TLS_ECDHE_ECDSA_AES_256_GCM_SHA384
    je      .twin13_done
    cmp     eax, HTTPASM_TLS_ECDHE_RSA_AES_256_GCM_SHA384
    je      .twin13_done
    mov     edx, HTTPASM_TLS_CHACHA20_POLY1305_SHA256
    cmp     eax, HTTPASM_TLS_ECDHE_ECDSA_CHACHA20_POLY1305_SHA256
    je      .twin13_done
    cmp     eax, HTTPASM_TLS_ECDHE_RSA_CHACHA20_POLY1305_SHA256
    je      .twin13_done
    xor     edx, edx
.twin13_done:
    ret

; .keys: (called from the body: realigned) both record keys from .secret and the randoms (RFC 5246
; 6.3: the client's write key ours, the server's our read key - neither on until its
; ChangeCipherSpec), the server's record_size_limit bounding ours, the key log's CLIENT_RANDOM
; line. Clobbers the caller-saved registers.
.keys:
    sub     rsp, 8
    movzx   edi, word [rbx + httpasm_tls13_connection.suite]
    lea     rsi, [rbx + httpasm_tls13_connection.secret]
    lea     rdx, [rbx + httpasm_tls13_connection.client_random]
    lea     rcx, [rbx + httpasm_tls13_connection.server_random]
    lea     r8, [rbx + httpasm_tls13_connection.write]
    lea     r9, [rbx + httpasm_tls13_connection.read]
    call    httpasm_tls12_record_keys       ; (0: the suite is one of the six)
    movzx   eax, word [rbx + httpasm_tls13_connection.peer_limit]
    test    eax, eax
    jz      .keys_unlimited
    mov     [rbx + httpasm_tls13_connection.write + httpasm_tls13_record_key.limit], eax
.keys_unlimited:
    mov     esi, KL_CLIENT_RANDOM
    lea     rdx, [rbx + httpasm_tls13_connection.secret]
    call    ha_tls_keylog
    add     rsp, 8
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls12_client_message: rbx = a TLS 1.2 client connection, rsi = a whole handshake message
;   (header and body), rdx = its octets -> eax = TM_* flags, or minus an alert (the connection is
;   failed by the caller): TC12_WAIT_CERT takes the server's Certificate, TC12_WAIT_STATUS its
;   CertificateStatus (or its ServerKeyExchange: the status is optional), TC12_WAIT_SKE its
;   ServerKeyExchange, TC12_WAIT_DONE a CertificateRequest or ServerHelloDone (then our flight),
;   TC12_WAIT_DONE_ONLY ServerHelloDone, TC12_WAIT_TICKET its NewSessionTicket,
;   TC12_WAIT_FINISHED its Finished (under its key: the engine's receive turned it on at its
;   ChangeCipherSpec - an abbreviated handshake's then sends ours), CONNECTED a HelloRequest
;   (refused with a warning). A HelloRequest inside the handshake is ignored; any other message out
;   of its place is unexpected_message. (tls/client.asm calls this for a HelloRequest before the
;   ServerHello too, its hello offering TLS 1.2: the HelloRequest's rule reads no TLS 1.2 state.)
;   Clobbers the caller-saved registers; rbx kept.
; -----------------------------------------------------------------------------
global ha_tls12_client_message:function hidden (ha_tls12_client_message.end - ha_tls12_client_message)
align 16
ha_tls12_client_message:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, M2_FRAME
    mov     rbp, rsp
    mov     r12, rsi                        ; the message
    mov     r13, rdx
    movzx   eax, byte [r12]
    test    eax, eax
    jz      .hello_request                  ; (HelloRequest, 0: in no state's order)
    mov     ecx, [rbx + httpasm_tls13_connection.state]
    cmp     ecx, TC12_WAIT_CERT
    je      .certificate
    cmp     ecx, TC12_WAIT_STATUS
    je      .status
    cmp     ecx, TC12_WAIT_SKE
    je      .key_exchange
    cmp     ecx, TC12_WAIT_DONE
    je      .done
    cmp     ecx, TC12_WAIT_DONE_ONLY
    je      .done_only
    cmp     ecx, TC12_WAIT_TICKET
    je      .ticket
    cmp     ecx, TC12_WAIT_FINISHED
    je      .finished
    jmp     .unexpected                     ; (CONNECTED: TLS 1.2 has nothing more; TC12_WAIT_CCS:
                                            ;  the record, not a message, comes next)

.hello_request:
    ; ---- HelloRequest (RFC 5246 7.4.1.1): no body (decode_error), never in the transcript;
    ; inside the handshake ignored (7.4: it "SHOULD be ignored"), after it answered by a warning
    ; no_renegotiation (RFC 5746 4.2: we never renegotiate) - each counted among the records that
    ; bring nothing (a flood ends at TE_IGNORED_MAX)
    cmp     r13, 4
    jne     .decode
    inc     dword [rbx + httpasm_tls13_connection.ignored]
    cmp     dword [rbx + httpasm_tls13_connection.ignored], TE_IGNORED_MAX
    ja      .unexpected
    xor     eax, eax
    cmp     dword [rbx + httpasm_tls13_connection.state], TS_CONNECTED
    jne     .answer
    ; (M3 step 9d) after our close_notify nothing more of ours goes - it said "the sender will not
    ; send any more messages" (RFC 9846 6.1; RFC 5246 7.2.1): the request is refused unanswered,
    ; reported all the same (as TLS 1.3's KeyUpdate request after our close is owed, never sent)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_CLOSED
    jnz     .renegotiation_refused
    mov     word [rbp + M2_MESSAGE], (HTTPASM_TLS_ALERT_NO_RENEGOTIATION << 8) | 1   ; warning
    mov     esi, HTTPASM_TLS_CONTENT_ALERT
    lea     rdx, [rbp + M2_MESSAGE]
    mov     ecx, 2
    xor     r8d, r8d
    call    ha_tls_out_record               ; (no room: the warning is dropped, the request
                                            ;  refused all the same)
.renegotiation_refused:
    mov     eax, TM_RENEGOTIATION           ; (the caller learns of it: NONE's flag - an HTTP/2
    jmp     .answer                         ;  client ends the connection on it, RFC 9113 9.2.1)

.certificate:
    ; ---- the server's Certificate (RFC 5246 7.4.2): its certificate_list - one certificate at
    ; least (decode_error), each a uint24 length (one octet at least) and its DER, exactly the
    ; body - kept in the peer-chain span in TLS 1.3's entry form, the ServerHello's SCT list in
    ; the leaf's entry's extensions (where TLS 1.3 carries it) and the others' empty;
    ; illegal_parameter when that form outgrows the span (as the reassembly answers a message
    ; over max_message). Judged as TLS 1.3's entries are (ha_tls_peer_leaf); with a status
    ; announced, validated once it came or did not, else here (ha_tls_peer_validate)
    cmp     eax, HTTPASM_TLS_CERTIFICATE
    jne     .unexpected
    mov     dword [rbx + httpasm_tls13_connection.ignored], 0
    cmp     r13, 4 + 3
    jb      .decode
    mov     eax, [r12 + 4]
    bswap   eax
    shr     eax, 8                          ; certificate_list's octets
    test    eax, eax
    jz      .decode                         ; (the server's chain: its leaf at least)
    lea     rcx, [rax + 4 + 3]
    cmp     rcx, r13
    jne     .decode
    lea     rsi, [r12 + 4 + 3]              ; the first entry
    lea     r8, [r12 + r13]                 ; the list's end
    xor     r14d, r14d                      ; the entries
.certificate_walk:
    lea     rax, [rsi + 3]
    cmp     rax, r8
    ja      .decode                         ; (a length cut short)
    movzx   eax, byte [rsi]
    shl     eax, 16
    movzx   ecx, word [rsi + 1]
    xchg    cl, ch
    or      eax, ecx
    jz      .decode                         ; (ASN.1Cert<1..2^24-1>)
    lea     rsi, [rsi + rax + 3]
    cmp     rsi, r8
    ja      .decode
    inc     r14d
    jb      .certificate_walk               ; (inc keeps CF: the compare's - more of the list)
    ; the TLS 1.3 form's octets: the list's, two an entry, and the SCT list's extension (its type
    ; and length, then the list); with the SCT list's own copy at the span's end, within the span
    movzx   ecx, word [rbx + httpasm_tls13_connection.sct_length]
    lea     r15, [r13 - 4 - 3 + r14 * 2]
    test    ecx, ecx
    jz      .certificate_sized
    lea     r15, [r15 + rcx + 4]
.certificate_sized:
    lea     rax, [r15 + rcx]
    cmp     rax, [rbx + httpasm_tls13_connection.peer_capacity]
    ja      .illegal
    lea     rsi, [r12 + 4 + 3]
    mov     rdi, [rbx + httpasm_tls13_connection.peer]
    xor     r9d, r9d                        ; the entry's place (0: the leaf)
.certificate_copy:
    movzx   eax, byte [rsi]
    shl     eax, 16
    movzx   ecx, word [rsi + 1]
    xchg    cl, ch
    or      ecx, eax
    add     ecx, 3
    rep     movsb                           ; its length and its DER, as they are
    mov     word [rdi], 0                   ; its extensions: none ...
    add     rdi, 2
    test    r9d, r9d
    jnz     .certificate_next
    movzx   ecx, word [rbx + httpasm_tls13_connection.sct_length]
    test    ecx, ecx
    jz      .certificate_next
    ; ... but the leaf's: signed_certificate_timestamp with the ServerHello's list (from the
    ; span's end, below which this form stays: measured above)
    lea     eax, [rcx + 4]
    xchg    al, ah
    mov     [rdi - 2], ax                   ; the extensions' octets
    mov     word [rdi], 0x1200              ; 00 12
    mov     eax, ecx
    xchg    al, ah
    mov     [rdi + 2], ax
    add     rdi, 4
    push    rsi
    mov     rsi, [rbx + httpasm_tls13_connection.peer]
    add     rsi, [rbx + httpasm_tls13_connection.peer_capacity]
    sub     rsi, rcx
    rep     movsb
    pop     rsi
.certificate_next:
    inc     r9d
    cmp     rsi, r8
    jb      .certificate_copy
    ; the SCT list's copy at the span's end: done with (wiped: the chain may grow into it later)
    movzx   ecx, word [rbx + httpasm_tls13_connection.sct_length]
    mov     rdi, [rbx + httpasm_tls13_connection.peer]
    add     rdi, [rbx + httpasm_tls13_connection.peer_capacity]
    sub     rdi, rcx
    xor     eax, eax
    rep     stosb
    mov     word [rbx + httpasm_tls13_connection.sct_length], 0
    ; judged as a TLS 1.3 Certificate's entries are (its own alert when it fails: the chain not
    ; kept then)
    mov     rsi, [rbx + httpasm_tls13_connection.peer]
    mov     rdx, r15
    call    ha_tls_peer_leaf
    test    eax, eax
    jnz     .answer
    mov     [rbx + httpasm_tls13_connection.peer_length], r15
    mov     [rbx + httpasm_tls13_connection.peer_count], r14d
    or      dword [rbx + httpasm_tls13_connection.flags], TF_PEER_CHAIN
    ; the leaf's SHA-256: the session this connection's ticket makes names the server by it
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
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls_transcript_add
    mov     dword [rbx + httpasm_tls13_connection.state], TC12_WAIT_STATUS
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_STATUS
    jnz     .taken                          ; (validated once the status came or did not)
    call    ha_tls_peer_validate            ; (no trust store: 0, the chain the caller's to judge)
    test    eax, eax
    jnz     .answer
    mov     dword [rbx + httpasm_tls13_connection.state], TC12_WAIT_SKE
.taken:
    xor     eax, eax
    jmp     .answer

.status:
    ; ---- after a Certificate whose ServerHello announced status_request: its CertificateStatus
    ; (RFC 6066 8) - status_type ocsp (we asked for it alone: illegal_parameter otherwise), an
    ; OCSPResponse<1..2^24-1> filling the body (decode_error) - put in the leaf's entry as TLS
    ; 1.3's status_request (RFC 9846 4.4.2.1: the same CertificateStatus) after its other
    ; extensions, the rest of the chain moved up for it (illegal_parameter past the span, or past
    ; a uint16 of extensions), the entries judged again (the leaf's staple: TS_PEER_LEAF) and the
    ; chain validated with it. Or its ServerKeyExchange: the server sent no status (8-p15 lets
    ; it) - the chain validated without, then the exchange read
    cmp     eax, HTTPASM_TLS_SERVER_KEY_EXCHANGE
    je      .status_skipped
    cmp     eax, HTTPASM_TLS_CERTIFICATE_STATUS
    jne     .unexpected
    mov     dword [rbx + httpasm_tls13_connection.ignored], 0
    cmp     r13, 4 + 1 + 3 + 1
    jb      .decode
    cmp     byte [r12 + 4], 1
    jne     .illegal
    mov     eax, [r12 + 4 + 1 - 1]
    bswap   eax
    and     eax, 0x00FFFFFF                 ; the response's octets
    lea     rcx, [rax + 4 + 1 + 3]
    cmp     rcx, r13
    jne     .decode
    ; the room: the extension (its type and length, then the body: status_type, the uint24
    ; length, the response) in the span and within the leaf's extensions' uint16
    lea     r14, [r13 - 4 + 4]              ; the extension's octets
    mov     rax, [rbx + httpasm_tls13_connection.peer_length]
    add     rax, r14
    cmp     rax, [rbx + httpasm_tls13_connection.peer_capacity]
    ja      .illegal
    mov     rsi, [rbx + httpasm_tls13_connection.peer]
    movzx   eax, byte [rsi]
    shl     eax, 16
    movzx   ecx, word [rsi + 1]
    xchg    cl, ch
    or      eax, ecx
    lea     r15, [rsi + rax + 3]            ; the leaf's extensions' length field
    movzx   eax, word [r15]
    xchg    al, ah
    lea     ecx, [rax + r14]
    cmp     ecx, 0xFFFF
    ja      .illegal
    xchg    cl, ch
    mov     [r15], cx                       ; the leaf's extensions: these and ours
    lea     r15, [r15 + rax + 2]            ; where ours goes: after them
    ; the chain after it, moved up by the extension's octets (backward: the move overlaps)
    mov     rcx, [rbx + httpasm_tls13_connection.peer]
    add     rcx, [rbx + httpasm_tls13_connection.peer_length]
    sub     rcx, r15                        ; the octets after it
    lea     rsi, [r15 + rcx - 1]
    lea     rdi, [rsi + r14]
    std
    rep     movsb
    cld
    mov     word [r15], 0x0500              ; status_request (00 05)
    lea     eax, [r14 - 4]
    xchg    al, ah
    mov     [r15 + 2], ax
    lea     rdi, [r15 + 4]
    lea     rsi, [r12 + 4]
    lea     rcx, [r13 - 4]
    rep     movsb                           ; the CertificateStatus, as it came
    add     [rbx + httpasm_tls13_connection.peer_length], r14
    mov     rsi, [rbx + httpasm_tls13_connection.peer]
    mov     rdx, [rbx + httpasm_tls13_connection.peer_length]
    call    ha_tls_peer_leaf                ; (again: the leaf's staple marked, the entries
    test    eax, eax                        ;  judged as they now are)
    jnz     .answer
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls_transcript_add
    call    ha_tls_peer_validate
    test    eax, eax
    jnz     .answer
    mov     dword [rbx + httpasm_tls13_connection.state], TC12_WAIT_SKE
    xor     eax, eax
    jmp     .answer
.status_skipped:
    call    ha_tls_peer_validate
    test    eax, eax
    jnz     .answer
    movzx   eax, byte [r12]                 ; (the exchange's type again: the call clobbered eax)

.key_exchange:
    ; ---- ServerKeyExchange (RFC 8422 5.4): ECParameters - named_curve (3: the others are
    ; deprecated, illegal_parameter), a group we offered among ECDHE's - and the point after its
    ; length octet (its group's length: illegal_parameter), then the signature: a scheme we offered
    ; (RFC 5246 7.4.3: illegal_parameter), its length, the signature, exactly the body
    ; (decode_error); verified under TLS 1.2's meaning of the scheme by the leaf's key - of the
    ; suite's kind (unsupported_certificate) - over client_random || server_random || params
    cmp     eax, HTTPASM_TLS_SERVER_KEY_EXCHANGE
    jne     .unexpected
    mov     dword [rbx + httpasm_tls13_connection.ignored], 0
    cmp     r13, 4 + 4 + 1 + 4
    jb      .decode
    cmp     byte [r12 + 4], 3
    jne     .illegal
    movzx   edi, word [r12 + 5]
    rol     di, 8                           ; the group (edi's high half: zero from the movzx)
    mov     [rbp + M2_PARTS + 2 * HA_PART + 8], rdi   ; (kept over the calls: the group)
    ; one of ours with ECDHE: X25519, X448, the NIST curves
    cmp     edi, HTTPASM_TLS_GROUP_SECP256R1
    jb      .illegal
    cmp     edi, HTTPASM_TLS_GROUP_X448
    ja      .illegal
    cmp     edi, HTTPASM_TLS_GROUP_SECP521R1
    jbe     .group_ecdhe
    cmp     edi, HTTPASM_TLS_GROUP_X25519
    jb      .illegal
.group_ecdhe:
    mov     rax, [rbx + httpasm_tls13_connection.config]
    xor     ecx, ecx
.group_ours:
    cmp     ecx, [rax + httpasm_tls13_client_config.group_count]
    jae     .illegal
    cmp     di, [rax + httpasm_tls13_client_config.groups + rcx * 2]
    je      .group_found
    inc     ecx
    jmp     .group_ours
.group_found:
    call    ha_tls_kex_client_length        ; -> eax: a public value's octets in the group
    movzx   ecx, byte [r12 + 7]
    cmp     ecx, eax
    jne     .illegal                        ; (a point of another length)
    lea     r14, [r12 + 8 + rcx]            ; past the parameters: the signature's head
    lea     rax, [r14 + 4]
    lea     rdx, [r12 + r13]
    cmp     rax, rdx
    ja      .decode
    movzx   r15d, word [r14]
    rol     r15w, 8                         ; the scheme
    movzx   ecx, word [r14 + 2]
    xchg    cl, ch                          ; the signature's octets
    lea     rax, [r14 + 4 + rcx]
    cmp     rax, rdx
    jne     .decode
    mov     [rbp + M2_JOB + VJ_SIGNATURE_LENGTH], rcx
    lea     rax, [r14 + 4]
    mov     [rbp + M2_JOB + VJ_SIGNATURE], rax
    ; the scheme: one our hellos listed - the 11 (ha_tls_request's) or rsa_pkcs1_sha256/384/512
    mov     eax, r15d
    xchg    al, ah                          ; big-endian, as the list stores it
    lea     rsi, [rel ha_tls_request + TE_REQUEST_SCHEMES]
    mov     ecx, (TE_REQUEST_LENGTH - TE_REQUEST_SCHEMES) / 2
.scheme_listed:
    cmp     [rsi], ax
    je      .scheme_offered
    add     rsi, 2
    dec     ecx
    jnz     .scheme_listed
    cmp     r15d, HTTPASM_TLS_SCHEME_RSA_PKCS1_SHA256
    je      .scheme_offered
    cmp     r15d, HTTPASM_TLS_SCHEME_RSA_PKCS1_SHA384
    je      .scheme_offered
    cmp     r15d, HTTPASM_TLS_SCHEME_RSA_PKCS1_SHA512
    jne     .illegal
.scheme_offered:
    ; the leaf's key, read again from the chain kept (ha_tls_peer_leaf read it: these reads
    ; cannot fail now)
    call    .leaf_key                       ; -> eax = 0 (the key at M2_KEY), or minus an alert
    test    eax, eax
    jnz     .answer
    ; of the suite's kind (RFC 8422 2.1, 2.2: ECDHE_ECDSA an ECDSA or EdDSA key, ECDHE_RSA an RSA
    ; one)
    mov     eax, [rbp + M2_KEY + httpasm_public_key.kind]
    movzx   ecx, word [rbx + httpasm_tls13_connection.suite]
    cmp     ecx, HTTPASM_TLS_ECDHE_RSA_AES_128_GCM_SHA256
    je      .kind_rsa
    cmp     ecx, HTTPASM_TLS_ECDHE_RSA_AES_256_GCM_SHA384
    je      .kind_rsa
    cmp     ecx, HTTPASM_TLS_ECDHE_RSA_CHACHA20_POLY1305_SHA256
    je      .kind_rsa
    cmp     eax, HTTPASM_KEY_RSA_PSS
    jbe     .unsupported_certificate        ; (an RSA key under an ECDSA suite)
    jmp     .kind_known
.kind_rsa:
    cmp     eax, HTTPASM_KEY_RSA_PSS
    ja      .unsupported_certificate        ; (another key under an RSA suite)
.kind_known:
    ; (M3 step 9d) an ECDSA leaf's curve among the groups our hello listed: the server's key
    ; "MUST ... use a curve ... supported by the client" (RFC 8422 2.1), which TLS 1.2 says by
    ; supported_groups alone - its schemes bind no curve - so a key on a curve we did not list is
    ; refused illegal_parameter (as BoringSSL's BAD_ECC_CERT); RSA and EdDSA keys hold no curve
    mov     ecx, HTTPASM_TLS_GROUP_SECP256R1
    cmp     eax, HTTPASM_KEY_P256
    je      .leaf_curve
    mov     ecx, HTTPASM_TLS_GROUP_SECP384R1
    cmp     eax, HTTPASM_KEY_P384
    je      .leaf_curve
    mov     ecx, HTTPASM_TLS_GROUP_SECP521R1
    cmp     eax, HTTPASM_KEY_P521
    jne     .curve_known
.leaf_curve:
    mov     rsi, [rbx + httpasm_tls13_connection.config]
    mov     edx, [rsi + httpasm_tls13_client_config.group_count]
    lea     rsi, [rsi + httpasm_tls13_client_config.groups]
.leaf_curve_next:
    test    edx, edx
    jz      .illegal                        ; (not one of ours: our hello never listed it)
    cmp     [rsi], cx
    je      .curve_known
    add     rsi, 2
    dec     edx
    jmp     .leaf_curve_next
.curve_known:
    ; the signature over client_random, server_random and the parameters, three parts
    lea     rax, [rbx + httpasm_tls13_connection.client_random]
    mov     [rbp + M2_PARTS], rax
    mov     qword [rbp + M2_PARTS + 8], 32
    lea     rax, [rbx + httpasm_tls13_connection.server_random]
    mov     [rbp + M2_PARTS + HA_PART], rax
    mov     qword [rbp + M2_PARTS + HA_PART + 8], 32
    mov     rdi, [rbp + M2_PARTS + 2 * HA_PART + 8]   ; (the group, kept)
    lea     rax, [r12 + 4]
    mov     [rbp + M2_PARTS + 2 * HA_PART], rax
    mov     rcx, r14
    sub     rcx, rax
    mov     [rbp + M2_PARTS + 2 * HA_PART + 8], rcx
    mov     [rbx + httpasm_tls13_connection.group], di
    lea     rax, [rbp + M2_KEY]
    mov     [rbp + M2_JOB + VJ_KEY], rax
    mov     eax, r15d
    or      eax, HA_TLS12
    mov     [rbp + M2_JOB + VJ_SCHEME], eax
    mov     dword [rbp + M2_JOB + VJ_COUNT], 3
    lea     rax, [rbp + M2_PARTS]
    mov     [rbp + M2_JOB + VJ_PARTS], rax
    lea     rdi, [rbp + M2_JOB]
    call    ha_tls_verify_parts             ; (illegal_parameter: a scheme the key does not make;
    test    eax, eax                        ;  decrypt_error: one that does not verify)
    jnz     .answer
    mov     [rbx + httpasm_tls13_connection.scheme], r15w
    ; the server's point, kept for our ClientKeyExchange at .client_handshake - its length octet,
    ; then the point (133 octets at most: P-521's), over .client_secret and into .server_secret:
    ; TLS 1.3's traffic secrets, which a TLS 1.2 connection never uses (the static check at the
    ; frame's definitions keeps it short of .exporter)
    movzx   ecx, byte [r12 + 7]
    lea     rdi, [rbx + httpasm_tls13_connection.client_handshake]
    lea     rsi, [r12 + 7]
    inc     ecx
    rep     movsb
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls_transcript_add
    mov     dword [rbx + httpasm_tls13_connection.state], TC12_WAIT_DONE
    xor     eax, eax
    jmp     .answer

.done:
    ; ---- a CertificateRequest (RFC 5246 7.4.4) before ServerHelloDone: certificate_types<1..2^8-1>,
    ; supported_signature_algorithms<2..2^16-2> (pairs), certificate_authorities<0..2^16-1>, the
    ; body exactly (decode_error). Our answer chosen now: our key's scheme - the first of the
    ; request's list our key makes in TLS 1.2's terms under SHA-256 or SHA-384 - with its type
    ; (rsa_sign for an RSA key, ecdsa_sign for an EC one) among the request's; none (no key, an
    ; EdDSA key, no such scheme or type): we decline, an empty Certificate (RFC 5246 7.4.6)
    cmp     eax, HTTPASM_TLS_CERTIFICATE_REQUEST
    jne     .done_only
    mov     dword [rbx + httpasm_tls13_connection.ignored], 0
    lea     rsi, [r12 + 4]
    lea     rdx, [r12 + r13]                ; the body's end
    lea     rax, [rsi + 1]
    cmp     rax, rdx
    ja      .decode
    movzx   ecx, byte [rsi]                 ; the types' octets
    test    ecx, ecx
    jz      .decode
    lea     r14, [rsi + 1]                  ; the types
    lea     rsi, [r14 + rcx]
    mov     r15d, ecx
    lea     rax, [rsi + 2]
    cmp     rax, rdx
    ja      .decode
    movzx   ecx, word [rsi]
    xchg    cl, ch                          ; the schemes' octets
    test    ecx, 1
    jnz     .decode
    test    ecx, ecx
    jz      .decode
    lea     r8, [rsi + 2]                   ; the schemes
    lea     rsi, [r8 + rcx]
    mov     r9d, ecx
    lea     rax, [rsi + 2]
    cmp     rax, rdx
    ja      .decode
    movzx   eax, word [rsi]
    xchg    al, ah                          ; the authorities' octets (not read: any certificate)
    lea     rax, [rsi + 2 + rax]
    cmp     rax, rdx
    jne     .decode
    or      dword [rbx + httpasm_tls13_connection.flags], TF_ASKED
    mov     word [rbx + httpasm_tls13_connection.own_scheme], 0
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     rax, [rax + httpasm_tls13_client_config.key]
    test    rax, rax
    jz      .requested                      ; no key: we decline
    mov     eax, [rax + httpasm_private_key.kind]
    mov     ecx, 1                          ; rsa_sign
    cmp     eax, HTTPASM_KEY_RSA_PSS
    jbe     .type_wanted
    mov     ecx, 64                         ; ecdsa_sign
    cmp     eax, HTTPASM_KEY_P521
    ja      .requested                      ; (EdDSA: no TLS 1.2 CertificateVerify of ours)
.type_wanted:
    mov     rsi, r14
.type_next:
    cmp     [rsi], cl
    je      .type_found
    inc     rsi
    dec     r15d
    jnz     .type_next
    jmp     .requested                      ; our type not asked for: we decline
.type_found:
    mov     rsi, r8
.own_next:
    movzx   eax, word [rsi]
    xchg    al, ah
    call    .own_ok                         ; -> CF: our key makes it, under SHA-256 or SHA-384
    jc      .own_found
    add     rsi, 2
    sub     r9d, 2
    jnz     .own_next
    jmp     .requested                      ; no scheme of its for our key: we decline
.own_found:
    mov     [rbx + httpasm_tls13_connection.own_scheme], ax
.requested:
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls_transcript_add
    mov     dword [rbx + httpasm_tls13_connection.state], TC12_WAIT_DONE_ONLY
    xor     eax, eax
    jmp     .answer

.done_only:
    ; ---- ServerHelloDone (RFC 5246 7.4.5): no body (decode_error); then our flight
    cmp     eax, HTTPASM_TLS_SERVER_HELLO_DONE
    jne     .unexpected
    mov     dword [rbx + httpasm_tls13_connection.ignored], 0
    cmp     r13, 4
    jne     .decode
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls_transcript_add
    ; the flight's room: our Certificate (TLS 1.2's form no longer than the configuration's plain
    ; message; an empty one's 7), ClientKeyExchange (P-521's point at most), CertificateVerify (our
    ; key's largest signature), a record header a 2^14 octets, our ChangeCipherSpec's record and
    ; our Finished's - the configuration's output_min holds them (only a caller that left output
    ; untaken meets less)
    mov     r14d, 4 + 3                     ; (an empty Certificate)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ASKED
    jz      .room_certificate
    cmp     word [rbx + httpasm_tls13_connection.own_scheme], 0
    je      .room_certificate
    mov     rdi, [rbx + httpasm_tls13_connection.config]
    xor     eax, eax
    call    ha_tls_config_variant           ; -> rdx: the plain message's octets
    mov     r14, rdx
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     rsi, [rax + httpasm_tls13_client_config.key]
    call    ha_tls_key_signature_length
    lea     r14, [r14 + rax + 4 + 2 + 2]
.room_certificate:
    lea     r14, [r14 + 4 + 1 + 133]        ; ClientKeyExchange
    mov     rax, r14
    shr     rax, 14
    lea     rax, [rax * 4 + rax + HTTPASM_TLS_RECORD_HEADER]
    lea     r14, [r14 + rax + HTTPASM_TLS_RECORD_HEADER + 1 + HTTPASM_TLS_RECORD_HEADER + HTTPASM_TLS12_EXPLICIT_NONCE + 4 + HTTPASM_TLS12_VERIFY_DATA + HTTPASM_TLS_TAG]
    xor     edx, edx
    call    ha_tls_out_free                 ; (also moves what is queued: in-place building next)
    cmp     rax, r14
    jb      .internal
    mov     r14, [rbx + httpasm_tls13_connection.output]
    add     r14, [rbx + httpasm_tls13_connection.output_end]
    add     r14, HTTPASM_TLS_RECORD_HEADER  ; where the flight's first record's content goes
    mov     [rbp + M2_FLIGHT], r14
    ; ---- our Certificate, when asked: the configuration's chain in TLS 1.2's form (each
    ; certificate's uint24 length and DER: the plain message's entries without their extensions
    ; or context), or none (we decline)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ASKED
    jz      .exchange
    lea     rdi, [r14 + 4 + 3]              ; the first certificate's place
    cmp     word [rbx + httpasm_tls13_connection.own_scheme], 0
    je      .certificate_made
    mov     rdi, [rbx + httpasm_tls13_connection.config]
    xor     eax, eax
    call    ha_tls_config_variant           ; -> rax: its place, rdx: its octets
    mov     rcx, [rbx + httpasm_tls13_connection.config]
    mov     rsi, [rcx + httpasm_tls13_client_config.certificate]
    add     rsi, rax
    lea     r8, [rsi + rdx]                 ; its end
    add     rsi, 4 + 1 + 3                  ; its first entry (past the header, the empty context
                                            ; and the list's length)
    lea     rdi, [r14 + 4 + 3]
.own_entry:
    cmp     rsi, r8
    jae     .certificate_made
    mov     eax, [rsi]
    bswap   eax
    shr     eax, 8                          ; cert_data's octets
    lea     ecx, [rax + 3]
    rep     movsb                           ; its length and its DER, as they are
    movzx   eax, word [rsi]
    xchg    al, ah                          ; the entry's extensions' octets: left out
    lea     rsi, [rsi + rax + 2]
    jmp     .own_entry
.certificate_made:
    mov     rax, rdi
    sub     rax, r14
    lea     ecx, [rax - 4 - 3]              ; certificate_list's octets
    bswap   ecx
    shr     ecx, 8
    mov     [r14 + 4], cx
    shr     ecx, 16
    mov     [r14 + 6], cl                   ; (uint24, big-endian)
    lea     eax, [rax - 4]
    bswap   eax
    mov     al, HTTPASM_TLS_CERTIFICATE
    mov     [r14], eax
    mov     r14, rdi
.exchange:
    ; ---- ClientKeyExchange (RFC 8422 5.7): our share in the server's group, its private parts in
    ; .kex_private; the pre-master secret against the server's point (the group's own checks:
    ; illegal_parameter), our private parts wiped whatever its outcome
    movzx   edi, word [rbx + httpasm_tls13_connection.group]
    lea     rsi, [rbx + httpasm_tls13_connection.kex_private]
    lea     rdx, [r14 + 5]
    mov     ecx, 1                          ; new private parts
    call    ha_tls_kex_client_share
    test    rax, rax
    js      .flight_failed
    mov     [r14 + 4], al                   ; ecdh_Yc's length (133 at most)
    lea     ecx, [rax + 1]
    bswap   ecx
    mov     cl, HTTPASM_TLS_CLIENT_KEY_EXCHANGE
    mov     [r14], ecx
    lea     r14, [r14 + 5 + rax]
    movzx   edi, word [rbx + httpasm_tls13_connection.group]
    lea     rsi, [rbx + httpasm_tls13_connection.kex_private]
    lea     rdx, [rbx + httpasm_tls13_connection.client_handshake + 1]
    movzx   ecx, byte [rbx + httpasm_tls13_connection.client_handshake]
    lea     r8, [rbp + M2_SECRET]
    call    ha_tls_kex_client_secret
    mov     r15, rax
    lea     rdi, [rbx + httpasm_tls13_connection.kex_private]
    xor     eax, eax
    mov     ecx, 72
    rep     stosb
    mov     rax, r15
    test    rax, rax
    js      .flight_failed
    ; the Certificate and ClientKeyExchange published (what we send: our point among them) and into
    ; the transcript; the session hash through them (RFC 7627 3) and the extended master secret
    mov     rsi, [rbp + M2_FLIGHT]
    mov     rdx, r14
    sub     rdx, rsi
    HA_DECLASSIFY_MEM rsi, rdx
    mov     rsi, [rbp + M2_FLIGHT]
    mov     rdx, r14
    sub     rdx, rsi
    call    ha_tls_transcript_add
    lea     rdi, [rbp + M2_HASH]
    call    ha_tls_transcript_hash
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    lea     rsi, [rbp + M2_SECRET]
    mov     edx, r15d
    lea     rcx, [rbp + M2_HASH]
    lea     r8, [rbx + httpasm_tls13_connection.secret]
    call    httpasm_tls12_master_secret     ; (0: the hash is the suite's)
    call    .keys
    ; ---- our CertificateVerify (RFC 5246 7.4.8) when our Certificate carried ours: every message
    ; so far under the scheme's hash (the transcript ran under both: T2_TWO_HASHES), signed as a
    ; digest (no parts) under TLS 1.2's meaning of the scheme by the configuration's key
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ASKED
    jz      .verified
    movzx   eax, word [rbx + httpasm_tls13_connection.own_scheme]
    test    eax, eax
    jz      .verified
    mov     esi, HTTPASM_HASH_SHA384
    cmp     ah, 5
    je      .own_hashed                     ; (0x0501, 0x0503)
    cmp     eax, HTTPASM_TLS_SCHEME_RSA_PSS_RSAE_SHA384
    je      .own_hashed
    cmp     eax, HTTPASM_TLS_SCHEME_RSA_PSS_PSS_SHA384
    je      .own_hashed
    mov     esi, HTTPASM_HASH_SHA256
.own_hashed:
    lea     rdi, [rbp + M2_HASH]
    call    ha_tls_transcript_digest
    test    eax, eax
    jz      .flight_internal                ; (never: a key ran both transcripts)
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     rcx, [rax + httpasm_tls13_client_config.key]
    mov     [rbp + M2_JOB + SJ_KEY], rcx
    movzx   ecx, word [rbx + httpasm_tls13_connection.own_scheme]
    or      ecx, HA_TLS12
    mov     [rbp + M2_JOB + SJ_SCHEME], ecx
    mov     dword [rbp + M2_JOB + SJ_COUNT], 0
    lea     rcx, [rbp + M2_HASH]
    mov     [rbp + M2_JOB + SJ_PARTS], rcx  ; (no parts: the pointer is the digest itself)
    lea     rcx, [r14 + 8]
    mov     [rbp + M2_JOB + SJ_OUT], rcx
    mov     rcx, [rax + httpasm_tls13_client_config.random]
    mov     [rbp + M2_JOB + SJ_RANDOM], rcx
    mov     rcx, [rax + httpasm_tls13_client_config.random_context]
    mov     [rbp + M2_JOB + SJ_RANDOM_CONTEXT], rcx
    lea     rdi, [rbp + M2_JOB]
    call    ha_tls_sign_parts
    test    rax, rax
    js      .flight_failed
    movzx   ecx, word [rbx + httpasm_tls13_connection.own_scheme]
    xchg    cl, ch
    mov     [r14 + 4], cx                   ; SignatureAndHashAlgorithm
    mov     ecx, eax
    xchg    cl, ch
    mov     [r14 + 6], cx                   ; the signature's length
    lea     ecx, [rax + 4]
    bswap   ecx
    mov     cl, HTTPASM_TLS_CERTIFICATE_VERIFY
    mov     [r14], ecx
    lea     rdx, [rax + 8]
    HA_DECLASSIFY_MEM r14, rdx              ; (public by design: a message we send)
    lea     rdx, [rax + 8]
    mov     rsi, r14
    lea     r14, [r14 + rdx]
    call    ha_tls_transcript_add
.verified:
    and     byte [rbx + httpasm_tls13_connection.tls12], ~T2_TWO_HASHES   ; (the other hash done)
    ; the plaintext flight onto the wire, in records of 2^14
    mov     rdx, [rbp + M2_FLIGHT]
    mov     rcx, r14
    sub     rcx, rdx
    call    ha_tls_out_split
    test    eax, eax
    jnz     .answer
    ; our ChangeCipherSpec and Finished (RFC 5246 7.4.9: "client finished" over every message so
    ; far), the write key on between them
    call    .change_and_finish
    test    eax, eax
    jnz     .answer
    ; the server's ticket (announced) or its ChangeCipherSpec next
    mov     ecx, TC12_WAIT_CCS
    mov     edx, TC12_WAIT_TICKET
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_TICKET
    cmovnz  ecx, edx
    mov     [rbx + httpasm_tls13_connection.state], ecx
    ; (M3 step 9d) the ServerHelloDone ends the server's flight, so it ends its record: what the
    ; server sends next answers our flight, which it cannot have read yet - octets after it are a
    ; flight sent too soon (TM_BOUNDARY: unexpected_message, as BoringSSL's EXCESS_HANDSHAKE_DATA)
    mov     eax, TM_BOUNDARY
    jmp     .answer
.flight_internal:
    mov     eax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
.flight_failed:
    ; (a failure inside the flight leaves its half-built octets past .output_end: never queued)
    jmp     .answer

.ticket:
    ; ---- NewSessionTicket (RFC 5077 3.3), announced by the ServerHello: ticket_lifetime_hint, then
    ; ticket<0..2^16-1> filling the body (decode_error). A ticket of one octet or more, within
    ; TE_SESSION_TICKET_MAX, is copied after the chain in the peer-chain span (no room: dropped -
    ; a ticket is an offer) and kept as the pending entry for the session - made pending only once
    ; the server's Finished, which covers this message, verifies
    cmp     eax, HTTPASM_TLS_NEW_SESSION_TICKET
    jne     .unexpected
    mov     dword [rbx + httpasm_tls13_connection.ignored], 0
    cmp     r13, 4 + 4 + 2
    jb      .decode
    movzx   ecx, word [r12 + 8]
    xchg    cl, ch                          ; the ticket's octets
    lea     rax, [rcx + 4 + 4 + 2]
    cmp     rax, r13
    jne     .decode
    test    ecx, ecx
    jz      .ticket_kept                    ; (an empty one: no session - 3.3's "zero-length ticket")
    cmp     ecx, TE_SESSION_TICKET_MAX
    ja      .ticket_kept
    mov     rax, [rbx + httpasm_tls13_connection.peer_capacity]
    sub     rax, [rbx + httpasm_tls13_connection.peer_length]
    cmp     rax, rcx
    jb      .ticket_kept                    ; (no room after the chain)
    mov     rdi, [rbx + httpasm_tls13_connection.peer]
    add     rdi, [rbx + httpasm_tls13_connection.peer_length]
    mov     [rbx + httpasm_tls13_connection.tickets + httpasm_tls13_pending.ticket], rdi
    mov     [rbx + httpasm_tls13_connection.tickets + httpasm_tls13_pending.length], rcx
    lea     rsi, [r12 + 10]
    rep     movsb
    ; its lifetime: ticket_lifetime_hint, whose 0 is "unspecified" (RFC 5077 3.3) - kept as our
    ; own bound then, the seven days client_init's check holds every session to (a 0 there would
    ; make the session stale at once)
    mov     eax, [r12 + 4]
    bswap   eax
    mov     ecx, HTTPASM_TLS_TICKET_LIFETIME_MAX
    test    eax, eax
    cmovz   eax, ecx
    mov     [rbx + httpasm_tls13_connection.tickets + httpasm_tls13_pending.lifetime], eax
    mov     dword [rbx + httpasm_tls13_connection.tickets + httpasm_tls13_pending.age_add], 0
    mov     dword [rbx + httpasm_tls13_connection.tickets + httpasm_tls13_pending.early], 0
    lea     rdi, [rbx + httpasm_tls13_connection.tickets + httpasm_tls13_pending.psk]
    lea     rsi, [rbx + httpasm_tls13_connection.secret]
    mov     ecx, 48
    rep     movsb                           ; (the session's PSK: the master secret)
    call    ha_tls_now
    mov     [rbx + httpasm_tls13_connection.ticket_received], rax
.ticket_kept:
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls_transcript_add
    mov     dword [rbx + httpasm_tls13_connection.state], TC12_WAIT_CCS
    xor     eax, eax
    jmp     .answer

.finished:
    ; ---- the server's Finished (RFC 5246 7.4.9): PRF(master_secret, "server finished",
    ; Hash(the messages before it)), 12 octets, compared in constant time (decrypt_error). An
    ; abbreviated handshake's then sends our ChangeCipherSpec and Finished (7.3's Figure 2); either
    ; way connected - with the session the ticket made pending, and (a full handshake) the
    ; server authenticated now
    cmp     eax, HTTPASM_TLS_FINISHED
    jne     .unexpected
    mov     dword [rbx + httpasm_tls13_connection.ignored], 0
    cmp     r13, 4 + HTTPASM_TLS12_VERIFY_DATA
    jne     .decode
    lea     rdi, [rbp + M2_HASH]
    call    ha_tls_transcript_hash
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    lea     rsi, [rbx + httpasm_tls13_connection.secret]
    mov     edx, 1                          ; "server finished"
    lea     rcx, [rbp + M2_HASH]
    lea     r8, [rbp + M2_MESSAGE]
    call    httpasm_tls12_finished
    mov     rax, [rbp + M2_MESSAGE]
    xor     rax, [r12 + 4]
    mov     ecx, [rbp + M2_MESSAGE + 8]
    xor     ecx, [r12 + 4 + 8]
    or      rax, rcx                        ; zero exactly when all 12 octets match
    HA_DECLASSIFY rax                       ; (the verdict alone is public)
    test    rax, rax
    jnz     .decrypt_error
    or      dword [rbx + httpasm_tls13_connection.flags], TF_PEER_FINISHED
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls_transcript_add
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    jz      .authenticated
    call    .change_and_finish              ; (the abbreviated handshake: ours after the server's)
    test    eax, eax
    jnz     .answer
    jmp     .session
.authenticated:
    call    ha_tls_now                      ; (a full handshake: the server authenticated now -
    mov     [rbx + httpasm_tls13_connection.authenticated], rax   ; 0 when the clock cannot be read)
.session:
    cmp     qword [rbx + httpasm_tls13_connection.tickets + httpasm_tls13_pending.length], 0
    je      .connected
    mov     dword [rbx + httpasm_tls13_connection.tickets_pending], 1
.connected:
    mov     dword [rbx + httpasm_tls13_connection.state], TS_CONNECTED
    ; (M3 step 9d) the server's Finished ends the handshake, so it ends its record (TM_BOUNDARY):
    ; nothing handshake may follow it there - a HelloRequest packed with it, say, which RFC 5246
    ; 7.4.1.1 would have the client take as a renegotiation request on a connection that has not
    ; reported its handshake yet (unexpected_message, as BoringSSL)
    mov     eax, TM_CONNECTED | TM_BOUNDARY
    jmp     .answer

.unexpected:
    mov     eax, -HTTPASM_TLS_ALERT_UNEXPECTED_MESSAGE
    jmp     .answer
.decode:
    mov     eax, -HTTPASM_TLS_ALERT_DECODE_ERROR
    jmp     .answer
.decrypt_error:
    mov     eax, -HTTPASM_TLS_ALERT_DECRYPT_ERROR
    jmp     .answer
.illegal:
    mov     eax, -HTTPASM_TLS_ALERT_ILLEGAL_PARAMETER
    jmp     .answer
.unsupported_certificate:
    mov     eax, -HTTPASM_TLS_ALERT_UNSUPPORTED_CERTIFICATE
    jmp     .answer
.internal:
    mov     eax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
.answer:
    ; the frame wiped (eax kept): the pre-master secret, the hashes and the expected verify_data
    ; lived there
    mov     r12d, eax
    mov     rdi, rbp
    xor     eax, eax
    mov     ecx, M2_FRAME
    rep     stosb
    mov     eax, r12d
    add     rsp, M2_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret

; .leaf_key: (called from the body: realigned) the server's leaf, read again from the chain kept
; in the peer-chain span (its first entry; ha_tls_peer_leaf read it from these octets) -> eax = 0
; with its public key at M2_KEY, or -HTTPASM_TLS_ALERT_INTERNAL_ERROR (never: those reads
; succeeded). Clobbers the caller-saved registers.
.leaf_key:
    sub     rsp, 8
    mov     rdi, [rbx + httpasm_tls13_connection.peer]   ; entry(list, length, 0, &cert, &n, &ext)
    mov     rsi, [rbx + httpasm_tls13_connection.peer_length]
    xor     edx, edx
    lea     rcx, [rbp + M2_DATA]
    lea     r8, [rbp + M2_DATA_LENGTH]
    lea     r9, [rbp + M2_EXT]
    call    httpasm_tls13_certificate_entry
    test    rax, rax
    js      .leaf_internal
    lea     rdi, [rbp + M2_CERT]
    mov     rsi, [rbp + M2_DATA]
    mov     rdx, [rbp + M2_DATA_LENGTH]
    call    httpasm_certificate_read
    test    eax, eax
    jnz     .leaf_internal
    lea     rdi, [rbp + M2_KEY]
    mov     rsi, [rbp + M2_CERT + httpasm_certificate.spki]
    mov     rdx, [rbp + M2_CERT + httpasm_certificate.spki_length]
    call    httpasm_public_key_read
    test    eax, eax
    js      .leaf_internal
    xor     eax, eax
    add     rsp, 8
    ret
.leaf_internal:
    mov     eax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
    add     rsp, 8
    ret

; .own_ok: eax = a SignatureAndHashAlgorithm a CertificateRequest listed -> CF set when our key
; (the configuration's) makes it in TLS 1.2's terms under SHA-256 or SHA-384 - the hashes the
; transcript runs under: ECDSA (0x0403, 0x0503) for an EC key of any curve, RSASSA-PKCS1-v1_5
; (0x0401, 0x0501) and rsae (0x0804, 0x0805) for an rsaEncryption key, pss (0x0809, 0x080A) for
; an RSASSA-PSS key whose parameters allow it (the configuration's .schemes). eax kept. A leaf:
; clobbers rcx, rdx.
.own_ok:
    mov     rcx, [rbx + httpasm_tls13_connection.config]
    mov     rdx, [rcx + httpasm_tls13_client_config.key]
    mov     edx, [rdx + httpasm_private_key.kind]
    cmp     eax, 0x0403
    je      .own_ec
    cmp     eax, 0x0503
    je      .own_ec
    cmp     eax, HTTPASM_TLS_SCHEME_RSA_PKCS1_SHA256
    je      .own_pkcs1
    cmp     eax, HTTPASM_TLS_SCHEME_RSA_PKCS1_SHA384
    je      .own_pkcs1
    ; rsae and pss under SHA-256 and SHA-384: the configuration's .schemes bits (rsae 0-1, pss
    ; 3-4: tls/server.asm's map, init's from the key)
    mov     rcx, [rcx + httpasm_tls13_client_config.schemes]
    cmp     eax, HTTPASM_TLS_SCHEME_RSA_PSS_RSAE_SHA256
    je      .own_bit0
    cmp     eax, HTTPASM_TLS_SCHEME_RSA_PSS_RSAE_SHA384
    je      .own_bit1
    cmp     eax, HTTPASM_TLS_SCHEME_RSA_PSS_PSS_SHA256
    je      .own_bit3
    cmp     eax, HTTPASM_TLS_SCHEME_RSA_PSS_PSS_SHA384
    je      .own_bit4
    clc
    ret
.own_bit0:
    bt      rcx, HTTPASM_TLS_SCHEME_BIT_RSA_PSS_RSAE_SHA256
    ret
.own_bit1:
    bt      rcx, HTTPASM_TLS_SCHEME_BIT_RSA_PSS_RSAE_SHA384
    ret
.own_bit3:
    bt      rcx, HTTPASM_TLS_SCHEME_BIT_RSA_PSS_PSS_SHA256
    ret
.own_bit4:
    bt      rcx, HTTPASM_TLS_SCHEME_BIT_RSA_PSS_PSS_SHA384
    ret
.own_ec:
    sub     edx, HTTPASM_KEY_P256
    cmp     edx, HTTPASM_KEY_P521 - HTTPASM_KEY_P256
    ja      .own_no
    stc
    ret
.own_pkcs1:
    cmp     edx, HTTPASM_KEY_RSA
    jne     .own_no
    stc
    ret
.own_no:
    clc
    ret

; .change_and_finish: (called from the body: realigned) our ChangeCipherSpec, our write key on, our
; Finished under it ("client finished" over every message so far) into the transcript and sealed
; -> eax = 0, or minus an alert (internal_error: the output could not take them - output_min holds
; them). Clobbers the caller-saved registers.
.change_and_finish:
    sub     rsp, 8
    mov     esi, HTTPASM_TLS_CONTENT_CHANGE_CIPHER_SPEC
    lea     rdx, [rel c2_ccs]
    mov     ecx, 1
    xor     r8d, r8d
    call    ha_tls_out_plain
    test    eax, eax
    jnz     .finish_done
    or      dword [rbx + httpasm_tls13_connection.flags], TF_WRITE_KEY | TF_CCS_SENT
    lea     rdi, [rbp + M2_HASH]
    call    ha_tls_transcript_hash
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    lea     rsi, [rbx + httpasm_tls13_connection.secret]
    xor     edx, edx                        ; "client finished"
    lea     rcx, [rbp + M2_HASH]
    lea     r8, [rbp + M2_MESSAGE + 4]
    call    httpasm_tls12_finished
    mov     dword [rbp + M2_MESSAGE], (HTTPASM_TLS12_VERIFY_DATA << 24) | HTTPASM_TLS_FINISHED
    lea     rsi, [rbp + M2_MESSAGE]
    mov     edx, 4 + HTTPASM_TLS12_VERIFY_DATA
    call    ha_tls_transcript_add
    mov     esi, HTTPASM_TLS_CONTENT_HANDSHAKE
    lea     rdx, [rbp + M2_MESSAGE]
    mov     ecx, 4 + HTTPASM_TLS12_VERIFY_DATA
    xor     r8d, r8d
    call    ha_tls_out_record
    test    eax, eax
    jnz     .finish_internal
    or      dword [rbx + httpasm_tls13_connection.flags], TF_SENT_FINISHED
    xor     eax, eax
.finish_done:
    add     rsp, 8
    ret
.finish_internal:
    mov     eax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
    add     rsp, 8
    ret

; .keys: (called from the body: realigned) as ha_tls12_client_hello's: both record keys, the
; server's record_size_limit, the key log's line. Clobbers the caller-saved registers.
.keys:
    sub     rsp, 8
    movzx   edi, word [rbx + httpasm_tls13_connection.suite]
    lea     rsi, [rbx + httpasm_tls13_connection.secret]
    lea     rdx, [rbx + httpasm_tls13_connection.client_random]
    lea     rcx, [rbx + httpasm_tls13_connection.server_random]
    lea     r8, [rbx + httpasm_tls13_connection.write]
    lea     r9, [rbx + httpasm_tls13_connection.read]
    call    httpasm_tls12_record_keys       ; (0: the suite is one of the six)
    movzx   eax, word [rbx + httpasm_tls13_connection.peer_limit]
    test    eax, eax
    jz      .keys_unlimited
    mov     [rbx + httpasm_tls13_connection.write + httpasm_tls13_record_key.limit], eax
.keys_unlimited:
    mov     esi, KL_CLIENT_RANDOM
    lea     rdx, [rbx + httpasm_tls13_connection.secret]
    call    ha_tls_keylog
    add     rsp, 8
    ret
.end:
