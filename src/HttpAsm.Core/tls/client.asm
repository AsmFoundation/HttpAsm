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
; What we offer (docs/DESIGN.md M2 4d): TLS 1.3 alone (supported_versions; TLS 1.2 is M3's), the
; configuration's suites and groups in its order, key shares for its first share_count groups,
; the 11 signature schemes the engine verifies (tls/sign.asm's ha_tls_request list: what we
; offer and what ha_tls_verify accepts are one list), post_handshake_auth when configured, and a
; 32-octet legacy_session_id with one change_cipher_spec before our second flight (middlebox
; compatibility, Appendix E.4, as OpenSSL, BoringSSL and Go always do).
;
; What we hold the server to:
;   - the ServerHello (4.2.3, 4.3.1, 4.3.8): supported_versions present (else protocol_version:
;     TLS 1.2 and older are M3's) and 0x0304 (illegal_parameter), checked first (4.3.1-6#1);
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
;     the server's information, 4.3.7, is taken); a CertificateRequest with an empty context
;     (illegal_parameter, 4.4.2-4.2.1#2; its other extensions ignored, 4.4.2-4.4.1#2); a
;     Certificate with an empty context and at least one entry (decode_error, 4.5.1.3-2), its
;     entries judged by ha_tls_peer_leaf; the CertificateVerify by ha_tls_verify (a scheme we
;     offered that the leaf's key makes, the signature: decrypt_error); Finished compared in
;     constant time (decrypt_error);
;   - after the handshake: a NewSessionTicket read and dropped (4.7.1-2#2: no resumption until
;     4e; counted among the records that bring nothing), a CertificateRequest only when we offered
;     post_handshake_auth (unexpected_message otherwise), anything else unexpected_message.
; The chain's trust (issuers, names, dates) is NOT judged here: the engine proves the server
; holds its leaf's key; httpasm_tls13_peer_certificates hands the chain to the caller, whose
; decision it is until M3's validation.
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
extern ha_tls_flight_begin
extern ha_tls_flight_put
extern ha_tls_flight_end
extern ha_tls_set_read
extern ha_tls_set_write
extern ha_tls_key_update_send
extern ha_tls_kex_client_share
extern ha_tls_kex_client_secret
extern ha_tls_kex_client_length
extern ha_tls_sign
extern ha_tls_peer_leaf
extern ha_tls_verify
extern ha_tls_request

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
CH_FRAME        equ 64                              ; (five pushes + 64: rsp 16-aligned at the calls)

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
cl_versions:    db 0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04   ; supported_versions: TLS 1.3

; the frame stays under a page's probe distance, so one subtraction takes it (HA_STACK_DOWN's
; rule: 4032)
    times -(CL_FRAME > 4032) db 0

section .text

; -----------------------------------------------------------------------------
; int httpasm_tls13_client_init(httpasm_tls13_connection *c, const httpasm_tls13_client_config *config,
;                               uint8_t *memory, size_t length)
;   Starts a client connection and queues its ClientHello: the connection zeroed and kept to the
;   configuration, memory[0..length) split into the reassembly span (config->max_message octets),
;   the peer-chain span (max_message again: our shares' private parts until the ServerHello, then
;   the server's certificate_list, kept for the caller) and the output span (the rest,
;   config->output_min at least); the random source drawn (the client random, the
;   legacy_session_id, then each share's private parts in the hello's order) and the hello
;   queued in the output (httpasm_tls13_output). Returns 0; or -1 when length is under
;   config->memory or the configuration no longer holds init's bounds (1 to 16 groups, 1 to 4
;   suites, 1 to TE_SHARES_MAX shares and no more than the groups, the shares' private parts
;   within max_message: a caller may edit a configuration after init, and these bound what the
;   engine writes into memory), nothing written; or -1 when the random source failed (the
;   connection is then failed, internal_error, and nothing is queued: wipe it). The
;   configuration must outlive the connection and stay as init left it. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_tls13_client_init:function (httpasm_tls13_client_init.end - httpasm_tls13_client_init)
align 16
httpasm_tls13_client_init:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; (five pushes: rsp 16-aligned at the calls)
    mov     rbx, rdi                        ; the connection
    mov     r12, rsi                        ; the configuration
    mov     r13, rdx                        ; memory
    mov     r14, rcx                        ; its length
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
    ; the spans' sum within length (two max_message, uint32s: no carry; output_min carried)
    lea     rcx, [r15 * 2]
    add     rcx, [r12 + httpasm_tls13_client_config.output_min]
    jc      .done
    cmp     r14, rcx
    jb      .done
    ; ---- the connection: zeroed, then the configuration, the role, the spans
    mov     rdi, rbx
    xor     eax, eax
    mov     ecx, httpasm_tls13_connection_size / 8
    rep     stosq                           ; no keys, no peer chain yet
    mov     [rbx + httpasm_tls13_connection.config], r12
    mov     dword [rbx + httpasm_tls13_connection.state], TC_WAIT_SH
    mov     eax, TF_CLIENT
    test    dword [r12 + httpasm_tls13_client_config.flags], HTTPASM_TLS_CLIENT_POST_AUTH
    jz      .role
    or      eax, TF_POST_AUTH               ; (we offer post_handshake_auth: 4.3.6)
.role:
    mov     [rbx + httpasm_tls13_connection.flags], eax
    mov     [rbx + httpasm_tls13_connection.message], r13
    mov     [rbx + httpasm_tls13_connection.message_capacity], r15
    add     r13, r15
    mov     [rbx + httpasm_tls13_connection.peer], r13
    mov     [rbx + httpasm_tls13_connection.peer_capacity], r15
    add     r13, r15
    mov     [rbx + httpasm_tls13_connection.output], r13
    sub     r14, r15
    sub     r14, r15
    mov     [rbx + httpasm_tls13_connection.output_capacity], r14
    ; ---- the draws: the client random, the legacy_session_id (32 octets: middlebox
    ; compatibility, 4.2.2-7.6.1#3), then the hello's shares
    lea     rdi, [rbx + httpasm_tls13_connection.client_random]
    mov     esi, 32
    call    ha_tls_draw
    test    rax, rax
    jnz     .failed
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
    xor     esi, esi                        ; no cookie
    xor     edx, edx
    mov     ecx, CH_FIRST
    call    ha_tls_client_hello
    test    eax, eax
    jnz     .failed
    xor     eax, eax
    jmp     .done
.failed:
    ; nothing was queued (the hello commits only when whole): the connection fails, quietly (no
    ; peer has heard from it), and every call answers its internal_error
    mov     dword [rbx + httpasm_tls13_connection.state], TS_FAILED
    mov     dword [rbx + httpasm_tls13_connection.alert], HTTPASM_TLS_ALERT_INTERNAL_ERROR
    mov     eax, -1
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_client_hello: rbx = the connection, rsi = a cookie to echo (0: none), rdx = its octets
;   (TE_COOKIE_MAX at most: the caller's check), ecx = the shares it carries (CH_FIRST, CH_RETRY,
;   CH_AGAIN) -> eax = 0, or minus an alert: internal_error when the random source fails or the
;   output cannot hold the hello (the configuration's output_min holds any hello: only a caller
;   that left output untaken meets this). The hello is built in place as a plaintext record at
;   the output's end (TLS 1.3 alone, our suites and groups, the shares, our 11 signature schemes,
;   post_handshake_auth when we offer it, the cookie), its message published (HA_DECLASSIFY_MEM:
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
    lea     rax, [rax * 2 + 4 + 2 + 32 + 1 + 32 + 2 + 2 + 2]
    lea     r13, [rax + rcx * 2 + 7 + 6 + 6 + 28]
    test    dword [rbx + httpasm_tls13_connection.flags], TF_POST_AUTH
    jz      .no_post
    add     r13, 4
.no_post:
    mov     rax, [rsp + CH_COOKIE_LENGTH]
    test    rax, rax
    jz      .no_cookie_room
    lea     r13, [r13 + rax + 6]
.no_cookie_room:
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
    mov     [rsp + CH_SIZE], r13
    xor     edx, edx                        ; (the alert reserve stays)
    call    ha_tls_out_free
    lea     rcx, [r13 + HTTPASM_TLS_RECORD_HEADER]
    cmp     rax, rcx
    jb      .no_room
    ; ---- the message, where its record's content goes
    mov     rbp, [rbx + httpasm_tls13_connection.output]
    add     rbp, [rbx + httpasm_tls13_connection.output_end]
    add     rbp, HTTPASM_TLS_RECORD_HEADER  ; the message's first octet
    lea     eax, [r13 - 4]
    bswap   eax
    mov     al, HTTPASM_TLS_CLIENT_HELLO
    mov     [rbp], eax                      ; type, uint24 length
    mov     word [rbp + 4], 0x0303          ; legacy_version (4.2.2-7.2.1#1)
    lea     rdi, [rbp + 6]
    lea     rsi, [rbx + httpasm_tls13_connection.client_random]
    mov     ecx, 32
    rep     movsb
    mov     byte [rdi], 32                  ; legacy_session_id
    inc     rdi
    lea     rsi, [rbx + httpasm_tls13_connection.session_id]
    mov     ecx, 32
    rep     movsb
    ; cipher_suites, our order
    mov     ecx, [r12 + httpasm_tls13_client_config.suite_count]
    lea     eax, [rcx * 2]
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
    mov     word [rdi], 0x0001              ; legacy_compression_methods: null alone (01 00)
    add     rdi, 2
    mov     r15, rdi                        ; the extensions' length, set at the end
    add     rdi, 2
    ; supported_versions: TLS 1.3 alone (until M3)
    lea     rsi, [rel cl_versions]
    mov     ecx, 7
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
    ; them (ha_tls_request: ha_tls_verify checks a server's scheme against the same octets)
    mov     dword [rdi], 0x18000D00         ; 00 0d 00 18
    mov     word [rdi + 4], 0x1600          ; 00 16: 11 schemes
    add     rdi, 6
    lea     rsi, [rel ha_tls_request + TE_REQUEST_LENGTH - 22]
    mov     ecx, 22
    rep     movsb
    ; post_handshake_auth (4.3.6), empty, when we answer post-handshake requests
    test    dword [rbx + httpasm_tls13_connection.flags], TF_POST_AUTH
    jz      .cookie
    mov     dword [rdi], 0x00003100         ; 00 31 00 00
    add     rdi, 4
.cookie:
    ; the retry's cookie, echoed (4.3.2-4#2)
    mov     rcx, [rsp + CH_COOKIE_LENGTH]
    test    rcx, rcx
    jz      .extensions_done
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
.extensions_done:
    mov     rax, rdi
    sub     rax, r15
    sub     eax, 2                          ; the extensions' octets
    xchg    al, ah
    mov     [r15], ax
    ; ---- published, into the transcript, queued
    mov     r13, [rsp + CH_SIZE]
    HA_DECLASSIFY_MEM rbp, r13              ; (public by design: a message we send)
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
    mov     esi, HTTPASM_TLS_CONTENT_HANDSHAKE
    mov     rdx, rbp
    mov     rcx, r13
    xor     r8d, r8d
    call    ha_tls_out_plain                ; (in place: the header written, the record queued)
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
    cmp     eax, HTTPASM_TLS_SERVER_HELLO
    jne     .unexpected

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
    ; our legacy_session_id echoed (4.2.3-4.6.1)
    cmp     byte [rbp + CL_HELLO + httpasm_tls13_hello.session_id_length], 32
    jne     .illegal
    mov     rsi, [rbp + CL_HELLO + httpasm_tls13_hello.session_id]
    lea     rdi, [rbx + httpasm_tls13_connection.session_id]
    mov     ecx, 32
    repe    cmpsb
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
    cmp     byte [rbp + CL_HELLO + httpasm_tls13_hello.retry], 0
    jne     .retry

    ; ---- the ServerHello's extensions: supported_versions and key_share, nothing else
    mov     rax, [rbp + CL_PRESENT]
    mov     rcx, rax
    and     rcx, ~((1 << HTTPASM_TLS_EXT_SUPPORTED_VERSIONS) | (1 << HTTPASM_TLS_EXT_KEY_SHARE))
    jnz     .unsupported_extension          ; one we did not offer (pre_shared_key: 4e's)
    bt      rax, HTTPASM_TLS_EXT_KEY_SHARE
    jnc     .missing                        ; no (EC)DHE without a PSK (9.2)
    cmp     dword [rbp + CL_COUNT], 2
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
    ; ---- the handshake secret: Extract(Derive-Secret(Extract(0, 0), "derived", ""), (EC)DHE)
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    xor     esi, esi                        ; no salt (HKDF's zeros)
    xor     edx, edx
    xor     ecx, ecx                        ; no IKM: TLS's "0" (no PSK)
    xor     r8d, r8d
    lea     r9, [rbp + CL_EARLY]
    call    httpasm_tls13_extract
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
    lea     rsi, [rbx + httpasm_tls13_connection.server_secret]
    call    ha_tls_set_read
    lea     rsi, [rbx + httpasm_tls13_connection.client_handshake]
    call    ha_tls_set_write                ; (an alert from here on goes protected, 6.2)
    mov     dword [rbx + httpasm_tls13_connection.state], TC_WAIT_EE
    mov     eax, TM_BOUNDARY                ; the read key changed: the ServerHello ends its record
    jmp     .answer

.retry:
    ; ---- a HelloRetryRequest (4.2.4): one only, its extensions what it may answer with
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RETRIED
    jnz     .unexpected                     ; (4.2.4-3#3)
    mov     rax, [rbp + CL_PRESENT]
    mov     rcx, rax
    and     rcx, ~((1 << HTTPASM_TLS_EXT_SUPPORTED_VERSIONS) | (1 << HTTPASM_TLS_EXT_KEY_SHARE) | (1 << HTTPASM_TLS_EXT_COOKIE))
    jnz     .unsupported_extension          ; (4.2.4-2#3: only what we offered, and the cookie)
    mov     ecx, 1                          ; supported_versions
    bt      rax, HTTPASM_TLS_EXT_KEY_SHARE
    adc     ecx, 0
    bt      rax, HTTPASM_TLS_EXT_COOKIE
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
    mov     rax, [rbp + CL_BLOCK_PRESENT]
    mov     rcx, rax
    and     rcx, ~(1 << HTTPASM_TLS_EXT_SUPPORTED_GROUPS)
    jnz     .unsupported_extension
    xor     ecx, ecx
    bt      rax, HTTPASM_TLS_EXT_SUPPORTED_GROUPS
    adc     ecx, 0
    cmp     [rbp + CL_BLOCK_COUNT], ecx
    jne     .unsupported_extension          ; an unknown type: none we offered
    call    .add
    mov     dword [rbx + httpasm_tls13_connection.state], TC_WAIT_CERT_CR
    xor     eax, eax
    jmp     .answer

.wait_cert_cr:
    ; ---- a CertificateRequest (4.4.2) or the server's Certificate
    cmp     eax, HTTPASM_TLS_CERTIFICATE
    je      .server_certificate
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
    or      dword [rbx + httpasm_tls13_connection.flags], TF_ASKED
    call    .add
    mov     dword [rbx + httpasm_tls13_connection.state], TC_WAIT_CERT
    xor     eax, eax
    jmp     .answer

.wait_cert:
    cmp     eax, HTTPASM_TLS_CERTIFICATE
    jne     .unexpected
.server_certificate:
    ; ---- the server's Certificate (4.5.1): an empty context (4.5.1-6.2.1), one entry at least
    ; (4.5.1.3-2: decode_error), each judged (ha_tls_peer_leaf), the list kept in the peer-chain
    ; span (the message lies in the caller's record or the reassembly span, neither of which
    ; lasts) for the CertificateVerify and the caller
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
    call    .add
    mov     dword [rbx + httpasm_tls13_connection.state], TC_WAIT_CV
    xor     eax, eax
    jmp     .answer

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
    lea     rsi, [rbx + httpasm_tls13_connection.server_secret]
    call    ha_tls_set_read                 ; the server's records from here: its application key
    ; ---- our flight: change_cipher_spec (once, E.4), then under our handshake key our
    ; Certificate and CertificateVerify when asked, and our Finished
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
    call    ha_tls_set_write
    or      dword [rbx + httpasm_tls13_connection.flags], TF_SENT_FINISHED
    lea     rdi, [rbp + CL_HASH]
    call    ha_tls_transcript_hash
    lea     rdx, [rel cl_res]
    mov     ecx, 10
    lea     r9, [rbx + httpasm_tls13_connection.resumption]
    call    .derive_n
    mov     dword [rbx + httpasm_tls13_connection.state], TS_CONNECTED
    mov     eax, TM_CONNECTED | TM_BOUNDARY ; the read key changed: the Finished ends its record
    jmp     .answer

.post:
    ; ---- after the handshake (KeyUpdate is tls/engine.asm's): a NewSessionTicket, or a
    ; post-handshake CertificateRequest when we offered post_handshake_auth
    cmp     eax, HTTPASM_TLS_NEW_SESSION_TICKET
    je      .ticket
    cmp     eax, HTTPASM_TLS_CERTIFICATE_REQUEST
    jne     .unexpected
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
    ; a NewSessionTicket (4.7.1): read (its syntax), then dropped: resumption is 4e's
    ; (4.7.1-2#2: silently ignored), and it brings the caller nothing
    lea     rdi, [rbp + CL_BLOCK]
    lea     rsi, [r12 + 4]
    lea     rdx, [r13 - 4]
    lea     rcx, [rbp + CL_LIST]            ; (lifetime and age_add)
    lea     r8, [rbp + CL_CONTEXT]          ; (the nonce)
    lea     r9, [rbp + CL_LIST_LENGTH]      ; (the ticket)
    call    httpasm_tls13_new_session_ticket_read
    test    eax, eax
    jnz     .answer
.ignored:
    inc     dword [rbx + httpasm_tls13_connection.ignored]
    cmp     dword [rbx + httpasm_tls13_connection.ignored], TE_IGNORED_MAX
    ja      .unexpected                     ; a flood of them (tls/engine.asm's bound)
    xor     eax, eax
    jmp     .answer

.unsupported_extension:
    mov     eax, -HTTPASM_TLS_ALERT_UNSUPPORTED_EXTENSION
    jmp     .answer
.missing:
    mov     eax, -HTTPASM_TLS_ALERT_MISSING_EXTENSION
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
; eax = 0 or minus an alert. Called from the body (rsp then 8 below 16-aligned: realigned here);
; keeps r12-r15.
.authenticate:
    sub     rsp, 8
    cmp     word [rbx + httpasm_tls13_connection.own_scheme], 0
    je      .decline
    ; the configuration's message: header, its empty context's octet, then its certificate_list
    ; (from octet 5); ours carries the request's context instead
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     rcx, [rax + httpasm_tls13_client_config.certificate_length]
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
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     rsi, [rax + httpasm_tls13_client_config.certificate]
    add     rsi, 5
    mov     rdx, [rax + httpasm_tls13_client_config.certificate_length]
    sub     rdx, 5
    call    .put
    test    eax, eax
    jnz     .authenticated
    ; CertificateVerify (4.4.3) over the transcript through our Certificate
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
