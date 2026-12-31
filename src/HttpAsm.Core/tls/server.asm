; =============================================================================
; tls/server.asm - TLS 1.3's server (RFC 9846 Appendix A.2, 4.1-4.5): a connection's start, the
; ClientHello's negotiation (4.2.1), the HelloRetryRequest (4.2.4), the ServerHello (4.2.3) and
; the server's flight (EncryptedExtensions, Certificate, CertificateVerify, Finished), the key
; schedule through the master secret (7.1), and the client's Finished (4.5.3).
;
; Negotiation (docs/DESIGN.md M2 4c):
;   - the version: TLS 1.3 only until M3 (0x0304 not in supported_versions: protocol_version);
;   - the suite: the configuration's order among the client's (none: handshake_failure);
;   - the signature scheme: the client's order (signature_algorithms) among the key's (none:
;     handshake_failure); the extension is required without a PSK (missing_extension);
;   - the group: by default the configuration's first group the client sent a share for, so no
;     round trip is spent; with HTTPASM_TLS_SERVER_GROUP_ORDER, the configuration's first group
;     the client supports even when that takes a HelloRetryRequest (RFC 8448's server does so).
;     With no share to take, a HelloRetryRequest names the configuration's first group the
;     client supports (none: handshake_failure). A share for a group outside the client's own
;     supported_groups is refused (illegal_parameter: 4.3.8's MAY, as OpenSSL does);
;     supported_groups and key_share are both required without a PSK (missing_extension);
;   - the second ClientHello (4.2.2) keeps the legacy_session_id and offers the suite chosen,
;     carries exactly one share, of the group the retry named, and no early_data
;     (illegal_parameter for each);
;   - PSKs offered before 4e are passed over (a full handshake) and early data is skipped
;     (tls/engine.asm, TF_SKIP_EARLY); a client's legacy_session_id is echoed, and when it is not
;     empty one change_cipher_spec follows our first handshake message (Appendix E.4);
;   - the server name (4f, RFC 6066 3): the first hello's host_name (255 octets at most, no NUL
;     octet: illegal_parameter) kept for httpasm_tls13_server_name and handed to the
;     configuration's SNI callback, which may switch the connection to another configuration
;     (held to the connection's spans) or end the handshake with an alert of its choosing; a
;     second hello names the same (illegal_parameter);
;   - the protocol (4f, RFC 7301 3.2): the configuration's first protocol the client offers (none
;     in common: no_application_protocol), chosen again from a second hello; none when either
;     side lists none.
;
; What our messages carry: the ServerHello, key_share then supported_versions (RFC 8448's
; server's order); the HelloRetryRequest, the same with key_share's selected_group (no cookie:
; the server keeps its state), then (4f5) encrypted_client_hello answering an outer hello - its
; confirmation when ECH was accepted, 8 random octets when it was rejected (RFC 9849 7.1's MAY,
; so the retry does not tell the two apart); EncryptedExtensions, supported_groups (the configuration's list:
; 4.3.7's SHOULD, sent always, as RFC 8448's server does), record_size_limit when the client sent
; one (2^14 + 1: we take whole records, and the client's own limit then bounds every record we
; protect, RFC 8449), server_name empty when the client named one and the handshake is not a
; resumption (RFC 6066's acknowledgment; .encrypted_extensions says why not when resuming),
; the protocol chosen (4f). Certificate compression (4g, RFC 8879; tls/compression.asm): every
; CertificateRequest - the handshake's and a post-handshake one - carries compress_certificate
; with the configuration's algorithms, and the client's Certificate may then come compressed
; (.inflate); our Certificate goes as the configuration's smallest CompressedCertificate in an
; algorithm the hello's compress_certificate lists, when init made one.
;
; Constant time: the secrets go through the key schedule, the exchange and the signer, constant
; time in them; the Finished check is an OR of XORs over the whole MAC with only its verdict
; declassified. The frame (the exchange's secret, the server's handshake secret, the early and
; derived secrets, the MACs) is wiped before every return.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "tls/engine.inc"

extern httpasm_tls13_hello_read
extern httpasm_tls13_extract
extern httpasm_tls13_derive_secret
extern httpasm_tls13_finished
extern ha_tls_draw
extern ha_tls_transcript_init
extern ha_tls_ech_open                     ; (4f5: tls/ech.asm)
extern ha_tls_ech_inner
extern ha_tls_ech_confirm
extern ha_tls_transcript_add
extern ha_tls_transcript_hash
extern ha_tls_out_free
extern ha_tls_out_plain
extern ha_tls_out_record
extern ha_tls_flight_begin
extern ha_tls_flight_put
extern ha_tls_flight_end
extern ha_tls_set_read
extern ha_tls_set_write
extern ha_tls_kex_server
extern ha_tls_kex_share_length
extern ha_tls_sign
extern ha_tls_peer_leaf
extern ha_tls_verify_room                   ; (6f: tls/verify.asm)
extern ha_tls_verify_init
extern ha_tls_peer_validate
extern ha_tls_verify
extern ha_tls_request
extern ha_tls_request_legacy                ; (4f2: RFC 9963's code points listed too)
extern ha_tls_dc_offer                      ; (4f3: delegated_credential in our requests)
extern ha_tls_out_handshake                 ; (4f3: a post-handshake request in records)
extern httpasm_tls13_certificate_read
extern ha_tls_now                           ; (4e: tickets, resumption and 0-RTT)
extern ha_tls_ticket_open
extern ha_tls_tickets_send
extern httpasm_tls13_binder
extern httpasm_tls13_replay_check
extern ha_tls_alpn_choose                   ; (4f: tls/names.asm)
extern ha_tls_keylog                        ; (4f: tls/keylog.asm)
extern ha_tls_name_hash
extern ha_tls_alpn_hash
extern ha_tls_compress_offer                ; (4g: tls/compression.asm)
extern ha_tls_compress_listed
extern ha_tls_compress_choose
extern ha_tls_config_variant                ; (7c: tls/config.asm - the variants' places)
extern ha_tls_compress_take
extern ha_tls12_server_hello              ; (M3 step 9: tls/server12.asm)
extern ha_tls_quic_params_put               ; (M4 step 3: tls/tls_quic.asm)
extern ha_tls_quic_params_take
extern ha_tls_is_h2                         ; (M5's client, C3d step 1: RFC 9113 9.2.3, tls/names.asm)

; The frame (rbp-based: the local subroutines below are leaves but .put, which realigns)
SV_HELLO        equ 0                               ; the ClientHello read (httpasm_tls13_hello)
SV_EXT          equ SV_HELLO + httpasm_tls13_hello.extensions
SV_PRESENT      equ SV_EXT + httpasm_tls_extensions.present
SV_DATA         equ SV_EXT + httpasm_tls_extensions.data
SV_LENGTHS      equ SV_EXT + httpasm_tls_extensions.length  ; (M4 step 3: QUIC's parameters')
SV_HASH         equ (SV_HELLO + httpasm_tls13_hello_size + 15) / 16 * 16   ; a transcript hash (48)
SV_EARLY        equ SV_HASH + 48                    ; the early secret
SV_DERIVED      equ SV_EARLY + 48                   ; Derive-Secret(., "derived", "")
SV_SERVER_HS    equ SV_DERIVED + 48                 ; server_handshake_traffic_secret
SV_VERIFY       equ SV_SERVER_HS + 48               ; a Finished's verify_data
SV_MESSAGE      equ SV_VERIFY + 48                  ; a short message built: the HelloRetryRequest
                                                    ; (88 at most), EE (325 at most with 4f's
                                                    ; ALPN), CV's header, Finished
SV_QUIC_HEADER  equ SV_MESSAGE + 448                ; (M4 step 3) EE's quic_transport_parameters
                                                    ; header (4), past the part built at SV_MESSAGE:
                                                    ; the parameters follow it into the flight
SV_SHARE        equ SV_MESSAGE + 512                ; the client's share taken: its key_exchange
SV_SHARE_LENGTH equ SV_SHARE + 8
SV_RANK         equ SV_SHARE_LENGTH + 8             ; its group's place in our order (16: none)
SV_SH           equ SV_RANK + 8                     ; the ServerHello's first octet, in the output
SV_EXTENSIONS   equ SV_SH + 8                       ; its extensions' length field
SV_CONTEXT      equ SV_SHARE                        ; the client's Certificate (4c4): its context,
SV_CONTEXT_LENGTH equ SV_SHARE_LENGTH               ; its length, its certificate_list and its
SV_LIST         equ SV_RANK                         ; length, in the hello's slots (a call reads a
SV_LIST_LENGTH  equ SV_SH                           ; hello or a Certificate, never both)
SV_EXPECT       equ SV_SIGNATURE                    ; .take_certificate: the context the request
SV_EXPECT_LENGTH equ SV_SIGNATURE + 8               ; carried, its octets (a Certificate's call
                                                    ; signs nothing: the slots are free)
SV_ORIGINAL     equ SV_SIGNATURE + 16               ; (4g) a CompressedCertificate as it came, its
SV_ORIGINAL_LENGTH equ SV_SIGNATURE + 24            ; octets: the transcript's, while .take_certificate
                                                    ; reads its decoded body
SV_SECRET       equ SV_EXTENSIONS + 8               ; the exchange's secret (1024: ffdhe8192's)
SV_SIGNATURE    equ SV_SECRET + 1024                ; the CertificateVerify's signature (1024)
SV_TICKET       equ SV_SIGNATURE                    ; 4e: a ticket's state while a PSK is judged
                                                    ; (a resumed handshake signs nothing; a full
                                                    ; one signs after the PSKs were passed over)
SV_COPY         equ SV_TICKET + HTTPASM_TLS_TICKET_STATE   ; the transcript's context, copied for
                                                    ; the binder's hash
SV_BINDER       equ SV_COPY + httpasm_sha512_ctx_size      ; the binder we compute (48)
SV_WALK         equ SV_BINDER + 48                  ; .psk's walk: the next identity
SV_WALK_END     equ SV_WALK + 8                     ; the identities' end (the binders' length field)
SV_NOW          equ SV_WALK_END + 8                 ; the clock's time, read once for the walk
SV_AGE          equ SV_NOW + 8                      ; the identity's obfuscated_ticket_age
SV_INDEX        equ SV_AGE + 8                      ; the identity's place in the list
SV_PSK          equ SV_SIGNATURE + 1024             ; the identity taken: its index (-1: none)
SV_KEY_SHARE    equ SV_PSK + 8                      ; the ServerHello's key_share base (past a
                                                    ; pre_shared_key extension when there is one)
SV_CONFIG       equ SV_KEY_SHARE + 8                ; (4f) the SNI callback's configuration
SV_FRAME        equ (SV_CONFIG + 8 + 15) / 16 * 16  ; (five pushes + this: aligned)
    times -(SV_INDEX + 8 > SV_SIGNATURE + 1024) db 0
    times -(SV_FRAME > 4032) db 0                   ; (one subtraction takes it: HA_STACK_DOWN's rule)
SV_SH_FIXED     equ HTTPASM_TLS_RECORD_HEADER + 4 + 2 + 32 + 1 + 32 + 2 + 1 + 2 + 8 + 6 + 6 + 6
                                                    ; a ServerHello's record but its share (the
                                                    ; longest session id echoed, key_share's and
                                                    ; supported_versions' headers, pre_shared_key's
                                                    ; 6: 4e), and a change_cipher_spec's record
                                                    ; after it

section .rodata
; SHA-256("HelloRetryRequest"): a HelloRetryRequest's random (4.2.3)
sv_retry_random:
    db 0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91
    db 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C
sv_derived:     db "derived"                ; the key schedule's labels (7.1), "tls13 " added by
sv_c_hs:        db "c hs traffic"           ; httpasm_tls13_expand_label
sv_c_e:         db "c e traffic"            ; (4e: the client's early traffic secret)
sv_s_hs:        db "s hs traffic"
sv_c_ap:        db "c ap traffic"
sv_s_ap:        db "s ap traffic"
sv_exp:         db "exp master"
sv_res:         db "res master"
sv_ccs:         db 1                        ; change_cipher_spec's one octet

section .text

; -----------------------------------------------------------------------------
; int httpasm_tls13_server_init(httpasm_tls13_connection *c, const httpasm_tls13_server_config *config,
;                               uint8_t *memory, size_t length)
;   Starts a server connection: zeroed, the configuration kept, memory[0..length) split into the
;   reassembly span (config->max_message octets), with client authentication configured the
;   peer-chain span (max_message again: the client's Certificate message, which is gathered
;   whole, kept for the CertificateVerify and the caller), with ECH keys the ECH span, with a
;   trust store (6f) the validation's room (tls/verify.asm's ha_tls_verify_room of chain_max, its
;   head written: no reference identity - a server judges a client's chain alone), and the
;   output span (the rest, config->output_min at least). Returns 0, or -1 when length is under
;   config->memory, or when the configuration no longer holds the bounds init gave it (nothing
;   written). Clobbers the caller-saved registers (the room's size is httpasm_chain_work's).
;   The configuration is the caller's memory, read live by every connection, and init checked it
;   once: one edited since (a caller that changed max_message, the flags, the lists' counts,
;   output_min or chain_max without calling init again) is checked again here where it bounds
;   memory, so the split never passes memory's end (the spans' sum, carried out of 64 bits too,
;   within length) and the lists stay within the arrays the frames copy them into (1 to 16
;   groups, 1 to 4 suites: the EncryptedExtensions built in the server's frame holds 16 groups;
;   chain_max within HTTPASM_CHAIN_MAX). A smaller output_min than the flight needs is not caught
;   (nothing here can measure a flight): the engine's own room checks then fail the handshake
;   with internal_error, inside the spans. A connection started without the peer-chain span
;   never asks for a certificate, whatever the flags say later (tls/server.asm's flight); a
;   configuration with an SNI callback (4f) gets the span whatever its flags, since the one it
;   switches to may ask (that one is held to the spans when the switch is made: .sni_switch,
;   which holds a configuration with a store to the started one's validation room too).
; -----------------------------------------------------------------------------
SI_BOUND        equ 0                       ; (6f) the validation room's bound (chain_max)
SI_QUIC         equ 8                       ; (M4 step 3) the QUIC span's octets (0: a record connection)
SI_FRAME        equ 16                      ; (5 pushes + 16: rsp 16-aligned at the calls)

global httpasm_tls13_server_init:function (httpasm_tls13_server_init.end - httpasm_tls13_server_init)
align 16
httpasm_tls13_server_init:
    ; (M4 step 3) a QUIC configuration starts QUIC connections alone: httpasm_tls13_quic_server_init
    mov     eax, -1
    test    dword [rsi + httpasm_tls13_server_config.flags], HTTPASM_TLS_QUIC
    jnz     .refused
    xor     r8d, r8d                        ; no QUIC span
    jmp     ha_tls_server_start
.refused:
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_tls13_quic_server_init(httpasm_tls13_connection *c,
;                                    const httpasm_tls13_server_config *config, uint8_t *memory,
;                                    size_t length, const uint8_t *params, size_t params_length,
;                                    const uint8_t *context, size_t context_length)
;   (M4 step 3, RFC 9001) Starts a QUIC server connection as httpasm_tls13_server_init starts a
;   record one, on a configuration with HTTPASM_TLS_QUIC (-1 on any other, nothing written), its
;   memory holding the QUIC span too (config->memory counts it). params[0..params_length) are our
;   transport parameters (RFC 9000 18, encoded by the caller), sent in EncryptedExtensions'
;   quic_transport_parameters (RFC 9001 8.2): kept by pointer, they must stay as given until the
;   handshake's flight is built (the ClientHello's call; after a HelloRetryRequest, the second
;   hello's). context[0..context_length) is the early-data context (RFC 9001 4.6.2): what this
;   server's 0-RTT relies on - the transport parameters' limits a client may use before the
;   handshake (RFC 9000 7.4.1), the application's settings - in any encoding the caller keeps
;   stable; its SHA-256's first 16 octets go into every ticket this connection issues, and 0-RTT is
;   accepted only with a ticket of the same (any context, the empty one included, is a context).
;   Returns 0, or -1: a record configuration, parameters past HTTPASM_TLS_QUIC_PARAMS_MAX, a length
;   without its pointer, or what httpasm_tls13_server_init refuses. The client's CRYPTO data then
;   goes to httpasm_tls13_quic_receive, Initial level first.
;   Footgun: the configuration's protocols are required (RFC 9001 8.1: config_init refuses a
;   QUIC configuration without them), and a client offering none of them fails the handshake
;   (no_application_protocol, 0x0178).
; -----------------------------------------------------------------------------
QI_HASH         equ 0                       ; the context's SHA-256 (32)
QI_FRAME        equ 32                      ; (five pushes + 32: rsp 16-aligned at the calls; the
                                            ; stack arguments 48 and 56 above the frame)

global httpasm_tls13_quic_server_init:function (httpasm_tls13_quic_server_init.end - httpasm_tls13_quic_server_init)
align 16
httpasm_tls13_quic_server_init:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, QI_FRAME                   ; (five pushes + 32: rsp 16-aligned at the calls)
    mov     rbx, rdi                        ; the connection (for after the start)
    mov     r12, r8                         ; our transport parameters
    mov     r13, r9                         ; their octets
    mov     r14, [rsp + QI_FRAME + 48]      ; the context (the seventh argument)
    mov     r15, [rsp + QI_FRAME + 56]      ; its octets (the eighth)
    mov     eax, -1
    test    dword [rsi + httpasm_tls13_server_config.flags], HTTPASM_TLS_QUIC
    jz      .done
    cmp     r13, HTTPASM_TLS_QUIC_PARAMS_MAX
    ja      .done
    test    r12, r12
    jnz     .params_given
    test    r13, r13
    jnz     .done                           ; a length without its parameters
.params_given:
    test    r14, r14
    jnz     .context_given
    test    r15, r15
    jnz     .done                           ; a length without its context
.context_given:
    mov     r8d, QS_SIZE
    call    ha_tls_server_start             ; (rdi .. rcx as given; the span carved and zeroed)
    test    eax, eax
    jnz     .done
    mov     rax, [rbx + httpasm_tls13_connection.quic]
    mov     [rax + QS_PARAMS], r12
    mov     [rax + QS_PARAMS_LENGTH], r13
    mov     rdi, r14                        ; SHA-256(context): its first 16 octets bind tickets
    mov     rsi, r15
    lea     rdx, [rsp + QI_HASH]
    call    httpasm_sha256
    mov     rax, [rbx + httpasm_tls13_connection.quic]
    movdqu  xmm0, [rsp + QI_HASH]
    movdqu  [rax + QS_CONTEXT], xmm0
    pxor    xmm0, xmm0
    movdqu  [rsp + QI_HASH], xmm0           ; (the server's own setting: wiped as a matter of course)
    movdqu  [rsp + QI_HASH + 16], xmm0
    xor     eax, eax
.done:
    add     rsp, QI_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_server_start: httpasm_tls13_server_init's body (its header above says what it does), for
;   both modes: rdi .. rcx as the C functions take them, r8 = the QUIC span's octets (QS_SIZE on
;   a QUIC connection: carved after the validation's room and zeroed, .quic pointing at it; 0 on
;   a record one). Returns as they do.
; -----------------------------------------------------------------------------
align 16
ha_tls_server_start:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, SI_FRAME
    mov     rbx, rdi                        ; the connection
    mov     r12, rsi                        ; the configuration
    mov     r13, rdx                        ; memory
    mov     r14, rcx                        ; its length
    mov     [rsp + SI_QUIC], r8             ; (M4 step 3) the QUIC span's octets
    mov     eax, -1
    cmp     r14, [r12 + httpasm_tls13_server_config.memory]
    jb      .done
    mov     r8d, [r12 + httpasm_tls13_server_config.group_count]
    dec     r8d
    cmp     r8d, HTTPASM_TLS_GROUPS_MAX - 1
    ja      .done                           ; 0, or more than the array holds
    mov     r8d, [r12 + httpasm_tls13_server_config.suite_count]
    dec     r8d
    cmp     r8d, 4 - 1
    ja      .done
    ; (6f) the validation's room with a trust store: its bound within HTTPASM_CHAIN_MAX (a
    ; configuration edited since init is held to it here, where it bounds memory)
    xor     r15d, r15d                      ; the room's octets (0: none)
    cmp     qword [r12 + httpasm_tls13_server_config.trust], 0
    je      .roomless
    mov     edi, [r12 + httpasm_tls13_server_config.chain_max]
    test    edi, edi
    jnz     .room_bound
    mov     edi, HTTPASM_TLS_CHAIN_DEFAULT
.room_bound:
    cmp     edi, HTTPASM_CHAIN_MAX
    ja      .done
    mov     [rsp + SI_BOUND], rdi
    ; (7d3) the search's room, held to its bound again (a configuration edited after its init)
    mov     rsi, [r12 + httpasm_tls13_server_config.verify_room]
    mov     eax, HTTPASM_TLS_VERIFY_ROOM_MAX
    cmp     rsi, rax
    mov     eax, -1
    ja      .done
    call    ha_tls_verify_room              ; (clobbers rax, rcx, rdx, rdi)
    mov     r15, rax
    mov     eax, -1
.roomless:
    mov     r8d, [r12 + httpasm_tls13_server_config.max_message]
    xor     r9d, r9d                        ; the peer-chain span: none without client authentication
    test    dword [r12 + httpasm_tls13_server_config.flags], HTTPASM_TLS_CLIENT_AUTH_REQUEST | HTTPASM_TLS_CLIENT_AUTH_REQUIRE | HTTPASM_TLS_CLIENT_AUTH_POST
    jnz     .peer_span                      ; (_POST: kept for the post-handshake answer alone)
    cmp     qword [r12 + httpasm_tls13_server_config.sni], 0
    je      .spans                          ; (4f: a configuration the SNI callback switches to
                                            ; may ask for a certificate: the span is kept for it)
.peer_span:
    mov     r9, r8                          ; a Certificate message's most: max_message
.spans:
    ; (4f5) with ECH keys, the ECH span: the HPKE context and two max_message areas
    xor     r11d, r11d
    cmp     qword [r12 + httpasm_tls13_server_config.ech_key_count], 0
    je      .ech_measured
    lea     r11, [r8 * 2 + ES_SERVER]
.ech_measured:
    lea     r10, [r8 + r9]                  ; (two uint32s: no carry)
    add     r10, r11
    add     r10, r15                        ; (6f: the room, under 2^18: none either)
    add     r10, [rsp + SI_QUIC]            ; (M4 step 3: QS_SIZE or 0)
    add     r10, [r12 + httpasm_tls13_server_config.output_min]
    jc      .done                           ; (an output_min near 2^64: no length holds it)
    cmp     r14, r10
    jb      .done
    mov     rdi, rbx
    xor     eax, eax
    mov     ecx, httpasm_tls13_connection_size / 8
    rep     stosq                           ; TS_START, no flags, no keys, no peer span
    mov     [rbx + httpasm_tls13_connection.config], r12
    mov     [rbx + httpasm_tls13_connection.message], r13
    mov     [rbx + httpasm_tls13_connection.message_capacity], r8
    add     r13, r8                         ; past the reassembly span
    test    r9, r9
    jz      .ech_span
    mov     [rbx + httpasm_tls13_connection.peer], r13
    mov     [rbx + httpasm_tls13_connection.peer_capacity], r9
    add     r13, r9
.ech_span:
    test    r11, r11
    jz      .verify_span
    mov     [rbx + httpasm_tls13_connection.ech], r13
    mov     [rbx + httpasm_tls13_connection.ech_capacity], r8
    add     r13, r11
.verify_span:
    ; (6f) the validation's room: its head written (no reference identity) and .verify set
    test    r15, r15
    jz      .output
    mov     rdi, r13
    mov     esi, [rsp + SI_BOUND]
    xor     edx, edx
    call    ha_tls_verify_init              ; (a leaf: rax, rcx, rsi, rdi - r8, r9, r11 kept)
    add     r13, r15
.output:
    ; (M4 step 3) a QUIC connection's span before the output's, zeroed (no secrets, the Initial
    ; level read and written, no peer parameters): httpasm_tls13_quic_server_init fills our
    ; parameters' place and the context's hash after this
    mov     rcx, [rsp + SI_QUIC]
    test    rcx, rcx
    jz      .quic_spanned
    mov     [rbx + httpasm_tls13_connection.quic], r13
    mov     rdi, r13
    add     r13, rcx
    sub     r14, rcx
    shr     ecx, 3
    xor     eax, eax
    rep     stosq
.quic_spanned:
    mov     [rbx + httpasm_tls13_connection.output], r13
    sub     r14, r8
    sub     r14, r9
    sub     r14, r11
    sub     r14, r15
    mov     [rbx + httpasm_tls13_connection.output_capacity], r14
    xor     eax, eax
.done:
    add     rsp, SI_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_tls13_request_certificate(httpasm_tls13_connection *c)
;   Post-handshake authentication (4.7.2): queues a CertificateRequest - a context of TA_CONTEXT
;   random octets (unpredictable, 4.4.2-4.2.1#3: the configuration's source draws them) and the
;   handshake's signature_algorithms - in one record under our application key. The client's
;   answer (Certificate, CertificateVerify for one with certificates, Finished) is then taken by
;   httpasm_tls13_receive, application data and KeyUpdates allowed before it begins (4.7.2-3#1)
;   and refused between its messages (4.7.2-1#5); its end is the event AUTHENTICATED, and the
;   chain httpasm_tls13_peer_certificates' (0 entries: declined; the engine refuses nothing for
;   that: the caller decides). Returns 0; or -1 with nothing sent or changed: the handshake not
;   completed, the connection failed or our close_notify sent, the client not having offered
;   post_handshake_auth (4.3.6-1#1), no peer-chain span (client authentication not configured
;   when the connection started), a request already outstanding (one at a time), the random
;   source failing, no room in the output (drain it and call again), a client's connection, or
;   a TLS 1.2 one (M3 step 9: TLS 1.2 has no post-handshake authentication - only a
;   renegotiation, which the engine refuses; a TLS 1.2 hello's post_handshake_auth is never
;   taken, so TF_POST_AUTH is clear there), (M4 step 3) a QUIC one (RFC 9001 4.4-5: QUIC's
;   streams could not tie the request to the request that caused it), or (M5's client, C3d step 1) one
;   whose ALPN chose h2 (RFC 9113 9.2.3-2#1: HTTP/2's streams could not either).
;   With HTTPASM_TLS_LEGACY_PKCS1 (4f2) the request lists RFC 9963's code points too, as the
;   handshake's does; with HTTPASM_TLS_DELEGATED_CREDENTIALS (4f3) it carries delegated_credential
;   (ha_tls_dc_offer: RFC 9345 4.1.2-1#1's SHALL); with .compression (4g) compress_certificate
;   (RFC 8879 3: the client's answer may then come compressed, as the handshake's may); with
;   HTTPASM_TLS_STATUS_REQUEST (7c) status_request, empty (RFC 9846 4.5.1.1-3: the client's OCSP
;   staples asked for, TS_ASKED set) - and then
;   may pass one record of a small record_size_limit: ha_tls_out_handshake queues it in as many
;   as it takes. Frame: the message (51 octets; 57 with the legacy points; 22 more with the
;   credential's extension; 4 with status_request; 4 with signed_certificate_timestamp - 8b; 11
;   at most with compress_certificate).
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
RQ_MESSAGE      equ 0                       ; the CertificateRequest built (112 octets of room)
RQ_LENGTH       equ 4 + 1 + TA_CONTEXT + 2 + (TE_REQUEST_LENGTH - 7)  ; 51: the handshake's
                                            ; request with our context in its empty one's place
RQ_LEGACY_LENGTH equ RQ_LENGTH + (TE_REQUEST_LEGACY_LENGTH - TE_REQUEST_LENGTH)  ; 57
RQ_MAX          equ RQ_LEGACY_LENGTH + TE_DC_OFFER_LENGTH + TE_STATUS_ASK_LENGTH + TE_SCT_OFFER_LENGTH + TE_COMPRESS_OFFER_MAX
                                            ; 98: the legacy points, the credential's extension
                                            ; (4f3), status_request (7c),
                                            ; signed_certificate_timestamp (8b) and
                                            ; compress_certificate (4g), all five
RQ_OCTETS       equ 112                     ; (4f2) the message's octets, kept over the calls
RQ_FRAME        equ 128                     ; (one push + this: rsp 16-aligned at the calls)
    times -(RQ_MAX > RQ_OCTETS) db 0        ; (the message's room holds any of them)
global httpasm_tls13_request_certificate:function (httpasm_tls13_request_certificate.end - httpasm_tls13_request_certificate)
align 16
httpasm_tls13_request_certificate:
    push    rbx
    sub     rsp, RQ_FRAME
    mov     rbx, rdi
    mov     eax, -1
    cmp     dword [rbx + httpasm_tls13_connection.state], TS_CONNECTED
    jne     .done                           ; (FAILED included)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_CLOSED | TF_CLIENT
    jnz     .done                           ; our close_notify sent; or a client's connection,
                                            ; whose TF_POST_AUTH means it offered (4d): a client
                                            ; answers requests, it never makes one
    ; (M4 step 3) QUIC: RFC 9001 4.4-5#1, "A server MUST NOT use post-handshake client
    ; authentication" - whether the client offered it or not (a QUIC client of ours never does:
    ; its configuration refuses HTTPASM_TLS_CLIENT_POST_AUTH), so this check comes first
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    jne     .done
    ; (M5's client, C3d step 1) RFC 9113 9.2.3-2#1: "HTTP/2 servers MUST NOT send post-handshake TLS 1.3
    ; CertificateRequest messages" - a connection whose ALPN chose h2, whether the client offered it or not
    mov     rdi, rbx
    call    ha_tls_is_h2                    ; (a leaf: rax, rdx)
    test    eax, eax
    mov     eax, -1                         ; (the refusal's result, as every check's above)
    jnz     .done
    test    dword [rbx + httpasm_tls13_connection.flags], TF_POST_AUTH
    jz      .done                           ; the client did not offer it (4.3.6-1#1)
    cmp     qword [rbx + httpasm_tls13_connection.peer], 0
    je      .done                           ; nowhere to keep its chain
    cmp     dword [rbx + httpasm_tls13_connection.auth_state], TA_NONE
    jne     .done                           ; one outstanding already
    ; the message: 13, its length; the context; signature_algorithms as the handshake's request
    ; carries it (ha_tls_request: its extensions' length and block after its empty context; with
    ; HTTPASM_TLS_LEGACY_PKCS1, ha_tls_request_legacy's: 4f2)
    mov     dword [rsp + RQ_MESSAGE], ((RQ_LENGTH - 4) << 24) | HTTPASM_TLS_CERTIFICATE_REQUEST
    mov     rax, [rbx + httpasm_tls13_connection.config]
    test    dword [rax + httpasm_tls13_server_config.flags], HTTPASM_TLS_LEGACY_PKCS1
    jz      .request_head
    mov     dword [rsp + RQ_MESSAGE], ((RQ_LEGACY_LENGTH - 4) << 24) | HTTPASM_TLS_CERTIFICATE_REQUEST
.request_head:
    mov     byte [rsp + RQ_MESSAGE + 4], TA_CONTEXT
    lea     rdi, [rsp + RQ_MESSAGE + 5]
    mov     esi, TA_CONTEXT
    call    ha_tls_draw
    test    rax, rax
    jnz     .refused
    lea     rdi, [rsp + RQ_MESSAGE + 5 + TA_CONTEXT]
    lea     rsi, [rel ha_tls_request + 5]
    mov     ecx, TE_REQUEST_LENGTH - 5
    mov     edx, RQ_LENGTH
    mov     rax, [rbx + httpasm_tls13_connection.config]
    test    dword [rax + httpasm_tls13_server_config.flags], HTTPASM_TLS_LEGACY_PKCS1
    jz      .request_body
    lea     rsi, [rel ha_tls_request_legacy + 5]
    mov     ecx, TE_REQUEST_LEGACY_LENGTH - 5
    mov     edx, RQ_LEGACY_LENGTH
.request_body:
    mov     [rsp + RQ_OCTETS], edx          ; (the message's octets, kept over the calls)
    rep     movsb
    ; (4f3) delegated_credential after signature_algorithms, when we take a client's credential:
    ; the message's and the extensions' lengths grow by its 22 octets
    mov     rax, [rbx + httpasm_tls13_connection.config]
    test    dword [rax + httpasm_tls13_server_config.flags], HTTPASM_TLS_DELEGATED_CREDENTIALS
    jz      .request_ready
    mov     edx, [rsp + RQ_OCTETS]
    lea     rdi, [rsp + RQ_MESSAGE + rdx]
    lea     rsi, [rel ha_tls_dc_offer]
    mov     ecx, TE_DC_OFFER_LENGTH
    rep     movsb
    add     edx, TE_DC_OFFER_LENGTH
    mov     [rsp + RQ_OCTETS], edx
    sub     edx, 4
    shl     edx, 24                         ; (the body, under 256 octets: the length's low octet)
    or      edx, HTTPASM_TLS_CERTIFICATE_REQUEST
    mov     [rsp + RQ_MESSAGE], edx
    movzx   eax, word [rsp + RQ_MESSAGE + 5 + TA_CONTEXT]   ; the extensions' length
    xchg    al, ah
    add     eax, TE_DC_OFFER_LENGTH
    xchg    al, ah
    mov     [rsp + RQ_MESSAGE + 5 + TA_CONTEXT], ax
    or      dword [rbx + httpasm_tls13_connection.flags], TF_DC_ASKED
.request_ready:
    ; (7c, RFC 9846 4.5.1.1-3) status_request, empty, when we ask for the client's staples: the
    ; message's and the extensions' lengths grow by its 4 octets
    mov     rax, [rbx + httpasm_tls13_connection.config]
    test    dword [rax + httpasm_tls13_server_config.flags], HTTPASM_TLS_STATUS_REQUEST
    jz      .request_staples_done
    mov     edx, [rsp + RQ_OCTETS]
    mov     dword [rsp + RQ_MESSAGE + rdx], 0x00000500      ; 00 05 00 00
    add     edx, TE_STATUS_ASK_LENGTH
    mov     [rsp + RQ_OCTETS], edx
    sub     edx, 4
    shl     edx, 24                         ; (the body, under 256 octets: the length's low octet)
    or      edx, HTTPASM_TLS_CERTIFICATE_REQUEST
    mov     [rsp + RQ_MESSAGE], edx
    movzx   eax, word [rsp + RQ_MESSAGE + 5 + TA_CONTEXT]   ; the extensions' length
    xchg    al, ah
    add     eax, TE_STATUS_ASK_LENGTH
    xchg    al, ah
    mov     [rsp + RQ_MESSAGE + 5 + TA_CONTEXT], ax
    or      byte [rbx + httpasm_tls13_connection.staple], TS_ASKED
.request_staples_done:
    ; (8b) signed_certificate_timestamp, empty, when we judge the client's SCTs: the message's and
    ; the extensions' lengths grow by its 4 octets
    mov     rax, [rbx + httpasm_tls13_connection.config]
    cmp     qword [rax + httpasm_tls13_server_config.ct_logs], 0
    je      .request_scts_done
    mov     edx, [rsp + RQ_OCTETS]
    mov     dword [rsp + RQ_MESSAGE + rdx], 0x00001200      ; 00 12 00 00
    add     edx, TE_SCT_OFFER_LENGTH
    mov     [rsp + RQ_OCTETS], edx
    sub     edx, 4
    shl     edx, 24                         ; (the body, under 256 octets: the length's low octet)
    or      edx, HTTPASM_TLS_CERTIFICATE_REQUEST
    mov     [rsp + RQ_MESSAGE], edx
    movzx   eax, word [rsp + RQ_MESSAGE + 5 + TA_CONTEXT]   ; the extensions' length
    xchg    al, ah
    add     eax, TE_SCT_OFFER_LENGTH
    xchg    al, ah
    mov     [rsp + RQ_MESSAGE + 5 + TA_CONTEXT], ax
    or      byte [rbx + httpasm_tls13_connection.staple], TS_CT_ASKED
.request_scts_done:
    ; (4g) compress_certificate last, when we take a compressed Certificate: appended, then the
    ; message's length (its body under 256 octets: the low octet) and the extensions' (past the
    ; header, the context and their own length field) set from the octets as they now are
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     esi, [rax + httpasm_tls13_server_config.compression]
    test    esi, esi
    jz      .request_built
    mov     edx, [rsp + RQ_OCTETS]
    lea     rdi, [rsp + RQ_MESSAGE + rdx]
    call    ha_tls_compress_offer           ; -> rax = past it (a leaf)
    lea     rcx, [rsp + RQ_MESSAGE]
    sub     rax, rcx
    mov     [rsp + RQ_OCTETS], eax
    lea     edx, [rax - 4]
    shl     edx, 24
    or      edx, HTTPASM_TLS_CERTIFICATE_REQUEST
    mov     [rsp + RQ_MESSAGE], edx
    sub     eax, 5 + TA_CONTEXT + 2
    xchg    al, ah
    mov     [rsp + RQ_MESSAGE + 5 + TA_CONTEXT], ax
.request_built:
    ; the context is drawn (a secret until now) and published by this message
    HA_DECLASSIFY_MEM rsp + RQ_MESSAGE, RQ_MAX   ; (public by design: a message we send; the
                                            ; longest length covers each)
    ; its records: one (52 octets of content, 58 with the legacy code points: within the
    ; smallest record_size_limit, 64), or with the credential's extension (74, 80) two under
    ; such a limit (ha_tls_out_handshake: nothing queued when they do not all fit)
    lea     rdx, [rsp + RQ_MESSAGE]
    mov     ecx, [rsp + RQ_OCTETS]
    call    ha_tls_out_handshake
    test    eax, eax
    jnz     .refused
    ; the exchange's transcript: the handshake's kept aside, the request after it (4.4's
    ; Handshake Context: ClientHello .. client Finished + CertificateRequest)
    lea     rdi, [rbx + httpasm_tls13_connection.auth_base]
    lea     rsi, [rbx + httpasm_tls13_connection.transcript]
    mov     ecx, httpasm_sha512_ctx_size
    rep     movsb
    lea     rdi, [rbx + httpasm_tls13_connection.auth_context]
    lea     rsi, [rsp + RQ_MESSAGE + 5]
    mov     ecx, TA_CONTEXT
    rep     movsb
    lea     rsi, [rsp + RQ_MESSAGE]
    mov     edx, [rsp + RQ_OCTETS]
    call    ha_tls_transcript_add
    mov     dword [rbx + httpasm_tls13_connection.auth_state], TA_CERT
    xor     eax, eax
    jmp     .done
.refused:
    mov     eax, -1
.done:
    add     rsp, RQ_FRAME
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_server_message: rbx = the connection (before TS_CONNECTED), rsi = a whole handshake
;   message (header and body), rdx = its octets -> eax = TM_* flags, or minus an alert (the
;   connection is failed by the caller). START and WAIT_CH2 take a ClientHello, WAIT_CERT the
;   client's Certificate, WAIT_CV its CertificateVerify, WAIT_FINISHED its Finished; anything
;   else is unexpected_message. Clobbers the caller-saved registers; rbx kept.
; -----------------------------------------------------------------------------
global ha_tls_server_message:function hidden (ha_tls_server_message.end - ha_tls_server_message)
align 16
ha_tls_server_message:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, SV_FRAME
    mov     rbp, rsp                        ; the frame's base
    mov     r12, rsi                        ; the message
    mov     r13, rdx
    movzx   eax, byte [r12]
    mov     ecx, [rbx + httpasm_tls13_connection.state]
    cmp     ecx, TS_WAIT_FINISHED
    je      .wait_finished
    cmp     ecx, TS_WAIT_EOED
    je      .wait_eoed
    cmp     ecx, TS_WAIT_CERT
    je      .wait_cert
    cmp     ecx, TS_WAIT_CV
    je      .wait_cv
    cmp     ecx, TS_CONNECTED
    je      .post_auth                      ; (tls/engine.asm took a KeyUpdate itself)
    cmp     ecx, TS_WAIT_CH2
    ja      .unexpected                     ; (never: FAILED does not call in)
    cmp     eax, HTTPASM_TLS_CLIENT_HELLO
    jne     .unexpected

    ; ---- the ClientHello's own rules (tls/messages.asm)
    lea     rdi, [rbp + SV_HELLO]
    mov     esi, HTTPASM_TLS_CLIENT_HELLO
    lea     rdx, [r12 + 4]
    lea     rcx, [r13 - 4]
    call    httpasm_tls13_hello_read
    test    eax, eax
    jnz     .answer
    ; (4f5) Encrypted Client Hello: an outer hello our keys open is answered as its inner one
    ; (r12, r13 and SV_HELLO then the inner hello's: .ech)
    call    .ech
    test    eax, eax
    jnz     .answer
    ; (M4 step 3) QUIC's rules for every hello (a second one's too) and TCP's refusal of QUIC's
    ; extension (.quic_hello)
    call    .quic_hello
    test    eax, eax
    jnz     .answer
    ; ---- the server name (RFC 6066 3; 4f), before all that hangs on the configuration: a first
    ; hello's kept (httpasm_tls13_server_name) and given to the SNI callback, which may switch the
    ; configuration - the versions of TLS that are spoken with it (until 2026-12-31 the version was
    ; settled first, and the flags of the configuration switched to, HTTPASM_TLS_TLS12_ONLY and
    ; _TLS13_ONLY, counted for nothing). A second hello's is held to the first's (.second)
    cmp     dword [rbx + httpasm_tls13_connection.state], TS_WAIT_CH2
    je      .named
    call    .server_name_read               ; -> rsi = the host_name, edx = its octets (0: none)
    test    eax, eax
    jnz     .answer
    mov     [rbx + httpasm_tls13_connection.server_name], dl
    lea     rdi, [rbx + httpasm_tls13_connection.server_name + 1]
    mov     ecx, edx
    rep     movsb
    lea     rdi, [rbx + httpasm_tls13_connection.name_hash]  ; (what tickets bind: tls/names.asm)
    lea     rsi, [rbx + httpasm_tls13_connection.server_name + 1]
    movzx   edx, byte [rbx + httpasm_tls13_connection.server_name]
    call    ha_tls_name_hash
    ; the client random, kept for the key log (RFC 9850: each line names its connection by it)
    mov     rsi, [rbp + SV_HELLO + httpasm_tls13_hello.random]
    lea     rdi, [rbx + httpasm_tls13_connection.client_random]
    mov     ecx, 32
    rep     movsb
    call    .sni
    test    eax, eax
    jnz     .answer
.named:
    ; ---- the version (M3 step 9): TLS 1.3 whenever the hello offers it (supported_versions
    ; naming 0x0304: RFC 9325 3.1.1's preference, 4.2.2's legacy_version 0x0303 with it); TLS 1.2
    ; when it offers that and not 1.3 - supported_versions naming 0x0303, or none and a
    ; legacy_version of 0x0303 or more (RFC 9846 4.2.1: without the extension a server that speaks
    ; TLS 1.2 negotiates it "even if ClientHello.legacy_version is 0x0304 or later") - unless the
    ; configuration speaks TLS 1.3 alone; anything older protocol_version (RFC 8996: TLS 1.0 and
    ; 1.1 MUST NOT be negotiated). A second hello (after our HelloRetryRequest) is TLS 1.3's alone.
    ; A configuration of TLS 1.2 alone (HTTPASM_TLS_TLS12_ONLY) passes 1.3 over: the hello's 1.2
    ; when it offers it, protocol_version when it offers 1.3 alone.
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_SUPPORTED_VERSIONS
    jnc     .version_legacy
    mov     rsi, [rbp + SV_DATA + HTTPASM_TLS_EXT_SUPPORTED_VERSIONS * 8]
    movzx   ecx, byte [rsi]                 ; the list's octets (its syntax checked: pairs)
    inc     rsi
    mov     edx, 0x0304
    call    .find_pair
    jnc     .version_not_13
    mov     rax, [rbx + httpasm_tls13_connection.config]
    test    dword [rax + httpasm_tls13_server_config.flags], HTTPASM_TLS_TLS12_ONLY
    jz      .version_13
.version_not_13:
    cmp     dword [rbx + httpasm_tls13_connection.state], TS_WAIT_CH2
    je      .protocol_version
    mov     rsi, [rbp + SV_DATA + HTTPASM_TLS_EXT_SUPPORTED_VERSIONS * 8]
    movzx   ecx, byte [rsi]
    inc     rsi
    mov     edx, 0x0303
    call    .find_pair
    jnc     .protocol_version               ; neither: older versions alone
    jmp     .version_12
.version_legacy:
    cmp     dword [rbx + httpasm_tls13_connection.state], TS_WAIT_CH2
    je      .protocol_version
    cmp     word [rbp + SV_HELLO + httpasm_tls13_hello.legacy_version], 0x0303
    jb      .protocol_version               ; TLS 1.1 or older (RFC 8996)
.version_12:
    ; TLS 1.2: refused by a configuration of TLS 1.3 alone, and inside ECH (RFC 9849 7.1: the
    ; inner hello is TLS 1.3's: an accepted one offering 1.2 alone is no hello a client sends),
    ; and on QUIC (M4 step 3, RFC 9001 4.2-3#2: "An endpoint MUST terminate the connection if a
    ; version of TLS older than 1.3 is negotiated"), which the connection itself says: the
    ; configuration that a name switched to may be one of TCP's
    mov     rax, [rbx + httpasm_tls13_connection.config]
    test    dword [rax + httpasm_tls13_server_config.flags], HTTPASM_TLS_TLS13_ONLY
    jnz     .protocol_version
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    jne     .protocol_version
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_ACCEPTED
    jnz     .illegal
    or      byte [rbx + httpasm_tls13_connection.tls12], T2_ON
    jmp     .modes_known                    ; (pre_shared_key is TLS 1.3's: not looked at)
.version_13:
    cmp     word [rbp + SV_HELLO + httpasm_tls13_hello.legacy_version], 0x0303
    jne     .protocol_version               ; (4.2.2: a TLS 1.3 hello's legacy_version is 0x0303)
    ; a PSK offered without psk_key_exchange_modes: the server MUST abort (4.3.9-2#2), whatever
    ; it would have done with the PSK
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_PRE_SHARED_KEY
    jnc     .modes_known
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_PSK_KEY_EXCHANGE_MODES
    jnc     .missing
.modes_known:
    ; the client's record_size_limit (RFC 8449), 2^14 + 1 at most, bounds what we protect
    xor     eax, eax
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_RECORD_SIZE_LIMIT
    jnc     .limited
    mov     rsi, [rbp + SV_DATA + HTTPASM_TLS_EXT_RECORD_SIZE_LIMIT * 8]
    movzx   eax, word [rsi]                 ; (checked: two octets, 64 at least)
    xchg    al, ah
    mov     ecx, HTTPASM_TLS_INNER_MAX
    cmp     eax, ecx
    cmova   eax, ecx
.limited:
    mov     [rbx + httpasm_tls13_connection.peer_limit], ax
    cmp     dword [rbx + httpasm_tls13_connection.state], TS_WAIT_CH2
    je      .second
    ; (M3 step 9) a TLS 1.2 hello: its negotiation and our flight are tls/server12.asm's, over the
    ; hello as read here (the server name kept and the SNI callback's configuration chosen above)
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_ON
    jz      .first_hello
    lea     rdi, [rbp + SV_HELLO]
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls12_server_hello
    ; (M3 step 9d) a TLS 1.2 hello ends its record (TM_BOUNDARY), as the first TLS 1.3 one does:
    ; the client's next flight answers ours, which it cannot have read yet - octets after the hello
    ; are a flight sent too soon (unexpected_message, as BoringSSL's EXCESS_HANDSHAKE_DATA)
    test    eax, eax
    jnz     .answer
    mov     eax, TM_BOUNDARY
    jmp     .answer

.first_hello:
    ; ---- the first ClientHello: the suite, by our order among the client's (the configuration
    ; the SNI callback chose from here on)
    mov     r8, [rbx + httpasm_tls13_connection.config]
    xor     r9d, r9d
.suite_next:
    cmp     r9d, [r8 + httpasm_tls13_server_config.suite_count]
    jae     .handshake_failure
    movzx   edx, word [r8 + httpasm_tls13_server_config.suites + r9 * 2]
    mov     rsi, [rbp + SV_HELLO + httpasm_tls13_hello.cipher_suites]
    mov     ecx, [rbp + SV_HELLO + httpasm_tls13_hello.cipher_suites_length]
    call    .find_pair
    jc      .suite_found
    inc     r9d
    jmp     .suite_next
.suite_found:
    mov     [rbx + httpasm_tls13_connection.suite], dx
    mov     byte [rbx + httpasm_tls13_connection.hash], HTTPASM_HASH_SHA256
    mov     byte [rbx + httpasm_tls13_connection.hash_length], 32
    cmp     edx, HTTPASM_TLS_AES_256_GCM_SHA384
    jne     .suite_hashed
    mov     byte [rbx + httpasm_tls13_connection.hash], HTTPASM_HASH_SHA384
    mov     byte [rbx + httpasm_tls13_connection.hash_length], 48
.suite_hashed:
    ; the legacy_session_id, kept to echo (and for the second hello to repeat); not empty:
    ; middlebox compatibility (Appendix E.4)
    movzx   ecx, byte [rbp + SV_HELLO + httpasm_tls13_hello.session_id_length]
    mov     [rbx + httpasm_tls13_connection.session_id_length], cl
    lea     rdi, [rbx + httpasm_tls13_connection.session_id]
    mov     rsi, [rbp + SV_HELLO + httpasm_tls13_hello.session_id]
    rep     movsb
    cmp     byte [rbx + httpasm_tls13_connection.session_id_length], 0
    je      .compat_known
    or      dword [rbx + httpasm_tls13_connection.flags], TF_COMPAT
.compat_known:
    ; early data offered: its records are skipped (4.3.10) unless .psk accepts the 0-RTT (4e),
    ; which then clears TF_SKIP_EARLY
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_EARLY_DATA
    jnc     .early_known
    or      dword [rbx + httpasm_tls13_connection.flags], TF_SKIP_EARLY | TF_EARLY_OFFERED
.early_known:
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_POST_HANDSHAKE_AUTH
    jnc     .negotiate
    or      dword [rbx + httpasm_tls13_connection.flags], TF_POST_AUTH
    jmp     .negotiate

.second:
    ; ---- the second ClientHello (4.2.2): what the retry asked for changed, and nothing else:
    ; the same server_name (4f: the configuration was chosen by the first's), the same
    ; legacy_session_id. (A name that .server_name_read refuses needs no look at its answer: the
    ; first's was taken, so it is another one, by its length or by its NUL)
    call    .server_name_read               ; -> rsi = the host_name, edx = its octets (0: none)
    movzx   ecx, byte [rbx + httpasm_tls13_connection.server_name]
    cmp     edx, ecx
    jne     .illegal
    lea     rdi, [rbx + httpasm_tls13_connection.server_name + 1]
    repe    cmpsb                           ; (no octets: ZF still the length compare's)
    jne     .illegal
    movzx   ecx, byte [rbp + SV_HELLO + httpasm_tls13_hello.session_id_length]
    cmp     cl, [rbx + httpasm_tls13_connection.session_id_length]
    jne     .illegal
    mov     rsi, [rbp + SV_HELLO + httpasm_tls13_hello.session_id]
    lea     rdi, [rbx + httpasm_tls13_connection.session_id]
    repe    cmpsb                           ; (no octets: ZF still the length compare's)
    jne     .illegal
    ; the suite the retry chose, offered still
    movzx   edx, word [rbx + httpasm_tls13_connection.suite]
    mov     rsi, [rbp + SV_HELLO + httpasm_tls13_hello.cipher_suites]
    mov     ecx, [rbp + SV_HELLO + httpasm_tls13_hello.cipher_suites_length]
    call    .find_pair
    jnc     .illegal
    ; no early data after a HelloRetryRequest (4.3.10)
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_EARLY_DATA
    jc      .illegal
    ; and none to skip from here (M2 step 6d): the first hello's early data came before this
    ; hello (the client sends this one only after our retry, and early data never after it),
    ; so a record from now on opens under the handshake key or is bad_record_mac (4.3.10's
    ; skipping "by external content type" is the retry's window alone). Kept, the skipping went
    ; on past this hello and the first hello's budget turned a bad record into
    ; unexpected_message (tlsfuzzer's 0-RTT garbage script)
    and     dword [rbx + httpasm_tls13_connection.flags], ~TF_SKIP_EARLY

.negotiate:
    ; ---- the protocol (RFC 7301 3.2; 4f), chosen from each hello (a second's choice is the one
    ; that stands: it is the hello the ServerHello answers), before .psk, whose 0-RTT check
    ; compares it with the ticket's: our first the client offers; none in common,
    ; no_application_protocol; no list of ours, or none from the client, no protocol
    mov     qword [rbx + httpasm_tls13_connection.alpn], 0
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_ALPN
    jnc     .alpn_absent
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     rdi, [rax + httpasm_tls13_server_config.alpn]
    test    rdi, rdi
    jz      .alpn_chosen                    ; (we offer none: the client's list is passed over)
    mov     esi, [rax + httpasm_tls13_server_config.alpn_length]
    mov     rdx, [rbp + SV_DATA + HTTPASM_TLS_EXT_ALPN * 8]
    movzx   ecx, word [rdx]
    xchg    cl, ch                          ; ProtocolNameList's octets (the reader's check: whole)
    add     rdx, 2
    call    ha_tls_alpn_choose
    test    rax, rax
    jz      .no_protocol
    mov     [rbx + httpasm_tls13_connection.alpn], rax
    jmp     .alpn_chosen
.alpn_absent:
    ; (M4 step 3) a QUIC hello without protocols: none can be negotiated, and QUIC requires one
    ; (RFC 9001 8.1-2#1: "endpoints MUST immediately close a connection ... with a
    ; no_application_protocol TLS alert ... if an application protocol is not negotiated")
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    jne     .no_protocol
.alpn_chosen:
    lea     rdi, [rbx + httpasm_tls13_connection.alpn_hash] ; (0-RTT's binding; zeros for none)
    mov     rsi, [rbx + httpasm_tls13_connection.alpn]
    call    ha_tls_alpn_hash
    ; ---- (4g, RFC 8879 3) the algorithms the client takes our Certificate in: its
    ; compress_certificate's that we know (the reader checked the syntax), from each hello (a
    ; second's stands: it is the one our flight answers); none, 0
    xor     eax, eax
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_COMPRESS_CERTIFICATE
    jnc     .compress_known
    mov     rsi, [rbp + SV_DATA + HTTPASM_TLS_EXT_COMPRESS_CERTIFICATE * 8]
    call    ha_tls_compress_listed
.compress_known:
    mov     [rbx + httpasm_tls13_connection.peer_compress], al
    ; ---- the signature scheme: the client's order among the key's (4.3.3). Required without a
    ; PSK (9.2); when the hello offers one this server might take (4e), its absence or a list
    ; with nothing in common waits for .psk's verdict (the scheme 0 meanwhile), refused only if
    ; no PSK is taken (.scheme_check)
    mov     word [rbx + httpasm_tls13_connection.scheme], 0
    and     dword [rbx + httpasm_tls13_connection.flags], ~TF_OWN_DC   ; (4f3: chosen per hello)
    ; (7c) our staples, chosen per hello too (the configuration the SNI callback settled on): the
    ; stapled twin goes when the hello's status_request names ocsp and init made one - RFC 6066 8:
    ; a server MAY answer, never unasked; in TLS 1.3 in each certificate's CertificateEntry
    ; (RFC 9846 4.5.1.1). status_request_v2 is no extension this table knows: never acted on
    ; (4.5.1.1-2). Another status_type: the request is not ours to answer.
    and     byte [rbx + httpasm_tls13_connection.staple], ~(TS_OWN | TS_CT_OWN)
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_STATUS_REQUEST
    jnc     .staple_chosen
    mov     rsi, [rbp + SV_DATA + HTTPASM_TLS_EXT_STATUS_REQUEST * 8]
    cmp     byte [rsi], 1                   ; (xc_status checked one octet at least)
    jne     .staple_chosen
    mov     rax, [rbx + httpasm_tls13_connection.config]
    cmp     qword [rax + httpasm_tls13_server_config.stapled], 0
    je      .staple_chosen                  ; no responses of ours: asked, and nothing to send
    or      byte [rbx + httpasm_tls13_connection.staple], TS_OWN
.staple_chosen:
    ; (8c) our SCTs, chosen per hello as the staples: the SCT twin goes when the hello offers
    ; signed_certificate_timestamp (xc_sct: empty) and our configuration has a list - RFC 6962
    ; 3.3.1: "Servers MUST only send SCTs to clients who have indicated support for the extension"
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_SCT
    jnc     .scts_chosen
    mov     rax, [rbx + httpasm_tls13_connection.config]
    cmp     qword [rax + httpasm_tls13_server_config.scts], 0
    je      .scts_chosen                    ; offered, and no list of ours
    or      byte [rbx + httpasm_tls13_connection.staple], TS_CT_OWN
.scts_chosen:
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_SIGNATURE_ALGORITHMS
    jnc     .scheme_absent
    mov     rsi, [rbp + SV_DATA + HTTPASM_TLS_EXT_SIGNATURE_ALGORITHMS * 8]
    movzx   ecx, word [rsi]
    xchg    cl, ch                          ; the list's octets (checked: pairs, one at least)
    add     rsi, 2
    mov     r8, [rbx + httpasm_tls13_connection.config]
    mov     r9, [r8 + httpasm_tls13_server_config.schemes]
.scheme_next:
    test    ecx, ecx
    jz      .scheme_none
    movzx   eax, word [rsi]
    xchg    al, ah
    call    .scheme_bit
    test    eax, eax
    js      .scheme_skip
    bt      r9, rax
    jc      .scheme_found
.scheme_skip:
    add     rsi, 2
    sub     ecx, 2
    jmp     .scheme_next
.scheme_found:
    movzx   eax, word [rsi]
    xchg    al, ah
    mov     [rbx + httpasm_tls13_connection.scheme], ax
    call    .dc_choose                      ; (4f3: our delegated credential instead, when taken)
    jmp     .groups
.scheme_absent:
    call    .psk_possible
    jnc     .missing                        ; no PSK we could take: signature_algorithms required
    jmp     .groups
.scheme_none:
    call    .psk_possible
    jnc     .handshake_failure

.groups:
    ; ---- the groups (9.2: both lists required without a PSK)
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_SUPPORTED_GROUPS
    jnc     .missing
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_KEY_SHARE
    jnc     .missing
    mov     r14, [rbp + SV_DATA + HTTPASM_TLS_EXT_SUPPORTED_GROUPS * 8]
    movzx   r15d, word [r14]
    rol     r15w, 8                         ; the list's octets
    add     r14, 2                          ; the client's supported_groups
    ; every share's group the client's own (4.3.8's MAY); the best share: its group's place in
    ; our order the lowest
    mov     qword [rbp + SV_RANK], HTTPASM_TLS_GROUPS_MAX
    mov     r8, [rbp + SV_DATA + HTTPASM_TLS_EXT_KEY_SHARE * 8]
    movzx   r9d, word [r8]
    rol     r9w, 8
    add     r8, 2
    add     r9, r8                          ; the shares' end (checked: whole entries)
.share_next:
    cmp     r8, r9
    jae     .shares_done
    movzx   r11d, word [r8]
    rol     r11w, 8                         ; the share's group
    mov     edx, r11d
    mov     rsi, r14
    mov     ecx, r15d
    call    .find_pair
    jnc     .illegal                        ; a share for a group the client does not support
    mov     rax, [rbx + httpasm_tls13_connection.config]
    xor     ecx, ecx
.rank_next:
    cmp     ecx, [rax + httpasm_tls13_server_config.group_count]
    jae     .share_skip                     ; not one of ours
    cmp     r11w, [rax + httpasm_tls13_server_config.groups + rcx * 2]
    je      .ranked
    inc     ecx
    jmp     .rank_next
.ranked:
    cmp     rcx, [rbp + SV_RANK]
    jae     .share_skip
    mov     [rbp + SV_RANK], rcx
    lea     rax, [r8 + 4]
    mov     [rbp + SV_SHARE], rax
    movzx   eax, word [r8 + 2]
    rol     ax, 8
    mov     [rbp + SV_SHARE_LENGTH], rax
.share_skip:
    movzx   eax, word [r8 + 2]
    rol     ax, 8
    lea     r8, [r8 + rax + 4]
    jmp     .share_next
.shares_done:
    cmp     dword [rbx + httpasm_tls13_connection.state], TS_WAIT_CH2
    je      .second_share
    ; the group: our first one the client supports, when our order rules (it may cost a retry)
    mov     rax, [rbx + httpasm_tls13_connection.config]
    test    dword [rax + httpasm_tls13_server_config.flags], HTTPASM_TLS_SERVER_GROUP_ORDER
    jz      .by_share
    call    .first_supported                ; -> r9d = its place, CF set when there is one
    jnc     .handshake_failure
    cmp     r9, [rbp + SV_RANK]
    jne     .retry_group                    ; no share for it: a retry asks for one
    jmp     .chosen
.by_share:
    cmp     qword [rbp + SV_RANK], HTTPASM_TLS_GROUPS_MAX
    jb      .chosen
    ; no share we take: a HelloRetryRequest for our first group the client supports (4.2.4)
    call    .first_supported
    jnc     .handshake_failure
.retry_group:
    mov     rax, [rbx + httpasm_tls13_connection.config]
    movzx   edx, word [rax + httpasm_tls13_server_config.groups + r9 * 2]
    jmp     .retry
.second_share:
    ; one share exactly, of the group the retry named (4.2.2)
    mov     r8, [rbp + SV_DATA + HTTPASM_TLS_EXT_KEY_SHARE * 8]
    movzx   eax, word [r8]
    rol     ax, 8                           ; the shares' octets
    movzx   ecx, word [r8 + 4]
    rol     cx, 8                           ; the first share's key_exchange
    add     ecx, 4
    cmp     eax, ecx
    jne     .illegal
    movzx   eax, word [r8 + 2]
    rol     ax, 8
    cmp     ax, [rbx + httpasm_tls13_connection.group]
    jne     .illegal
    cmp     qword [rbp + SV_RANK], HTTPASM_TLS_GROUPS_MAX
    jae     .illegal                        ; (never: the retry named one of ours)
    ; a PSK (4e) judged before the hello joins the transcript: its binder covers message_hash,
    ; the retry and this hello cut before the binders (4.3.11.2)
    call    .psk
    test    eax, eax
    jnz     .answer
    mov     rsi, r12                        ; after message_hash and the retry: this hello
    mov     rdx, r13
    call    ha_tls_transcript_add
    jmp     .resumption
.chosen:
    mov     rax, [rbp + SV_RANK]
    mov     rcx, [rbx + httpasm_tls13_connection.config]
    movzx   eax, word [rcx + httpasm_tls13_server_config.groups + rax * 2]
    mov     [rbx + httpasm_tls13_connection.group], ax
    call    ha_tls_transcript_init          ; the transcript starts with this hello (4.1)
    call    .psk                            ; (4e: its binder covers this hello, cut)
    test    eax, eax
    jnz     .answer
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls_transcript_add
    ; 0-RTT accepted: the client's early traffic secret, over this hello (7.1), opens its early
    ; data from now; its handshake key waits for its EndOfEarlyData
    test    dword [rbx + httpasm_tls13_connection.flags], TF_EARLY_ACCEPTED
    jz      .resumption
    lea     rdi, [rbp + SV_HASH]
    call    ha_tls_transcript_hash
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    lea     rsi, [rbp + SV_EARLY]
    lea     rdx, [rel sv_c_e]
    mov     ecx, 11
    lea     r8, [rbp + SV_HASH]
    lea     r9, [rbp + SV_VERIFY]           ; (free until the Finished: the early secret's slot)
    call    httpasm_tls13_derive_secret
    mov     esi, KL_EARLY                   ; (4f: the key log, when one is installed; RFC 9850
    lea     rdx, [rbp + SV_VERIFY]          ; 2.1: a server logs it only when it takes 0-RTT)
    call    ha_tls_keylog
.resumption:
    ; ---- a full handshake needs the scheme .negotiate may have left open (4e); then the
    ; tickets this connection will owe (4.7.1, RFC 9149)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    jnz     .tickets_count
    cmp     word [rbx + httpasm_tls13_connection.scheme], 0
    jne     .tickets_count
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_SIGNATURE_ALGORITHMS
    jnc     .missing
    jmp     .handshake_failure
.tickets_count:
    call    .tickets_owed
    jmp     .exchange

.retry:
    ; ---- the HelloRetryRequest (4.2.4), dx = the group it names. The transcript turns into
    ; message_hash: Hash(ClientHello1) in a message of its own (4.1)
    mov     [rbx + httpasm_tls13_connection.group], dx
    or      dword [rbx + httpasm_tls13_connection.flags], TF_RETRIED
    call    ha_tls_transcript_init
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls_transcript_add
    lea     rdi, [rbp + SV_HASH]
    call    ha_tls_transcript_hash
    call    ha_tls_transcript_init
    movzx   eax, byte [rbx + httpasm_tls13_connection.hash_length]
    shl     eax, 24
    or      eax, HTTPASM_TLS_MESSAGE_HASH   ; FE 00 00 Hash.length
    mov     [rbp + SV_MESSAGE], eax
    lea     rsi, [rbp + SV_MESSAGE]
    mov     edx, 4
    call    ha_tls_transcript_add
    lea     rsi, [rbp + SV_HASH]
    movzx   edx, byte [rbx + httpasm_tls13_connection.hash_length]
    call    ha_tls_transcript_add
    ; the message: a ServerHello with SHA-256("HelloRetryRequest") as random, the session id
    ; echoed, the suite, then key_share's selected_group and supported_versions
    lea     rdi, [rbp + SV_MESSAGE]
    mov     word [rdi + 4], 0x0303          ; legacy_version
    lea     rsi, [rel sv_retry_random]
    add     rdi, 6
    mov     ecx, 32
    rep     movsb
    movzx   ecx, byte [rbx + httpasm_tls13_connection.session_id_length]
    mov     [rdi], cl
    inc     rdi
    lea     rsi, [rbx + httpasm_tls13_connection.session_id]
    rep     movsb
    movzx   eax, word [rbx + httpasm_tls13_connection.suite]
    xchg    al, ah
    mov     [rdi], ax
    mov     byte [rdi + 2], 0               ; legacy_compression_method
    mov     word [rdi + 3], 0x0C00          ; extensions: 12 octets
    mov     dword [rdi + 5], 0x02003300     ; key_share: 00 33 00 02
    movzx   eax, word [rbx + httpasm_tls13_connection.group]
    xchg    al, ah
    mov     [rdi + 9], ax                   ; selected_group
    mov     dword [rdi + 11], 0x02002B00    ; supported_versions: 00 2b 00 02
    mov     word [rdi + 15], 0x0403         ; 03 04
    add     rdi, 17
    ; (4f5) an outer hello's ECH: encrypted_client_hello with 8 octets - accepted, zeros, its
    ; confirmation below (7.2.1); rejected (no key opened it, GREASE among those), 8 random
    ; octets (7.1's MAY, 10.10.4: the retry then looks the same whether ECH was accepted, so an
    ; observer cannot tell a rejection or GREASE from an acceptance by its extensions; a client
    ; checks them as a confirmation, which they are not: 6.1.4's rejection). An inner hello off
    ; the network or none: no extension
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_OFFERED
    jz      .retry_measured
    mov     dword [rdi], 0x08000DFE         ; fe 0d 00 08
    mov     qword [rdi + 4], 0
    add     rdi, 12
    mov     byte [rdi - 12 - 17 + 4], 24    ; the extensions' length: 12 + 12
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_ACCEPTED
    jnz     .retry_measured
    lea     r12, [rdi - 8]                  ; (r12: free until the message's octets below; the
    mov     rdi, r12                        ;  draw calls the caller's C source, clobbering rdi)
    mov     esi, 8
    call    ha_tls_draw
    test    eax, eax
    jnz     .answer                         ; the random source failed: internal_error, in the clear
    HA_DECLASSIFY_MEM r12, 8                ; (public by design: they go out in the retry)
    lea     rdi, [r12 + 8]
.retry_measured:
    lea     rax, [rbp + SV_MESSAGE]
    sub     rdi, rax
    mov     r12, rdi                        ; the message's octets
    lea     eax, [rdi - 4]
    bswap   eax
    mov     al, HTTPASM_TLS_SERVER_HELLO
    mov     [rbp + SV_MESSAGE], eax
    ; (4f5) the retry's confirmation (7.2.1) over message_hash and this retry, its 8 octets zeros
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_ACCEPTED
    jz      .retry_confirmed
    lea     rsi, [rbp + SV_MESSAGE]
    lea     rdi, [rsi + r12 - 8]            ; the extension's 8 octets, the message's last
    mov     rdx, r12
    lea     rcx, [rbx + httpasm_tls13_connection.client_random]
    mov     r8d, 1
    lea     r9, [rbx + httpasm_tls13_connection.transcript]   ; (message_hash in it)
    call    ha_tls_ech_confirm
.retry_confirmed:
    lea     rsi, [rbp + SV_MESSAGE]
    mov     rdx, r12
    call    ha_tls_transcript_add
    mov     esi, HTTPASM_TLS_CONTENT_HANDSHAKE
    lea     rdx, [rbp + SV_MESSAGE]
    mov     rcx, r12
    xor     r8d, r8d
    call    ha_tls_out_plain
    test    eax, eax
    jnz     .answer
    test    dword [rbx + httpasm_tls13_connection.flags], TF_COMPAT
    jz      .retried
    call    .ccs
    test    eax, eax
    jnz     .answer
.retried:
    mov     dword [rbx + httpasm_tls13_connection.state], TS_WAIT_CH2
    mov     eax, TM_BOUNDARY                ; nothing may follow the first hello in its record
    jmp     .answer

.exchange:
    ; ---- the ServerHello, built where its record goes: the room first (the queued output moved
    ; to the front), then the random (the first draw), then our share, made in place
    xor     edx, edx
    call    ha_tls_out_free
    mov     r14, rax
    movzx   edi, word [rbx + httpasm_tls13_connection.group]
    call    ha_tls_kex_share_length         ; our share in this group (the configuration's table)
    add     eax, SV_SH_FIXED
    cmp     r14, rax
    jb      .internal                       ; (the configuration's output_min holds it: only a
                                            ; caller that left output untaken meets this)
    mov     rdi, [rbx + httpasm_tls13_connection.output]
    add     rdi, [rbx + httpasm_tls13_connection.output_end]
    add     rdi, HTTPASM_TLS_RECORD_HEADER
    mov     [rbp + SV_SH], rdi
    mov     word [rdi + 4], 0x0303          ; legacy_version (4.2.3)
    add     rdi, 6
    mov     esi, 32
    call    ha_tls_draw                     ; the random
    test    eax, eax
    jnz     .answer
    mov     rdi, [rbp + SV_SH]
    add     rdi, 38
    movzx   ecx, byte [rbx + httpasm_tls13_connection.session_id_length]
    mov     [rdi], cl                       ; legacy_session_id_echo
    inc     rdi
    lea     rsi, [rbx + httpasm_tls13_connection.session_id]
    rep     movsb
    movzx   eax, word [rbx + httpasm_tls13_connection.suite]
    xchg    al, ah
    mov     [rdi], ax                       ; cipher_suite
    mov     byte [rdi + 2], 0               ; legacy_compression_method
    mov     [rbp + SV_EXTENSIONS], rdi      ; (+3: the extensions' length, set below)
    ; a PSK taken (4e): pre_shared_key first, naming the identity (RFC 8448's server's order);
    ; key_share then starts 6 octets on (SV_KEY_SHARE: its base, as SV_EXTENSIONS is without)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    jz      .sh_key_share
    mov     dword [rdi + 5], 0x02002900     ; pre_shared_key: 00 29 00 02
    movzx   eax, word [rbp + SV_PSK]        ; selected_identity (an index below 2^16)
    xchg    al, ah
    mov     [rdi + 9], ax
    add     rdi, 6
.sh_key_share:
    mov     [rbp + SV_KEY_SHARE], rdi
    mov     word [rdi + 5], 0x3300          ; key_share: 00 33, its length below
    movzx   eax, word [rbx + httpasm_tls13_connection.group]
    xchg    al, ah
    mov     [rdi + 9], ax                   ; KeyShareEntry.group
    movzx   edi, word [rbx + httpasm_tls13_connection.group]
    mov     rsi, [rbp + SV_SHARE]
    mov     rdx, [rbp + SV_SHARE_LENGTH]
    mov     rcx, [rbp + SV_KEY_SHARE]
    add     rcx, 13                         ; key_exchange: made in place
    lea     r8, [rbp + SV_SECRET]
    call    ha_tls_kex_server
    test    rax, rax
    js      .answer
    mov     r14d, eax                       ; our share's octets
    shr     rax, 32
    mov     r15d, eax                       ; the secret's
    mov     rdi, [rbp + SV_KEY_SHARE]
    mov     eax, r14d
    xchg    al, ah
    mov     [rdi + 11], ax                  ; key_exchange's length
    lea     eax, [r14 + 4]
    xchg    al, ah
    mov     [rdi + 7], ax                   ; key_share's extension_data
    lea     rsi, [rdi + 13 + r14]
    mov     dword [rsi], 0x02002B00         ; supported_versions: 00 2b 00 02
    mov     word [rsi + 4], 0x0403          ; selected_version 03 04
    add     rsi, 6
    mov     rdi, [rbp + SV_EXTENSIONS]
    lea     rax, [rdi + 5]
    mov     rcx, rsi
    sub     rcx, rax                        ; the extensions' octets (pre_shared_key's too)
    xchg    cl, ch
    mov     [rdi + 3], cx                   ; the extensions' length
    mov     rdi, [rbp + SV_SH]
    sub     rsi, rdi
    mov     r12, rsi                        ; the message's octets
    lea     eax, [rsi - 4]
    bswap   eax
    mov     al, HTTPASM_TLS_SERVER_HELLO
    mov     [rdi], eax
    ; (4f5) ECH accepted: the random's last 8 octets the confirmation (RFC 9849 7.2) - zeroed,
    ; the transcript through this ServerHello hashed, HKDF-Expand-Label over it written in
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_ACCEPTED
    jz      .sh_confirmed
    mov     qword [rdi + 4 + 2 + 24], 0     ; random[24..32)
    HA_DECLASSIFY_MEM rdi, r12              ; (public by design: the message we send, hashed now)
    mov     rsi, rdi
    lea     rdi, [rsi + 4 + 2 + 24]         ; (written after the hash: ha_tls_ech_confirm hashes first)
    mov     rdx, r12
    lea     rcx, [rbx + httpasm_tls13_connection.client_random]   ; (ClientHelloInner's)
    xor     r8d, r8d
    lea     r9, [rbx + httpasm_tls13_connection.transcript]
    call    ha_tls_ech_confirm
    mov     rdi, [rbp + SV_SH]
.sh_confirmed:
    ; the ServerHello goes out as it is: its random and our share, drawn and computed from
    ; secrets, are published with it (and hashed into the transcript, which signatures and
    ; verifications then read)
    HA_DECLASSIFY_MEM rdi, r12              ; (public by design: a message we send)
    mov     rsi, rdi
    mov     rdx, r12
    call    ha_tls_transcript_add
    mov     esi, HTTPASM_TLS_CONTENT_HANDSHAKE
    mov     rdx, [rbp + SV_SH]
    mov     rcx, r12
    xor     r8d, r8d
    call    ha_tls_out_plain                ; (in place: the header written, the record queued)
    test    eax, eax
    jnz     .answer
    ; one change_cipher_spec after our first handshake message (E.4), unless that was a retry
    test    dword [rbx + httpasm_tls13_connection.flags], TF_COMPAT
    jz      .secrets
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RETRIED
    jnz     .secrets
    call    .ccs
    test    eax, eax
    jnz     .answer

.secrets:
    ; ---- the handshake secret: Extract(Derive-Secret(early, "derived", ""), (EC)DHE), the early
    ; secret Extract(0, PSK) when .psk took one (made there, at SV_EARLY), else Extract(0, 0)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    jnz     .early_made
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    xor     esi, esi                        ; no salt (HKDF's zeros)
    xor     edx, edx
    xor     ecx, ecx                        ; no IKM: TLS's "0" (no PSK)
    xor     r8d, r8d
    lea     r9, [rbp + SV_EARLY]
    call    httpasm_tls13_extract
.early_made:
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    lea     rsi, [rbp + SV_EARLY]
    lea     rdx, [rel sv_derived]
    mov     ecx, 7
    xor     r8d, r8d                        ; Hash("")
    lea     r9, [rbp + SV_DERIVED]
    call    httpasm_tls13_derive_secret
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    lea     rsi, [rbp + SV_DERIVED]
    movzx   edx, byte [rbx + httpasm_tls13_connection.hash_length]
    lea     rcx, [rbp + SV_SECRET]
    mov     r8d, r15d
    lea     r9, [rbx + httpasm_tls13_connection.secret]
    call    httpasm_tls13_extract
    ; the handshake traffic secrets, over ClientHello .. ServerHello
    lea     rdi, [rbp + SV_HASH]
    call    ha_tls_transcript_hash
    lea     rdx, [rel sv_c_hs]
    lea     r9, [rbx + httpasm_tls13_connection.client_handshake]
    call    .derive
    lea     rdx, [rel sv_s_hs]
    lea     r9, [rbp + SV_SERVER_HS]
    call    .derive
    mov     esi, KL_CLIENT_HS               ; (4f: the key log)
    lea     rdx, [rbx + httpasm_tls13_connection.client_handshake]
    call    ha_tls_keylog
    mov     esi, KL_SERVER_HS
    lea     rdx, [rbp + SV_SERVER_HS]
    call    ha_tls_keylog
    lea     rsi, [rbx + httpasm_tls13_connection.client_handshake]
    mov     edx, HTTPASM_QUIC_HANDSHAKE
    test    dword [rbx + httpasm_tls13_connection.flags], TF_EARLY_ACCEPTED
    jz      .read_set
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    jne     .quic_early
    lea     rsi, [rbp + SV_VERIFY]          ; 0-RTT (4e): the client's early traffic key first;
                                            ; its handshake key after its EndOfEarlyData (4.6)
.read_set:
    call    ha_tls_set_read
    lea     rsi, [rbp + SV_SERVER_HS]
    mov     edx, HTTPASM_QUIC_HANDSHAKE
    call    ha_tls_set_write

    ; ---- the flight
    call    ha_tls_flight_begin
    call    .encrypted_extensions
    mov     r14, rdx                        ; (4f5) the retry configs' octets to put after it
    lea     rsi, [rbp + SV_MESSAGE]
    mov     rdx, rax
    call    .put
    test    eax, eax
    jnz     .answer
    test    r14, r14
    jz      .ee_put
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     rsi, [rax + httpasm_tls13_server_config.ech_retry]
    mov     rdx, r14
    call    .put
    test    eax, eax
    jnz     .answer
.ee_put:
    ; (M4 step 3) a QUIC connection's transport parameters, the message's last extension (RFC 9001
    ; 8.2): their header from SV_QUIC_HEADER, then the parameters from where the caller keeps them
    ; (.encrypted_extensions counted both in the message's lengths)
    mov     rax, [rbx + httpasm_tls13_connection.quic]
    test    rax, rax
    jz      .ee_transported
    lea     rsi, [rbp + SV_QUIC_HEADER]
    mov     edx, 4
    call    .put
    test    eax, eax
    jnz     .answer
    mov     rax, [rbx + httpasm_tls13_connection.quic]
    mov     rsi, [rax + QS_PARAMS]
    mov     rdx, [rax + QS_PARAMS_LENGTH]
    test    rdx, rdx
    jz      .ee_transported                 ; (none: the header's empty extension alone)
    call    .put
    test    eax, eax
    jnz     .answer
.ee_transported:
    ; a resumed handshake (4e) is authenticated by its PSK: no CertificateRequest (4.4.2: not in
    ; a PSK handshake's main flight), no Certificate, no CertificateVerify (4.4)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    jnz     .server_finished
    ; CertificateRequest (4.4.2), right after EncryptedExtensions (4.4.2-1#2), when the
    ; configuration asks for the client's certificate (tls/sign.asm's ha_tls_request: an empty
    ; context, the schemes the engine verifies). A connection without the peer-chain span
    ; (a configuration edited after server_init to ask) asks nothing: it could keep no chain.
    mov     rax, [rbx + httpasm_tls13_connection.config]
    test    dword [rax + httpasm_tls13_server_config.flags], HTTPASM_TLS_CLIENT_AUTH_REQUEST | HTTPASM_TLS_CLIENT_AUTH_REQUIRE
    jz      .server_certificate
    cmp     qword [rbx + httpasm_tls13_connection.peer], 0
    je      .server_certificate
    lea     rsi, [rel ha_tls_request]
    mov     edx, TE_REQUEST_LENGTH
    test    dword [rax + httpasm_tls13_server_config.flags], HTTPASM_TLS_LEGACY_PKCS1
    jz      .request_put
    lea     rsi, [rel ha_tls_request_legacy] ; (4f2: RFC 9963's code points after the 11)
    mov     edx, TE_REQUEST_LEGACY_LENGTH
.request_put:
    test    dword [rax + httpasm_tls13_server_config.flags], HTTPASM_TLS_DELEGATED_CREDENTIALS | HTTPASM_TLS_STATUS_REQUEST
    jnz     .request_extended
    cmp     qword [rax + httpasm_tls13_server_config.ct_logs], 0
    jne     .request_extended               ; (8b: the SCT ask - alone, it extends the request too)
    cmp     dword [rax + httpasm_tls13_server_config.compression], 0
    je      .request_send
.request_extended:
    ; extensions after signature_algorithms - (4f3, RFC 9345 4.1.2-1#1) delegated_credential when
    ; we take a client's credential, (7c, RFC 9846 4.5.1.1-3) status_request, empty, when we ask
    ; for the client's staples, (8b) signed_certificate_timestamp, empty, when we judge its SCTs,
    ; (4g, RFC 8879 3) compress_certificate when we take a compressed Certificate: the request
    ; copied into SV_MESSAGE (82 octets at most of its 512: config.asm's CF_EXTENSIONS assertion),
    ; each appended, then the message's length (its body under 256 octets: the low octet) and the
    ; extensions' (past the header, the empty context and their own length field) set from the
    ; octets as they now are
    lea     rdi, [rbp + SV_MESSAGE]
    mov     ecx, edx
    rep     movsb
    mov     rax, [rbx + httpasm_tls13_connection.config]
    test    dword [rax + httpasm_tls13_server_config.flags], HTTPASM_TLS_DELEGATED_CREDENTIALS
    jz      .request_status
    lea     rsi, [rel ha_tls_dc_offer]
    mov     ecx, TE_DC_OFFER_LENGTH
    rep     movsb
    or      dword [rbx + httpasm_tls13_connection.flags], TF_DC_ASKED
.request_status:
    mov     rax, [rbx + httpasm_tls13_connection.config]
    test    dword [rax + httpasm_tls13_server_config.flags], HTTPASM_TLS_STATUS_REQUEST
    jz      .request_compress
    mov     dword [rdi], 0x00000500         ; status_request (5), no data: 00 05 00 00
    add     rdi, TE_STATUS_ASK_LENGTH
    or      byte [rbx + httpasm_tls13_connection.staple], TS_ASKED
.request_compress:
    ; (8b) signed_certificate_timestamp, no data, when we judge a client's SCTs (RFC 9846 4.3.2
    ; lets a CertificateRequest carry it): the client's entries may then carry a list
    mov     rax, [rbx + httpasm_tls13_connection.config]
    cmp     qword [rax + httpasm_tls13_server_config.ct_logs], 0
    je      .request_sct_done
    mov     dword [rdi], 0x00001200         ; 00 12 00 00
    add     rdi, TE_SCT_OFFER_LENGTH
    or      byte [rbx + httpasm_tls13_connection.staple], TS_CT_ASKED
.request_sct_done:
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     esi, [rax + httpasm_tls13_server_config.compression]
    test    esi, esi
    jz      .request_lengths
    call    ha_tls_compress_offer           ; -> rax = past it (a leaf)
    mov     rdi, rax
.request_lengths:
    lea     rsi, [rbp + SV_MESSAGE]
    mov     rdx, rdi
    sub     rdx, rsi                        ; the message's octets
    lea     eax, [rdx - 4]
    shl     eax, 24
    or      eax, HTTPASM_TLS_CERTIFICATE_REQUEST
    mov     [rbp + SV_MESSAGE], eax
    lea     eax, [rdx - 4 - 1 - 2]
    xchg    al, ah
    mov     [rbp + SV_MESSAGE + 5], ax
.request_send:
    call    .put
    test    eax, eax
    jnz     .answer
    or      dword [rbx + httpasm_tls13_connection.flags], TF_ASKED
.server_certificate:
    ; (4g, RFC 8879 4) the configuration's CompressedCertificate in the Certificate's place when the
    ; hello's compress_certificate listed an algorithm we made one in (tls/compression.asm's
    ; choice: the smallest; the credential's variant with TF_OWN_DC; .compress_sent says which)
    call    ha_tls_compress_choose          ; -> rsi, rdx: the message (rdx 0: none to send)
    test    rdx, rdx
    jnz     .certificate_put
    ; the Certificate message as init built it: variant TF_OWN_DC + 2 TS_OWN + 4 TS_CT_OWN - the
    ; plain one, the credential's (4f3: the leaf's entry carrying it, 9345 4.1.1-5#1), their
    ; stapled twins (7c), or the SCT twins of the four (8c) - at ha_tls_config_variant's place
    ; (made: TS_OWN, TS_CT_OWN and TF_OWN_DC are set only for what the configuration has)
    xor     eax, eax
    test    dword [rbx + httpasm_tls13_connection.flags], TF_OWN_DC
    setnz   al
    test    byte [rbx + httpasm_tls13_connection.staple], TS_OWN
    jz      .variant_sct
    add     eax, 2
.variant_sct:
    test    byte [rbx + httpasm_tls13_connection.staple], TS_CT_OWN
    jz      .variant_known
    add     eax, 4
.variant_known:
    mov     rdi, [rbx + httpasm_tls13_connection.config]
    call    ha_tls_config_variant           ; -> rax = its offset, rdx = its octets
    mov     rsi, [rdi + httpasm_tls13_server_config.certificate]
    add     rsi, rax
.certificate_put:
    call    .put
    test    eax, eax
    jnz     .answer
    ; CertificateVerify (4.5.2) over ClientHello .. Certificate
    lea     rdi, [rbp + SV_HASH]
    call    ha_tls_transcript_hash
    lea     rdi, [rbp + SV_SIGNATURE]
    lea     rsi, [rbp + SV_HASH]
    movzx   edx, word [rbx + httpasm_tls13_connection.scheme]   ; (the one the hello's list chose)
    call    ha_tls_sign
    test    rax, rax
    js      .answer
    mov     r14d, eax                       ; the signature's octets
    lea     eax, [r14 + 4]
    bswap   eax
    mov     al, HTTPASM_TLS_CERTIFICATE_VERIFY
    mov     [rbp + SV_MESSAGE], eax
    movzx   eax, word [rbx + httpasm_tls13_connection.scheme]
    xchg    al, ah
    mov     [rbp + SV_MESSAGE + 4], ax
    mov     eax, r14d
    xchg    al, ah
    mov     [rbp + SV_MESSAGE + 6], ax
    lea     rsi, [rbp + SV_MESSAGE]
    mov     edx, 8
    call    .put
    test    eax, eax
    jnz     .answer
    lea     rsi, [rbp + SV_SIGNATURE]
    mov     edx, r14d
    call    .put
    test    eax, eax
    jnz     .answer
.server_finished:
    ; Finished (4.5.3) over ClientHello .. CertificateVerify (.. EncryptedExtensions when
    ; resumed), under the server's handshake secret
    lea     rdi, [rbp + SV_HASH]
    call    ha_tls_transcript_hash
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    lea     rsi, [rbp + SV_SERVER_HS]
    lea     rdx, [rbp + SV_HASH]
    lea     rcx, [rbp + SV_MESSAGE + 4]
    call    httpasm_tls13_finished
    movzx   eax, byte [rbx + httpasm_tls13_connection.hash_length]
    shl     eax, 24
    or      eax, HTTPASM_TLS_FINISHED       ; 14 00 00 Hash.length
    mov     [rbp + SV_MESSAGE], eax
    lea     rsi, [rbp + SV_MESSAGE]
    movzx   edx, byte [rbx + httpasm_tls13_connection.hash_length]
    add     edx, 4
    call    .put
    test    eax, eax
    jnz     .answer
    call    ha_tls_flight_end
    test    eax, eax
    jnz     .answer

    ; ---- the master secret: Extract(Derive-Secret(handshake secret, "derived", ""), 0), and
    ; the application traffic and exporter secrets over ClientHello .. server Finished
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    lea     rsi, [rbx + httpasm_tls13_connection.secret]
    lea     rdx, [rel sv_derived]
    mov     ecx, 7
    xor     r8d, r8d
    lea     r9, [rbp + SV_DERIVED]
    call    httpasm_tls13_derive_secret
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    lea     rsi, [rbp + SV_DERIVED]
    movzx   edx, byte [rbx + httpasm_tls13_connection.hash_length]
    xor     ecx, ecx                        ; IKM "0"
    xor     r8d, r8d
    lea     r9, [rbx + httpasm_tls13_connection.secret]   ; the master secret, in its place
    call    httpasm_tls13_extract
    lea     rdi, [rbp + SV_HASH]
    call    ha_tls_transcript_hash
    lea     rdx, [rel sv_c_ap]
    lea     r9, [rbx + httpasm_tls13_connection.client_secret]
    call    .derive
    lea     rdx, [rel sv_s_ap]
    lea     r9, [rbx + httpasm_tls13_connection.server_secret]
    call    .derive
    lea     rdx, [rel sv_exp]
    mov     ecx, 10
    lea     r9, [rbx + httpasm_tls13_connection.exporter]
    call    .derive_n
    call    .keylog_application             ; (4f: the key log)
    lea     rsi, [rbx + httpasm_tls13_connection.server_secret]
    mov     edx, HTTPASM_QUIC_APPLICATION
    call    ha_tls_set_write                ; our application data may go now (0.5-RTT)
    or      dword [rbx + httpasm_tls13_connection.flags], TF_SENT_FINISHED
    mov     dword [rbx + httpasm_tls13_connection.state], TS_WAIT_FINISHED
    test    dword [rbx + httpasm_tls13_connection.flags], TF_EARLY_ACCEPTED
    jz      .flight_asked
    ; (M4 step 3) a QUIC client sends no EndOfEarlyData (RFC 9001 8.3): its Finished is next,
    ; read under the handshake secret installed with the early one (.quic_early)
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    jne     .flight_asked
    mov     dword [rbx + httpasm_tls13_connection.state], TS_WAIT_EOED   ; its early data first
    jmp     .flight_done
.flight_asked:
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ASKED
    jz      .flight_done
    mov     dword [rbx + httpasm_tls13_connection.state], TS_WAIT_CERT   ; its Certificate first
.flight_done:
    mov     eax, TM_BOUNDARY                ; the read key changed: the hello ends its record
    jmp     .answer

.wait_cert:
    ; ---- the client's Certificate (4.5.1) answering our CertificateRequest: our request's
    ; context (empty: illegal_parameter otherwise), every entry a certificate answering only what
    ; we asked (tls/sign.asm's ha_tls_peer_leaf), the leaf's key one the engine verifies. An
    ; empty list is the client declining: taken, or certificate_required when the configuration
    ; requires a certificate (4.5.1.3-3#1). The list is kept in the peer-chain span (the message
    ; lies in the caller's record or the reassembly span, neither of which lasts) for the
    ; CertificateVerify and for the caller (httpasm_tls13_peer_certificates).
    cmp     eax, HTTPASM_TLS_COMPRESSED_CERTIFICATE
    je      .wait_compressed
    cmp     eax, HTTPASM_TLS_CERTIFICATE
    jne     .unexpected
    mov     byte [rbx + httpasm_tls13_connection.compress_received], 0   ; (4g: as it is)
    xor     esi, esi                        ; the main handshake's request: an empty context
    xor     edx, edx
    call    .take_certificate               ; -> 1 (certificates), 0 (none), or minus an alert
.wait_taken:
    test    eax, eax
    js      .answer
    jnz     .main_chain
    mov     rax, [rbx + httpasm_tls13_connection.config]
    test    dword [rax + httpasm_tls13_server_config.flags], HTTPASM_TLS_CLIENT_AUTH_REQUIRE
    jnz     .certificate_required
    mov     dword [rbx + httpasm_tls13_connection.state], TS_WAIT_FINISHED   ; no CertificateVerify
    jmp     .client_message
.main_chain:
    mov     dword [rbx + httpasm_tls13_connection.state], TS_WAIT_CV
.client_message:
    ; the client's Certificate or CertificateVerify into the transcript, after it was judged
    ; (the CertificateVerify's content is over the transcript before itself)
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls_transcript_add
    xor     eax, eax
    jmp     .answer
.wait_compressed:
    ; (4g, RFC 8879 4) the client's Certificate compressed, answering our request's
    ; compress_certificate: decoded (.inflate), read as the Certificate it stands for, and the
    ; message as it came back in r12, r13 for the transcript
    call    .inflate
    test    eax, eax
    js      .answer
    xor     esi, esi                        ; the main handshake's request: an empty context
    xor     edx, edx
    call    .take_certificate
    mov     r12, [rbp + SV_ORIGINAL]
    mov     r13, [rbp + SV_ORIGINAL_LENGTH]
    jmp     .wait_taken

.wait_cv:
    ; ---- its CertificateVerify (4.5.2), which must come right after a Certificate with
    ; certificates (4.5.2-1#2, -1#3): over ClientHello .. the client's Certificate, by the leaf's
    ; key (tls/sign.asm's ha_tls_verify)
    cmp     eax, HTTPASM_TLS_CERTIFICATE_VERIFY
    jne     .unexpected
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls_verify
    test    eax, eax
    jnz     .answer
    mov     dword [rbx + httpasm_tls13_connection.state], TS_WAIT_FINISHED
    jmp     .client_message

.post_auth:
    ; ---- after the handshake (4.7.2): the client's answer to our post-handshake CertificateRequest
    ; (httpasm_tls13_request_certificate), its messages in their order - Certificate (our
    ; request's context), CertificateVerify for one with certificates, Finished - each judged as
    ; the handshake's are, over ClientHello .. client Finished + the request (.transcript; the
    ; handshake's own is kept in .auth_base). Any other message, or one out of its turn, is
    ; unexpected_message (KeyUpdates and application data between the messages are refused
    ; where they arrive: tls/engine.asm).
    mov     ecx, [rbx + httpasm_tls13_connection.auth_state]
    cmp     eax, HTTPASM_TLS_CERTIFICATE
    je      .post_certificate
    cmp     eax, HTTPASM_TLS_COMPRESSED_CERTIFICATE
    je      .post_compressed
    cmp     eax, HTTPASM_TLS_CERTIFICATE_VERIFY
    je      .post_verify
    cmp     eax, HTTPASM_TLS_FINISHED
    jne     .unexpected
    cmp     ecx, TA_FINISHED
    jne     .unexpected
    ; the Finished (4.4): its MAC under the client's current application traffic secret (the
    ; Base Key of 4.4's table for post-handshake authentication), compared whole in constant
    ; time as the handshake's is
    movzx   ecx, byte [rbx + httpasm_tls13_connection.hash_length]
    lea     rax, [rcx + 4]
    cmp     r13, rax
    jne     .decode
    lea     rdi, [rbp + SV_HASH]
    call    ha_tls_transcript_hash
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    lea     rsi, [rbx + httpasm_tls13_connection.client_secret]
    lea     rdx, [rbp + SV_HASH]
    lea     rcx, [rbp + SV_VERIFY]
    call    httpasm_tls13_finished
    movzx   ecx, byte [rbx + httpasm_tls13_connection.hash_length]
    xor     eax, eax
    xor     edx, edx
.post_compare:
    movzx   esi, byte [r12 + 4 + rdx]
    xor     sil, [rbp + SV_VERIFY + rdx]
    or      eax, esi
    inc     edx
    cmp     edx, ecx
    jb      .post_compare
    HA_DECLASSIFY rax
    test    eax, eax
    jnz     .decrypt_error
    ; the exchange is over: the transcript back to the handshake's (each request's context
    ; starts from ClientHello .. client Finished), no request outstanding
    lea     rdi, [rbx + httpasm_tls13_connection.transcript]
    lea     rsi, [rbx + httpasm_tls13_connection.auth_base]
    mov     ecx, httpasm_sha512_ctx_size
    rep     movsb
    mov     dword [rbx + httpasm_tls13_connection.auth_state], TA_NONE
    mov     eax, TM_AUTHENTICATED
    jmp     .answer
.post_certificate:
    cmp     ecx, TA_CERT
    jne     .unexpected
    mov     byte [rbx + httpasm_tls13_connection.compress_received], 0   ; (4g: as it is)
    lea     rsi, [rbx + httpasm_tls13_connection.auth_context]
    mov     edx, TA_CONTEXT
    call    .take_certificate
.post_taken:
    test    eax, eax
    js      .answer
    mov     ecx, TA_FINISHED                ; declined: its Finished next, no CertificateVerify
    mov     edx, TA_CV
    test    eax, eax
    cmovnz  ecx, edx
    mov     [rbx + httpasm_tls13_connection.auth_state], ecx
    jmp     .client_message
.post_verify:
    cmp     ecx, TA_CV
    jne     .unexpected
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls_verify
    test    eax, eax
    jnz     .answer
    mov     dword [rbx + httpasm_tls13_connection.auth_state], TA_FINISHED
    jmp     .client_message
.post_compressed:
    ; (4g) the answer's Certificate compressed (our requests list compress_certificate): as the
    ; handshake's (.wait_compressed), against the request's context
    cmp     ecx, TA_CERT
    jne     .unexpected
    call    .inflate
    test    eax, eax
    js      .answer
    lea     rsi, [rbx + httpasm_tls13_connection.auth_context]
    mov     edx, TA_CONTEXT
    call    .take_certificate
    mov     r12, [rbp + SV_ORIGINAL]
    mov     r13, [rbp + SV_ORIGINAL_LENGTH]
    jmp     .post_taken

.wait_eoed:
    ; ---- 0-RTT accepted (4e): the client's EndOfEarlyData (4.6), empty, under its early traffic
    ; key (its early data before it is the engine's: the EARLY_DATA events); then its handshake
    ; key reads, its Finished next. Any other message under the early key: unexpected_message
    cmp     eax, HTTPASM_TLS_END_OF_EARLY_DATA
    jne     .unexpected
    cmp     r13, 4
    jne     .decode                         ; struct {} EndOfEarlyData: no body
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls_transcript_add           ; (the client's Finished covers it)
    lea     rsi, [rbx + httpasm_tls13_connection.client_handshake]
    mov     edx, HTTPASM_QUIC_HANDSHAKE     ; (a record connection's alone: QUIC never waits here)
    call    ha_tls_set_read
    mov     dword [rbx + httpasm_tls13_connection.state], TS_WAIT_FINISHED
    mov     eax, TM_BOUNDARY                ; the read key changed: it ends its record (5.1)
    jmp     .answer

.wait_finished:
    ; ---- the client's Finished (4.5.3) over ClientHello .. server Finished
    cmp     eax, HTTPASM_TLS_FINISHED
    jne     .unexpected
    movzx   ecx, byte [rbx + httpasm_tls13_connection.hash_length]
    lea     rax, [rcx + 4]
    cmp     r13, rax
    jne     .decode                         ; verify_data is Hash.length octets
    lea     rdi, [rbp + SV_HASH]
    call    ha_tls_transcript_hash
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    lea     rsi, [rbx + httpasm_tls13_connection.client_handshake]
    lea     rdx, [rbp + SV_HASH]
    lea     rcx, [rbp + SV_VERIFY]
    call    httpasm_tls13_finished
    ; compared whole in constant time: only the verdict is public
    movzx   ecx, byte [rbx + httpasm_tls13_connection.hash_length]
    xor     eax, eax
    xor     edx, edx
.compare:
    movzx   esi, byte [r12 + 4 + rdx]
    xor     sil, [rbp + SV_VERIFY + rdx]
    or      eax, esi
    inc     edx
    cmp     edx, ecx
    jb      .compare
    HA_DECLASSIFY rax
    test    eax, eax
    jnz     .decrypt_error
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls_transcript_add
    lea     rdi, [rbp + SV_HASH]
    call    ha_tls_transcript_hash          ; .. client Finished
    lea     rdx, [rel sv_res]
    mov     ecx, 10
    lea     r9, [rbx + httpasm_tls13_connection.resumption]
    call    .derive_n
    lea     rsi, [rbx + httpasm_tls13_connection.client_secret]
    mov     edx, HTTPASM_QUIC_APPLICATION
    call    ha_tls_set_read
    ; the handshake's own secrets are done with (the master secret too: what 4e needs of it is
    ; the resumption secret now made)
    lea     rdi, [rbx + httpasm_tls13_connection.client_handshake]
    xor     eax, eax
    mov     ecx, 48
    rep     stosb
    lea     rdi, [rbx + httpasm_tls13_connection.secret]
    mov     ecx, 48
    rep     stosb
    or      dword [rbx + httpasm_tls13_connection.flags], TF_PEER_FINISHED
    mov     dword [rbx + httpasm_tls13_connection.state], TS_CONNECTED
    ; the tickets this connection owes (4e, 4.7.1), under our application key now that the
    ; resumption secret is made: as many as fit, each a fresh PSK. But where the caller judges the client's certificate
    ; itself they wait for its word (httpasm_tls13_hold_tickets): who comes back with one shows no certificate
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_TICKETS_HELD
    jz      .tickets_go
    test    dword [rbx + httpasm_tls13_connection.flags], TF_PEER_CHAIN
    jz      .tickets_go                     ; (nobody asked for one, or a session goes on)
    cmp     dword [rbx + httpasm_tls13_connection.peer_count], 0
    jne     .handshake_over
.tickets_go:
    call    ha_tls_tickets_send
    test    eax, eax
    jnz     .answer                         ; (the random source failed: internal_error)
.handshake_over:
    mov     eax, TM_BOUNDARY | TM_CONNECTED
    jmp     .answer

.unexpected:
    mov     eax, -HTTPASM_TLS_ALERT_UNEXPECTED_MESSAGE
    jmp     .answer
.protocol_version:
    mov     eax, -HTTPASM_TLS_ALERT_PROTOCOL_VERSION
    jmp     .answer
.handshake_failure:
    mov     eax, -HTTPASM_TLS_ALERT_HANDSHAKE_FAILURE
    jmp     .answer
.missing:
    mov     eax, -HTTPASM_TLS_ALERT_MISSING_EXTENSION
    jmp     .answer
.illegal:
    mov     eax, -HTTPASM_TLS_ALERT_ILLEGAL_PARAMETER
    jmp     .answer
.decode:
    mov     eax, -HTTPASM_TLS_ALERT_DECODE_ERROR
    jmp     .answer
.decrypt_error:
    mov     eax, -HTTPASM_TLS_ALERT_DECRYPT_ERROR
    jmp     .answer
.no_protocol:
    mov     eax, -HTTPASM_TLS_ALERT_NO_APPLICATION_PROTOCOL ; (RFC 7301 3.2: SHALL)
    jmp     .answer
.certificate_required:
    mov     eax, -HTTPASM_TLS_ALERT_CERTIFICATE_REQUIRED
    jmp     .answer
.internal:
    mov     eax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
.answer:
    ; the frame wiped (eax kept): every secret of the step lived there
    mov     r12d, eax
    mov     rdi, rbp
    xor     eax, eax
    mov     ecx, SV_FRAME
    rep     stosb
    mov     eax, r12d
    add     rsp, SV_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret

; .quic_early: (M4 step 3) the body's way on, 0-RTT accepted on QUIC: the client's early traffic
; secret installed for its 0-RTT packets (level HTTPASM_QUIC_EARLY), then back to .read_set with
; its handshake secret, installed at once - no EndOfEarlyData separates the two on QUIC (RFC 9001
; 8.3), and QUIC reads both levels side by side (4.1.4: "server implementations need to be able
; to read packets at the Handshake encryption level at the same time as the 0-RTT encryption
; level"). Reached by a jump from the body, never called.
.quic_early:
    lea     rsi, [rbp + SV_VERIFY]
    mov     edx, HTTPASM_QUIC_EARLY
    call    ha_tls_set_read
    lea     rsi, [rbx + httpasm_tls13_connection.client_handshake]
    mov     edx, HTTPASM_QUIC_HANDSHAKE
    jmp     .read_set

; .quic_hello: (M4 step 3) the hello read into SV_HELLO (the inner one when ECH opened it) held
; to QUIC's rules, or TCP's refusal of QUIC's extension -> eax = 0, or minus an alert or a
; TE_QUIC error. On QUIC (RFC 9001): no compatibility mode (8.4-2#2: "A server SHOULD treat the
; receipt of a TLS ClientHello with a non-empty legacy_session_id field as a connection error of
; type PROTOCOL_VIOLATION" - taken as a MUST: QUIC clients send none), the client's transport
; parameters required (8.2-5: missing_extension otherwise, 0x016d) and copied into the span
; (ha_tls_quic_params_take: TRANSPORT_PARAMETER_ERROR past our room) - a second hello's replace a
; first's. On TCP the extension is refused (8.2-7#2: "A fatal unsupported_extension alert MUST be
; sent by an implementation that supports this extension if the extension is received when the
; transport is not QUIC"). Called from the body (rbp the frame); clobbers rax, rcx, rdx, rsi, rdi.
.quic_hello:
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    jne     .quic_rules
    xor     eax, eax
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_QUIC_TRANSPORT_PARAMETERS
    jnc     .quic_checked
    mov     eax, -HTTPASM_TLS_ALERT_UNSUPPORTED_EXTENSION
    ret
.quic_rules:
    mov     eax, -TE_QUIC_VIOLATION
    cmp     byte [rbp + SV_HELLO + httpasm_tls13_hello.session_id_length], 0
    jne     .quic_checked
    mov     eax, -HTTPASM_TLS_ALERT_MISSING_EXTENSION
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_QUIC_TRANSPORT_PARAMETERS
    jnc     .quic_checked
    mov     rsi, [rbp + SV_DATA + HTTPASM_TLS_EXT_QUIC_TRANSPORT_PARAMETERS * 8]
    movzx   edx, word [rbp + SV_LENGTHS + HTTPASM_TLS_EXT_QUIC_TRANSPORT_PARAMETERS * 2]
    jmp     ha_tls_quic_params_take         ; (a tail call: eax = 0 or -TE_QUIC_PARAMETERS)
.quic_checked:
    ret

; .find_pair: edx = a 16-bit value, rsi = a list of big-endian pairs, ecx = its octets (even)
; -> CF set when the value is in it. A leaf: clobbers rcx, rsi, r10.
.find_pair:
    mov     r10d, edx
    rol     r10w, 8                         ; as the list stores it
.pair:
    test    ecx, ecx
    jz      .pair_none
    cmp     [rsi], r10w
    je      .pair_found
    add     rsi, 2
    sub     ecx, 2
    jmp     .pair
.pair_found:
    stc
    ret
.pair_none:
    clc
    ret

; .dc_choose: (4f3, RFC 9345 4.1.1) the configuration's delegated credential in place of the
; leaf's key, when the hello offered delegated_credential listing our dc_cert_verify_algorithm,
; its signature_algorithms list our credential's algorithm (4.1.1-6#1: else not valid to it),
; and - by our clock, when we have one - the credential has not expired and expires within the
; maximum validity period (a client judges it so, 4.1.3: no use sending one it must refuse):
; TF_OWN_DC set and .scheme its dc_cert_verify_algorithm. Otherwise the leaf's key as chosen
; (4.1.1-4#1: the server MAY send one). Called from the body (rsp 8 below 16-aligned: realigned
; for the clock's call); keeps the callee-saved registers.
.dc_choose:
    sub     rsp, 8
    mov     rax, [rbx + httpasm_tls13_connection.config]
    cmp     qword [rax + httpasm_tls13_server_config.dc], 0
    je      .dc_done
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_DELEGATED_CREDENTIAL
    jnc     .dc_done
    movzx   edx, word [rax + httpasm_tls13_server_config.dc_schemes]       ; dc_cert_verify_algorithm
    xchg    dl, dh                          ; big-endian, as the lists hold it
    mov     rsi, [rbp + SV_DATA + HTTPASM_TLS_EXT_DELEGATED_CREDENTIAL * 8]
    call    .dc_listed
    jne     .dc_done
    mov     rax, [rbx + httpasm_tls13_connection.config]
    movzx   edx, word [rax + httpasm_tls13_server_config.dc_schemes + 2]   ; its algorithm
    xchg    dl, dh
    mov     rsi, [rbp + SV_DATA + HTTPASM_TLS_EXT_SIGNATURE_ALGORITHMS * 8]
    call    .dc_listed
    jne     .dc_done
    mov     rax, [rbx + httpasm_tls13_connection.config]
    cmp     qword [rax + httpasm_tls13_server_config.time], 0
    je      .dc_take                        ; no clock: the client's alone judges its time
    call    ha_tls_now
    test    rax, rax
    jz      .dc_done                        ; (unreadable: the leaf's key instead)
    xor     edx, edx
    mov     ecx, 1000
    div     rcx                             ; seconds
    mov     rcx, [rbx + httpasm_tls13_connection.config]
    mov     rdx, [rcx + httpasm_tls13_server_config.dc_expiry]
    cmp     rax, rdx
    jg      .dc_done                        ; expired
    add     rax, HTTPASM_TLS_DC_VALIDITY_MAX
    cmp     rdx, rax
    jg      .dc_done                        ; past the maximum validity period
.dc_take:
    or      dword [rbx + httpasm_tls13_connection.flags], TF_OWN_DC
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     eax, [rax + httpasm_tls13_server_config.dc_schemes]
    mov     [rbx + httpasm_tls13_connection.scheme], ax
.dc_done:
    add     rsp, 8
    ret

; .dc_listed: dx = a SignatureScheme (big-endian), rsi = a SignatureSchemeList's extension data
; (its uint16 length, then the pairs: the reader checked them whole) -> ZF set when it is listed.
; A leaf: clobbers rcx, rsi.
.dc_listed:
    movzx   ecx, word [rsi]
    xchg    cl, ch
    add     rsi, 2
.dc_next:
    test    ecx, ecx
    jz      .dc_absent
    cmp     [rsi], dx
    je      .dc_found
    add     rsi, 2
    sub     ecx, 2
    jmp     .dc_next
.dc_absent:
    or      ecx, 1                          ; (ZF clear: not there)
.dc_found:
    ret

; .scheme_bit: eax = a SignatureScheme -> eax = its HTTPASM_TLS_SCHEME_BIT_*, or -1 for a
; scheme no server key makes. A leaf: eax only.
.scheme_bit:
    cmp     eax, HTTPASM_TLS_SCHEME_ECDSA_SECP256R1_SHA256
    je      .bit_p256
    cmp     eax, HTTPASM_TLS_SCHEME_ECDSA_SECP384R1_SHA384
    je      .bit_p384
    cmp     eax, HTTPASM_TLS_SCHEME_ECDSA_SECP521R1_SHA512
    je      .bit_p521
    sub     eax, HTTPASM_TLS_SCHEME_RSA_PSS_RSAE_SHA256
    cmp     eax, HTTPASM_TLS_SCHEME_RSA_PSS_PSS_SHA512 - HTTPASM_TLS_SCHEME_RSA_PSS_RSAE_SHA256
    ja      .bit_none
    ; 0x0804-0x080B: rsae 0-2, ed25519 3, ed448 4, pss 5-7 by code; the bits: rsae 0-2, pss 3-5,
    ; ed25519 9, ed448 10
    cmp     eax, 3
    jb      .bit_done                       ; rsae: the code's place is its bit
    je      .bit_ed25519
    cmp     eax, 4
    je      .bit_ed448
    sub     eax, 2                          ; pss: 5-7 -> 3-5
.bit_done:
    ret
.bit_ed25519:
    mov     eax, HTTPASM_TLS_SCHEME_BIT_ED25519
    ret
.bit_ed448:
    mov     eax, HTTPASM_TLS_SCHEME_BIT_ED448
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
.bit_none:
    mov     eax, -1
    ret

; .first_supported: r14 = the client's supported_groups, r15 = their octets -> r9 = the place
; in our order of our first group among them, CF set; CF clear when there is none. A leaf:
; clobbers rax, rcx, rdx, rsi, r10.
.first_supported:
    mov     rax, [rbx + httpasm_tls13_connection.config]
    xor     r9d, r9d
.supported_next:
    cmp     r9d, [rax + httpasm_tls13_server_config.group_count]
    jae     .supported_none
    movzx   edx, word [rax + httpasm_tls13_server_config.groups + r9 * 2]
    mov     rsi, r14
    mov     ecx, r15d
    call    .find_pair
    jc      .supported_found
    inc     r9d
    jmp     .supported_next
.supported_found:
    stc
    ret
.supported_none:
    clc
    ret

; .server_name_read: the hello's server_name (RFC 6066 3; 4f) -> eax = 0 with rsi = its
; host_name and edx = its octets (0, rsi then undefined, when the hello names none); or eax =
; -illegal_parameter for a name over HTTPASM_TLS_HOST_NAME_MAX octets (no DNS name is: they end at
; 253) or holding a NUL octet (no DNS name does, and a callback reading the name as a C string
; would read a shorter one than the ticket binding and the SNI choice judged; BoringSSL refuses
; it too). The extension's reader checked the syntax: exactly one entry, a host_name (type 0) of
; one octet at least. A leaf: clobbers rax, rcx, rdx, rsi.
.server_name_read:
    xor     eax, eax
    xor     edx, edx
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_SERVER_NAME
    jnc     .name_none
    mov     rsi, [rbp + SV_DATA + HTTPASM_TLS_EXT_SERVER_NAME * 8]
    movzx   edx, word [rsi + 3]             ; after the list's length and the entry's type
    xchg    dl, dh                          ; HostName's octets
    add     rsi, 5
    cmp     edx, HTTPASM_TLS_HOST_NAME_MAX
    ja      .name_bad
    xor     ecx, ecx
.name_octet:
    cmp     byte [rsi + rcx], 0
    je      .name_bad
    inc     ecx
    cmp     ecx, edx
    jb      .name_octet
.name_none:
    ret
.name_bad:
    mov     eax, -HTTPASM_TLS_ALERT_ILLEGAL_PARAMETER
    ret

; .sni: the first hello's server_name in .server_name: the configuration's SNI callback (4f) asked
; which configuration serves it - sni(context, name, length, &config), name NULL and length 0 when
; the hello named none (RFC 9846 9.2: a server that requires a name answers missing_extension) -
; answering 0 to go on with *config (left as it was, or another configuration the connection
; switches to: .sni_switch), or an alert to end the handshake with (1 to 255: RFC 6066 3's
; unrecognized_name for a name it does not serve, 3's first way; its second, going on with a
; default configuration, is a 0). No callback: every name goes on with this configuration. ->
; eax = 0, or minus an alert (internal_error for an answer out of range, or a configuration that
; cannot serve this connection). Called from the body (rsp 8 below 16-aligned: realigned for the
; call); keeps the callee-saved registers (the callback is C's: it keeps them too).
.sni:
    sub     rsp, 8
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     r8, [rax + httpasm_tls13_server_config.sni]
    test    r8, r8
    jz      .sni_kept
    mov     [rbp + SV_CONFIG], rax
    mov     rdi, [rax + httpasm_tls13_server_config.sni_context]
    xor     esi, esi                        ; (no name: NULL and 0)
    movzx   edx, byte [rbx + httpasm_tls13_connection.server_name]
    test    edx, edx
    jz      .sni_call
    lea     rsi, [rbx + httpasm_tls13_connection.server_name + 1]
.sni_call:
    lea     rcx, [rbp + SV_CONFIG]
    call    r8
    test    eax, eax
    jnz     .sni_refused
    mov     rsi, [rbp + SV_CONFIG]
    cmp     rsi, [rbx + httpasm_tls13_connection.config]
    je      .sni_kept
    call    .sni_switch
    jmp     .sni_done
.sni_refused:
    cmp     eax, 255
    ja      .sni_internal                   ; (unsigned: a negative answer too) not an alert
    neg     eax                             ; the caller's alert
    jmp     .sni_done
.sni_internal:
    mov     eax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
    jmp     .sni_done
.sni_kept:
    xor     eax, eax
.sni_done:
    add     rsp, 8
    ret

; .sni_switch: rsi = the configuration the SNI callback chose (4f): the connection switches to it
; when it can serve the connection in the memory server_init split by the first configuration -
; one httpasm_tls13_server_config_init filled (its memory set), its lists within the arrays (1 to
; 16 groups, 1 to 4 suites), its max_message within the reassembly span, with client
; authentication a peer-chain span its max_message fits, its output_min within the output span,
; with a trust store (6f) a validation room the started configuration made whose bound is no
; smaller than its chain_max and (7d3) whose search room holds its verify_room (none, or no larger
; than the started configuration's) - -> eax = 0 (switched), or -internal_error (the caller sized the
; connection for a smaller configuration, or handed back one it never initialized: nothing
; switches, the handshake ends).
; Nothing is queued yet at the first hello, so no span moves. A leaf: clobbers rax, rcx.
.sni_switch:
    mov     eax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
    test    rsi, rsi
    jz      .switch_done
    cmp     qword [rsi + httpasm_tls13_server_config.memory], 0
    je      .switch_done                    ; never initialized
    mov     ecx, [rsi + httpasm_tls13_server_config.group_count]
    dec     ecx
    cmp     ecx, HTTPASM_TLS_GROUPS_MAX - 1
    ja      .switch_done
    mov     ecx, [rsi + httpasm_tls13_server_config.suite_count]
    dec     ecx
    cmp     ecx, 4 - 1
    ja      .switch_done
    mov     ecx, [rsi + httpasm_tls13_server_config.max_message]
    cmp     rcx, [rbx + httpasm_tls13_connection.message_capacity]
    ja      .switch_done
    test    dword [rsi + httpasm_tls13_server_config.flags], HTTPASM_TLS_CLIENT_AUTH_REQUEST | HTTPASM_TLS_CLIENT_AUTH_REQUIRE | HTTPASM_TLS_CLIENT_AUTH_POST
    jz      .switch_output
    cmp     qword [rbx + httpasm_tls13_connection.peer], 0
    je      .switch_done                    ; (a span the first configuration did not have)
    cmp     rcx, [rbx + httpasm_tls13_connection.peer_capacity]
    ja      .switch_done
.switch_output:
    mov     rcx, [rsi + httpasm_tls13_server_config.output_min]
    cmp     rcx, [rbx + httpasm_tls13_connection.output_capacity]
    ja      .switch_done
    ; (6f) with a trust store, a validation room the started configuration made, its bound no
    ; smaller than this one's chain_max (0: HTTPASM_TLS_CHAIN_DEFAULT)
    cmp     qword [rsi + httpasm_tls13_server_config.trust], 0
    je      .switch_take
    mov     rcx, [rbx + httpasm_tls13_connection.verify]
    test    rcx, rcx
    jz      .switch_done                    ; no room: the started configuration had no store
    mov     ecx, [rcx + VS_MAX]
    cmp     dword [rsi + httpasm_tls13_server_config.chain_max], 0
    jne     .switch_bound
    cmp     ecx, HTTPASM_TLS_CHAIN_DEFAULT
    jb      .switch_done
    jmp     .switch_search
.switch_bound:
    cmp     [rsi + httpasm_tls13_server_config.chain_max], ecx
    ja      .switch_done
.switch_search:
    ; (7d3) its search's room within the room's: none of its own (0: httpasm_chain_work's, which
    ; the bound above keeps within), or no larger than the started configuration's - the
    ; connection's configuration until this switch - which sized the room
    mov     rcx, [rsi + httpasm_tls13_server_config.verify_room]
    test    rcx, rcx
    jz      .switch_take
    mov     rcx, [rbx + httpasm_tls13_connection.config]
    mov     rcx, [rcx + httpasm_tls13_server_config.verify_room]
    cmp     [rsi + httpasm_tls13_server_config.verify_room], rcx
    ja      .switch_done
.switch_take:
    mov     [rbx + httpasm_tls13_connection.config], rsi
    xor     eax, eax
.switch_done:
    ret

; .keylog_application: the application traffic secrets and the exporter secret, just made, to the
; key log (4f, RFC 9850 2.1: CLIENT_TRAFFIC_SECRET_0, SERVER_TRAFFIC_SECRET_0, EXPORTER_SECRET).
; Called from the body (rsp 8 below 16-aligned: realigned for its calls); clobbers the caller-saved
; registers.
.keylog_application:
    sub     rsp, 8
    mov     esi, KL_CLIENT_AP
    lea     rdx, [rbx + httpasm_tls13_connection.client_secret]
    call    ha_tls_keylog
    mov     esi, KL_SERVER_AP
    lea     rdx, [rbx + httpasm_tls13_connection.server_secret]
    call    ha_tls_keylog
    mov     esi, KL_EXPORTER
    lea     rdx, [rbx + httpasm_tls13_connection.exporter]
    call    ha_tls_keylog
    add     rsp, 8
    ret

; .psk_possible: CF set when the hello offers a PSK (pre_shared_key) that this server could take
; (4e: ticket keys or a store, a clock, and psk_dhe_ke among the client's modes, the one mode we
; take); clear otherwise. A leaf: clobbers rax, rcx, rdx, rsi.
.psk_possible:
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_PRE_SHARED_KEY
    jnc     .possible_no
    mov     rax, [rbx + httpasm_tls13_connection.config]
    cmp     qword [rax + httpasm_tls13_server_config.time], 0
    je      .possible_no
    cmp     qword [rax + httpasm_tls13_server_config.ticket_keys], 0
    jne     .dhe_mode
    cmp     qword [rax + httpasm_tls13_server_config.ticket_take], 0
    jne     .dhe_mode                       ; (a tail call: its CF is the answer)
.possible_no:
    clc
    ret

; .dhe_mode: CF set when the hello's psk_key_exchange_modes lists psk_dhe_ke (4.3.9: 1), the
; mode a PSK is taken in here (with a key exchange beside it: forward secrecy, BoringSSL's
; choice; psk_ke alone gets a full handshake). A leaf: clobbers rcx, rsi.
.dhe_mode:
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_PSK_KEY_EXCHANGE_MODES
    jnc     .dhe_no
    mov     rsi, [rbp + SV_DATA + HTTPASM_TLS_EXT_PSK_KEY_EXCHANGE_MODES * 8]
    movzx   ecx, byte [rsi]                 ; ke_modes' octets (the reader's check: 1 at least)
.dhe_next:
    cmp     byte [rsi + rcx], 1             ; psk_dhe_ke (from the list's last octet back)
    je      .dhe_yes
    dec     ecx
    jnz     .dhe_next
.dhe_no:
    clc
    ret
.dhe_yes:
    stc
    ret

; .tickets_owed: the tickets this connection sends after the client's Finished (4.7.1, 4e) into
; .tickets_owed: none without a ticket source and a clock, or when the client's modes leave out
; psk_dhe_ke (4.3.9: a ticket for a mode it cannot use is waste); else the configuration's count
; for a full or a resumed handshake, fewer when the client's ticket_request asks for fewer (RFC
; 9149 3), which TF_TICKET_REQUEST then answers in EncryptedExtensions. A leaf: clobbers rax,
; rcx, rdx, rsi.
.tickets_owed:
    mov     byte [rbx + httpasm_tls13_connection.tickets_owed], 0
    mov     rax, [rbx + httpasm_tls13_connection.config]
    cmp     qword [rax + httpasm_tls13_server_config.time], 0
    je      .owed_done
    cmp     qword [rax + httpasm_tls13_server_config.ticket_keys], 0
    jne     .owed_source
    cmp     qword [rax + httpasm_tls13_server_config.ticket_store], 0
    je      .owed_done
.owed_source:
    call    .dhe_mode
    jnc     .owed_done
    mov     rax, [rbx + httpasm_tls13_connection.config]
    movzx   edx, byte [rax + httpasm_tls13_server_config.tickets]
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    jz      .owed_counted
    movzx   edx, byte [rax + httpasm_tls13_server_config.tickets_resumed]
.owed_counted:
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_TICKET_REQUEST
    jnc     .owed_set
    or      dword [rbx + httpasm_tls13_connection.flags], TF_TICKET_REQUEST
    mov     rsi, [rbp + SV_DATA + HTTPASM_TLS_EXT_TICKET_REQUEST * 8]   ; (the reader's check:
    movzx   ecx, word [rsi]                 ; ClientTicketRequest's two octets)
    mov     [rbx + httpasm_tls13_connection.ticket_request], cx
    movzx   ecx, byte [rsi]                 ; new_session_count
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    jz      .owed_asked
    movzx   ecx, byte [rsi + 1]             ; resumption_count
.owed_asked:
    cmp     edx, ecx
    cmova   edx, ecx                        ; (3: no more than asked for)
.owed_set:
    mov     [rbx + httpasm_tls13_connection.tickets_owed], dl
.owed_done:
    ret

; .psk: the hello at r12/r13 (its extensions in the frame), the transcript as it stands before
; the hello joins it: the PSK the hello offers, judged (4.3.11, 4e). When .psk_possible, its
; identities are walked in order and the first that is ours is taken - opened (tls/ticket.asm's
; ha_tls_ticket_open, or the caller's ticket_take), of the suite's hash, issued under this
; hello's server_name (4f: RFC 6066 3), unexpired by our clock, within its chain's seven days,
; and with a client certificate behind it when the configuration requires one; the others are
; passed over unopened past that (4.3.11: unknown PSKs SHOULD be ignored, and only one binder is
; checked). Its binder is computed over the transcript and the hello cut before the binders
; (4.3.11.2) and compared with the client's in constant time (decrypt_error: 4.3.11-11#2, one
; that does not validate); then TF_RESUMED, its index at SV_PSK, the early secret at SV_EARLY,
; the ticket's flags and client leaf kept (httpasm_tls13_resumed), and 0-RTT accepted when 4.3.10
; and 8 allow it (.early). None taken: SV_PSK -1, a full handshake. -> eax = 0, or minus an
; alert. The ticket's state (its PSK) is wiped before the return. Called from the body (rsp 8
; below 16-aligned: realigned here); keeps r12, r13.
.psk:
    push    r14
    push    r15
    sub     rsp, 8
    mov     qword [rbp + SV_PSK], -1
    call    .psk_possible
    jnc     .psk_out
    call    ha_tls_now
    mov     [rbp + SV_NOW], rax
    test    rax, rax
    jz      .psk_out                        ; (a clock that cannot be read: no PSK judged)
    ; OfferedPsks (the reader checked its syntax): identities<7..2^16-1>, then binders
    mov     rsi, [rbp + SV_DATA + HTTPASM_TLS_EXT_PRE_SHARED_KEY * 8]
    movzx   eax, word [rsi]
    xchg    al, ah
    lea     rcx, [rsi + 2]
    mov     [rbp + SV_WALK], rcx
    lea     rcx, [rsi + 2 + rax]
    mov     [rbp + SV_WALK_END], rcx
    mov     qword [rbp + SV_INDEX], 0
.psk_next:
    mov     r14, [rbp + SV_WALK]
    cmp     r14, [rbp + SV_WALK_END]
    jae     .psk_out                        ; none of ours: a full handshake
    movzx   r15d, word [r14]
    rol     r15w, 8                         ; the identity's octets (the reader's check: 1 at least)
    mov     eax, [r14 + 2 + r15]
    bswap   eax
    mov     [rbp + SV_AGE], rax             ; its obfuscated_ticket_age
    lea     rax, [r14 + 2 + r15 + 4]
    mov     [rbp + SV_WALK], rax            ; the next identity
    ; ours? the engine's own sealed ticket, or the caller's store's identity
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     r8, [rax + httpasm_tls13_server_config.ticket_take]
    test    r8, r8
    jz      .psk_sealed
    mov     rdi, [rax + httpasm_tls13_server_config.ticket_context]   ; take(context, identity,
    lea     rsi, [r14 + 2]                  ; length, state)
    mov     rdx, r15
    lea     rcx, [rbp + SV_TICKET]
    call    r8
    test    eax, eax
    jnz     .psk_skip
    ; (the store's state: its fields before the PSK steer the handshake, as a sealed one's do)
    lea     rax, [rbp + SV_TICKET]
    HA_DECLASSIFY_MEM rax, httpasm_tls13_ticket_state.psk
    cmp     byte [rbp + SV_TICKET + httpasm_tls13_ticket_state.version], HTTPASM_TLS_TICKET_VERSION
    jne     .psk_skip
    jmp     .psk_opened
.psk_sealed:
    lea     rdi, [rbp + SV_TICKET]
    lea     rsi, [r14 + 2]
    mov     rdx, r15
    call    ha_tls_ticket_open
    test    eax, eax
    jnz     .psk_skip
.psk_opened:
    ; (M3 step 9) a TLS 1.2 session's state (RFC 5077's ticket, under the same keys or store) is no
    ; TLS 1.3 PSK: its .psk is a master secret and its suite TLS 1.2's (RFC 9846 E.1: no session
    ; crosses versions) - passed over as any identity not ours
    test    byte [rbp + SV_TICKET + httpasm_tls13_ticket_state.flags], HTTPASM_TLS_TICKET_TLS12
    jnz     .psk_skip
    ; (M4 step 4a-2) a QUIC ticket resumes on QUIC only under the QUIC version that issued it
    ; (RFC9369-5-2: a server MUST NOT accept one from another version): its quic_context's last
    ; four octets against the version the connection runs (httpasm_tls13_quic_version). On TCP, or
    ; a TCP ticket on QUIC, no version binds it (resumption alone crosses transports: step 3)
    mov     rax, [rbx + httpasm_tls13_connection.quic]
    test    rax, rax
    jz      .psk_version
    test    byte [rbp + SV_TICKET + httpasm_tls13_ticket_state.flags], HTTPASM_TLS_TICKET_QUIC
    jz      .psk_version
    mov     ecx, [rax + QS_VERSION]
    bswap   ecx
    cmp     ecx, [rbp + SV_TICKET + httpasm_tls13_ticket_state.quic_context + 12]
    jne     .psk_skip
.psk_version:
    ; of the suite's hash (4.3.11: a PSK is bound to its hash; the suite was chosen first)
    movzx   eax, word [rbp + SV_TICKET + httpasm_tls13_ticket_state.suite]
    mov     ecx, HTTPASM_HASH_SHA256
    cmp     eax, HTTPASM_TLS_AES_256_GCM_SHA384
    jne     .psk_hash
    mov     ecx, HTTPASM_HASH_SHA384
.psk_hash:
    movzx   eax, byte [rbx + httpasm_tls13_connection.hash]
    cmp     eax, ecx
    jne     .psk_skip
    ; issued under this hello's server_name (4f, RFC 6066 3: a server MUST NOT resume a session
    ; under another name; a name's case does not count, a hello without a name matches only a
    ; ticket issued without one)
    lea     rsi, [rbp + SV_TICKET + httpasm_tls13_ticket_state.server_name]
    lea     rdi, [rbx + httpasm_tls13_connection.name_hash]
    mov     ecx, 32
    repe    cmpsb
    jne     .psk_skip
    ; unexpired by our clock: issued no more than its lifetime ago (a creation time ahead of
    ; our clock - another server's skew - counts as just issued)
    mov     rax, [rbp + SV_NOW]
    sub     rax, [rbp + SV_TICKET + httpasm_tls13_ticket_state.created]
    jb      .psk_fresh
    mov     ecx, [rbp + SV_TICKET + httpasm_tls13_ticket_state.lifetime]
    imul    rcx, rcx, 1000
    cmp     rax, rcx
    ja      .psk_skip
.psk_fresh:
    ; the full handshake behind the ticket no more than seven days ago (4.7.1-15: a chain of
    ; resumptions does not stretch one authentication further; a time ahead of our clock counts
    ; as now). The tickets we seal never outlive it (ha_tls_tickets_send cuts their lifetimes);
    ; a store's state may (a store keeps and returns what it likes), and this check holds it too
    mov     rax, [rbp + SV_NOW]
    sub     rax, [rbp + SV_TICKET + httpasm_tls13_ticket_state.authenticated]
    jb      .psk_authenticated
    cmp     rax, HTTPASM_TLS_TICKET_LIFETIME_MAX * 1000
    ja      .psk_skip
.psk_authenticated:
    ; (6f) a configuration with a trust store takes a ticket with a client certificate behind it
    ; only when the engine validated that chain (a ticket of a configuration without one, under
    ; shared keys, carries a certificate nobody judged)
    mov     rax, [rbx + httpasm_tls13_connection.config]
    cmp     qword [rax + httpasm_tls13_server_config.trust], 0
    je      .psk_required
    test    byte [rbp + SV_TICKET + httpasm_tls13_ticket_state.flags], HTTPASM_TLS_TICKET_CLIENT_AUTH
    jz      .psk_required
    test    byte [rbp + SV_TICKET + httpasm_tls13_ticket_state.flags], HTTPASM_TLS_TICKET_VERIFIED
    jz      .psk_skip
    ; (8b) and with CT logs only when the engine judged that chain's SCTs compliant (a ticket of a
    ; configuration without them, or of one that judged softly and found them wanting, carries a
    ; certificate whose SCTs nobody vouched for)
    cmp     qword [rax + httpasm_tls13_server_config.ct_logs], 0
    je      .psk_required
    test    byte [rbp + SV_TICKET + httpasm_tls13_ticket_state.flags], HTTPASM_TLS_TICKET_CT
    jz      .psk_skip
.psk_required:
    ; a configuration that requires a client certificate takes only a ticket that carried one
    ; (4.4.2: a resumed handshake asks for none)
    test    dword [rax + httpasm_tls13_server_config.flags], HTTPASM_TLS_CLIENT_AUTH_REQUIRE
    jz      .psk_take
    test    byte [rbp + SV_TICKET + httpasm_tls13_ticket_state.flags], HTTPASM_TLS_TICKET_CLIENT_AUTH
    jnz     .psk_take
.psk_skip:
    inc     qword [rbp + SV_INDEX]
    jmp     .psk_next
.psk_take:
    ; ---- the binder (4.3.11.2): the transcript so far and this hello cut before the binders,
    ; hashed under the suite's hash on a copy of the running context
    lea     rdi, [rbp + SV_COPY]
    lea     rsi, [rbx + httpasm_tls13_connection.transcript]
    mov     ecx, httpasm_sha512_ctx_size
    rep     movsb
    lea     rdi, [rbp + SV_COPY]
    mov     rsi, r12
    mov     rdx, [rbp + SV_WALK_END]
    sub     rdx, r12                        ; Truncate(ClientHello): through its identities
    cmp     byte [rbx + httpasm_tls13_connection.hash], HTTPASM_HASH_SHA384
    je      .psk_384
    call    httpasm_sha256_update
    lea     rdi, [rbp + SV_COPY]
    lea     rsi, [rbp + SV_HASH]
    call    httpasm_sha256_final
    jmp     .psk_hashed
.psk_384:
    call    httpasm_sha512_update           ; (SHA-384's update is SHA-512's)
    lea     rdi, [rbp + SV_COPY]
    lea     rsi, [rbp + SV_HASH]
    call    httpasm_sha384_final
.psk_hashed:
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]   ; binder(hash, psk, Hash.length,
    lea     rsi, [rbp + SV_TICKET + httpasm_tls13_ticket_state.psk]   ; resumption, hash, out)
    movzx   edx, byte [rbx + httpasm_tls13_connection.hash_length]
    xor     ecx, ecx
    lea     r8, [rbp + SV_HASH]
    lea     r9, [rbp + SV_BINDER]
    call    httpasm_tls13_binder
    ; the client's binder at this identity's place: the binders list after the identities (the
    ; reader's check: one binder each, of 32 to 255 octets)
    mov     rsi, [rbp + SV_WALK_END]
    add     rsi, 2
    mov     rcx, [rbp + SV_INDEX]
.psk_binder:
    test    rcx, rcx
    jz      .psk_binder_found
    movzx   eax, byte [rsi]
    lea     rsi, [rsi + rax + 1]
    dec     rcx
    jmp     .psk_binder
.psk_binder_found:
    movzx   eax, byte [rsi]
    movzx   ecx, byte [rbx + httpasm_tls13_connection.hash_length]
    cmp     eax, ecx
    jne     .psk_bad                        ; another length cannot validate
    inc     rsi
    mov     [rbp + SV_WALK], rsi            ; (validated below: the replay filter's key, .early)
    xor     eax, eax
    xor     edx, edx
.psk_compare:
    movzx   r8d, byte [rsi + rdx]
    xor     r8b, [rbp + SV_BINDER + rdx]
    or      eax, r8d
    inc     edx
    cmp     edx, ecx
    jb      .psk_compare
    HA_DECLASSIFY rax                       ; (compared whole: only the verdict is public)
    test    eax, eax
    jnz     .psk_bad
    ; ---- taken: the early secret Extract(0, PSK) (7.1); the ticket's facts kept
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    xor     esi, esi
    xor     edx, edx
    lea     rcx, [rbp + SV_TICKET + httpasm_tls13_ticket_state.psk]
    movzx   r8d, byte [rbx + httpasm_tls13_connection.hash_length]
    lea     r9, [rbp + SV_EARLY]
    call    httpasm_tls13_extract
    mov     rax, [rbp + SV_INDEX]
    mov     [rbp + SV_PSK], rax
    or      dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    mov     al, [rbp + SV_TICKET + httpasm_tls13_ticket_state.flags]
    mov     [rbx + httpasm_tls13_connection.resumed_flags], al
    test    al, HTTPASM_TLS_TICKET_VERIFIED ; (6f) the client's chain validated behind it
    jz      .psk_verified
    mov     byte [rbx + httpasm_tls13_connection.verified], 2
.psk_verified:
    mov     rax, [rbp + SV_TICKET + httpasm_tls13_ticket_state.authenticated]
    mov     [rbx + httpasm_tls13_connection.authenticated], rax   ; (carried into new tickets)
    lea     rdi, [rbx + httpasm_tls13_connection.resumed_leaf]
    lea     rsi, [rbp + SV_TICKET + httpasm_tls13_ticket_state.client_leaf]
    mov     ecx, 32
    rep     movsb
    call    .early
.psk_out:
    xor     eax, eax
.psk_done:
    ; the ticket's state wiped (its PSK), whatever the outcome
    mov     r8d, eax
    lea     rdi, [rbp + SV_TICKET]
    xor     eax, eax
    mov     ecx, HTTPASM_TLS_TICKET_STATE
    rep     stosb
    mov     eax, r8d
    add     rsp, 8
    pop     r15
    pop     r14
    ret
.psk_bad:
    mov     eax, -HTTPASM_TLS_ALERT_DECRYPT_ERROR   ; (4.3.11-11#2: a binder that does not validate)
    jmp     .psk_done

; .early: a PSK just taken (SV_TICKET its state, SV_INDEX its place, SV_AGE its obfuscated age,
; SV_WALK the client's binder, validated): 0-RTT accepted - TF_EARLY_ACCEPTED, TF_SKIP_EARLY
; cleared, .early_limit the lesser of the ticket's allowance and ours - when everything RFC 9846
; 4.3.10 and 8 ask holds: the client offered it in this (first) hello, for its first identity;
; this configuration allows 0-RTT; the ticket was issued with it, under this very suite and the
; protocol just chosen (4.3.10: the version, the suite, "the selected ALPN protocol, if any" -
; 4f: the ticket's hash of it, zeros for none, against .alpn_hash); and the hello is fresh and
; not seen before (the replay filter, keyed by the binder: 8.2, 8.3), or the tickets are the
; caller's store's, whose single use is its guarantee (8.1). A refusal is quiet: the early data
; is skipped (4.3.10's first way). Called from .psk (rsp 8 below 16-aligned here: realigned for
; its call); keeps r12-r15.
.early:
    test    dword [rbx + httpasm_tls13_connection.flags], TF_EARLY_OFFERED
    jz      .early_no
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RETRIED
    jnz     .early_no                       ; (never: a second hello's early_data is refused)
    cmp     qword [rbp + SV_INDEX], 0
    jne     .early_no                       ; the first identity's alone (4.3.10)
    lea     rsi, [rbp + SV_TICKET + httpasm_tls13_ticket_state.alpn]
    lea     rdi, [rbx + httpasm_tls13_connection.alpn_hash]
    mov     ecx, 32
    repe    cmpsb
    jne     .early_no                       ; another protocol than the ticket's (or one, or none)
    ; (M4 step 3) 0-RTT crosses no transport: on QUIC, a ticket issued over QUIC under this very
    ; early-data context (RFC 9001 4.6.2: 0-RTT taken only where what it relies on - the server's
    ; transport parameters and settings, RFC 9000 7.4.1 - still holds; the context's hash says
    ; so); on TCP never a QUIC ticket's (its early data would be QUIC packets' terms read as TLS
    ; records'). The resumption itself stands either way: only 0-RTT is refused
    mov     al, [rbp + SV_TICKET + httpasm_tls13_ticket_state.flags]
    and     eax, HTTPASM_TLS_TICKET_QUIC
    mov     rdx, [rbx + httpasm_tls13_connection.quic]
    test    rdx, rdx
    jz      .early_tcp
    test    eax, eax
    jz      .early_no
    movdqu  xmm0, [rbp + SV_TICKET + httpasm_tls13_ticket_state.quic_context]
    movdqu  xmm1, [rdx + QS_CONTEXT]
    pcmpeqb xmm0, xmm1
    pmovmskb ecx, xmm0
    and     ecx, 0x0FFF                     ; the hash's 12 octets (the version, last, matched in
    cmp     ecx, 0x0FFF                     ; the PSK walk)
    jne     .early_no                       ; another context: the server's settings changed
    jmp     .early_transport
.early_tcp:
    test    eax, eax
    jnz     .early_no
.early_transport:
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     ecx, [rax + httpasm_tls13_server_config.max_early_data]
    test    ecx, ecx
    jz      .early_no
    test    byte [rbp + SV_TICKET + httpasm_tls13_ticket_state.flags], HTTPASM_TLS_TICKET_EARLY_DATA
    jz      .early_no
    movzx   edx, word [rbp + SV_TICKET + httpasm_tls13_ticket_state.suite]
    cmp     dx, [rbx + httpasm_tls13_connection.suite]
    jne     .early_no
    mov     edx, [rbp + SV_TICKET + httpasm_tls13_ticket_state.max_early_data]
    cmp     ecx, edx
    cmova   ecx, edx
    mov     [rbx + httpasm_tls13_connection.early_limit], ecx
    ; the expected arrival: the ticket's creation plus the client's age of it, the obfuscation
    ; undone mod 2^32 (8.3)
    mov     ecx, [rbp + SV_AGE]
    sub     ecx, [rbp + SV_TICKET + httpasm_tls13_ticket_state.age_add]
    add     rcx, [rbp + SV_TICKET + httpasm_tls13_ticket_state.created]
    mov     rdi, [rax + httpasm_tls13_server_config.replay]
    test    rdi, rdi
    jnz     .replay_filter
    ; a store's single use stands for the filter's memory, not for its freshness check (8.3,
    ; M2 step 6c): the expected arrival within TE_FRESHNESS of now, either side, or 1-RTT
    mov     rdx, [rbp + SV_NOW]
    sub     rdx, rcx                        ; now - expected, signed
    mov     rsi, rdx
    neg     rsi
    cmovs   rsi, rdx                        ; |now - expected| (INT64_MIN stays huge: refused)
    cmp     rsi, TE_FRESHNESS
    ja      .early_no
    jmp     .early_yes
.replay_filter:
    mov     rsi, [rbp + SV_WALK]            ; check(filter, binder, Hash.length, expected, now)
    movzx   edx, byte [rbx + httpasm_tls13_connection.hash_length]
    mov     r8, [rbp + SV_NOW]
    sub     rsp, 8
    call    httpasm_tls13_replay_check
    add     rsp, 8
    test    eax, eax
    jnz     .early_no                       ; stale, early, seen, or the filter full: 1-RTT
.early_yes:
    or      dword [rbx + httpasm_tls13_connection.flags], TF_EARLY_ACCEPTED
    and     dword [rbx + httpasm_tls13_connection.flags], ~TF_SKIP_EARLY
    mov     dword [rbx + httpasm_tls13_connection.early_count], 0
    ret
.early_no:
    mov     dword [rbx + httpasm_tls13_connection.early_limit], 0
    ret

; .encrypted_extensions: EncryptedExtensions (4.4.1) built at SV_MESSAGE -> rax = its octets:
; supported_groups (the configuration's list, 4.3.7), record_size_limit (2^14 + 1) when the
; client sent one, server_name empty when the client named one and no ticket's PSK was taken (RFC
; 6066 3's acknowledgment: the name served its configuration; "When resuming a session, the
; server MUST NOT include a server_name extension in the server hello" - TLS 1.3 moved the
; acknowledgment from the ServerHello to EncryptedExtensions, so a resumption sends none, as
; BoringSSL and rustls do and BoGo's runner requires: the name was judged when the session was
; made, and the ticket is bound to it. RFC 8448's resumed trace and OpenSSL acknowledge on a
; resumption too: M2 step 6c chose the reading no client can refuse), the protocol chosen (RFC
; 7301 3.1: one name; 4f), early_data when we take its 0-RTT and ticket_request's count when it
; asked (4e). 325 octets at most (SV_MESSAGE's room: 16 groups, a name of 255). (M4 step 3) On a
; QUIC connection no record_size_limit (QUIC has no records: none is asked for), and our
; transport parameters last - their header written at SV_QUIC_HEADER, the parameters put after
; it by the caller, both counted in the message's lengths here (rdx still the retry list's
; octets alone). A leaf: clobbers rax, rcx, rdx, rsi, rdi, r8, r9.
.encrypted_extensions:
    lea     rdi, [rbp + SV_MESSAGE + 6]     ; past the header and the extensions' length
    mov     word [rdi], 0x0A00              ; supported_groups: 00 0a
    mov     rsi, [rbx + httpasm_tls13_connection.config]
    mov     ecx, [rsi + httpasm_tls13_server_config.group_count]
    lea     eax, [rcx * 2]                  ; named_group_list's octets
    lea     edx, [rax + 2]
    xchg    dl, dh
    mov     [rdi + 2], dx                   ; extension_data's length
    xchg    al, ah
    mov     [rdi + 4], ax
    add     rdi, 6
    xor     edx, edx
.ee_group:
    movzx   eax, word [rsi + httpasm_tls13_server_config.groups + rdx * 2]
    xchg    al, ah
    mov     [rdi], ax
    add     rdi, 2
    inc     edx
    cmp     edx, ecx
    jb      .ee_group
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_RECORD_SIZE_LIMIT
    jnc     .ee_name
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    jne     .ee_name                        ; (QUIC: no records to limit)
    mov     dword [rdi], 0x02001C00         ; record_size_limit: 00 1c 00 02
    mov     word [rdi + 2 + 2], 0x0140      ; 40 01: 2^14 + 1, the most TLS 1.3 allows
    add     rdi, 6
.ee_name:
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_SERVER_NAME
    jnc     .ee_alpn
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    jnz     .ee_alpn                        ; resuming: no acknowledgment (RFC 6066 3)
    mov     dword [rdi], 0                  ; server_name: 00 00 00 00
    add     rdi, 4
.ee_alpn:
    ; the protocol chosen (4f): ProtocolNameList with its one name
    mov     rsi, [rbx + httpasm_tls13_connection.alpn]
    test    rsi, rsi
    jz      .ee_early
    movzx   ecx, byte [rsi]                 ; the name's octets
    mov     word [rdi], 0x1000              ; application_layer_protocol_negotiation: 00 10
    lea     eax, [rcx + 3]
    xchg    al, ah
    mov     [rdi + 2], ax                   ; extension_data's octets
    lea     eax, [rcx + 1]
    xchg    al, ah
    mov     [rdi + 4], ax                   ; ProtocolNameList's
    add     rdi, 6
    inc     ecx
    rep     movsb                           ; the name, its length octet first
.ee_early:
    ; early_data, empty, when we take the client's 0-RTT (4.3.10; 4e), after the others (RFC
    ; 8448's server's order)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_EARLY_ACCEPTED
    jz      .ee_tickets
    mov     dword [rdi], 0x00002A00         ; early_data: 00 2a 00 00
    add     rdi, 4
.ee_tickets:
    ; ticket_request's answer (RFC 9149 3: a server that uses the client's request MUST send
    ; it): how many tickets we will send
    test    dword [rbx + httpasm_tls13_connection.flags], TF_TICKET_REQUEST
    jz      .ee_ech
    mov     dword [rdi], 0x01003A00         ; ticket_request: 00 3a 00 01
    movzx   eax, byte [rbx + httpasm_tls13_connection.tickets_owed]
    mov     [rdi + 4], al                   ; expected_count
    add     rdi, 5
.ee_ech:
    ; (4f5) ECH offered and not accepted, with keys of ours: our retry configs (RFC 9849 7.1),
    ; last; the list itself the caller puts after this part (its octets in rdx)
    xor     r8d, r8d
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_OFFERED
    jz      .ee_done
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_ACCEPTED
    jnz     .ee_done
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     r8, [rax + httpasm_tls13_server_config.ech_retry_length]
    mov     word [rdi], 0x0DFE              ; encrypted_client_hello: fe 0d
    mov     eax, r8d
    xchg    al, ah
    mov     [rdi + 2], ax                   ; its data: the ECHConfigList, its own length within
    add     rdi, 4
.ee_done:
    ; (M4 step 3) QUIC's transport parameters: their header at SV_QUIC_HEADER (00 39, their
    ; octets), and header and parameters counted in the lengths below (r9: 0 on TCP)
    xor     r9d, r9d
    mov     rax, [rbx + httpasm_tls13_connection.quic]
    test    rax, rax
    jz      .ee_measured
    mov     r9, [rax + QS_PARAMS_LENGTH]
    mov     word [rbp + SV_QUIC_HEADER], 0x3900  ; 00 39
    mov     eax, r9d
    xchg    al, ah
    mov     [rbp + SV_QUIC_HEADER + 2], ax
    add     r9, 4
.ee_measured:
    lea     rax, [rbp + SV_MESSAGE]
    sub     rdi, rax                        ; the message's part in SV_MESSAGE
    lea     edx, [rdi + r8 - 6]
    add     edx, r9d
    xchg    dl, dh
    mov     [rax + 4], dx                   ; the extensions' length (the retry list's within)
    lea     edx, [rdi + r8 - 4]
    add     edx, r9d
    bswap   edx
    mov     dl, HTTPASM_TLS_ENCRYPTED_EXTENSIONS
    mov     [rax], edx
    mov     rax, rdi
    mov     rdx, r8                         ; -> the retry list's octets, put after this part
    ret

; .ech: (4f5, RFC 9849 7) the hello's encrypted_client_hello, after httpasm_tls13_hello_read read
; the hello at r12 (r13 octets) into SV_HELLO. Outer, with ECH keys configured: a first hello's
; payload opened by the key its config_id names (ha_tls_ech_open; none opens it: rejected, the
; outer hello goes on, TF_ECH_OFFERED asking for retry configs in EncryptedExtensions); a
; second's by the first's context when the first was accepted (7.1.1); ClientHelloInner rebuilt
; in the ECH span's area A (ha_tls_ech_inner), read into SV_HELLO in its place, r12 and r13 then
; the inner hello's - what the rest of the call answers - with its own rules: its
; encrypted_client_hello of type inner, no TLS 1.2 or older offered (illegal_parameter). Inner,
; straight off the network: illegal_parameter with keys (7: a shared-mode server), ignored
; without (we play no ECH role then). Without the extension, a second hello after an accepted
; first is missing_extension (7.1.1). -> eax = 0, or minus an alert. Called from the body (rsp 8
; below 16-aligned: realigned for the calls); keeps rbx, rbp, r14, r15.
.ech:
    sub     rsp, 8
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_ENCRYPTED_CLIENT_HELLO
    jnc     .ech_absent
    mov     rsi, [rbp + SV_DATA + HTTPASM_TLS_EXT_ENCRYPTED_CLIENT_HELLO * 8]
    mov     rax, [rbx + httpasm_tls13_connection.config]
    cmp     qword [rax + httpasm_tls13_server_config.ech_key_count], 0
    je      .ech_none                       ; no keys: a GREASE extension to us, or not ours
    cmp     byte [rsi], 1
    je      .ech_illegal                    ; an inner hello off the network (7)
    or      dword [rbx + httpasm_tls13_connection.flags], TF_ECH_OFFERED
    xor     edi, edi                        ; a first hello: the keys tried
    cmp     dword [rbx + httpasm_tls13_connection.state], TS_WAIT_CH2
    jne     .ech_open
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_ACCEPTED
    jz      .ech_none                       ; rejected at the first: the second not opened (7.1.1)
    mov     edi, 1
.ech_open:
    xchg    rdi, rsi                        ; rdi = the extension's data, esi = first or second
    mov     rdx, r12
    mov     rcx, r13
    call    ha_tls_ech_open
    test    rax, rax
    jns     .ech_inner
    cmp     rax, -1
    jne     .ech_done                       ; a second hello's alert
    jmp     .ech_none                       ; a first hello no key opened: rejected
.ech_inner:
    ; ClientHelloInner from EncodedClientHelloInner (area B) and the outer hello, into area A
    mov     rdi, [rbx + httpasm_tls13_connection.ech]
    add     rdi, ES_A
    mov     r9, [rbx + httpasm_tls13_connection.ech_capacity]
    lea     rsi, [rdi + r9]                 ; area B
    mov     rdx, rax
    mov     rcx, r12
    mov     r8, r13
    call    ha_tls_ech_inner
    test    rax, rax
    js      .ech_done
    mov     r12, [rbx + httpasm_tls13_connection.ech]
    add     r12, ES_A
    mov     r13, rax
    ; the inner hello read in the outer's place: its own rules from here
    lea     rdi, [rbp + SV_HELLO]
    mov     esi, HTTPASM_TLS_CLIENT_HELLO
    lea     rdx, [r12 + 4]
    lea     rcx, [r13 - 4]
    call    httpasm_tls13_hello_read
    test    eax, eax
    jnz     .ech_done
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_ENCRYPTED_CLIENT_HELLO
    jnc     .ech_illegal                    ; no encrypted_client_hello of type inner (7.1)
    mov     rsi, [rbp + SV_DATA + HTTPASM_TLS_EXT_ENCRYPTED_CLIENT_HELLO * 8]
    cmp     byte [rsi], 1
    jne     .ech_illegal
    ; TLS 1.2 or older not offered (7.1): every version of supported_versions 0x0304 and up, or
    ; GREASE (a high octet other than 03); none: illegal_parameter too (it offers 1.2 alone)
    bt      qword [rbp + SV_PRESENT], HTTPASM_TLS_EXT_SUPPORTED_VERSIONS
    jnc     .ech_illegal
    mov     rsi, [rbp + SV_DATA + HTTPASM_TLS_EXT_SUPPORTED_VERSIONS * 8]
    movzx   ecx, byte [rsi]                 ; (pairs: the reader checked them)
    inc     rsi
.ech_version:
    test    ecx, ecx
    jz      .ech_accepted
    movzx   eax, word [rsi]
    xchg    al, ah
    add     rsi, 2
    sub     ecx, 2
    cmp     ah, 0x03
    jne     .ech_version                    ; not TLS's (GREASE: 0x?A?A)
    cmp     al, 0x03
    jbe     .ech_illegal                    ; 0x0300-0x0303: SSL 3.0 to TLS 1.2
    jmp     .ech_version
.ech_accepted:
    or      dword [rbx + httpasm_tls13_connection.flags], TF_ECH_ACCEPTED
.ech_none:
    ; the state httpasm_tls13_ech reports (.ech_state: the C ABI's value + 1, 0 undecided):
    ; accepted; rejected (an outer hello with keys of ours that none opened: retry configs owed);
    ; or none
    mov     al, HTTPASM_TLS_ECH_NONE + 1
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_OFFERED
    jz      .ech_settled
    mov     al, HTTPASM_TLS_ECH_REJECTED + 1
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_ACCEPTED
    jz      .ech_settled
    mov     al, HTTPASM_TLS_ECH_ACCEPTED + 1
.ech_settled:
    mov     [rbx + httpasm_tls13_connection.ech_state], al
    xor     eax, eax
    jmp     .ech_done
.ech_absent:
    cmp     dword [rbx + httpasm_tls13_connection.state], TS_WAIT_CH2
    jne     .ech_none                       ; a first hello without one: none
    xor     eax, eax
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_ACCEPTED
    jz      .ech_done
    mov     eax, -HTTPASM_TLS_ALERT_MISSING_EXTENSION   ; accepted, then a second hello without it
    jmp     .ech_done
.ech_illegal:
    mov     eax, -HTTPASM_TLS_ALERT_ILLEGAL_PARAMETER
.ech_done:
    add     rsp, 8
    ret

; .take_certificate: r12 = the client's Certificate message (header and body), r13 = its octets,
; rsi = the context our request carried, rdx = its octets (0 for the main handshake's): the
; message read (httpasm_tls13_certificate_read), its context the request's exactly (4.5.1:
; illegal_parameter otherwise), each entry judged (tls/sign.asm's ha_tls_peer_leaf), and its
; certificate_list kept in the peer-chain span with .peer_length, .peer_count and TF_PEER_CHAIN
; (a later answer replaces an earlier chain), and with a trust store (6f) the chain validated
; (tls/verify.asm's ha_tls_peer_validate: .verified 1, or its reason's alert; an empty list clears
; .verified) -> eax = 1 with certificates, 0 for an empty list (the client declined), or minus
; an alert. The state and the transcript are the caller's. Called
; from the body (one push with the return address: rsp 16-aligned for the calls); keeps r12, r13,
; r14 and r15.
.take_certificate:
    push    r14
    mov     [rbp + SV_EXPECT], rsi
    mov     [rbp + SV_EXPECT_LENGTH], rdx
    lea     rdi, [r12 + 4]                  ; read(body, length, &context, &n, &list, &n)
    lea     rsi, [r13 - 4]
    lea     rdx, [rbp + SV_CONTEXT]
    lea     rcx, [rbp + SV_CONTEXT_LENGTH]
    lea     r8, [rbp + SV_LIST]
    lea     r9, [rbp + SV_LIST_LENGTH]
    call    httpasm_tls13_certificate_read
    test    rax, rax
    js      .take_done                      ; (eax: minus its alert)
    mov     r14, rax                        ; the entries
    mov     rcx, [rbp + SV_CONTEXT_LENGTH]
    cmp     rcx, [rbp + SV_EXPECT_LENGTH]
    jne     .take_illegal
    mov     rsi, [rbp + SV_CONTEXT]
    mov     rdi, [rbp + SV_EXPECT]
    repe    cmpsb                           ; (no octets: ZF still the length compare's)
    jne     .take_illegal
    test    r14, r14
    jz      .take_empty
    mov     rsi, [rbp + SV_LIST]
    mov     rdx, [rbp + SV_LIST_LENGTH]
    call    ha_tls_peer_leaf
    test    eax, eax
    jnz     .take_done
    ; kept: the message lies in the caller's record or the reassembly span, neither of which lasts
    mov     rcx, [rbp + SV_LIST_LENGTH]
    cmp     rcx, [rbx + httpasm_tls13_connection.peer_capacity]
    ja      .take_internal                  ; (never: the message was within max_message, the
                                            ; span's size, both server_init's)
    mov     [rbx + httpasm_tls13_connection.peer_length], rcx
    mov     [rbx + httpasm_tls13_connection.peer_count], r14d
    mov     rdi, [rbx + httpasm_tls13_connection.peer]
    mov     rsi, [rbp + SV_LIST]
    rep     movsb
    or      dword [rbx + httpasm_tls13_connection.flags], TF_PEER_CHAIN
    ; (6f) with a trust store the client's chain is judged here, before its CertificateVerify -
    ; a path to an anchor under clientAuth (tls/verify.asm) - or the reason's alert
    call    ha_tls_peer_validate
    test    eax, eax
    jnz     .take_done
    mov     eax, 1
    jmp     .take_done
.take_empty:
    mov     qword [rbx + httpasm_tls13_connection.peer_length], 0
    mov     dword [rbx + httpasm_tls13_connection.peer_count], 0
    or      dword [rbx + httpasm_tls13_connection.flags], TF_PEER_CHAIN
    mov     byte [rbx + httpasm_tls13_connection.verified], 0   ; (6f: no chain, no verdict -
                                            ; a post-handshake decline replaces a validated one)
    and     byte [rbx + httpasm_tls13_connection.staple], ~(TS_CT_JUDGED | TS_CT_COMPLIANT)
                                            ; (8b: nor a CT verdict - httpasm_tls13_peer_ct's 0)
    xor     eax, eax
    jmp     .take_done
.take_illegal:
    mov     eax, -HTTPASM_TLS_ALERT_ILLEGAL_PARAMETER
    jmp     .take_done
.take_internal:
    mov     eax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
.take_done:
    pop     r14
    ret

; .inflate: (4g, RFC 8879 4) r12, r13 = a CompressedCertificate, where our requests carry
; compress_certificate (a configuration with .compression: unexpected_message without - we never
; said we take one) -> eax = 0 with r12, r13 its decoded body in the peer-chain span as a
; message's place (r12 = .peer - 4, the header never read; r13 = the body's octets + 4) and the
; message as it came at SV_ORIGINAL (the transcript's: the caller puts it back in r12, r13); or
; minus an alert (tls/compression.asm's ha_tls_compress_take: its rules), r12 and r13 then as they
; were. .take_certificate's copy of the list to the span's start then moves it down over itself:
; a forward copy, safe so. Called from the body (rsp then 8 below 16-aligned: realigned for the
; decoder's call); keeps r14, r15.
.inflate:
    sub     rsp, 8
    mov     rax, [rbx + httpasm_tls13_connection.config]
    cmp     dword [rax + httpasm_tls13_server_config.compression], 0
    je      .inflate_unexpected
    mov     [rbp + SV_ORIGINAL], r12
    mov     [rbp + SV_ORIGINAL_LENGTH], r13
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls_compress_take            ; -> rax = the body's octets at .peer, or minus an alert
    test    rax, rax
    js      .inflated                       ; (eax: minus the alert)
    mov     r12, [rbx + httpasm_tls13_connection.peer]
    sub     r12, 4
    lea     r13, [rax + 4]
    xor     eax, eax
.inflated:
    add     rsp, 8
    ret
.inflate_unexpected:
    mov     eax, -HTTPASM_TLS_ALERT_UNEXPECTED_MESSAGE
    jmp     .inflated

; .put: rsi = octets, rdx = their count: into the transcript and the flight -> eax = 0 or minus
; an alert. Called from the body (rsp then 8 below 16-aligned: realigned here); keeps r12-r15.
.put:
    ; the flight's messages are published as built: our CertificateVerify's signature and our
    ; Finished's verify_data come from secrets, and both go to the peer and into the transcript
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

; .ccs: the one change_cipher_spec record (Appendix E.4) queued -> eax = 0 or minus an alert.
; Realigns as .put does.
.ccs:
    sub     rsp, 8
    mov     esi, HTTPASM_TLS_CONTENT_CHANGE_CIPHER_SPEC
    lea     rdx, [rel sv_ccs]
    mov     ecx, 1
    xor     r8d, r8d
    call    ha_tls_out_plain
    add     rsp, 8
    ret

; .derive / .derive_n: rdx = a label (12 octets; .derive_n: ecx octets), r9 = out: Derive-Secret
; (the connection's .secret, the label, the transcript hash at SV_HASH). Realigns as .put does.
.derive:
    mov     ecx, 12
.derive_n:
    sub     rsp, 8
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    lea     rsi, [rbx + httpasm_tls13_connection.secret]
    lea     r8, [rbp + SV_HASH]
    call    httpasm_tls13_derive_secret
    add     rsp, 8
    ret
.end:
