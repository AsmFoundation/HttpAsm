; =============================================================================
; tls/server12.asm - TLS 1.2's server (M3 step 9b; RFC 5246 7.3 and 7.4, RFC 7627, RFC 8422,
; RFC 5746, RFC 6066 3 and 8, RFC 6962 3.3.1, RFC 7301, RFC 8449, RFC 9846 4.1.3's downgrade
; sentinel): a ClientHello that offered TLS 1.2 and not 1.3 (tls/server.asm decides the version,
; keeps the server name and the client random, runs the SNI callback, then calls
; ha_tls12_server_hello), our flight, and the client's (ha_tls12_server_message, from the
; engine's ha_tls_message whenever the connection is TLS 1.2's).
;
; What we take (docs/DESIGN.md step 9's decisions):
;   - the suite: our TLS 1.3 list's AEADs in our order, each as the TLS 1.2 suite of our key's
;     kind (RFC 8422 5.1.2: ECDHE_ECDSA for an EC or EdDSA key, ECDHE_RSA for an RSA key), the
;     first the client offers (none: handshake_failure); TLS_FALLBACK_SCSV in a TLS 1.2 hello is a
;     fallback from the TLS 1.3 we speak (RFC 7507 3: inappropriate_fallback);
;   - the extended master secret, required (RFC 7627 5.3's SHOULD as RFC 9325 3.5 raises it: a
;     hello without it ends handshake_failure; its data empty, 5.1: decode_error);
;   - renegotiation_info (RFC 5746 3.6): empty in the hello (handshake_failure otherwise) - or
;     TLS_EMPTY_RENEGOTIATION_INFO_SCSV - and answered by ours; a hello with neither goes on
;     (the engine never renegotiates: nothing to protect);
;   - the group: supported_groups required (RFC 8422 5.1.1: an ECC suite's), our order among
;     ECDHE's groups (X25519, X448, the three NIST curves: no hybrid, no finite field), the
;     first the client lists (none: handshake_failure); ec_point_formats, when sent, holding
;     uncompressed (8422 5.1.2: illegal_parameter otherwise), answered by ours;
;   - the signature scheme: signature_algorithms required (RFC 9155: there is no SHA-1 default to
;     fall back on - handshake_failure), the client's order among what our key makes in TLS 1.2's
;     terms (tls/sign.asm's HA_TLS12: ECDSA under any of its three hashes whatever our curve,
;     RSASSA-PSS rsae and PKCS#1 v1.5 for an rsaEncryption key, pss for an RSASSA-PSS one, EdDSA);
;   - the protocol (RFC 7301 3.2), our staple (RFC 6066 8: a CertificateStatus after our
;     Certificate, status_request empty in our ServerHello) and our SCTs (RFC 6962 3.3.1: in our
;     ServerHello's signed_certificate_timestamp) as TLS 1.3's are chosen; record_size_limit
;     counted as TLS 1.2 counts it (RFC 8449 4: the plaintext, 2^14 at most) and answered.
;
; Resumption (RFC 5077; RFC 5246 7.3's Figure 2): tickets alone. A ticket is the session's state
; (httpasm_tls13_ticket_state with HTTPASM_TLS_TICKET_TLS12: the master secret in its PSK's place)
; sealed under the TLS 1.3 ticket keys (tls/ticket.asm), or kept by the configuration's store (its
; identity the ticket) - announced by an empty session_ticket in our ServerHello when the hello
; carried the extension and a ticket can be made, and sent as a NewSessionTicket after the
; client's Finished, before our ChangeCipherSpec (5077 3.3: an empty one when it cannot be made
; after all). A hello's ticket of ours (.resume: judged as TLS 1.3's PSKs - its suite offered and
; still ours, the server name its own, unexpired, within its chain's seven days, its client
; certificate validated where the configuration validates and present where it requires one) is
; an abbreviated handshake: our ServerHello (the hello's session id echoed: 5077 3.4), a renewed
; ticket, our ChangeCipherSpec and Finished, then the client's. Session ids resume nothing: the
; store's identity exists only once the session does - after the ServerHello that would carry an
; id - so our ServerHellos carry none (5246 7.4.1.3: "the session will not be cached"), and
; clients resume by ticket. No TLS 1.3 PSK resumes as a TLS 1.2 session, nor the reverse (RFC
; 9846 E.1: tls/server.asm passes TLS 1.2 states over).
;
; Client authentication (RFC 5246 7.4.4, 7.4.6, 7.4.8): with the configuration's
; HTTPASM_TLS_CLIENT_AUTH_REQUEST or _REQUIRE, a CertificateRequest (tls/sign.asm's
; ha_tls12_request: rsa_sign and ecdsa_sign, the SHA-256 and SHA-384 schemes of ECDSA,
; RSASSA-PSS and PKCS#1 v1.5, no authorities) ends our flight before ServerHelloDone, and the
; transcript runs under both SHA-256 and SHA-384 from the hello on (T2_TWO_HASHES) until the
; client's CertificateVerify is past - its scheme's hash need not be the suite's. The client's
; Certificate (empty: declined, handshake_failure under REQUIRE) is kept in the peer-chain span
; in TLS 1.3's entry form and judged as TLS 1.3's (tls/sign.asm's ha_tls_peer_leaf, tls/verify.asm's
; ha_tls_peer_validate); with certificates its CertificateVerify follows its ClientKeyExchange
; (tls/sign.asm's ha_tls_verify). No EdDSA client keys: their signature covers the handshake's
; messages themselves, which are not kept.
;
; Our flight - ServerHello, Certificate, [CertificateStatus], ServerKeyExchange,
; [CertificateRequest], ServerHelloDone - in plaintext records, built in place where its first
; record's content goes and
; cut into records of 2^14 (ha_tls_out_split); the ServerHello's random ends with RFC 9846 4.1.3's
; sentinel DOWNGRD\x01 (we speak TLS 1.3: a client that offered it learns of the downgrade) - all
; of it drawn under HTTPASM_TLS_TLS12_ONLY instead, a configuration that speaks no TLS 1.3 (a TLS
; 1.3 hello is answered in 1.2 then: tls/server.asm passes 1.3 over). Our
; Certificate is TLS 1.2's form of the configuration's plain message (its entries' extensions and
; empty context left out); the CertificateStatus is the leaf entry's status_request data of the
; stapled variant (RFC 9846 4.4.2.1: the same CertificateStatus structure); the
; ServerKeyExchange's share is made by tls/kex.asm's client-side routine (its private parts kept
; in .kex_private until the client's) and signed over client_random || server_random || the
; parameters (RFC 8422 5.4) as three parts.
;
; The client's flight: ClientKeyExchange (8422 5.7: its point, checked by the group's own code),
; the session hash (7627 3: the transcript through it) and the master secret, both record keys
; (our write key off until our ChangeCipherSpec, its read key until the client's - the engine's
; receive takes that record: tls/engine.asm's .ccs12); then the client's Finished, under its key,
; compared in constant time (decrypt_error); then our ChangeCipherSpec and Finished. After the
; handshake a ClientHello (a renegotiation) is refused with a warning no_renegotiation (RFC 5246
; 7.2.2; RFC 5746 4.4's choice for a server that will not) and reported (TM_RENEGOTIATION: NONE's
; HTTPASM_TLS_EVENT_RENEGOTIATION, which HTTP/2 makes a connection error), anything else
; unexpected_message.
;
; Constant time: the secrets go through tls/kex.asm, the PRF and the record layer, constant time in
; them; the Finished check is an OR of XORs with only its verdict declassified; the message frame
; (the pre-master secret, the transcript's hash, the expected verify_data) is wiped before every
; return, and .kex_private at the ClientKeyExchange whatever its outcome.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "tls/engine.inc"

extern ha_tls_draw
extern ha_tls_transcript_init
extern ha_tls_transcript_add
extern ha_tls_transcript_hash
extern ha_tls_out_free
extern ha_tls_out_plain
extern ha_tls_out_record
extern ha_tls_out_split
extern ha_tls_kex_client_share
extern ha_tls_kex_client_secret
extern ha_tls_sign_parts
extern ha_tls_config_variant
extern ha_tls_alpn_choose
extern ha_tls_alpn_hash
extern ha_tls_keylog
extern ha_tls12_request                     ; (tls/sign.asm: our CertificateRequest, whole)
extern ha_tls_peer_leaf                     ; (the client's chain judged as TLS 1.3's is)
extern ha_tls_peer_validate
extern ha_tls_verify                        ; (its CertificateVerify: the TLS 1.2 branch)
extern ha_tls_now                           ; (tickets: their times, by the configuration's clock)
extern ha_tls_ticket_open                   ; (tls/ticket.asm: TLS 1.3's keys seal ours too)
extern ha_tls_ticket_seal
extern httpasm_tls13_certificate_entry      ; (a ticket's client leaf, read to be hashed: the
                                            ; core's httpasm_sha256, httpasm_core.inc's extern)
extern httpasm_tls12_master_secret
extern httpasm_tls12_finished
extern httpasm_tls12_record_keys

; The hello's extensions, as httpasm_tls13_hello holds them
HX_PRESENT      equ httpasm_tls13_hello.extensions + httpasm_tls_extensions.present
HX_DATA         equ httpasm_tls13_hello.extensions + httpasm_tls_extensions.data
HX_LENGTH       equ httpasm_tls13_hello.extensions + httpasm_tls_extensions.length

; ha_tls12_server_hello's frame (rbp-based)
SH2_MESSAGE     equ 0                       ; the ClientHello, its octets
SH2_LENGTH      equ 8
SH2_FLIGHT      equ 16                      ; the flight's first octet (the ServerHello's), in the output
SH2_SCHEME      equ 24                      ; (dword) the ServerKeyExchange's scheme
SH2_RENEGOTIATE equ 28                      ; (byte) RFC 5746 signaled: our renegotiation_info goes back
SH2_POINTS      equ 29                      ; (byte) ec_point_formats came: ours goes back
SH2_LIMIT       equ 30                      ; (byte) record_size_limit came: ours goes back
SH2_KIND        equ 32                      ; (dword) our key's kind (HTTPASM_KEY_*)
SH2_JOB         equ 48                      ; the ServerKeyExchange's signing job (SJ_SIZE)
SH2_PARTS       equ SH2_JOB + SJ_SIZE       ; its three parts (HA_PART each)
SH2_NOW         equ SH2_PARTS + 3 * HA_PART ; our clock's reading (ms) while a ticket is judged
SH2_WIPE        equ (SH2_NOW + 8 + 15) / 16 * 16    ; from here on wiped before every return:
SH2_TICKET      equ SH2_WIPE                ; a ticket's state, opened (its .psk a master secret)
SH2_HASH        equ SH2_TICKET + HTTPASM_TLS_TICKET_STATE   ; an abbreviated handshake's transcript
                                            ; hash (48 at most)
SH2_FINISHED    equ SH2_HASH + 48           ; and its Finished (16)
SH2_FRAME       equ (SH2_FINISHED + 16 + 15) / 16 * 16     ; (five pushes + this: 16-aligned)
; the flights' measures are tls/engine.inc's TE12_* (tls/config.asm sizes output_min by them too):
; the ServerHello and the CertificateRequest fit their rooms, and an abbreviated handshake's
; ServerHello and ticket fit one record
    times -(TE12_REQUEST_LENGTH + 4 > TE12_REQUEST_ROOM) db 0
    times -(TE12_HELLO + 32 + TE12_TICKET_ROOM > HTTPASM_TLS_PLAINTEXT_MAX) db 0

; ha_tls12_server_message's frame (rbp-based; wiped before every return)
SM2_SECRET      equ 0                       ; the pre-master secret (66 at most: P-521's)
SM2_HASH        equ 80                      ; a transcript hash (48 at most)
SM2_VERIFY      equ 128                     ; the verify_data expected (12)
SM2_MESSAGE     equ 144                     ; a message built: our Finished (16), an alert (2)
SM2_FRAME       equ 176                     ; (five pushes + this: 16-aligned)

section .rodata
s2_ccs:         db 1                        ; ChangeCipherSpec's one octet (RFC 5246 7.1)
; RFC 9846 4.1.3: the last 8 octets of a TLS 1.3 server's random when it negotiates TLS 1.2
s2_downgrade:   db 0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01   ; "DOWNGRD", 1

section .text

; -----------------------------------------------------------------------------
; ha_tls12_server_hello: rbx = the connection (T2_ON set: the hello offered TLS 1.2 and not 1.3,
;   the configuration takes it; .server_name, .name_hash and .client_random set, the SNI
;   callback's configuration chosen), rdi = the ClientHello as httpasm_tls13_hello_read read it,
;   rsi = the message (header and body), rdx = its octets -> eax = 0 with our flight queued - a
;   full handshake's (the state TS12_WAIT_CERT when we asked for the client's certificate,
;   TS12_WAIT_CKE otherwise), or an abbreviated one's through our Finished (a ticket taken:
;   TF_RESUMED, the state TS12_WAIT_CCS) - or minus an alert (the file's header has which).
;   The frame's opened ticket state (a master secret) is wiped before the return. Clobbers the
;   caller-saved registers; rbx kept.
; -----------------------------------------------------------------------------
global ha_tls12_server_hello:function hidden (ha_tls12_server_hello.end - ha_tls12_server_hello)
align 16
ha_tls12_server_hello:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, SH2_FRAME
    mov     rbp, rsp
    mov     r12, rdi                        ; the hello, throughout
    mov     [rbp + SH2_MESSAGE], rsi
    mov     [rbp + SH2_LENGTH], rdx
    mov     dword [rbp + SH2_RENEGOTIATE], 0    ; (RENEGOTIATE, POINTS, LIMIT: none yet)
    ; record_size_limit (RFC 8449 4): TLS 1.2 counts the plaintext, 2^14 at most - a client's
    ; value past it (TLS 1.3's 2^14 + 1, read by tls/server.asm) is 2^14 here; ours goes back
    movzx   eax, word [rbx + httpasm_tls13_connection.peer_limit]
    cmp     eax, HTTPASM_TLS_PLAINTEXT_MAX
    jbe     .limited
    mov     word [rbx + httpasm_tls13_connection.peer_limit], HTTPASM_TLS_PLAINTEXT_MAX
.limited:
    bt      qword [r12 + HX_PRESENT], HTTPASM_TLS_EXT_RECORD_SIZE_LIMIT
    setc    byte [rbp + SH2_LIMIT]
    ; the compression methods: null among them (RFC 5246 7.4.1.2: "this vector MUST contain ...
    ; CompressionMethod.null"; the reader held a hello offering TLS 1.3 to exactly null)
    movzx   ecx, byte [r12 + httpasm_tls13_hello.compression_length]
    mov     rsi, [r12 + httpasm_tls13_hello.compression]
.compression:
    test    ecx, ecx
    jz      .illegal
    cmp     byte [rsi], 0
    je      .compressed
    inc     rsi
    dec     ecx
    jmp     .compression
.compressed:
    ; TLS_FALLBACK_SCSV (RFC 7507 3): a client's retry at a version below its best -
    ; inappropriate_fallback when "the highest protocol version supported by the server is higher
    ; than the version indicated by the client": TLS 1.3, ours - unless the configuration speaks
    ; TLS 1.2 alone (HTTPASM_TLS_TLS12_ONLY: our highest is this hello's 1.2, and the fallback is
    ; no downgrade of ours; M3 step 9d, from BoGo's FallbackSCSV-VersionMatch-TLS12)
    mov     rax, [rbx + httpasm_tls13_connection.config]
    test    dword [rax + httpasm_tls13_server_config.flags], HTTPASM_TLS_TLS12_ONLY
    jnz     .fallback_known
    mov     edx, 0x5600
    call    .offered
    jc      .fallback
.fallback_known:
    ; renegotiation (RFC 5746 3.6): renegotiation_info whose renegotiated_connection is empty -
    ; the one octet 0 - or TLS_EMPTY_RENEGOTIATION_INFO_SCSV; another value is an attack's
    ; (handshake_failure); either is answered by ours
    bt      qword [r12 + HX_PRESENT], HTTPASM_TLS_EXT_RENEGOTIATION_INFO
    jnc     .renegotiation_scsv
    cmp     word [r12 + HX_LENGTH + HTTPASM_TLS_EXT_RENEGOTIATION_INFO * 2], 1
    jne     .handshake_failure
    mov     rax, [r12 + HX_DATA + HTTPASM_TLS_EXT_RENEGOTIATION_INFO * 8]
    cmp     byte [rax], 0
    jne     .handshake_failure
    mov     byte [rbp + SH2_RENEGOTIATE], 1
    jmp     .renegotiation_known
.renegotiation_scsv:
    mov     edx, 0x00FF
    call    .offered
    setc    byte [rbp + SH2_RENEGOTIATE]
.renegotiation_known:
    ; the extended master secret (RFC 7627 5.3, RFC 9325 3.5): required; its data empty (5.1)
    bt      qword [r12 + HX_PRESENT], HTTPASM_TLS_EXT_EXTENDED_MASTER_SECRET
    jnc     .handshake_failure
    cmp     word [r12 + HX_LENGTH + HTTPASM_TLS_EXT_EXTENDED_MASTER_SECRET * 2], 0
    jne     .decode

    ; ---- resumption (RFC 5077 3.1, 3.4; RFC 5246 7.3's Figure 2): the hello's session_ticket
    ; carrying a ticket of ours - the store's identity (its ticket_take), else one sealed under our
    ; keys (tls/ticket.asm) - judged as TLS 1.3's PSKs are, and taken: the session's master secret,
    ; suite and facts, an abbreviated handshake. Anything else is a full handshake (5077 3.4: a
    ; ticket the server will not honor gets one). Session ids are not looked up: no session of
    ; ours is cached by one (our ServerHellos carry none), so an id alone resumes nothing.
    call    .resume
    test    eax, eax
    jnz     .answer                         ; (never an alert today: kept for the store's)
    ; the ticket we owe (5077 3.2, 3.3): announced when the hello carried session_ticket (empty: it
    ; asks for one; a ticket: we renew it, or replace one we did not take) and a ticket can be
    ; made - a store, or keys (each with a clock: tls/config.asm refuses either without one)
    bt      qword [r12 + HX_PRESENT], HTTPASM_TLS_EXT_SESSION_TICKET
    jnc     .ticket_known
    mov     rax, [rbx + httpasm_tls13_connection.config]
    cmp     qword [rax + httpasm_tls13_server_config.ticket_store], 0
    jne     .ticket_owed
    cmp     qword [rax + httpasm_tls13_server_config.ticket_keys], 0
    je      .ticket_known
.ticket_owed:
    or      byte [rbx + httpasm_tls13_connection.tls12], T2_TICKET
.ticket_known:
    ; a resumed session's suite is chosen (its own), and nothing is exchanged or signed: the point
    ; formats still judged (a hello's own rule), then the protocol
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    jnz     .points

    ; ---- the suite: our TLS 1.3 list's AEADs in our order, each as our key kind's TLS 1.2 suite
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     rcx, [rax + httpasm_tls13_server_config.key]
    mov     ecx, [rcx + httpasm_private_key.kind]
    mov     [rbp + SH2_KIND], ecx
    xor     r14d, r14d                      ; our list's place
.suite_next:
    mov     rax, [rbx + httpasm_tls13_connection.config]
    cmp     r14d, [rax + httpasm_tls13_server_config.suite_count]
    jae     .handshake_failure
    movzx   eax, word [rax + httpasm_tls13_server_config.suites + r14 * 2]
    inc     r14d
    call    .suite12                        ; -> edx: its TLS 1.2 twin for our key (0: none)
    test    edx, edx
    jz      .suite_next
    mov     r15d, edx
    call    .offered
    jnc     .suite_next
    mov     [rbx + httpasm_tls13_connection.suite], r15w
    mov     byte [rbx + httpasm_tls13_connection.hash], HTTPASM_HASH_SHA256
    mov     byte [rbx + httpasm_tls13_connection.hash_length], 32
    cmp     r15d, HTTPASM_TLS_ECDHE_ECDSA_AES_256_GCM_SHA384
    je      .sha384
    cmp     r15d, HTTPASM_TLS_ECDHE_RSA_AES_256_GCM_SHA384
    jne     .hashed
.sha384:
    mov     byte [rbx + httpasm_tls13_connection.hash], HTTPASM_HASH_SHA384
    mov     byte [rbx + httpasm_tls13_connection.hash_length], 48
.hashed:

    ; ---- the group: supported_groups required (RFC 8422 5.1.1), our order among ECDHE's groups
    bt      qword [r12 + HX_PRESENT], HTTPASM_TLS_EXT_SUPPORTED_GROUPS
    jnc     .handshake_failure
    mov     r14, [r12 + HX_DATA + HTTPASM_TLS_EXT_SUPPORTED_GROUPS * 8]
    movzx   r15d, word [r14]
    rol     r15w, 8                         ; the list's octets (the reader checked its syntax)
    add     r14, 2
    xor     r8d, r8d                        ; our list's place
.group_next:
    mov     rax, [rbx + httpasm_tls13_connection.config]
    cmp     r8d, [rax + httpasm_tls13_server_config.group_count]
    jae     .handshake_failure
    movzx   edx, word [rax + httpasm_tls13_server_config.groups + r8 * 2]
    inc     r8d
    ; ECDHE's groups alone (RFC 8422 5.1.1, RFC 7748): the five a TLS 1.2 key exchange names
    cmp     edx, HTTPASM_TLS_GROUP_SECP256R1
    jb      .group_next
    cmp     edx, HTTPASM_TLS_GROUP_X448
    ja      .group_next
    cmp     edx, HTTPASM_TLS_GROUP_SECP521R1
    jbe     .group_ecdhe                    ; (0x0017-0x0019)
    cmp     edx, HTTPASM_TLS_GROUP_X25519
    jb      .group_next                     ; (0x001A-0x001C: no group of ours)
.group_ecdhe:
    mov     rsi, r14
    mov     ecx, r15d
    call    .find_pair
    jnc     .group_next
    mov     [rbx + httpasm_tls13_connection.group], dx
    ; (M3 step 9d) an ECDSA key's own curve among the client's groups: ECDHE_ECDSA's certificate
    ; "MUST contain an ECDSA- or EdDSA-capable public key ... [on] a curve and point format
    ; supported by the client" (RFC 8422 2.1), which TLS 1.2 says by supported_groups alone - its
    ; schemes bind no curve. Our key's group named in the list, else no suite of ours can be
    ; completed (handshake_failure, as BoringSSL's WRONG_CURVE); RSA and EdDSA keys hold no curve
    mov     eax, [rbp + SH2_KIND]
    mov     edx, HTTPASM_TLS_GROUP_SECP256R1
    cmp     eax, HTTPASM_KEY_P256
    je      .key_curve
    mov     edx, HTTPASM_TLS_GROUP_SECP384R1
    cmp     eax, HTTPASM_KEY_P384
    je      .key_curve
    mov     edx, HTTPASM_TLS_GROUP_SECP521R1
    cmp     eax, HTTPASM_KEY_P521
    jne     .points
.key_curve:
    mov     rsi, r14
    mov     ecx, r15d
    call    .find_pair
    jnc     .handshake_failure
.points:
    ; ec_point_formats (RFC 8422 5.1.2): when sent, a list of one format at least - its length
    ; octet the data's rest (decode_error: the table knows the extension, the reader does not look
    ; into it) - holding uncompressed (0: illegal_parameter without it); answered by ours
    bt      qword [r12 + HX_PRESENT], HTTPASM_TLS_EXT_EC_POINT_FORMATS
    jnc     .points_known
    mov     rsi, [r12 + HX_DATA + HTTPASM_TLS_EXT_EC_POINT_FORMATS * 8]
    movzx   ecx, word [r12 + HX_LENGTH + HTTPASM_TLS_EXT_EC_POINT_FORMATS * 2]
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
    je      .points_found
    dec     ecx
    jnz     .point_next
    jmp     .illegal
.points_found:
    mov     byte [rbp + SH2_POINTS], 1
.points_known:
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    jnz     .protocol                       ; (resumed: nothing signed)

    ; ---- the signature scheme: the client's order among what our key makes in TLS 1.2's terms;
    ; signature_algorithms required (RFC 9155: no SHA-1 default to fall back on)
    bt      qword [r12 + HX_PRESENT], HTTPASM_TLS_EXT_SIGNATURE_ALGORITHMS
    jnc     .handshake_failure
    mov     rsi, [r12 + HX_DATA + HTTPASM_TLS_EXT_SIGNATURE_ALGORITHMS * 8]
    movzx   r14d, word [rsi]
    rol     r14w, 8                         ; the list's octets (checked: pairs, one at least)
    lea     r15, [rsi + 2]
.scheme_next:
    test    r14d, r14d
    jz      .handshake_failure
    movzx   eax, word [r15]
    xchg    al, ah
    call    .scheme_ok
    jc      .scheme_found
    add     r15, 2
    sub     r14d, 2
    jmp     .scheme_next
.scheme_found:
    mov     [rbp + SH2_SCHEME], eax
    mov     [rbx + httpasm_tls13_connection.scheme], ax

.protocol:
    ; ---- the protocol (RFC 7301 3.2): our first the client offers; none in common,
    ; no_application_protocol; no list of ours, or none from the client, no protocol (a resumed
    ; connection's too: 7301 3.1, ALPN is the connection's, not the session's)
    mov     qword [rbx + httpasm_tls13_connection.alpn], 0
    bt      qword [r12 + HX_PRESENT], HTTPASM_TLS_EXT_ALPN
    jnc     .alpn_chosen
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     rdi, [rax + httpasm_tls13_server_config.alpn]
    test    rdi, rdi
    jz      .alpn_chosen
    mov     esi, [rax + httpasm_tls13_server_config.alpn_length]
    mov     rdx, [r12 + HX_DATA + HTTPASM_TLS_EXT_ALPN * 8]
    movzx   ecx, word [rdx]
    xchg    cl, ch                          ; ProtocolNameList's octets (the reader's check: whole)
    add     rdx, 2
    call    ha_tls_alpn_choose
    test    rax, rax
    jz      .no_protocol
    mov     [rbx + httpasm_tls13_connection.alpn], rax
.alpn_chosen:
    lea     rdi, [rbx + httpasm_tls13_connection.alpn_hash]   ; (what a ticket binds; zeros: none)
    mov     rsi, [rbx + httpasm_tls13_connection.alpn]
    call    ha_tls_alpn_hash
    ; a resumed connection sends no Certificate - so no staple and no SCTs (RFC 6962 3.3.1: the
    ; server "is not expected to ... include the extension" when it resumes) - and asks for none
    ; (RFC 5246 7.3's Figure 2: no CertificateRequest in an abbreviated handshake)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    jnz     .asked
    ; ---- our staple (RFC 6066 8: asked by status_request naming ocsp, sent as CertificateStatus)
    ; and our SCTs (RFC 6962 3.3.1: asked by signed_certificate_timestamp, sent in our ServerHello)
    and     byte [rbx + httpasm_tls13_connection.staple], ~(TS_OWN | TS_CT_OWN)
    bt      qword [r12 + HX_PRESENT], HTTPASM_TLS_EXT_STATUS_REQUEST
    jnc     .staple_chosen
    mov     rsi, [r12 + HX_DATA + HTTPASM_TLS_EXT_STATUS_REQUEST * 8]
    cmp     byte [rsi], 1                   ; (xc_status checked one octet at least)
    jne     .staple_chosen
    mov     rax, [rbx + httpasm_tls13_connection.config]
    cmp     qword [rax + httpasm_tls13_server_config.stapled], 0
    je      .staple_chosen
    or      byte [rbx + httpasm_tls13_connection.staple], TS_OWN
.staple_chosen:
    bt      qword [r12 + HX_PRESENT], HTTPASM_TLS_EXT_SCT
    jnc     .scts_chosen
    mov     rax, [rbx + httpasm_tls13_connection.config]
    cmp     qword [rax + httpasm_tls13_server_config.scts], 0
    je      .scts_chosen
    or      byte [rbx + httpasm_tls13_connection.staple], TS_CT_OWN
.scts_chosen:

    ; ---- client authentication (RFC 5246 7.4.4): asked when the configuration asks (REQUEST or
    ; REQUIRE; POST is TLS 1.3's post-handshake request alone, which TLS 1.2 lacks) and the
    ; connection has the peer-chain span to keep the client's chain in (a configuration edited
    ; after server_init to ask has none: nothing asked, as TLS 1.3's flight does). The transcript
    ; then runs under both hashes (T2_TWO_HASHES, set before its init): the client's
    ; CertificateVerify may sign under SHA-256 or SHA-384 whatever the suite's PRF hash is
    mov     rax, [rbx + httpasm_tls13_connection.config]
    test    dword [rax + httpasm_tls13_server_config.flags], HTTPASM_TLS_CLIENT_AUTH_REQUEST | HTTPASM_TLS_CLIENT_AUTH_REQUIRE
    jz      .asked
    cmp     qword [rbx + httpasm_tls13_connection.peer], 0
    je      .asked
    or      dword [rbx + httpasm_tls13_connection.flags], TF_ASKED
    or      byte [rbx + httpasm_tls13_connection.tls12], T2_TWO_HASHES
.asked:

    ; ---- the transcript: the suite's hash (and with T2_TWO_HASHES the other), from this hello
    call    ha_tls_transcript_init
    mov     rsi, [rbp + SH2_MESSAGE]
    mov     rdx, [rbp + SH2_LENGTH]
    call    ha_tls_transcript_add

    ; ---- the flight's room: every message at its longest (the plain Certificate bounds TLS
    ; 1.2's form, .stapled the CertificateStatus) and a record header a 2^14 octets - or an
    ; abbreviated handshake's whole flight (TE12_RESUMED_FLIGHT); the configuration's output_min
    ; holds either (tls/config.asm, by the same measures: only a caller that left output untaken
    ; meets less)
    mov     r14d, TE12_RESUMED_FLIGHT
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    jnz     .room_measured
    mov     rdi, [rbx + httpasm_tls13_connection.config]
    xor     eax, eax
    call    ha_tls_config_variant           ; -> rdx: the plain message's octets
    mov     rax, [rbx + httpasm_tls13_connection.config]
    lea     r14, [rdx + TE12_HELLO + TE12_EXCHANGE + TE12_REQUEST_ROOM]
    add     r14, [rax + httpasm_tls13_server_config.stapled]
    add     r14, [rax + httpasm_tls13_server_config.scts_length]
    mov     rax, r14
    shr     rax, 14
    lea     rax, [rax * 4 + rax + HTTPASM_TLS_RECORD_HEADER]
    add     r14, rax                        ; the records' headers
.room_measured:
    xor     edx, edx
    call    ha_tls_out_free
    cmp     rax, r14
    jb      .internal
    mov     r13, [rbx + httpasm_tls13_connection.output]
    add     r13, [rbx + httpasm_tls13_connection.output_end]
    add     r13, HTTPASM_TLS_RECORD_HEADER  ; where the first record's content goes
    mov     [rbp + SH2_FLIGHT], r13

    ; ---- ServerHello (RFC 5246 7.4.1.3): 0x0303, our random, the session id - the hello's echoed
    ; when we resume its ticket (RFC 5077 3.4: "MUST respond with the same Session ID"), none
    ; otherwise (no session of ours is cached by an id) -, the suite, null
    mov     dword [r13], HTTPASM_TLS_SERVER_HELLO   ; (its length below)
    mov     word [r13 + 4], 0x0303
    ; the random: its first 24 octets drawn and its last 8 the downgrade sentinel (RFC 9846 4.1.3:
    ; we speak TLS 1.3, so a client that offered it learns of the downgrade) - or, under a
    ; configuration of TLS 1.2 alone (HTTPASM_TLS_TLS12_ONLY: no TLS 1.3 server, which the
    ; sentinel speaks for), all 32 drawn, as a TLS 1.2 server's
    lea     rdi, [r13 + 6]
    mov     esi, 32 - 8
    mov     rax, [rbx + httpasm_tls13_connection.config]
    test    dword [rax + httpasm_tls13_server_config.flags], HTTPASM_TLS_TLS12_ONLY
    jz      .random_draw
    mov     esi, 32
.random_draw:
    call    ha_tls_draw
    test    eax, eax
    jnz     .answer
    mov     rax, [rbx + httpasm_tls13_connection.config]
    test    dword [rax + httpasm_tls13_server_config.flags], HTTPASM_TLS_TLS12_ONLY
    jnz     .random_made
    mov     rax, [rel s2_downgrade]
    mov     [r13 + 6 + 24], rax             ; its last 8 the downgrade sentinel (RFC 9846 4.1.3)
.random_made:
    lea     rsi, [r13 + 6]
    lea     rdi, [rbx + httpasm_tls13_connection.server_random]
    mov     ecx, 32
    rep     movsb                           ; (kept: the key block's seed, the exchange's content)
    lea     rdi, [r13 + 38]
    xor     ecx, ecx
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    jz      .sh_session
    movzx   ecx, byte [r12 + httpasm_tls13_hello.session_id_length]   ; (32 at most: the reader's)
.sh_session:
    mov     [rdi], cl                       ; session_id
    inc     rdi
    mov     rsi, [r12 + httpasm_tls13_hello.session_id]
    rep     movsb
    movzx   eax, word [rbx + httpasm_tls13_connection.suite]
    xchg    al, ah
    mov     [rdi], ax
    mov     byte [rdi + 2], 0               ; compression_method: null
    lea     r15, [rdi + 3]                  ; the extensions' length (set below)
    add     rdi, 5                          ; the extensions
    cmp     byte [rbp + SH2_RENEGOTIATE], 0
    je      .sh_ems
    mov     dword [rdi], 0x010001FF         ; renegotiation_info: ff 01 00 01, then 00 (RFC 5746 3.6)
    mov     byte [rdi + 4], 0
    add     rdi, 5
.sh_ems:
    mov     dword [rdi], 0x00001700         ; extended_master_secret: 00 17 00 00 (RFC 7627 5.2)
    add     rdi, 4
    cmp     byte [rbp + SH2_POINTS], 0
    je      .sh_name
    mov     dword [rdi], 0x02000B00         ; ec_point_formats: 00 0b 00 02 01 00 (RFC 8422 5.2)
    mov     word [rdi + 4], 0x0001
    add     rdi, 6
.sh_name:
    cmp     byte [rbx + httpasm_tls13_connection.server_name], 0
    je      .sh_alpn
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    jnz     .sh_alpn                        ; (RFC 6066 3: "MUST NOT include" it when resuming)
    mov     dword [rdi], 0                  ; server_name, empty: the name was used (RFC 6066 3)
    add     rdi, 4
.sh_alpn:
    mov     rsi, [rbx + httpasm_tls13_connection.alpn]
    test    rsi, rsi
    jz      .sh_status
    movzx   ecx, byte [rsi]
    inc     ecx                             ; the entry: its length octet and its name
    mov     word [rdi], 0x1000              ; ALPN: 00 10
    lea     eax, [rcx + 2]
    xchg    al, ah
    mov     [rdi + 2], ax                   ; extension_data: the list's length and the entry
    mov     eax, ecx
    xchg    al, ah
    mov     [rdi + 4], ax                   ; ProtocolNameList: one name (RFC 7301 3.1)
    add     rdi, 6
    rep     movsb
.sh_status:
    test    byte [rbx + httpasm_tls13_connection.staple], TS_OWN
    jz      .sh_sct
    mov     dword [rdi], 0x00000500         ; status_request, empty (RFC 6066 8)
    add     rdi, 4
.sh_sct:
    test    byte [rbx + httpasm_tls13_connection.staple], TS_CT_OWN
    jz      .sh_limit
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     rsi, [rax + httpasm_tls13_server_config.scts]
    mov     rcx, [rax + httpasm_tls13_server_config.scts_length]
    mov     word [rdi], 0x1200              ; signed_certificate_timestamp: 00 12 (RFC 6962 3.3.1)
    mov     eax, ecx
    xchg    al, ah
    mov     [rdi + 2], ax                   ; our SignedCertificateTimestampList, as configured
    add     rdi, 4
    rep     movsb
.sh_limit:
    cmp     byte [rbp + SH2_LIMIT], 0
    je      .sh_ticket
    mov     dword [rdi], 0x02001C00         ; record_size_limit: 00 1c 00 02 40 00 (2^14: RFC
    mov     word [rdi + 4], 0x0040          ; 8449 4's TLS 1.2 limit - we take whole records)
    add     rdi, 6
.sh_ticket:
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_TICKET
    jz      .sh_measured
    mov     dword [rdi], 0x00002300         ; session_ticket, empty: 00 23 00 00 (RFC 5077 3.2: a
    add     rdi, 4                          ; NewSessionTicket follows)
.sh_measured:
    lea     rax, [r15 + 2]
    mov     rcx, rdi
    sub     rcx, rax                        ; the extensions' octets
    xchg    cl, ch
    mov     [r15], cx
    mov     rax, rdi
    sub     rax, r13
    sub     eax, 4                          ; the body's octets
    bswap   eax
    mov     al, HTTPASM_TLS_SERVER_HELLO
    mov     [r13], eax
    mov     r13, rdi                        ; the next message's place
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    jnz     .abbreviated

    ; ---- Certificate (RFC 5246 7.4.2): the plain message's certificates, each its uint24 length
    ; and DER, in TLS 1.2's certificate_list (no request context, no entries' extensions)
    mov     rdi, [rbx + httpasm_tls13_connection.config]
    xor     eax, eax
    call    ha_tls_config_variant           ; -> rax: its place, rdx: its octets
    mov     rcx, [rbx + httpasm_tls13_connection.config]
    mov     rsi, [rcx + httpasm_tls13_server_config.certificate]
    add     rsi, rax
    lea     r8, [rsi + rdx]                 ; its end
    add     rsi, 4 + 1 + 3                  ; its first entry (past the header, the empty context
                                            ; and the list's length)
    lea     rdi, [r13 + 4 + 3]              ; our first certificate's place
.certificate_entry:
    cmp     rsi, r8
    jae     .certificates_made
    mov     eax, [rsi]
    bswap   eax
    shr     eax, 8                          ; cert_data's octets
    lea     ecx, [rax + 3]
    rep     movsb                           ; its length and its DER, as they are
    movzx   eax, word [rsi]
    xchg    al, ah                          ; the entry's extensions' octets: left out
    lea     rsi, [rsi + rax + 2]
    jmp     .certificate_entry
.certificates_made:
    mov     rax, rdi
    sub     rax, r13
    lea     ecx, [rax - 4 - 3]              ; certificate_list's octets
    bswap   ecx
    shr     ecx, 8
    mov     [r13 + 4], cx
    shr     ecx, 16
    mov     [r13 + 6], cl                   ; (uint24, big-endian)
    lea     eax, [rax - 4]
    bswap   eax
    mov     al, HTTPASM_TLS_CERTIFICATE
    mov     [r13], eax
    mov     r13, rdi

    ; ---- CertificateStatus (RFC 6066 8): the stapled variant's leaf entry's status_request data,
    ; the same CertificateStatus structure (RFC 9846 4.4.2.1), as its message
    test    byte [rbx + httpasm_tls13_connection.staple], TS_OWN
    jz      .exchange
    mov     rdi, [rbx + httpasm_tls13_connection.config]
    mov     eax, 2
    call    ha_tls_config_variant           ; the stapled variant (made: TS_OWN says so)
    mov     rcx, [rbx + httpasm_tls13_connection.config]
    mov     rsi, [rcx + httpasm_tls13_server_config.certificate]
    lea     rsi, [rsi + rax + 4 + 1 + 3]    ; the leaf's entry
    mov     eax, [rsi]
    bswap   eax
    shr     eax, 8
    lea     rsi, [rsi + rax + 3]            ; its extensions' length
    movzx   r8d, word [rsi]
    rol     r8w, 8                          ; (big-endian)
    add     rsi, 2
    add     r8, rsi                         ; their end
.status_next:
    cmp     rsi, r8
    jae     .internal                       ; (never: the stapled variant's leaf carries it)
    movzx   eax, word [rsi + 2]
    xchg    al, ah                          ; this extension's octets
    cmp     word [rsi], 0x0500              ; status_request (5)
    je      .status_found
    lea     rsi, [rsi + rax + 4]
    jmp     .status_next
.status_found:
    add     rsi, 4
    mov     ecx, eax
    bswap   eax
    mov     al, HTTPASM_TLS_CERTIFICATE_STATUS
    mov     [r13], eax
    lea     rdi, [r13 + 4]
    rep     movsb
    mov     r13, rdi

.exchange:
    ; ---- ServerKeyExchange (RFC 8422 5.4): ServerECDHParams - named_curve (3), the group, our
    ; point after its length octet, made by tls/kex.asm with its private parts in .kex_private -
    ; then the signature over client_random, server_random and the parameters, as three parts
    mov     byte [r13 + 4], 3               ; ECCurveType named_curve
    movzx   eax, word [rbx + httpasm_tls13_connection.group]
    xchg    al, ah
    mov     [r13 + 5], ax
    movzx   edi, word [rbx + httpasm_tls13_connection.group]
    lea     rsi, [rbx + httpasm_tls13_connection.kex_private]
    lea     rdx, [r13 + 8]
    mov     ecx, 1                          ; new private parts
    call    ha_tls_kex_client_share
    test    rax, rax
    js      .answer
    mov     [r13 + 7], al                   ; the point's octets (133 at most)
    lea     r14, [r13 + 8 + rax]            ; past the parameters: the signature's head
    lea     rax, [rbx + httpasm_tls13_connection.client_random]
    mov     [rbp + SH2_PARTS], rax
    mov     qword [rbp + SH2_PARTS + 8], 32
    lea     rax, [rbx + httpasm_tls13_connection.server_random]
    mov     [rbp + SH2_PARTS + HA_PART], rax
    mov     qword [rbp + SH2_PARTS + HA_PART + 8], 32
    lea     rax, [r13 + 4]
    mov     [rbp + SH2_PARTS + 2 * HA_PART], rax
    mov     rcx, r14
    sub     rcx, rax
    mov     [rbp + SH2_PARTS + 2 * HA_PART + 8], rcx
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     rcx, [rax + httpasm_tls13_server_config.key]
    mov     [rbp + SH2_JOB + SJ_KEY], rcx
    mov     ecx, [rbp + SH2_SCHEME]
    or      ecx, HA_TLS12
    mov     [rbp + SH2_JOB + SJ_SCHEME], ecx
    mov     dword [rbp + SH2_JOB + SJ_COUNT], 3
    lea     rcx, [rbp + SH2_PARTS]
    mov     [rbp + SH2_JOB + SJ_PARTS], rcx
    lea     rcx, [r14 + 4]
    mov     [rbp + SH2_JOB + SJ_OUT], rcx
    mov     rcx, [rax + httpasm_tls13_server_config.random]
    mov     [rbp + SH2_JOB + SJ_RANDOM], rcx
    mov     rcx, [rax + httpasm_tls13_server_config.random_context]
    mov     [rbp + SH2_JOB + SJ_RANDOM_CONTEXT], rcx
    lea     rdi, [rbp + SH2_JOB]
    call    ha_tls_sign_parts
    test    rax, rax
    js      .answer
    movzx   ecx, word [rbp + SH2_SCHEME]
    xchg    cl, ch
    mov     [r14], cx                       ; SignatureAndHashAlgorithm
    mov     ecx, eax
    xchg    cl, ch
    mov     [r14 + 2], cx                   ; the signature's length
    lea     rdi, [r14 + 4 + rax]
    mov     rax, rdi
    sub     rax, r13
    sub     eax, 4
    bswap   eax
    mov     al, HTTPASM_TLS_SERVER_KEY_EXCHANGE
    mov     [r13], eax
    mov     r13, rdi

    ; ---- CertificateRequest (RFC 5246 7.4.4), when we ask: tls/sign.asm's ha_tls12_request whole
    ; (the schemes a client's CertificateVerify may use with us, no authorities)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ASKED
    jz      .requested
    lea     rsi, [rel ha_tls12_request]
    mov     rdi, r13
    mov     ecx, TE12_REQUEST_LENGTH
    rep     movsb
    mov     r13, rdi
.requested:

    ; ---- ServerHelloDone (RFC 5246 7.4.5)
    mov     dword [r13], HTTPASM_TLS_SERVER_HELLO_DONE
    add     r13, 4

    ; the flight into the transcript and onto the wire: its messages are public by design (what
    ; we send), the random and the point among them
    mov     rsi, [rbp + SH2_FLIGHT]
    mov     rdx, r13
    sub     rdx, rsi
    HA_DECLASSIFY_MEM rsi, rdx
    mov     rsi, [rbp + SH2_FLIGHT]         ; (again: the declassification may use the registers)
    mov     rdx, r13
    sub     rdx, rsi
    call    ha_tls_transcript_add
    mov     rdx, [rbp + SH2_FLIGHT]
    mov     rcx, r13
    sub     rcx, rdx
    call    ha_tls_out_split
    test    eax, eax
    jnz     .answer
    ; the client's flight next: its Certificate first when we asked (RFC 5246 7.4.6: sent, if
    ; empty, whenever a CertificateRequest came), else its ClientKeyExchange
    mov     ecx, TS12_WAIT_CKE
    mov     edx, TS12_WAIT_CERT
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ASKED
    cmovnz  ecx, edx
    mov     [rbx + httpasm_tls13_connection.state], ecx
    xor     eax, eax
    jmp     .answer

.abbreviated:
    ; ---- the abbreviated handshake (RFC 5246 7.3's Figure 2, RFC 5077 3.1's Figure 2): our
    ; ServerHello, the renewed ticket when announced (5077 3.3: right after it), then our
    ; ChangeCipherSpec and Finished; the client's ChangeCipherSpec and Finished come next
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_TICKET
    jz      .abbreviated_flight
    mov     rdi, r13
    call    ha_tls12_ticket_message         ; (the session's state again, a fresh ticket)
    test    rax, rax
    js      .answer
    add     r13, rax
.abbreviated_flight:
    ; the ServerHello and ticket into the transcript and onto the wire, in plaintext (public by
    ; design: what we send)
    mov     rsi, [rbp + SH2_FLIGHT]
    mov     rdx, r13
    sub     rdx, rsi
    HA_DECLASSIFY_MEM rsi, rdx
    mov     rsi, [rbp + SH2_FLIGHT]
    mov     rdx, r13
    sub     rdx, rsi
    call    ha_tls_transcript_add
    mov     rdx, [rbp + SH2_FLIGHT]
    mov     rcx, r13
    sub     rcx, rdx
    call    ha_tls_out_split
    test    eax, eax
    jnz     .answer
    ; both record keys from the session's master secret and this handshake's randoms (5246 6.3,
    ; F.1.4: a resumed session's keys are new for each connection); the client's
    ; record_size_limit bounds what we seal; the key log's line
    movzx   edi, word [rbx + httpasm_tls13_connection.suite]
    lea     rsi, [rbx + httpasm_tls13_connection.secret]
    lea     rdx, [rbx + httpasm_tls13_connection.client_random]
    lea     rcx, [rbx + httpasm_tls13_connection.server_random]
    lea     r8, [rbx + httpasm_tls13_connection.read]
    lea     r9, [rbx + httpasm_tls13_connection.write]
    call    httpasm_tls12_record_keys       ; (0: the session's suite is one of the six)
    movzx   eax, word [rbx + httpasm_tls13_connection.peer_limit]
    test    eax, eax
    jz      .abbreviated_unlimited
    mov     [rbx + httpasm_tls13_connection.write + httpasm_tls13_record_key.limit], eax
.abbreviated_unlimited:
    mov     esi, KL_CLIENT_RANDOM
    lea     rdx, [rbx + httpasm_tls13_connection.secret]
    call    ha_tls_keylog
    ; our ChangeCipherSpec, our write key on, then our Finished under it over the client's hello,
    ; our ServerHello and ticket (5246 7.4.9)
    mov     esi, HTTPASM_TLS_CONTENT_CHANGE_CIPHER_SPEC
    lea     rdx, [rel s2_ccs]
    mov     ecx, 1
    xor     r8d, r8d
    call    ha_tls_out_plain
    test    eax, eax
    jnz     .answer
    or      dword [rbx + httpasm_tls13_connection.flags], TF_WRITE_KEY | TF_CCS_SENT
    lea     rdi, [rbp + SH2_HASH]
    call    ha_tls_transcript_hash
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    lea     rsi, [rbx + httpasm_tls13_connection.secret]
    mov     edx, 1                          ; "server finished"
    lea     rcx, [rbp + SH2_HASH]
    lea     r8, [rbp + SH2_FINISHED + 4]
    call    httpasm_tls12_finished
    mov     dword [rbp + SH2_FINISHED], (HTTPASM_TLS12_VERIFY_DATA << 24) | HTTPASM_TLS_FINISHED
    lea     rsi, [rbp + SH2_FINISHED]
    mov     edx, 4 + HTTPASM_TLS12_VERIFY_DATA
    call    ha_tls_transcript_add           ; (the client's Finished covers it)
    mov     esi, HTTPASM_TLS_CONTENT_HANDSHAKE
    lea     rdx, [rbp + SH2_FINISHED]
    mov     ecx, 4 + HTTPASM_TLS12_VERIFY_DATA
    xor     r8d, r8d
    call    ha_tls_out_record
    test    eax, eax
    jnz     .internal                       ; (measured with the flight: TE12_RESUMED_FLIGHT)
    or      dword [rbx + httpasm_tls13_connection.flags], TF_SENT_FINISHED
    mov     dword [rbx + httpasm_tls13_connection.state], TS12_WAIT_CCS
    xor     eax, eax
    jmp     .answer

.fallback:
    mov     eax, -HTTPASM_TLS_ALERT_INAPPROPRIATE_FALLBACK
    jmp     .answer
.handshake_failure:
    mov     eax, -HTTPASM_TLS_ALERT_HANDSHAKE_FAILURE
    jmp     .answer
.illegal:
    mov     eax, -HTTPASM_TLS_ALERT_ILLEGAL_PARAMETER
    jmp     .answer
.decode:
    mov     eax, -HTTPASM_TLS_ALERT_DECODE_ERROR
    jmp     .answer
.no_protocol:
    mov     eax, -HTTPASM_TLS_ALERT_NO_APPLICATION_PROTOCOL ; (RFC 7301 3.2: SHALL)
    jmp     .answer
.internal:
    mov     eax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
.answer:
    ; the frame's secret part wiped (eax kept): an opened ticket's state - its master secret -
    ; and the abbreviated handshake's Finished
    mov     r12d, eax
    lea     rdi, [rbp + SH2_WIPE]
    xor     eax, eax
    mov     ecx, SH2_FRAME - SH2_WIPE
    rep     stosb
    mov     eax, r12d
    add     rsp, SH2_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret

; .resume: (called from the body: rsp 8 below 16-aligned, realigned here) the hello's
; session_ticket judged (RFC 5077 3.4) -> eax = 0, with TF_RESUMED set when the ticket was taken:
; the session's suite and its hash, its master secret in .secret, its facts kept as a TLS 1.3 PSK's
; are (.resumed_flags, .resumed_leaf, .authenticated, .verified 2 when the client's chain was
; validated behind it). Taken when it is ours - the store's (ticket_take: its version ours) or
; sealed under our keys (ha_tls_ticket_open) - a TLS 1.2 session's (HTTPASM_TLS_TICKET_TLS12: no
; TLS 1.3 PSK resumes here, RFC 9846 E.1), its suite offered by this hello (RFC 5246 7.4.1.2: a
; resuming hello lists it) with its AEAD still among our configuration's suites, issued under this
; hello's server_name (RFC 6066 3: MUST NOT resume under another), unexpired by our clock and
; within its chain's seven days (as TLS 1.3's tickets: RFC 9846 4.7.1-15), its client certificate
; validated (and its SCTs judged) when the configuration validates, and one there when the
; configuration requires one. Anything else - no clock, no source, an empty extension (a request
; for a ticket) - leaves TF_RESUMED clear: a full handshake. The state lies at SH2_TICKET (the
; frame's wiped part); its master secret is copied out when taken. Keeps r12-r15.
.resume:
    sub     rsp, 8
    bt      qword [r12 + HX_PRESENT], HTTPASM_TLS_EXT_SESSION_TICKET
    jnc     .resume_none
    cmp     word [r12 + HX_LENGTH + HTTPASM_TLS_EXT_SESSION_TICKET * 2], 0
    je      .resume_none                    ; (empty: asks for a ticket, resumes nothing)
    call    ha_tls_now
    mov     [rbp + SH2_NOW], rax
    test    rax, rax
    jz      .resume_none                    ; (no clock, or one that cannot be read: no ticket
                                            ;  judged - a ticket source always has a clock)
    ; ours? the caller's store's identity, else a ticket sealed under our keys
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     r8, [rax + httpasm_tls13_server_config.ticket_take]
    test    r8, r8
    jz      .resume_sealed
    mov     rdi, [rax + httpasm_tls13_server_config.ticket_context]   ; take(context, identity,
    mov     rsi, [r12 + HX_DATA + HTTPASM_TLS_EXT_SESSION_TICKET * 8] ; length, state)
    movzx   edx, word [r12 + HX_LENGTH + HTTPASM_TLS_EXT_SESSION_TICKET * 2]
    lea     rcx, [rbp + SH2_TICKET]
    call    r8
    test    eax, eax
    jnz     .resume_none
    lea     rax, [rbp + SH2_TICKET]         ; (the store's state: its fields before the master
    HA_DECLASSIFY_MEM rax, httpasm_tls13_ticket_state.psk   ; secret steer the handshake)
    cmp     byte [rbp + SH2_TICKET + httpasm_tls13_ticket_state.version], HTTPASM_TLS_TICKET_VERSION
    jne     .resume_none
    jmp     .resume_opened
.resume_sealed:
    lea     rdi, [rbp + SH2_TICKET]
    mov     rsi, [r12 + HX_DATA + HTTPASM_TLS_EXT_SESSION_TICKET * 8]
    movzx   edx, word [r12 + HX_LENGTH + HTTPASM_TLS_EXT_SESSION_TICKET * 2]
    call    ha_tls_ticket_open              ; (no keys held: -1, as any ticket not ours)
    test    eax, eax
    jnz     .resume_none
.resume_opened:
    test    byte [rbp + SH2_TICKET + httpasm_tls13_ticket_state.flags], HTTPASM_TLS_TICKET_TLS12
    jz      .resume_none                    ; (a TLS 1.3 PSK's state: not a TLS 1.2 session)
    ; its suite: in this hello, and of an AEAD our configuration still lists
    movzx   edx, word [rbp + SH2_TICKET + httpasm_tls13_ticket_state.suite]
    call    .offered
    jnc     .resume_none
    movzx   eax, word [rbp + SH2_TICKET + httpasm_tls13_ticket_state.suite]
    call    .suite13                        ; -> edx: the TLS 1.3 suite of its AEAD and hash
    test    edx, edx
    jz      .resume_none
    mov     rax, [rbx + httpasm_tls13_connection.config]
    xor     ecx, ecx
.resume_listed:
    cmp     ecx, [rax + httpasm_tls13_server_config.suite_count]
    jae     .resume_none
    cmp     dx, [rax + httpasm_tls13_server_config.suites + rcx * 2]
    je      .resume_named
    inc     ecx
    jmp     .resume_listed
.resume_named:
    ; issued under this hello's server_name (RFC 6066 3; a name's case does not count, a hello
    ; without a name matches only a ticket issued without one)
    lea     rsi, [rbp + SH2_TICKET + httpasm_tls13_ticket_state.server_name]
    lea     rdi, [rbx + httpasm_tls13_connection.name_hash]
    mov     ecx, 32
    repe    cmpsb
    jne     .resume_none
    ; unexpired by our clock (a creation time ahead of it counts as just issued), and the full
    ; handshake behind it no more than seven days ago (a time ahead counts as now)
    mov     rax, [rbp + SH2_NOW]
    sub     rax, [rbp + SH2_TICKET + httpasm_tls13_ticket_state.created]
    jb      .resume_fresh
    mov     ecx, [rbp + SH2_TICKET + httpasm_tls13_ticket_state.lifetime]
    imul    rcx, rcx, 1000
    cmp     rax, rcx
    ja      .resume_none
.resume_fresh:
    mov     rax, [rbp + SH2_NOW]
    sub     rax, [rbp + SH2_TICKET + httpasm_tls13_ticket_state.authenticated]
    jb      .resume_authenticated
    cmp     rax, HTTPASM_TLS_TICKET_LIFETIME_MAX * 1000
    ja      .resume_none
.resume_authenticated:
    ; (6f, 8b) a validating configuration takes a session with a client certificate behind it
    ; only when the engine validated that chain - and, with CT logs, judged its SCTs compliant
    mov     rax, [rbx + httpasm_tls13_connection.config]
    cmp     qword [rax + httpasm_tls13_server_config.trust], 0
    je      .resume_required
    test    byte [rbp + SH2_TICKET + httpasm_tls13_ticket_state.flags], HTTPASM_TLS_TICKET_CLIENT_AUTH
    jz      .resume_required
    test    byte [rbp + SH2_TICKET + httpasm_tls13_ticket_state.flags], HTTPASM_TLS_TICKET_VERIFIED
    jz      .resume_none
    cmp     qword [rax + httpasm_tls13_server_config.ct_logs], 0
    je      .resume_required
    test    byte [rbp + SH2_TICKET + httpasm_tls13_ticket_state.flags], HTTPASM_TLS_TICKET_CT
    jz      .resume_none
.resume_required:
    ; a configuration that requires a client certificate takes only a session that carried one
    ; (an abbreviated handshake asks for none)
    test    dword [rax + httpasm_tls13_server_config.flags], HTTPASM_TLS_CLIENT_AUTH_REQUIRE
    jz      .resume_take
    test    byte [rbp + SH2_TICKET + httpasm_tls13_ticket_state.flags], HTTPASM_TLS_TICKET_CLIENT_AUTH
    jz      .resume_none
.resume_take:
    ; ---- taken: the session's suite (its hash the PRF's), its master secret, its facts
    or      dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    movzx   eax, word [rbp + SH2_TICKET + httpasm_tls13_ticket_state.suite]
    mov     [rbx + httpasm_tls13_connection.suite], ax
    mov     byte [rbx + httpasm_tls13_connection.hash], HTTPASM_HASH_SHA256
    mov     byte [rbx + httpasm_tls13_connection.hash_length], 32
    cmp     edx, HTTPASM_TLS_AES_256_GCM_SHA384 ; (edx: .suite13's answer, still)
    jne     .resume_hashed
    mov     byte [rbx + httpasm_tls13_connection.hash], HTTPASM_HASH_SHA384
    mov     byte [rbx + httpasm_tls13_connection.hash_length], 48
.resume_hashed:
    lea     rdi, [rbx + httpasm_tls13_connection.secret]
    lea     rsi, [rbp + SH2_TICKET + httpasm_tls13_ticket_state.psk]
    mov     ecx, 48
    rep     movsb
    mov     al, [rbp + SH2_TICKET + httpasm_tls13_ticket_state.flags]
    mov     [rbx + httpasm_tls13_connection.resumed_flags], al
    test    al, HTTPASM_TLS_TICKET_VERIFIED ; (6f) the client's chain validated behind it
    jz      .resume_verified
    mov     byte [rbx + httpasm_tls13_connection.verified], 2
.resume_verified:
    mov     rax, [rbp + SH2_TICKET + httpasm_tls13_ticket_state.authenticated]
    mov     [rbx + httpasm_tls13_connection.authenticated], rax   ; (carried into a renewed ticket)
    lea     rdi, [rbx + httpasm_tls13_connection.resumed_leaf]
    lea     rsi, [rbp + SH2_TICKET + httpasm_tls13_ticket_state.client_leaf]
    mov     ecx, 32
    rep     movsb
.resume_none:
    xor     eax, eax
    add     rsp, 8
    ret

; .offered: edx = a cipher suite's code -> CF set when the hello (r12) lists it. A leaf: clobbers
; rcx, rsi, r10.
.offered:
    mov     rsi, [r12 + httpasm_tls13_hello.cipher_suites]
    mov     ecx, [r12 + httpasm_tls13_hello.cipher_suites_length]
; .find_pair: edx = a 16-bit value, rsi = a list of big-endian pairs, ecx = its octets (even) ->
; CF set when the value is in it. A leaf: clobbers rcx, rsi, r10.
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

; .suite12: eax = a TLS 1.3 suite of our list -> edx = the TLS 1.2 suite of the same AEAD and PRF
; hash for our key's kind ([rbp + SH2_KIND]: an RSA key's ECDHE_RSA, any other's ECDHE_ECDSA), 0 for
; a code of no such twin. A leaf: clobbers rdx.
.suite12:
    xor     edx, edx
    cmp     eax, HTTPASM_TLS_AES_128_GCM_SHA256
    jne     .suite12_256
    mov     edx, HTTPASM_TLS_ECDHE_ECDSA_AES_128_GCM_SHA256
    cmp     dword [rbp + SH2_KIND], HTTPASM_KEY_RSA_PSS
    ja      .suite12_done
    mov     edx, HTTPASM_TLS_ECDHE_RSA_AES_128_GCM_SHA256
    ret
.suite12_256:
    cmp     eax, HTTPASM_TLS_AES_256_GCM_SHA384
    jne     .suite12_chacha
    mov     edx, HTTPASM_TLS_ECDHE_ECDSA_AES_256_GCM_SHA384
    cmp     dword [rbp + SH2_KIND], HTTPASM_KEY_RSA_PSS
    ja      .suite12_done
    mov     edx, HTTPASM_TLS_ECDHE_RSA_AES_256_GCM_SHA384
    ret
.suite12_chacha:
    cmp     eax, HTTPASM_TLS_CHACHA20_POLY1305_SHA256
    jne     .suite12_done
    mov     edx, HTTPASM_TLS_ECDHE_ECDSA_CHACHA20_POLY1305_SHA256
    cmp     dword [rbp + SH2_KIND], HTTPASM_KEY_RSA_PSS
    ja      .suite12_done
    mov     edx, HTTPASM_TLS_ECDHE_RSA_CHACHA20_POLY1305_SHA256
.suite12_done:
    ret

; .suite13: eax = a TLS 1.2 suite (a resumed session's) -> edx = the TLS 1.3 suite of the same
; AEAD and PRF hash (what our configuration lists), whichever signature its key exchange had
; (a resumed session signs nothing); 0 for a code of none of the six. A leaf: clobbers edx.
.suite13:
    mov     edx, HTTPASM_TLS_AES_128_GCM_SHA256
    cmp     eax, HTTPASM_TLS_ECDHE_ECDSA_AES_128_GCM_SHA256
    je      .suite13_done
    cmp     eax, HTTPASM_TLS_ECDHE_RSA_AES_128_GCM_SHA256
    je      .suite13_done
    mov     edx, HTTPASM_TLS_AES_256_GCM_SHA384
    cmp     eax, HTTPASM_TLS_ECDHE_ECDSA_AES_256_GCM_SHA384
    je      .suite13_done
    cmp     eax, HTTPASM_TLS_ECDHE_RSA_AES_256_GCM_SHA384
    je      .suite13_done
    mov     edx, HTTPASM_TLS_CHACHA20_POLY1305_SHA256
    cmp     eax, HTTPASM_TLS_ECDHE_ECDSA_CHACHA20_POLY1305_SHA256
    je      .suite13_done
    cmp     eax, HTTPASM_TLS_ECDHE_RSA_CHACHA20_POLY1305_SHA256
    je      .suite13_done
    xor     edx, edx
.suite13_done:
    ret

; .scheme_ok: eax = a SignatureAndHashAlgorithm the client listed -> CF set when our key makes it
; in TLS 1.2's terms (tls/sign.asm's HA_TLS12): ECDSA (x03) under SHA-256, -384 or -512 for an EC
; key of any curve; RSASSA-PKCS1-v1_5 (x01) under the same for an rsaEncryption key; any other code
; when our key makes it as TLS 1.3's (the configuration's .schemes: RSASSA-PSS rsae and pss, EdDSA).
; eax kept. A leaf: clobbers rcx, rdx.
.scheme_ok:
    movzx   ecx, ah                         ; the hash's code
    sub     ecx, 4
    cmp     ecx, 2
    ja      .scheme_tls13                   ; (SHA-1 and the rest: no x01 or x03 of ours)
    cmp     al, 3
    je      .scheme_ecdsa
    cmp     al, 1
    jne     .scheme_tls13
    cmp     dword [rbp + SH2_KIND], HTTPASM_KEY_RSA
    je      .scheme_yes
    clc
    ret
.scheme_ecdsa:
    mov     ecx, [rbp + SH2_KIND]
    sub     ecx, HTTPASM_KEY_P256
    cmp     ecx, HTTPASM_KEY_P521 - HTTPASM_KEY_P256
    jbe     .scheme_yes
    clc
    ret
.scheme_tls13:
    ; 0x0804-0x080B: rsae 0-2, ed25519 3, ed448 4, pss 5-7 by code; their .schemes bits rsae 0-2,
    ; pss 3-5, ed25519 9, ed448 10 (tls/server.asm's .scheme_bit, the same map)
    lea     ecx, [rax - HTTPASM_TLS_SCHEME_RSA_PSS_RSAE_SHA256]
    cmp     ecx, HTTPASM_TLS_SCHEME_RSA_PSS_PSS_SHA512 - HTTPASM_TLS_SCHEME_RSA_PSS_RSAE_SHA256
    ja      .scheme_no
    mov     edx, HTTPASM_TLS_SCHEME_BIT_ED25519
    cmp     ecx, 3
    je      .scheme_bit
    mov     edx, HTTPASM_TLS_SCHEME_BIT_ED448
    cmp     ecx, 4
    je      .scheme_bit
    mov     edx, ecx                        ; rsae: the code's place is its bit
    cmp     ecx, 3
    jb      .scheme_bit
    lea     edx, [rcx - 2]                  ; pss: 5-7 -> 3-5
.scheme_bit:
    mov     rcx, [rbx + httpasm_tls13_connection.config]
    mov     rcx, [rcx + httpasm_tls13_server_config.schemes]
    bt      rcx, rdx
    ret                                     ; (CF: the bit)
.scheme_yes:
    stc
    ret
.scheme_no:
    clc
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls12_server_message: rbx = a TLS 1.2 server connection, rsi = a whole handshake message
;   (header and body), rdx = its octets -> eax = TM_* flags, or minus an alert (the connection is
;   failed by the caller): TS12_WAIT_CERT takes the client's Certificate (we asked), TS12_WAIT_CKE
;   ClientKeyExchange, TS12_WAIT_CV its CertificateVerify (its Certificate carried certificates),
;   TS12_WAIT_FINISHED the client's Finished (under its key: the engine's receive turned it on at
;   its ChangeCipherSpec), CONNECTED a renegotiation's ClientHello (refused with a warning); any
;   other message, and any message where the ChangeCipherSpec must come, unexpected_message.
;   Clobbers the caller-saved registers; rbx kept.
; -----------------------------------------------------------------------------
global ha_tls12_server_message:function hidden (ha_tls12_server_message.end - ha_tls12_server_message)
align 16
ha_tls12_server_message:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, SM2_FRAME
    mov     rbp, rsp
    mov     r12, rsi                        ; the message
    mov     r13, rdx
    movzx   eax, byte [r12]
    mov     ecx, [rbx + httpasm_tls13_connection.state]
    cmp     ecx, TS12_WAIT_CERT
    je      .certificate
    cmp     ecx, TS12_WAIT_CKE
    je      .key_exchange
    cmp     ecx, TS12_WAIT_CV
    je      .verify
    cmp     ecx, TS12_WAIT_FINISHED
    je      .finished
    cmp     ecx, TS_CONNECTED
    je      .connected
    jmp     .unexpected                     ; (TS12_WAIT_CCS: the record, not a message, comes next)

.certificate:
    ; ---- the client's Certificate (RFC 5246 7.4.6) answering our CertificateRequest: its
    ; certificate_list - a uint24 length, then each ASN.1Cert as a uint24 length (one octet at
    ; least) and its DER - exactly the body (decode_error otherwise). Kept in the peer-chain span
    ; in TLS 1.3's CertificateEntry form (each entry's extensions empty: TLS 1.2 has none), so the
    ; engine's readers of that span - ha_tls_peer_leaf, ha_tls_peer_validate, ha_tls_verify,
    ; httpasm_tls13_peer_certificates - take it as they take TLS 1.3's; illegal_parameter when that
    ; form (2 octets more an entry) outgrows the span (max_message: the reassembly's answer to a
    ; message over it). Judged as TLS 1.3's is: the entries certificates, the leaf's key one the
    ; engine verifies (ha_tls_peer_leaf), and with a trust store the chain validated under
    ; clientAuth (ha_tls_peer_validate). An empty list is the client declining (7.4.6: it "MUST
    ; send a certificate message containing no certificates"): taken, or handshake_failure when
    ; the configuration requires a certificate (7.4.6's "fatal handshake_failure alert": TLS 1.2
    ; has no certificate_required).
    cmp     eax, HTTPASM_TLS_CERTIFICATE
    jne     .unexpected
    mov     dword [rbx + httpasm_tls13_connection.ignored], 0
    cmp     r13, 4 + 3
    jb      .decode
    mov     eax, [r12 + 4]
    bswap   eax
    shr     eax, 8                          ; certificate_list's octets
    lea     rcx, [rax + 4 + 3]
    cmp     rcx, r13
    jne     .decode
    test    eax, eax
    jz      .certificate_empty
    ; the entries walked (each length within the list, none empty) and counted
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
    or      eax, ecx                        ; the certificate's octets
    jz      .decode                         ; (ASN.1Cert<1..2^24-1>)
    lea     rsi, [rsi + rax + 3]
    cmp     rsi, r8
    ja      .decode
    inc     r14d
    jb      .certificate_walk               ; (inc keeps CF: the compare's - more of the list)
    ; the TLS 1.3 form's octets: the list's and two an entry (its empty extensions' length)
    lea     r15, [r13 - 4 - 3 + r14 * 2]
    cmp     r15, [rbx + httpasm_tls13_connection.peer_capacity]
    ja      .illegal
    lea     rsi, [r12 + 4 + 3]
    mov     rdi, [rbx + httpasm_tls13_connection.peer]
.certificate_copy:
    movzx   eax, byte [rsi]
    shl     eax, 16
    movzx   ecx, word [rsi + 1]
    xchg    cl, ch
    or      ecx, eax
    add     ecx, 3
    rep     movsb                           ; its length and its DER, as they are
    mov     word [rdi], 0                   ; the entry's extensions: none
    add     rdi, 2
    cmp     rsi, r8
    jb      .certificate_copy
    ; judged as a TLS 1.3 Certificate's entries are (its own alert when it fails: the chain is
    ; not kept then, TF_PEER_CHAIN left clear)
    mov     rsi, [rbx + httpasm_tls13_connection.peer]
    mov     rdx, r15
    call    ha_tls_peer_leaf
    test    eax, eax
    jnz     .answer
    mov     [rbx + httpasm_tls13_connection.peer_length], r15
    mov     [rbx + httpasm_tls13_connection.peer_count], r14d
    or      dword [rbx + httpasm_tls13_connection.flags], TF_PEER_CHAIN
    call    ha_tls_peer_validate            ; (no trust store: 0, the chain the caller's to judge)
    test    eax, eax
    jnz     .answer
    or      byte [rbx + httpasm_tls13_connection.tls12], T2_PEER_CERTIFIED   ; its CertificateVerify owed
    jmp     .certificate_taken
.certificate_empty:
    mov     qword [rbx + httpasm_tls13_connection.peer_length], 0
    mov     dword [rbx + httpasm_tls13_connection.peer_count], 0
    or      dword [rbx + httpasm_tls13_connection.flags], TF_PEER_CHAIN
    mov     byte [rbx + httpasm_tls13_connection.verified], 0   ; (no chain, no verdict)
    and     byte [rbx + httpasm_tls13_connection.staple], ~(TS_CT_JUDGED | TS_CT_COMPLIANT)
    mov     rax, [rbx + httpasm_tls13_connection.config]
    test    dword [rax + httpasm_tls13_server_config.flags], HTTPASM_TLS_CLIENT_AUTH_REQUIRE
    jnz     .handshake_failure
    and     byte [rbx + httpasm_tls13_connection.tls12], ~T2_TWO_HASHES  ; (no CertificateVerify comes:
.certificate_taken:                                                     ;  the other hash's work ends)
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls_transcript_add
    mov     dword [rbx + httpasm_tls13_connection.state], TS12_WAIT_CKE
    xor     eax, eax
    jmp     .answer

.verify:
    ; ---- the client's CertificateVerify (RFC 5246 7.4.8), right after its ClientKeyExchange when
    ; its Certificate carried certificates: a scheme our request listed (illegal_parameter
    ; otherwise), over every handshake message before it under that scheme's hash, by the leaf's
    ; key (tls/sign.asm's ha_tls_verify, its TLS 1.2 branch: decode_error, illegal_parameter,
    ; decrypt_error as its comment says); then into the transcript, the other hash's work done
    cmp     eax, HTTPASM_TLS_CERTIFICATE_VERIFY
    jne     .unexpected
    mov     dword [rbx + httpasm_tls13_connection.ignored], 0
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls_verify
    test    eax, eax
    jnz     .answer
    and     byte [rbx + httpasm_tls13_connection.tls12], ~T2_TWO_HASHES
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls_transcript_add
    mov     dword [rbx + httpasm_tls13_connection.state], TS12_WAIT_CCS
    ; Told (AUTHENTICATED) before the client's ChangeCipherSpec and Finished are read, and ours are made: whoever judges the chain
    ; may refuse it here, inside the handshake (2026-12-31)
    mov     eax, TM_AUTHENTICATED
    jmp     .answer

.key_exchange:
    ; ---- ClientKeyExchange (RFC 8422 5.7): ClientECDiffieHellmanPublic's point after its length
    ; octet, the body nothing else (decode_error)
    cmp     eax, HTTPASM_TLS_CLIENT_KEY_EXCHANGE
    jne     .unexpected
    mov     dword [rbx + httpasm_tls13_connection.ignored], 0  ; (a handshake message is progress)
    cmp     r13, 4 + 2
    jb      .decode                         ; (ecdh_Yc<1..2^8-1>: one octet of point at least)
    movzx   ecx, byte [r12 + 4]
    test    ecx, ecx
    jz      .decode
    lea     rax, [rcx + 5]
    cmp     rax, r13
    jne     .decode
    ; the pre-master secret: our private parts against the client's point (the group's own check:
    ; illegal_parameter for a point off the curve, of the wrong length, X25519's and X448's
    ; small-order points); our private parts wiped whatever the outcome
    movzx   edi, word [rbx + httpasm_tls13_connection.group]
    lea     rsi, [rbx + httpasm_tls13_connection.kex_private]
    lea     rdx, [r12 + 5]
    lea     r8, [rbp + SM2_SECRET]
    call    ha_tls_kex_client_secret
    mov     r14, rax
    lea     rdi, [rbx + httpasm_tls13_connection.kex_private]
    xor     eax, eax
    mov     ecx, 72
    rep     stosb
    mov     rax, r14
    test    rax, rax
    js      .answer
    ; the session hash: the transcript through this message (RFC 7627 3); the extended master
    ; secret over it (4), in .secret
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls_transcript_add
    lea     rdi, [rbp + SM2_HASH]
    call    ha_tls_transcript_hash
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    lea     rsi, [rbp + SM2_SECRET]
    mov     edx, r14d
    lea     rcx, [rbp + SM2_HASH]
    lea     r8, [rbx + httpasm_tls13_connection.secret]
    call    httpasm_tls12_master_secret     ; (0: the hash is the suite's)
    ; both record keys (RFC 5246 6.3): the client's writes are our read key, ours our write key -
    ; neither on until its ChangeCipherSpec (the client's: the engine's receive; ours: .finished)
    movzx   edi, word [rbx + httpasm_tls13_connection.suite]
    lea     rsi, [rbx + httpasm_tls13_connection.secret]
    lea     rdx, [rbx + httpasm_tls13_connection.client_random]
    lea     rcx, [rbx + httpasm_tls13_connection.server_random]
    lea     r8, [rbx + httpasm_tls13_connection.read]
    lea     r9, [rbx + httpasm_tls13_connection.write]
    call    httpasm_tls12_record_keys       ; (0: the suite is one of the six)
    ; the client's record_size_limit bounds what we seal (RFC 8449 4: TLS 1.2 counts the plaintext)
    movzx   eax, word [rbx + httpasm_tls13_connection.peer_limit]
    test    eax, eax
    jz      .unlimited
    mov     [rbx + httpasm_tls13_connection.write + httpasm_tls13_record_key.limit], eax
.unlimited:
    mov     esi, KL_CLIENT_RANDOM           ; (the key log, when one is installed: RFC 9850 2.1)
    lea     rdx, [rbx + httpasm_tls13_connection.secret]
    call    ha_tls_keylog
    ; its CertificateVerify next when its Certificate carried certificates (RFC 5246 7.3's
    ; Figure 1: after the ClientKeyExchange, before the ChangeCipherSpec), else the
    ; ChangeCipherSpec (the engine's receive refuses one while the CertificateVerify is owed)
    mov     ecx, TS12_WAIT_CCS
    mov     edx, TS12_WAIT_CV
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_PEER_CERTIFIED
    cmovnz  ecx, edx
    mov     [rbx + httpasm_tls13_connection.state], ecx
    xor     eax, eax
    jmp     .answer

.finished:
    ; ---- the client's Finished (RFC 5246 7.4.9): PRF(master_secret, "client finished",
    ; Hash(the messages before it)), 12 octets, compared in constant time (decrypt_error)
    cmp     eax, HTTPASM_TLS_FINISHED
    jne     .unexpected
    mov     dword [rbx + httpasm_tls13_connection.ignored], 0
    cmp     r13, 4 + HTTPASM_TLS12_VERIFY_DATA
    jne     .decode
    lea     rdi, [rbp + SM2_HASH]
    call    ha_tls_transcript_hash
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    lea     rsi, [rbx + httpasm_tls13_connection.secret]
    xor     edx, edx                        ; "client finished"
    lea     rcx, [rbp + SM2_HASH]
    lea     r8, [rbp + SM2_VERIFY]
    call    httpasm_tls12_finished
    mov     rax, [rbp + SM2_VERIFY]
    xor     rax, [r12 + 4]
    mov     ecx, [rbp + SM2_VERIFY + 8]
    xor     ecx, [r12 + 4 + 8]
    or      rax, rcx                        ; zero exactly when all 12 octets match
    HA_DECLASSIFY rax                       ; (the verdict alone is public)
    test    rax, rax
    jnz     .decrypt_error
    or      dword [rbx + httpasm_tls13_connection.flags], TF_PEER_FINISHED
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls_transcript_add
    ; an abbreviated handshake ends here: our ChangeCipherSpec and Finished went before the
    ; client's (RFC 5246 7.3's Figure 2)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    jnz     .resumed
    ; the room for the rest of our flight - the ticket's record, our ChangeCipherSpec's, our
    ; Finished's (TE12_TAIL); the configuration's output_min holds it once the caller took our
    ; first flight
    xor     edx, edx
    call    ha_tls_out_free                 ; (also moves what is queued: in-place building next)
    cmp     rax, TE12_TAIL
    jb      .internal
    ; the NewSessionTicket owed (RFC 5077 3.3: announced in our ServerHello; after the client's
    ; Finished, before our ChangeCipherSpec, and in the transcript our Finished covers), built in
    ; place where its plaintext record's content goes
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_TICKET
    jz      .server_ccs
    mov     r14, [rbx + httpasm_tls13_connection.output]
    add     r14, [rbx + httpasm_tls13_connection.output_end]
    add     r14, HTTPASM_TLS_RECORD_HEADER
    mov     rdi, r14
    call    ha_tls12_ticket_message
    test    rax, rax
    js      .answer
    mov     r15, rax
    mov     rsi, r14
    mov     rdx, r15
    call    ha_tls_transcript_add
    mov     esi, HTTPASM_TLS_CONTENT_HANDSHAKE
    mov     rdx, r14
    mov     rcx, r15
    xor     r8d, r8d
    call    ha_tls_out_plain
    test    eax, eax
    jnz     .answer
.server_ccs:
    ; our ChangeCipherSpec, our write key on, then our Finished under it, over the transcript
    ; through the client's Finished (7.4.9: "all of the data from all messages in this
    ; handshake ... up to, but not including, this message")
    mov     esi, HTTPASM_TLS_CONTENT_CHANGE_CIPHER_SPEC
    lea     rdx, [rel s2_ccs]
    mov     ecx, 1
    xor     r8d, r8d
    call    ha_tls_out_plain
    test    eax, eax
    jnz     .answer
    or      dword [rbx + httpasm_tls13_connection.flags], TF_WRITE_KEY | TF_CCS_SENT
    lea     rdi, [rbp + SM2_HASH]
    call    ha_tls_transcript_hash
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    lea     rsi, [rbx + httpasm_tls13_connection.secret]
    mov     edx, 1                          ; "server finished"
    lea     rcx, [rbp + SM2_HASH]
    lea     r8, [rbp + SM2_MESSAGE + 4]
    call    httpasm_tls12_finished
    mov     dword [rbp + SM2_MESSAGE], (HTTPASM_TLS12_VERIFY_DATA << 24) | HTTPASM_TLS_FINISHED
    lea     rsi, [rbp + SM2_MESSAGE]
    mov     edx, 4 + HTTPASM_TLS12_VERIFY_DATA
    call    ha_tls_transcript_add           ; (the transcript's last: nothing follows it)
    mov     esi, HTTPASM_TLS_CONTENT_HANDSHAKE
    lea     rdx, [rbp + SM2_MESSAGE]
    mov     ecx, 4 + HTTPASM_TLS12_VERIFY_DATA
    xor     r8d, r8d
    call    ha_tls_out_record
    test    eax, eax
    jnz     .internal                       ; (the output's room: output_min holds it)
    or      dword [rbx + httpasm_tls13_connection.flags], TF_SENT_FINISHED
.resumed:
    mov     dword [rbx + httpasm_tls13_connection.state], TS_CONNECTED
    ; (M3 step 9d) the client's Finished ends its flight and the handshake, so it ends its record
    ; (TM_BOUNDARY): handshake octets after it are a message no state takes (unexpected_message, as
    ; BoringSSL's EXCESS_HANDSHAKE_DATA)
    mov     eax, TM_CONNECTED | TM_BOUNDARY
    jmp     .answer

.connected:
    ; ---- after the handshake: a ClientHello asks to renegotiate (RFC 5246 7.4.1.2), which the
    ; engine never does - refused with a warning no_renegotiation (7.2.2; RFC 5746 4.4), the
    ; connection going on, counted among the records that bring nothing (a flood of hellos ends at
    ; TE_IGNORED_MAX); anything else unexpected_message (TLS 1.2 has no KeyUpdate, no
    ; post-handshake authentication)
    cmp     eax, HTTPASM_TLS_CLIENT_HELLO
    jne     .unexpected
    inc     dword [rbx + httpasm_tls13_connection.ignored]
    cmp     dword [rbx + httpasm_tls13_connection.ignored], TE_IGNORED_MAX
    ja      .unexpected
    ; (M3 step 9d) after our close_notify nothing more of ours goes - it said "the sender will not
    ; send any more messages" (RFC 9846 6.1; RFC 5246 7.2.1): the hello is refused unanswered,
    ; reported all the same (as TLS 1.3's KeyUpdate request after our close is owed, never sent)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_CLOSED
    jnz     .renegotiation_refused
    mov     word [rbp + SM2_MESSAGE], (HTTPASM_TLS_ALERT_NO_RENEGOTIATION << 8) | 1   ; warning
    mov     esi, HTTPASM_TLS_CONTENT_ALERT
    lea     rdx, [rbp + SM2_MESSAGE]
    mov     ecx, 2
    xor     r8d, r8d
    call    ha_tls_out_record               ; (no room: the warning is dropped, the hello refused
                                            ;  all the same)
.renegotiation_refused:
    mov     eax, TM_RENEGOTIATION           ; (the caller learns of it: NONE's flag - HTTP/2 ends
    jmp     .answer                         ;  the connection on it, RFC 9113 9.2.1)

.unexpected:
    mov     eax, -HTTPASM_TLS_ALERT_UNEXPECTED_MESSAGE
    jmp     .answer
.decode:
    mov     eax, -HTTPASM_TLS_ALERT_DECODE_ERROR
    jmp     .answer
.decrypt_error:
    mov     eax, -HTTPASM_TLS_ALERT_DECRYPT_ERROR
    jmp     .answer
.handshake_failure:
    mov     eax, -HTTPASM_TLS_ALERT_HANDSHAKE_FAILURE
    jmp     .answer
.illegal:
    mov     eax, -HTTPASM_TLS_ALERT_ILLEGAL_PARAMETER
    jmp     .answer
.internal:
    mov     eax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
.answer:
    ; the frame wiped (eax kept): the pre-master secret and the expected verify_data lived there
    mov     r12d, eax
    mov     rdi, rbp
    xor     eax, eax
    mov     ecx, SM2_FRAME
    rep     stosb
    mov     eax, r12d
    add     rsp, SM2_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls12_ticket_message: rbx = a TLS 1.2 server connection whose master secret is made (.secret:
;   a full handshake's at the client's Finished, a resumed one's at its hello) and whose ServerHello
;   announced a ticket (T2_TICKET), rdi = where the NewSessionTicket goes (TE12_TICKET_ROOM octets)
;   -> rax = the message's octets (header included), or -HTTPASM_TLS_ALERT_INTERNAL_ERROR (the whole
;   of rax) when the random source failed (a sealed ticket's salt: the caller's connection fails,
;   as at any draw). RFC 5077 3.3's message - ticket_lifetime_hint (seconds), then the ticket: the
;   session's state (httpasm_tls13_ticket_state with HTTPASM_TLS_TICKET_TLS12 - the suite, the
;   master secret in .psk, when it was made, its lifetime - the configuration's, cut to what is
;   left of the chain's seven days, as TLS 1.3's are -, the hashes of the server name and the
;   protocol, the client's certificate behind it: this handshake's leaf hashed, or a resumed
;   session's carried, with whether the engine validated it and judged its SCTs) sealed by
;   tls/ticket.asm under the configuration's keys (a salt drawn), or kept by the caller's store
;   (its identity the ticket: the store wins, as TLS 1.3's tickets_send has it). The message is
;   owed once announced (3.3), so a ticket that cannot be made - a clock reading 0, no lifetime
;   left, no key held, a store that declines or answers past its room - goes as the empty ticket
;   with a lifetime of 0 (3.3's "zero-length ticket": the client keeps nothing). So does one that the caller holds back,
;   of a client that showed a certificate (httpasm_tls13_hold_tickets): it has no other place than this. The message is
;   published (what we send); the frame (the state's master secret) is wiped whatever the outcome.
;   Footgun: the room at rdi is the caller's to have measured (TE12_TICKET_ROOM) - a store's
;   identity is written there before its length is known. Clobbers the caller-saved registers;
;   rbx kept.
; -----------------------------------------------------------------------------
TM2_STATE       equ 0                       ; the state (HTTPASM_TLS_TICKET_STATE octets)
TM2_ENTRY       equ TM2_STATE + HTTPASM_TLS_TICKET_STATE   ; the leaf's entry: cert_data, its
                                            ; octets, then its extensions (httpasm_tls_extensions)
TM2_FRAME       equ (TM2_ENTRY + 16 + httpasm_tls_extensions_size + 15) / 16 * 16
                                            ; (three pushes + this: rsp 16-aligned at the calls)
    times -(TM2_FRAME > 4032) db 0          ; (one subtraction takes it: HA_STACK_DOWN's rule)
global ha_tls12_ticket_message:function hidden (ha_tls12_ticket_message.end - ha_tls12_ticket_message)
align 16
ha_tls12_ticket_message:
    push    r12
    push    r13
    push    r14
    sub     rsp, TM2_FRAME
    mov     r12, rdi                        ; the message
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_TICKETS_HELD
    jz      .given
    test    dword [rbx + httpasm_tls13_connection.flags], TF_PEER_CHAIN
    jz      .given                          ; (nobody asked for a certificate, or a session goes on)
    cmp     dword [rbx + httpasm_tls13_connection.peer_count], 0
    jne     .empty
.given:
    call    ha_tls_now
    mov     r13, rax                        ; now (ms)
    test    rax, rax
    jz      .empty                          ; (no reading: a ticket's age could not be judged)
    ; ---- the state
    lea     rdi, [rsp + TM2_STATE]
    xor     eax, eax
    mov     ecx, HTTPASM_TLS_TICKET_STATE
    rep     stosb
    mov     byte [rsp + TM2_STATE + httpasm_tls13_ticket_state.version], HTTPASM_TLS_TICKET_VERSION
    mov     byte [rsp + TM2_STATE + httpasm_tls13_ticket_state.flags], HTTPASM_TLS_TICKET_TLS12
    movzx   eax, word [rbx + httpasm_tls13_connection.suite]
    mov     [rsp + TM2_STATE + httpasm_tls13_ticket_state.suite], ax
    mov     [rsp + TM2_STATE + httpasm_tls13_ticket_state.created], r13
    ; the name and the protocol it is issued under (taken back under that server_name alone: RFC
    ; 6066 3; the protocol's hash kept as TLS 1.3's state keeps it - TLS 1.2 negotiates ALPN anew)
    lea     rdi, [rsp + TM2_STATE + httpasm_tls13_ticket_state.server_name]
    lea     rsi, [rbx + httpasm_tls13_connection.name_hash]
    mov     ecx, 64                         ; (.name_hash and .alpn_hash, as the state's two:
    rep     movsb                           ;  tls/ticket.asm asserts both sides' layouts)
    ; the chain's authentication: a resumed session's is its ticket's (.resume kept it); a full
    ; handshake authenticated now
    mov     rax, [rbx + httpasm_tls13_connection.authenticated]
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    jnz     .chain_known
    test    rax, rax
    jnz     .chain_known
    mov     rax, r13
    mov     [rbx + httpasm_tls13_connection.authenticated], rax
.chain_known:
    mov     [rsp + TM2_STATE + httpasm_tls13_ticket_state.authenticated], rax
    ; the lifetime: the configuration's, cut to the whole seconds left of the chain's seven days;
    ; none left, the empty ticket (the next connection authenticates afresh)
    add     rax, HTTPASM_TLS_TICKET_LIFETIME_MAX * 1000
    sub     rax, r13
    jbe     .empty                          ; (its seven days are over, or end now)
    xor     edx, edx
    mov     ecx, 1000
    div     rcx
    test    rax, rax
    jz      .empty                          ; (less than a second left)
    mov     rcx, [rbx + httpasm_tls13_connection.config]
    mov     ecx, [rcx + httpasm_tls13_server_config.ticket_lifetime]
    cmp     rax, rcx
    cmova   rax, rcx
    mov     [rsp + TM2_STATE + httpasm_tls13_ticket_state.lifetime], eax
    ; the client's authentication behind the session: a resumed one carries its ticket's; a full
    ; one with a client certificate records its leaf's hash (the chain stays behind:
    ; httpasm_tls13_resumed reports the hash)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    jz      .here
    test    byte [rbx + httpasm_tls13_connection.resumed_flags], HTTPASM_TLS_TICKET_CLIENT_AUTH
    jz      .authenticated
    lea     rdi, [rsp + TM2_STATE + httpasm_tls13_ticket_state.client_leaf]
    lea     rsi, [rbx + httpasm_tls13_connection.resumed_leaf]
    mov     ecx, 32
    rep     movsb
    jmp     .leaf_set
.here:
    test    dword [rbx + httpasm_tls13_connection.flags], TF_PEER_CHAIN
    jz      .authenticated
    cmp     dword [rbx + httpasm_tls13_connection.peer_count], 0
    je      .authenticated                  ; the client declined: no certificate behind it
    mov     rdi, [rbx + httpasm_tls13_connection.peer]   ; entry(list, length, 0, &cert, &n, &ext)
    mov     rsi, [rbx + httpasm_tls13_connection.peer_length]
    xor     edx, edx
    lea     rcx, [rsp + TM2_ENTRY]
    lea     r8, [rsp + TM2_ENTRY + 8]
    lea     r9, [rsp + TM2_ENTRY + 16]
    call    httpasm_tls13_certificate_entry
    test    rax, rax
    js      .authenticated                  ; (never: the span holds what ha_tls_peer_leaf read)
    mov     rdi, [rsp + TM2_ENTRY]          ; sha256(cert, n, digest)
    mov     rsi, [rsp + TM2_ENTRY + 8]
    lea     rdx, [rsp + TM2_STATE + httpasm_tls13_ticket_state.client_leaf]
    call    httpasm_sha256
.leaf_set:
    or      byte [rsp + TM2_STATE + httpasm_tls13_ticket_state.flags], HTTPASM_TLS_TICKET_CLIENT_AUTH
    ; (6f) and whether the engine validated that chain - in this handshake, or behind the session
    ; it resumed: a validating configuration resumes a session with a certificate only so
    cmp     byte [rbx + httpasm_tls13_connection.verified], 0
    je      .authenticated
    or      byte [rsp + TM2_STATE + httpasm_tls13_ticket_state.flags], HTTPASM_TLS_TICKET_VERIFIED
    ; (8b) and whether it judged that chain's SCTs compliant - in this handshake
    ; (TS_CT_COMPLIANT), or behind the session it resumed (its flags' CT)
    test    byte [rbx + httpasm_tls13_connection.staple], TS_CT_COMPLIANT
    jnz     .ct_compliant
    cmp     byte [rbx + httpasm_tls13_connection.verified], 2
    jne     .authenticated
    test    byte [rbx + httpasm_tls13_connection.resumed_flags], HTTPASM_TLS_TICKET_CT
    jz      .authenticated
.ct_compliant:
    or      byte [rsp + TM2_STATE + httpasm_tls13_ticket_state.flags], HTTPASM_TLS_TICKET_CT
.authenticated:
    ; the master secret: the session itself
    lea     rdi, [rsp + TM2_STATE + httpasm_tls13_ticket_state.psk]
    lea     rsi, [rbx + httpasm_tls13_connection.secret]
    mov     ecx, 48
    rep     movsb
    ; ---- the ticket: the caller's store's identity, else sealed here - written where the
    ; message's ticket goes
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     r8, [rax + httpasm_tls13_server_config.ticket_store]
    test    r8, r8
    jz      .seal
    mov     rdi, [rax + httpasm_tls13_server_config.ticket_context]  ; store(context, state,
    lea     rsi, [rsp + TM2_STATE]          ; identity, capacity)
    lea     rdx, [r12 + 10]
    mov     ecx, HTTPASM_TLS_IDENTITY_MAX
    call    r8
    test    rax, rax
    jle     .empty                          ; declined (0), or a failure of its own
    cmp     rax, HTTPASM_TLS_IDENTITY_MAX
    ja      .empty                          ; past the room it was given: not trusted
    mov     r14, rax
    jmp     .message
.seal:
    lea     rsi, [rsp + TM2_STATE]
    lea     rdi, [r12 + 10]
    call    ha_tls_ticket_seal
    test    rax, rax
    js      .failed                         ; (the salt's draw failed)
    jz      .empty                          ; no key held
    mov     r14, rax
.message:
    mov     eax, [rsp + TM2_STATE + httpasm_tls13_ticket_state.lifetime]
    jmp     .write
.empty:
    xor     r14d, r14d                      ; ticket: none
    xor     eax, eax                        ; ticket_lifetime_hint: 0
.write:
    bswap   eax
    mov     [r12 + 4], eax                  ; ticket_lifetime_hint
    mov     eax, r14d
    xchg    al, ah
    mov     [r12 + 8], ax                   ; ticket<0..2^16-1>
    lea     eax, [r14 + 6]                  ; the body's octets
    bswap   eax
    mov     al, HTTPASM_TLS_NEW_SESSION_TICKET
    mov     [r12], eax
    lea     r13, [r14 + 10]                 ; the message's octets
    HA_DECLASSIFY_MEM r12, r13              ; (public by design: a message we send - its sealed
                                            ;  ticket is the AEAD's output)
    mov     rax, r13
    jmp     .wipe
.failed:
    mov     rax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
.wipe:
    mov     r13, rax
    mov     rdi, rsp                        ; the frame wiped: the state's master secret
    xor     eax, eax
    mov     ecx, TM2_FRAME
    rep     stosb
    mov     rax, r13
    add     rsp, TM2_FRAME
    pop     r14
    pop     r13
    pop     r12
    ret
.end:
