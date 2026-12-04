; =============================================================================
; tls/sign.asm - the CertificateVerify (RFC 9846 4.5.2) both ways and in both roles: our
; signature in each scheme a key makes, and the peer's verified against its certificate's key
; (ha_tls_peer_leaf, ha_tls_verify; the CertificateRequest a server sends and the
; signature_algorithms a client offers are one list, ha_tls_request's). We sign over 64 octets
; of 0x20, the context string ("TLS 1.3, server CertificateVerify" as a server, "TLS 1.3, client
; CertificateVerify" as a client, by TF_CLIENT), one 0 octet and the transcript's hash
; (Transcript-Hash(ClientHello .. Certificate)), under the scheme the caller chose: a server's
; from the client's list among the key's (httpasm_tls13_server_config.schemes), a client's from
; the CertificateRequest's list among its key's (4d). The peer's context string is the other
; role's.
;
;   rsa_pss_rsae_sha256/384/512, rsa_pss_pss_*   RSASSA-PSS over the content's hash, MGF1 of
;                                                the same hash, a salt of the hash's length
;                                                (4.3.3), the modulus' octets long
;   ecdsa_secp256r1_sha256 .. secp521r1_sha512   ECDSA over the content's hash, hedged with
;                                                random octets (RFC 6979 3.6), sent as DER's
;                                                ECDSA-Sig-Value { r INTEGER, s INTEGER }
;   ed25519, ed448                               EdDSA over the content itself (pure EdDSA,
;                                                Ed448's context empty: RFC 8032, 4.3.3)
;
; The private key is the configuration's (httpasm_private_key: the prepared key of its kind in
; .secret; a server's or a client's configuration, whose .key sits at the same offset); the
; signers are constant time in it. The randomness (the salt, the hedge) is drawn from the
; configuration's source after the key share's (httpasm_tls13_receive's order). The frame's
; copies (digest, salt, hedge, the raw ECDSA signature) are wiped before the return.
;
; The work under both wrappers (4f3): ha_tls_sign_parts and ha_tls_verify_parts take a job
; (engine.inc's SJ_* and VJ_*: the key, the scheme, the content as parts, the signature, the
; random source) and do what the scheme says over the parts' concatenation, which nothing
; builds: ECDSA and RSASSA-PSS hash the parts in turn (ha_tls_hash_parts), EdDSA hashes them
; inside its own two passes (ha_ed25519_sign_parts, ha_ed448_verify_parts and theirs). The
; CertificateVerify's content is one part (ha_tls_sign, ha_tls_verify); RFC 9345's delegation
; signature over a whole certificate is three (tls/delegated.asm), the reason for parts.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "tls/engine.inc"

extern ha_tls_draw
extern ha_tls_transcript_hash
extern ha_tls_transcript_digest             ; (M3 step 9: a TLS 1.2 CertificateVerify's content)
extern httpasm_sha512
extern httpasm_rsa_sign_pss
extern httpasm_rsa_sign_pkcs1               ; (M3 step 9: TLS 1.2's rsa_pkcs1_* signatures)
extern httpasm_p256_sign
extern httpasm_p384_sign
extern httpasm_p521_sign
extern ha_ed25519_sign_parts                ; (4f3: EdDSA over a content in parts)
extern ha_ed448_sign_parts
extern ha_ed25519_verify_parts
extern ha_ed448_verify_parts
extern httpasm_sha512_init                  ; (ha_tls_hash_parts: SHA-512's running hash; SHA-384's
extern httpasm_sha512_final                 ; init and final and the shared update are the core's)
extern httpasm_rsa_verify_pss
extern httpasm_rsa_verify_pkcs1             ; (4f2: RFC 9963's legacy client signatures)
extern ha_rsa_verify_pkcs1_either           ; (M3 step 9d: TLS 1.2's, either DigestInfo form)
extern httpasm_p256_verify
extern httpasm_p384_verify
extern httpasm_p521_verify
extern httpasm_certificate_read
extern httpasm_public_key_read
extern httpasm_tls13_certificate_entry
extern httpasm_tls13_certificate_verify_read
extern ha_tls_now                           ; (4f3: a peer's credential judged against the clock)
extern ha_tls_dc_read                       ; (4f3: tls/delegated.asm)
extern ha_tls_dc_check

; ha_tls_sign's frame (the CertificateVerify's content, its one part, the job: public all, but
; the job names the key)
SW_CONTENT      equ 0                       ; 64 spaces, the context string, 0, the hash: 146 at most
SW_PART         equ 160                     ; the content as one part (HA_PART)
SW_JOB          equ 176                     ; the signing job (SJ_SIZE)
SW_FRAME        equ SW_JOB + SJ_SIZE + 8    ; (no push + this: rsp 16-aligned at the call)
SG_FIXED        equ 98                      ; the content before the hash: 64 + 33 + 1

; ha_tls_sign_parts' frame (the copies a signature makes: wiped before the return)
SG_DIGEST       equ 0                       ; the parts' hash (64 at most)
SG_RANDOM       equ 64                      ; the salt or the hedge (66 at most)
SG_RAW          equ 144                     ; ECDSA's r || s (132 at most)
SG_DER          equ 288                     ; the two INTEGERs before their SEQUENCE (138 at most)
SG_WIPE         equ 432                     ; the octets wiped
SG_FRAME        equ 440                     ; (six pushes + 440: rsp 16-aligned at the calls)

; ha_tls_hash_parts' frame
HP_CTX          equ 0                       ; the running hash (httpasm_sha512_ctx: SHA-256's is smaller)
HP_FRAME        equ (httpasm_sha512_ctx_size + 15) / 16 * 16   ; (five pushes + this: 16-aligned)

; ha_tls_peer_leaf's frame
PL_EXT          equ 0                       ; an entry's extensions (httpasm_tls_extensions)
PL_CERT         equ PL_EXT + httpasm_tls_extensions_size      ; an entry's certificate
PL_KEY          equ (PL_CERT + httpasm_certificate_size + 15) / 16 * 16   ; the leaf's key
PL_DATA         equ PL_KEY + httpasm_public_key_size          ; the entry's cert_data
PL_DATA_LENGTH  equ PL_DATA + 8
PL_CHECK        equ PL_DATA_LENGTH + 8      ; (4f3) the leaf's credential's check (DK_SIZE)
PL_DC           equ PL_CHECK + DK_SIZE      ; the leaf's entry carries a credential (0 or 1)
PL_FRAME        equ (PL_DC + 8 + 15) / 16 * 16                ; (five pushes + this: 16-aligned)

; ha_tls_verify's frame (under a page: one subtraction, touched from its bottom up)
VF_EXT          equ 0                       ; the leaf's entry's extensions (walked again)
VF_CERT         equ VF_EXT + httpasm_tls_extensions_size      ; the leaf
VF_KEY          equ (VF_CERT + httpasm_certificate_size + 15) / 16 * 16   ; its key
VF_CONTENT      equ VF_KEY + httpasm_public_key_size          ; what was signed: 146 at most
VF_PART         equ VF_CONTENT + 160        ; the content as one part (HA_PART)
VF_JOB          equ VF_PART + HA_PART       ; the verification job (VJ_SIZE)
VF_READ         equ VF_JOB + VJ_SIZE        ; (4f3) the peer's credential's fields (DR_SIZE)
VF_DATA         equ VF_READ + DR_SIZE       ; the leaf's cert_data, its octets
VF_DATA_LENGTH  equ VF_DATA + 8
VF_SCHEME       equ VF_DATA_LENGTH + 8      ; the scheme (uint32)
VF_FRAME        equ (VF_SCHEME + 8 + 15) / 16 * 16            ; (one push + this: 16-aligned)

; ha_tls_verify_parts' frame
VP_DIGEST       equ 0                       ; the parts' hash (64 at most)
VP_RAW          equ 64                      ; ECDSA's r || s from the DER (132 at most)
VP_FRAME        equ 200                     ; (six pushes + 200: rsp 16-aligned at the calls)

section .rodata
sg_context:     db "TLS 1.3, server CertificateVerify", 0
sg_client:      db "TLS 1.3, client CertificateVerify", 0

; The CertificateRequest the server sends (4.4.2), whole: an empty certificate_request_context
; (the main handshake's, 4.4.2-4.2.1#2) and signature_algorithms (4.4.2-4.4.1#1) listing every
; scheme ha_tls_verify verifies, the elliptic curves and EdDSA before RSA (smaller, faster to
; verify): ecdsa_secp256r1_sha256, ed25519, ecdsa_secp384r1_sha384, ed448, ecdsa_secp521r1_
; sha512, rsa_pss_rsae_sha256/384/512, rsa_pss_pss_sha256/384/512. No PKCS#1 v1.5 and no SHA-1
; (4.5.2-16#2: a CertificateVerify never takes them). The client's scheme must be one of these
; (ha_tls_verify reads the list here, so the request and the check cannot disagree).
global ha_tls_request:data hidden (ha_tls_request.end - ha_tls_request)
ha_tls_request:
    db HTTPASM_TLS_CERTIFICATE_REQUEST, 0, 0, TE_REQUEST_LENGTH - 4
    db 0                                    ; certificate_request_context: empty
    db 0, 28                                ; extensions: 28 octets
    db 0, 13, 0, 24                         ; signature_algorithms, 24 octets
    db 0, 22                                ; supported_signature_algorithms: 11 schemes
.schemes:
    db 0x04, 0x03, 0x08, 0x07, 0x05, 0x03, 0x08, 0x08, 0x06, 0x03
    db 0x08, 0x04, 0x08, 0x05, 0x08, 0x06, 0x08, 0x09, 0x08, 0x0A, 0x08, 0x0B
.end:
; The same with RFC 9963's legacy code points after the 11 (4f2: a server configured with
; HTTPASM_TLS_LEGACY_PKCS1 sends this one, and a client's CertificateVerify may then use them):
; rsa_pkcs1_sha256_legacy, _sha384_legacy, _sha512_legacy - last, so a client that can sign
; anything better picks that (9963 3: clients SHOULD NOT use them with keys that make PSS).
global ha_tls_request_legacy:data hidden (ha_tls_request_legacy.end - ha_tls_request_legacy)
ha_tls_request_legacy:
    db HTTPASM_TLS_CERTIFICATE_REQUEST, 0, 0, TE_REQUEST_LEGACY_LENGTH - 4
    db 0                                    ; certificate_request_context: empty
    db 0, 34                                ; extensions: 34 octets
    db 0, 13, 0, 30                         ; signature_algorithms, 30 octets
    db 0, 28                                ; supported_signature_algorithms: 14 schemes
.schemes:
    db 0x04, 0x03, 0x08, 0x07, 0x05, 0x03, 0x08, 0x08, 0x06, 0x03
    db 0x08, 0x04, 0x08, 0x05, 0x08, 0x06, 0x08, 0x09, 0x08, 0x0A, 0x08, 0x0B
    db 0x04, 0x20, 0x05, 0x20, 0x06, 0x20
.end:
; (M3 step 9) TLS 1.2's CertificateRequest (RFC 5246 7.4.4), whole, which tls/server12.asm puts in
; its flight when the configuration asks for the client's certificate:
;   certificate_types       rsa_sign (1) and ecdsa_sign (64): the key kinds whose schemes follow
;                           (RFC 8422 5.5's ecdsa_sign also names EdDSA keys - none of whose
;                           schemes is listed, below)
;   supported_signature_algorithms  the TLS 1.2 SignatureAndHashAlgorithms ha_tls_verify takes in a
;                           client's CertificateVerify, ECDSA first (smaller, faster to verify),
;                           RSASSA-PKCS1-v1_5 last (a client that makes PSS should pick that):
;                           ECDSA-SHA256 and -SHA384 (0x0403, 0x0503: TLS 1.2 binds no curve to
;                           them), rsa_pss_rsae_sha256/384, rsa_pss_pss_sha256/384,
;                           rsa_pkcs1_sha256/384. Only SHA-256 and SHA-384: the CertificateVerify
;                           signs every handshake message so far (7.4.8), which the engine keeps
;                           as running hashes - .transcript and .auth_base, those two
;                           (T2_TWO_HASHES) - not as octets; so no SHA-512 scheme, and no EdDSA
;                           (pure EdDSA signs the messages themselves, not a digest of them); and
;                           no SHA-1 or MD5 (RFC 9155)
;   certificate_authorities none (5246 7.4.4: the client may then send any certificate of the
;                           types; a trust store judges it after)
; The client's scheme must be one of these: ha_tls_verify reads the list here, so the request and
; the check cannot disagree.
global ha_tls12_request:data hidden (ha_tls12_request.end - ha_tls12_request)
ha_tls12_request:
    db HTTPASM_TLS_CERTIFICATE_REQUEST, 0, 0, TE12_REQUEST_LENGTH - 4
    db 2, 1, 64                             ; certificate_types: rsa_sign, ecdsa_sign
    db 0, TE12_REQUEST_SCHEMES * 2          ; supported_signature_algorithms: 8
.schemes:
    db 0x04, 0x03, 0x05, 0x03               ; ecdsa_sha256, ecdsa_sha384
    db 0x08, 0x04, 0x08, 0x05               ; rsa_pss_rsae_sha256, _sha384
    db 0x08, 0x09, 0x08, 0x0A               ; rsa_pss_pss_sha256, _sha384
    db 0x04, 0x01, 0x05, 0x01               ; rsa_pkcs1_sha256, _sha384
.schemes_end:
    db 0, 0                                 ; certificate_authorities: none
.end:
; static checks (a TIMES of -1 stops the assembly; of 0 emits nothing): the messages are the
; TE_REQUEST_LENGTH and TE_REQUEST_LEGACY_LENGTH octets tls/server.asm puts, the legacy one
; the other's 11 schemes and 3 more, and both frames below stay under a page's probe distance,
; so one subtraction takes them (HA_STACK_DOWN's rule: 4032)
    times -((ha_tls12_request.end - ha_tls12_request) != TE12_REQUEST_LENGTH) db 0
    times -((ha_tls12_request.schemes_end - ha_tls12_request.schemes) != TE12_REQUEST_SCHEMES * 2) db 0
    times -((ha_tls_request.end - ha_tls_request) != TE_REQUEST_LENGTH) db 0
    times -((ha_tls_request.schemes - ha_tls_request) != TE_REQUEST_SCHEMES) db 0   ; (4f3's reader)
    times -((ha_tls_request_legacy.end - ha_tls_request_legacy) != TE_REQUEST_LEGACY_LENGTH) db 0
    times -((ha_tls_request_legacy.end - ha_tls_request_legacy.schemes) != (ha_tls_request.end - ha_tls_request.schemes) + 6) db 0
    times -(VF_FRAME > 4032) db 0
    times -(PL_FRAME > 4032) db 0
    times -(SG_FRAME > 4032) db 0
    times -(VP_FRAME > 4032) db 0
    times -(SW_FRAME % 16 != 8) db 0               ; (the frames' alignment, as each comment says)
    times -(SG_FRAME % 16 != 8) db 0
    times -(VP_FRAME % 16 != 8) db 0
    times -(HP_FRAME % 16 != 0) db 0
    times -(VF_FRAME % 16 != 0) db 0

section .text

; -----------------------------------------------------------------------------
; ha_tls_sign: rbx = the connection, rdi = out (1024 octets at most: an 8192-bit modulus), rsi =
;   the transcript's hash (.hash_length octets), edx = the scheme (one the configuration's key
;   makes: its .schemes) -> rax = the signature's octets, or minus an alert: internal_error when
;   the random source or the signer fails. Our role's context string (TF_CLIENT: the client's).
;   The content (64 spaces, the context string, 0, the hash) is built here and signed as one part
;   by ha_tls_sign_parts, under the configuration's key - its delegated credential's .dc_key with
;   TF_OWN_DC (4f3: the scheme the caller passes is then the credential's) - and its random
;   source. Clobbers the caller-saved registers; rbx kept.
; -----------------------------------------------------------------------------
global ha_tls_sign:function hidden (ha_tls_sign.end - ha_tls_sign)
align 16
ha_tls_sign:
    sub     rsp, SW_FRAME
    mov     [rsp + SW_JOB + SJ_OUT], rdi
    mov     [rsp + SW_JOB + SJ_SCHEME], edx
    ; the content (4.5.2)
    mov     rdx, rsi
    lea     rdi, [rsp + SW_CONTENT]
    mov     al, 0x20
    mov     ecx, 64
    rep     stosb
    lea     rsi, [rel sg_context]           ; a server's
    test    dword [rbx + httpasm_tls13_connection.flags], TF_CLIENT
    jz      .context
    lea     rsi, [rel sg_client]            ; a client's (4d: client authentication)
.context:
    mov     ecx, 34                         ; the string and its 0 octet
    rep     movsb
    mov     rsi, rdx
    movzx   ecx, byte [rbx + httpasm_tls13_connection.hash_length]
    rep     movsb
    ; one part, the job: the configuration's key and random source
    lea     rax, [rsp + SW_CONTENT]
    mov     [rsp + SW_PART], rax
    movzx   eax, byte [rbx + httpasm_tls13_connection.hash_length]
    add     eax, SG_FIXED
    mov     [rsp + SW_PART + 8], rax
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     rcx, [rax + httpasm_tls13_server_config.key]
    test    dword [rbx + httpasm_tls13_connection.flags], TF_OWN_DC
    jz      .key
    mov     rcx, [rax + httpasm_tls13_server_config.dc_key]   ; (4f3: our credential signs: RFC
.key:                                                         ; 9345's CertificateVerify)
    mov     [rsp + SW_JOB + SJ_KEY], rcx
    mov     dword [rsp + SW_JOB + SJ_COUNT], 1
    lea     rcx, [rsp + SW_PART]
    mov     [rsp + SW_JOB + SJ_PARTS], rcx
    mov     rcx, [rax + httpasm_tls13_server_config.random]
    mov     [rsp + SW_JOB + SJ_RANDOM], rcx
    mov     rcx, [rax + httpasm_tls13_server_config.random_context]
    mov     [rsp + SW_JOB + SJ_RANDOM_CONTEXT], rcx
    lea     rdi, [rsp + SW_JOB]
    call    ha_tls_sign_parts
    add     rsp, SW_FRAME
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_sign_parts: rdi = a signing job (engine.inc's SJ_*: the private key, a scheme it makes,
;   the content in parts, the output's room, the random source) -> rax = the signature's octets
;   written at the job's out, or -HTTPASM_TLS_ALERT_INTERNAL_ERROR (the whole of rax) when the
;   random source or the signer fails (nothing useful written then). The scheme's work, over the
;   parts' concatenation (never built):
;     rsa_pss_rsae_*, rsa_pss_pss_*   the parts' hash (ha_tls_hash_parts), a salt of its length
;                                     drawn, RSASSA-PSS (the modulus' octets long)
;     ecdsa_*                         the parts' hash under the curve's, a hedge of the scalar's
;                                     length drawn, ECDSA, the raw r || s re-encoded as DER's
;                                     ECDSA-Sig-Value (r and s declassified: the signature)
;     ed25519, ed448                  pure EdDSA over the parts (Ed448's context empty)
;   (M3 step 9) A scheme with HA_TLS12 set takes TLS 1.2's meaning (engine.inc): ECDSA's hash
;   the code's high octet's and its curve the key's (the hedge and r and s the curve's scalar's
;   octets), rsa_pkcs1_sha256/384/512 RSASSA-PKCS1-v1_5 (an rsaEncryption key's: RFC 4055 keeps
;   a PSS key to PSS); and a job of no parts signs the digest its parts' pointer holds.
;   A scheme the key does not make is the caller's to have refused (ha_tls_key_schemes): an
;   unknown one answers internal_error. The key is secret (the signers are constant time in it);
;   the draws are, until the signature publishes what they made. The frame's copies (digest,
;   salt, hedge, r || s, their DER) are wiped before the return. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
global ha_tls_sign_parts:function hidden (ha_tls_sign_parts.end - ha_tls_sign_parts)
align 16
ha_tls_sign_parts:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, SG_FRAME
    mov     rbx, rdi                        ; the job
    mov     r12, [rbx + SJ_OUT]
    mov     r13, [rbx + SJ_KEY]
    mov     eax, [rbx + SJ_SCHEME]
    test    eax, HA_TLS12
    jnz     .tls12                          ; (M3 step 9) TLS 1.2's meaning of the code
.dispatch:
    cmp     eax, HTTPASM_TLS_SCHEME_ED25519
    je      .ed25519
    cmp     eax, HTTPASM_TLS_SCHEME_ED448
    je      .ed448
    cmp     eax, HTTPASM_TLS_SCHEME_ECDSA_SECP256R1_SHA256
    je      .p256
    cmp     eax, HTTPASM_TLS_SCHEME_ECDSA_SECP384R1_SHA384
    je      .p384
    cmp     eax, HTTPASM_TLS_SCHEME_ECDSA_SECP521R1_SHA512
    je      .p521
    ; RSASSA-PSS: rsae 0x0804-0x0806 and pss 0x0809-0x080B take their hash by the last digit
    mov     ebp, HTTPASM_HASH_SHA256
    mov     r15d, 32
    cmp     eax, HTTPASM_TLS_SCHEME_RSA_PSS_RSAE_SHA256
    je      .pss
    cmp     eax, HTTPASM_TLS_SCHEME_RSA_PSS_PSS_SHA256
    je      .pss
    mov     ebp, HTTPASM_HASH_SHA384
    mov     r15d, 48
    cmp     eax, HTTPASM_TLS_SCHEME_RSA_PSS_RSAE_SHA384
    je      .pss
    cmp     eax, HTTPASM_TLS_SCHEME_RSA_PSS_PSS_SHA384
    je      .pss
    mov     ebp, HTTPASM_HASH_SHA512
    mov     r15d, 64
    cmp     eax, HTTPASM_TLS_SCHEME_RSA_PSS_RSAE_SHA512
    je      .pss
    cmp     eax, HTTPASM_TLS_SCHEME_RSA_PSS_PSS_SHA512
    je      .pss
    jmp     .internal                       ; (never: the scheme came from the key's own)

.tls12:
    ; (M3 step 9, RFC 5246 7.4.1.4.1) a SignatureAndHashAlgorithm: its low octet the signature (3
    ; ECDSA, 1 RSASSA-PKCS1-v1_5), its high octet the hash (4 SHA-256, 5 SHA-384, 6 SHA-512);
    ; RSASSA-PSS and EdDSA are TLS 1.3's codes with TLS 1.3's work (RFC 9846 4.2.3), so any other
    ; low octet goes to the dispatch above
    and     eax, 0xFFFF
    movzx   ecx, al
    cmp     ecx, 3
    je      .tls12_hash
    cmp     ecx, 1
    jne     .dispatch
.tls12_hash:
    movzx   edx, ah
    sub     edx, 4
    cmp     edx, 2
    ja      .internal                       ; (never: the caller chose one of the key's schemes)
    lea     ebp, [rdx + HTTPASM_HASH_SHA256] ; SHA-256, -384, -512 (consecutive codes)
    shl     edx, 4
    lea     r14d, [rdx + 32]                ; the digest's octets: 32, 48, 64
    lea     rdx, [rsp + SG_DIGEST]
    call    .digest
    mov     eax, [r13 + httpasm_private_key.kind]
    cmp     byte [rbx + SJ_SCHEME], 1
    je      .tls12_pkcs1
    ; ECDSA: the curve the key's, its scalar's octets the hedge's and r's and s's; the digest
    ; whatever its length (httpasm_p*_sign take its leftmost bits: FIPS 186-5 6.4.1)
    mov     r15d, 32
    cmp     eax, HTTPASM_KEY_P256
    je      .tls12_curve
    mov     r15d, 48
    cmp     eax, HTTPASM_KEY_P384
    je      .tls12_curve
    mov     r15d, 66
    cmp     eax, HTTPASM_KEY_P521
    jne     .internal                       ; (never: an ECDSA scheme is an EC key's alone)
.tls12_curve:
    lea     rdi, [rsp + SG_RANDOM]
    mov     esi, r15d
    call    .draw
    test    eax, eax
    jnz     .answer
    lea     rdi, [rsp + SG_RAW]             ; sign(raw, scalar, digest, its octets, hedge)
    lea     rsi, [r13 + httpasm_private_key.secret]
    lea     rdx, [rsp + SG_DIGEST]
    mov     ecx, r14d
    lea     r8, [rsp + SG_RANDOM]
    cmp     r15d, 48
    je      .tls12_p384
    ja      .tls12_p521
    call    httpasm_p256_sign
    jmp     .ecdsa
.tls12_p384:
    call    httpasm_p384_sign
    jmp     .ecdsa
.tls12_p521:
    call    httpasm_p521_sign
    jmp     .ecdsa
.tls12_pkcs1:
    ; RSASSA-PKCS1-v1_5 (RFC 8017 8.2.1) - an rsaEncryption key's alone (an RSASSA-PSS key makes
    ; PSS signatures only: RFC 4055 3.1) - the modulus' octets long
    cmp     eax, HTTPASM_KEY_RSA
    jne     .internal                       ; (never: the caller chose one of the key's schemes)
    mov     eax, [r13 + httpasm_private_key.bits]
    add     eax, 7
    shr     eax, 3
    mov     r14d, eax                       ; the signature's octets: the modulus'
    lea     rdi, [r13 + httpasm_private_key.secret]   ; sign_pkcs1(key, hash, digest, out, n)
    mov     esi, ebp
    lea     rdx, [rsp + SG_DIGEST]
    mov     rcx, r12
    mov     r8d, r14d
    call    httpasm_rsa_sign_pkcs1
    test    eax, eax
    jnz     .internal
    mov     eax, r14d
    jmp     .answer

.pss:
    ; ebp = the hash, r15 = its octets (the salt's too)
    lea     rdx, [rsp + SG_DIGEST]
    call    .digest
    lea     rdi, [rsp + SG_RANDOM]
    mov     esi, r15d
    call    .draw
    test    eax, eax
    jnz     .answer
    ; sign_pss(key, hash, digest, salt, salt_length, out, the modulus' octets)
    mov     eax, [r13 + httpasm_private_key.bits]
    add     eax, 7
    shr     eax, 3
    mov     r14d, eax                       ; the signature's octets: the modulus'
    sub     rsp, 16                         ; the 7th argument's slot (alignment kept)
    mov     [rsp], r14
    lea     rdi, [r13 + httpasm_private_key.secret]
    mov     esi, ebp
    lea     rdx, [rsp + 16 + SG_DIGEST]
    lea     rcx, [rsp + 16 + SG_RANDOM]
    mov     r8d, r15d
    mov     r9, r12
    call    httpasm_rsa_sign_pss
    add     rsp, 16
    test    eax, eax
    jnz     .internal
    mov     eax, r14d
    jmp     .answer

.p256:
    mov     ebp, HTTPASM_HASH_SHA256
    lea     rdx, [rsp + SG_DIGEST]
    call    .digest
    mov     r15d, 32                        ; the hedge's octets, and the scalar's
    lea     rdi, [rsp + SG_RANDOM]
    mov     esi, r15d
    call    .draw
    test    eax, eax
    jnz     .answer
    lea     rdi, [rsp + SG_RAW]             ; sign(raw, scalar, digest, 32, hedge)
    lea     rsi, [r13 + httpasm_private_key.secret]
    lea     rdx, [rsp + SG_DIGEST]
    mov     ecx, 32
    lea     r8, [rsp + SG_RANDOM]
    call    httpasm_p256_sign
    jmp     .ecdsa

.p384:
    mov     ebp, HTTPASM_HASH_SHA384
    lea     rdx, [rsp + SG_DIGEST]
    call    .digest
    mov     r15d, 48
    lea     rdi, [rsp + SG_RANDOM]
    mov     esi, r15d
    call    .draw
    test    eax, eax
    jnz     .answer
    lea     rdi, [rsp + SG_RAW]
    lea     rsi, [r13 + httpasm_private_key.secret]
    lea     rdx, [rsp + SG_DIGEST]
    mov     ecx, 48
    lea     r8, [rsp + SG_RANDOM]
    call    httpasm_p384_sign
    jmp     .ecdsa

.p521:
    mov     ebp, HTTPASM_HASH_SHA512
    lea     rdx, [rsp + SG_DIGEST]
    call    .digest
    mov     r15d, 66
    lea     rdi, [rsp + SG_RANDOM]
    mov     esi, r15d
    call    .draw
    test    eax, eax
    jnz     .answer
    lea     rdi, [rsp + SG_RAW]
    lea     rsi, [r13 + httpasm_private_key.secret]
    lea     rdx, [rsp + SG_DIGEST]
    mov     ecx, 64                         ; SHA-512's whole digest (521 bits taken: all of it)
    lea     r8, [rsp + SG_RANDOM]
    call    httpasm_p521_sign

.ecdsa:
    ; eax = the signer's answer; r15 = the scalar's octets (r's and s's); the raw r || s as DER
    test    eax, eax
    jnz     .internal
    ; r and s, computed from the secret key and nonce, are the signature the CertificateVerify
    ; publishes: DER's minimal INTEGERs branch on their leading octets, and the message's length
    ; (on the wire, in its record's) follows them
%ifdef HTTPASM_CT
    lea     rcx, [r15 * 2]                  ; (the length for the declassification only: other
%endif                                      ; builds assemble neither, so they are unchanged)
    HA_DECLASSIFY_MEM rsp + SG_RAW, rcx     ; (public by design: the signature)
    lea     rdi, [rsp + SG_DER]
    lea     rsi, [rsp + SG_RAW]
    mov     ecx, r15d
    call    .integer
    mov     rbp, rax                        ; r's INTEGER
    lea     rdi, [rsp + SG_DER + rbp]
    lea     rsi, [rsp + SG_RAW + r15]
    mov     ecx, r15d
    call    .integer
    add     rbp, rax                        ; the SEQUENCE's content
    mov     rdi, r12
    mov     byte [rdi], 0x30
    cmp     ebp, 128
    jae     .long
    mov     [rdi + 1], bpl
    add     rdi, 2
    lea     r14, [rbp + 2]
    jmp     .der
.long:
    mov     byte [rdi + 1], 0x81            ; (138 at most: one length octet)
    mov     [rdi + 2], bpl
    add     rdi, 3
    lea     r14, [rbp + 3]
.der:
    lea     rsi, [rsp + SG_DER]
    mov     rcx, rbp
    rep     movsb
    mov     rax, r14
    jmp     .answer

.ed25519:
    ; (M3 step 9) pure EdDSA signs the content itself, never a digest of it: a job of no parts
    ; (HA_TLS12's digest form) would sign the empty string - refused, not misread
    cmp     dword [rbx + SJ_COUNT], 0
    je      .internal
    mov     rdi, r12                        ; sign(out, key, parts, count)
    lea     rsi, [r13 + httpasm_private_key.secret]
    mov     rdx, [rbx + SJ_PARTS]
    mov     ecx, [rbx + SJ_COUNT]
    call    ha_ed25519_sign_parts
    mov     eax, 64
    jmp     .answer

.ed448:
    cmp     dword [rbx + SJ_COUNT], 0       ; (no digest form: as Ed25519's)
    je      .internal
    mov     rdi, r12                        ; sign(out, key, parts, count, no context)
    lea     rsi, [r13 + httpasm_private_key.secret]
    mov     rdx, [rbx + SJ_PARTS]
    mov     ecx, [rbx + SJ_COUNT]
    xor     r8d, r8d
    xor     r9d, r9d
    call    ha_ed448_sign_parts
    test    eax, eax
    jnz     .internal
    mov     eax, 114
    jmp     .answer

.internal:
    mov     rax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
.answer:
    movsxd  rax, eax                        ; (lengths are positive and fit; alerts negative)
    mov     r8, rax
    lea     rdi, [rsp]                      ; the frame's copies wiped
    xor     eax, eax
    mov     ecx, SG_WIPE
    rep     stosb
    mov     rax, r8
    add     rsp, SG_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; .digest: rdx = out, ebp = HTTPASM_HASH_SHA256/384/512: the hash of the job's parts (rbx); a job
; of no parts (M3 step 9: engine.inc's HA_TLS12 note) gives the digest itself, copied. (Called
; from the aligned body, it jumps on: ha_tls_hash_parts is entered as if called from there.)
.digest:
    mov     rdi, [rbx + SJ_PARTS]
    mov     esi, [rbx + SJ_COUNT]
    test    esi, esi
    jz      .digest_given
    mov     rcx, rdx
    mov     edx, ebp
    jmp     ha_tls_hash_parts
.digest_given:
    mov     rsi, rdi                        ; the digest made by the caller: its hash's octets
    mov     rdi, rdx
    lea     ecx, [rbp - HTTPASM_HASH_SHA256]
    shl     ecx, 4
    add     ecx, 32                         ; 32, 48, 64
    rep     movsb
    ret

; .draw: rdi = out, esi = octets: out filled from the job's random source -> rax = 0, or
; -HTTPASM_TLS_ALERT_INTERNAL_ERROR (the whole of rax) when the source failed (ha_tls_draw's
; contract, for a job's source). Called from the aligned body (realigned for the C call).
.draw:
    sub     rsp, 8
    mov     edx, esi                        ; random(context, out, length)
    mov     rsi, rdi
    mov     rdi, [rbx + SJ_RANDOM_CONTEXT]
    call    [rbx + SJ_RANDOM]
    add     rsp, 8
    test    eax, eax                        ; (the callback's int: its upper half is not its)
    jnz     .draw_failed
    xor     eax, eax
    ret
.draw_failed:
    mov     rax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
    ret

; .integer: rdi = out, rsi = a big-endian value, ecx = its octets: DER's INTEGER of it (02, the
; length, the octets without leading zeros, one kept, and a 0 first when the top bit is set: a
; non-negative INTEGER, X.690 8.3) -> rax = the octets written. r and s are public (they are
; the signature, declassified as such at .ecdsa before this runs): branching on them is fine. A
; leaf: clobbers rcx, rdx, rsi, rdi, r8.
.integer:
    mov     edx, ecx
.skip:
    cmp     edx, 1
    jbe     .kept
    cmp     byte [rsi], 0
    jne     .kept
    inc     rsi
    dec     edx
    jmp     .skip
.kept:
    mov     byte [rdi], 0x02
    xor     r8d, r8d
    cmp     byte [rsi], 0x80
    setae   r8b                             ; a 0 octet first when the top bit is set
    lea     eax, [rdx + r8]
    mov     [rdi + 1], al
    add     rdi, 2
    test    r8d, r8d
    jz      .value
    mov     byte [rdi], 0
    inc     rdi
.value:
    mov     ecx, edx
    rep     movsb
    add     eax, 2
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_hash_parts: rdi = parts (HA_PART each), esi = their count, edx = HTTPASM_HASH_SHA256,
;   _SHA384 or _SHA512, rcx = out -> out = the hash of the parts' concatenation (32, 48 or 64
;   octets), each part fed in turn to one running hash. The parts are a signature's content,
;   public (nothing to wipe). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_tls_hash_parts:function hidden (ha_tls_hash_parts.end - ha_tls_hash_parts)
align 16
ha_tls_hash_parts:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, HP_FRAME
    mov     r12, rdi                        ; the parts
    mov     r13d, esi                       ; their count
    mov     r14d, edx                       ; the hash
    mov     r15, rcx                        ; out
    lea     rdi, [rsp + HP_CTX]
    cmp     r14d, HTTPASM_HASH_SHA384
    je      .init384
    cmp     r14d, HTTPASM_HASH_SHA512
    je      .init512
    call    httpasm_sha256_init
    jmp     .feed
.init384:
    call    httpasm_sha384_init
    jmp     .feed
.init512:
    call    httpasm_sha512_init
.feed:
    xor     ebx, ebx                        ; the part
.part:
    cmp     ebx, r13d
    jae     .final
    mov     rax, rbx
    shl     rax, 4                          ; (HA_PART: 16 octets)
    add     rax, r12
    lea     rdi, [rsp + HP_CTX]
    mov     rsi, [rax]
    mov     rdx, [rax + 8]
    cmp     r14d, HTTPASM_HASH_SHA256
    je      .update256
    call    httpasm_sha512_update           ; (SHA-384's too: the update is shared)
    jmp     .next
.update256:
    call    httpasm_sha256_update
.next:
    inc     ebx
    jmp     .part
.final:
    lea     rdi, [rsp + HP_CTX]
    mov     rsi, r15
    cmp     r14d, HTTPASM_HASH_SHA384
    je      .final384
    cmp     r14d, HTTPASM_HASH_SHA512
    je      .final512
    call    httpasm_sha256_final
    jmp     .done
.final384:
    call    httpasm_sha384_final
    jmp     .done
.final512:
    call    httpasm_sha512_final
.done:
    add     rsp, HP_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_peer_leaf: rbx = the connection, rsi = the peer's certificate_list (of a Certificate
;   message httpasm_tls13_certificate_read accepted), rdx = its octets: each entry judged as an
;   answer to what we sent -> eax = 0, or minus an alert:
;     unsupported_extension    an entry carries an extension other than delegated_credential,
;                              status_request and signed_certificate_timestamp, or a
;                              status_request or (8b) an SCT list we did not ask for (4.5.1-
;                              6.6.1#1, #2: a server's must answer one our ClientHello offered, a
;                              client's one our CertificateRequest asked for; 7c: TS_ASKED - a
;                              staple is allowed on any entry, each certificate's own: RFC 9846
;                              4.5.1.1; 8b: TS_CT_ASKED - an SCT list likewise on any entry, the
;                              leaf's alone read: RFC 6962's SCTs are the end entity's), and the
;                              leaf's staple sets TS_PEER_LEAF (cleared first);
;     unexpected_message       an entry carries delegated_credential and we did not ask for it
;                              (4f3: RFC 9345 4.1.1-3, 4.1.2-1#2; TF_DC_ASKED clear);
;     bad_certificate          a cert_data that is no certificate (httpasm_certificate_read);
;     unsupported_certificate  the leaf's key is none the engine verifies (httpasm_public_key_read
;                              reads exactly the kinds the request's schemes name);
;     illegal_parameter, decode_error   the leaf's delegated credential is not valid
;                              (tls/delegated.asm's ha_tls_dc_check, against the clock: 9345
;                              4.1.3); internal_error when the clock cannot be read then.
;   A credential on an entry other than the leaf's is ignored (9345 4.1.1-5#3, 4.1.2-3#3: SHOULD
;   ignore); the leaf's, valid, sets TF_PEER_DC (cleared first: each Certificate is judged anew).
;   The chain's trust, names, dates and order past the leaf are the caller's to judge (M3's
;   validation): this proves the entries are certificates and the leaf's key one a
;   CertificateVerify can be checked against. The frame holds only what the client sent (public):
;   no wipe. Clobbers the caller-saved registers; rbx kept.
; -----------------------------------------------------------------------------
global ha_tls_peer_leaf:function hidden (ha_tls_peer_leaf.end - ha_tls_peer_leaf)
align 16
ha_tls_peer_leaf:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, PL_FRAME
    mov     r12, rsi                        ; the list
    mov     r13, rdx                        ; its octets
    xor     r14d, r14d                      ; the next entry's offset
    xor     ebp, ebp                        ; the entry's place (0: the leaf)
    and     dword [rbx + httpasm_tls13_connection.flags], ~TF_PEER_DC   ; (4f3: judged anew)
    and     byte [rbx + httpasm_tls13_connection.staple], ~TS_PEER_LEAF ; (7c: so is its staple)
    mov     qword [rsp + PL_DC], 0
.entry:
    mov     rdi, r12                        ; entry(list, length, offset, &cert, &length, &ext)
    mov     rsi, r13
    mov     rdx, r14
    lea     rcx, [rsp + PL_DATA]
    lea     r8, [rsp + PL_DATA_LENGTH]
    lea     r9, [rsp + PL_EXT]
    call    httpasm_tls13_certificate_entry
    test    rax, rax
    js      .done                           ; (never: the reader accepted this list; eax its alert)
    mov     r14, rax
    ; the extensions an entry may carry, each one we asked for: delegated_credential (4f3),
    ; status_request (7c: TS_ASKED - our ClientHello offered it, or our CertificateRequest
    ; carried it; RFC 9846 4.5.1.1, any entry: each certificate's own OCSP response) and (8b)
    ; signed_certificate_timestamp (TS_CT_ASKED, likewise: RFC 9846 4.5.1.1 carries it in an
    ; entry; tls/verify.asm reads the leaf's). Any other type beside them, known or not, or a
    ; status_request or SCT list we did not ask for: unsupported_extension; a credential we did
    ; not ask for: unexpected_message (below)
    mov     eax, [rsp + PL_EXT + httpasm_tls_extensions.count]
    test    eax, eax
    jz      .no_extensions
    mov     rcx, [rsp + PL_EXT + httpasm_tls_extensions.present]
    xor     edx, edx                        ; how many of the three it carries
    bt      rcx, HTTPASM_TLS_EXT_DELEGATED_CREDENTIAL
    adc     edx, 0
    bt      rcx, HTTPASM_TLS_EXT_STATUS_REQUEST
    adc     edx, 0
    bt      rcx, HTTPASM_TLS_EXT_SCT
    adc     edx, 0
    cmp     eax, edx
    jne     .unsupported_extension          ; (another type beside them)
    bt      rcx, HTTPASM_TLS_EXT_SCT
    jnc     .sct_judged
    test    byte [rbx + httpasm_tls13_connection.staple], TS_CT_ASKED
    jz      .unsupported_extension          ; (8b) an SCT list we never asked for
.sct_judged:
    bt      rcx, HTTPASM_TLS_EXT_STATUS_REQUEST
    jnc     .credential_entry
    test    byte [rbx + httpasm_tls13_connection.staple], TS_ASKED
    jz      .unsupported_extension          ; (7c) a staple we never asked for
    test    ebp, ebp
    jnz     .credential_entry
    ; the leaf's: RFC 6066 8's "satisfactory" asked of it after the validation (tls/verify.asm,
    ; which keeps every entry's response from the chain's copy)
    or      byte [rbx + httpasm_tls13_connection.staple], TS_PEER_LEAF
.credential_entry:
    bt      qword [rsp + PL_EXT + httpasm_tls_extensions.present], HTTPASM_TLS_EXT_DELEGATED_CREDENTIAL
    jnc     .no_extensions
    test    dword [rbx + httpasm_tls13_connection.flags], TF_DC_ASKED
    jz      .unexpected_message             ; a credential we did not ask for
    test    ebp, ebp
    jnz     .no_extensions                  ; not the leaf's: ignored
    mov     qword [rsp + PL_DC], 1
.no_extensions:
    lea     rdi, [rsp + PL_CERT]
    mov     rsi, [rsp + PL_DATA]
    mov     rdx, [rsp + PL_DATA_LENGTH]
    call    httpasm_certificate_read
    test    eax, eax
    jnz     .bad_certificate
    test    ebp, ebp
    jnz     .next
    lea     rdi, [rsp + PL_KEY]             ; the leaf: its key
    mov     rsi, [rsp + PL_CERT + httpasm_certificate.spki]
    mov     rdx, [rsp + PL_CERT + httpasm_certificate.spki_length]
    call    httpasm_public_key_read
    test    eax, eax
    js      .unsupported_certificate
    ; (4f3) the leaf's delegated credential, validated before anything trusts it: against the
    ; clock (seconds), with the leaf just read, as the peer's role's credential
    cmp     qword [rsp + PL_DC], 0
    je      .next
    call    ha_tls_now
    test    rax, rax
    jz      .clock                          ; (a configuration that asks has one: it failed)
    xor     edx, edx
    mov     ecx, 1000
    div     rcx
    mov     [rsp + PL_CHECK + DK_NOW], rax
    mov     rax, [rsp + PL_EXT + httpasm_tls_extensions.data + HTTPASM_TLS_EXT_DELEGATED_CREDENTIAL * 8]
    mov     [rsp + PL_CHECK + DK_DC], rax
    movzx   eax, word [rsp + PL_EXT + httpasm_tls_extensions.length + HTTPASM_TLS_EXT_DELEGATED_CREDENTIAL * 2]
    mov     [rsp + PL_CHECK + DK_DC_LENGTH], rax
    mov     rax, [rsp + PL_DATA]
    mov     [rsp + PL_CHECK + DK_LEAF], rax
    mov     rax, [rsp + PL_DATA_LENGTH]
    mov     [rsp + PL_CHECK + DK_LEAF_LENGTH], rax
    lea     rax, [rsp + PL_CERT]
    mov     [rsp + PL_CHECK + DK_CERT], rax
    lea     rax, [rsp + PL_KEY]
    mov     [rsp + PL_CHECK + DK_KEY], rax
    mov     eax, HTTPASM_TLS_DELEGATION_SERVER   ; (we are the client: the server's credential)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_CLIENT
    jnz     .role
    mov     eax, HTTPASM_TLS_DELEGATION_CLIENT
.role:
    mov     [rsp + PL_CHECK + DK_ROLE], eax
    lea     rdi, [rsp + PL_CHECK]
    call    ha_tls_dc_check
    test    eax, eax
    jnz     .done                           ; (decode_error or illegal_parameter)
    or      dword [rbx + httpasm_tls13_connection.flags], TF_PEER_DC
.next:
    inc     ebp
    cmp     r14, r13
    jb      .entry
    xor     eax, eax
.done:
    add     rsp, PL_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret
.unsupported_extension:
    mov     eax, -HTTPASM_TLS_ALERT_UNSUPPORTED_EXTENSION
    jmp     .done
.unexpected_message:
    mov     eax, -HTTPASM_TLS_ALERT_UNEXPECTED_MESSAGE
    jmp     .done
.clock:
    mov     eax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
    jmp     .done
.bad_certificate:
    mov     eax, -HTTPASM_TLS_ALERT_BAD_CERTIFICATE
    jmp     .done
.unsupported_certificate:
    mov     eax, -HTTPASM_TLS_ALERT_UNSUPPORTED_CERTIFICATE
    jmp     .done
.end:

; -----------------------------------------------------------------------------
; ha_tls_verify: rbx = the connection (its peer's chain kept in .peer, the leaf first), rsi =
;   the peer's CertificateVerify (header and body), rdx = its octets: verified (4.5.2) ->
;   eax = 0, or minus an alert:
;     decode_error       the message does not parse (httpasm_tls13_certificate_verify_read);
;     illegal_parameter  a scheme we did not list (4.5.2-15 for a client's: our
;                        CertificateRequest's - with HTTPASM_TLS_LEGACY_PKCS1 the legacy one's
;                        (4f2), RFC 9963's three code points included; 4.5.2-14 for a server's:
;                        our signature_algorithms, the 11 always: 9963 3, a client MUST NOT take
;                        them), or one the leaf's key does not make (4.5.2-16#1: an ECDSA scheme
;                        of the key's own curve; rsae - and the legacy PKCS#1 v1.5 ones - for an
;                        rsaEncryption key; pss for an RSASSA-PSS key whose parameters allow that
;                        hash and a salt of its length, as tls/config.asm holds our own keys to;
;                        ed25519 and ed448 for theirs);
;     decrypt_error      the signature does not verify (4.5.2-19), counting an ECDSA signature
;                        whose DER is not strict and an EdDSA one of the wrong length.
;   What was signed: 64 octets of 0x20, the peer's context string ("TLS 1.3, client
;   CertificateVerify" to a server; "TLS 1.3, server CertificateVerify" to a client, TF_CLIENT),
;   0, and Transcript-Hash(ClientHello .. the peer's Certificate), the transcript as it stands
;   (the caller adds this message after), verified as one part by ha_tls_verify_parts. The leaf
;   is read again from .peer (ha_tls_peer_leaf judged it when the Certificate came: those reads
;   cannot fail now). With TF_PEER_DC (4f3, RFC 9345) the key is the leaf's delegated
;   credential's, and the scheme must be its dc_cert_verify_algorithm (illegal_parameter
;   otherwise). All of it is public - the peer's key and signature, the transcript's hash - so
;   nothing is wiped and nothing needs constant time. Clobbers the caller-saved registers; rbx
;   kept.
;   (M3 step 9) On a TLS 1.2 connection (.tls12's T2_ON: a server's, verifying the client's
;   CertificateVerify of RFC 5246 7.4.8, whose body has TLS 1.3's shape - a SignatureAndHash-
;   Algorithm and the signature) the scheme must be one ha_tls12_request listed
;   (illegal_parameter otherwise), and what was signed is every handshake message before this
;   one: the transcript's digest under the scheme's own hash (ha_tls_transcript_digest - the
;   suite's, or the other one T2_TWO_HASHES runs; internal_error when neither runs it, which a
;   server that asked never meets), verified as a digest (no parts) under TLS 1.2's meaning of
;   the code (HA_TLS12: ECDSA on the leaf's own curve, RSASSA-PKCS1-v1_5 for an rsaEncryption
;   key). The leaf comes from .peer as TLS 1.3's does (tls/server12.asm keeps TLS 1.2's chain
;   there in TLS 1.3's entry form); no delegated credential exists in TLS 1.2.
; -----------------------------------------------------------------------------
global ha_tls_verify:function hidden (ha_tls_verify.end - ha_tls_verify)
align 16
ha_tls_verify:
    push    rbp
    sub     rsp, VF_FRAME
    ; the message: its scheme and signature (into the job)
    lea     rdi, [rsi + 4]                  ; read(body, length, &scheme, &signature, &length)
    lea     rsi, [rdx - 4]
    lea     rdx, [rsp + VF_SCHEME]
    lea     rcx, [rsp + VF_JOB + VJ_SIGNATURE]
    lea     r8, [rsp + VF_JOB + VJ_SIGNATURE_LENGTH]
    call    httpasm_tls13_certificate_verify_read
    test    eax, eax
    jnz     .done                           ; decode_error
    ; the scheme: one our CertificateRequest listed (the list as the request carries it: a
    ; server's configured with HTTPASM_TLS_LEGACY_PKCS1 sent the legacy one, 4f2; a client
    ; judges a server's against our signature_algorithms, the 11 alone; M3 step 9: a TLS 1.2
    ; server's, ha_tls12_request's 8)
    mov     eax, [rsp + VF_SCHEME]
    xchg    al, ah                          ; big-endian, as the list stores it
    lea     rsi, [rel ha_tls12_request.schemes]
    mov     ecx, TE12_REQUEST_SCHEMES
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_ON
    jnz     .offered
    lea     rsi, [rel ha_tls_request.schemes]
    mov     ecx, (ha_tls_request.end - ha_tls_request.schemes) / 2
    test    dword [rbx + httpasm_tls13_connection.flags], TF_CLIENT
    jnz     .offered
    mov     rdx, [rbx + httpasm_tls13_connection.config]
    test    dword [rdx + httpasm_tls13_server_config.flags], HTTPASM_TLS_LEGACY_PKCS1
    jz      .offered
    lea     rsi, [rel ha_tls_request_legacy.schemes]
    mov     ecx, (ha_tls_request_legacy.end - ha_tls_request_legacy.schemes) / 2
.offered:
    cmp     [rsi], ax
    je      .listed
    add     rsi, 2
    dec     ecx
    jnz     .offered
    jmp     .illegal
.listed:
    ; the leaf again, from the chain kept: its entry, its certificate, its key
    mov     rdi, [rbx + httpasm_tls13_connection.peer]
    mov     rsi, [rbx + httpasm_tls13_connection.peer_length]
    xor     edx, edx                        ; the first entry
    lea     rcx, [rsp + VF_DATA]
    lea     r8, [rsp + VF_DATA_LENGTH]
    lea     r9, [rsp + VF_EXT]
    call    httpasm_tls13_certificate_entry
    test    rax, rax
    js      .internal                       ; (never: ha_tls_peer_leaf read it from these octets)
    lea     rdi, [rsp + VF_CERT]
    mov     rsi, [rsp + VF_DATA]
    mov     rdx, [rsp + VF_DATA_LENGTH]
    call    httpasm_certificate_read
    test    eax, eax
    jnz     .internal                       ; (never, likewise)
    ; the key: the leaf's; or (4f3) with the peer's delegated credential, the credential's, under
    ; its dc_cert_verify_algorithm alone (RFC 9345 4.1.3: "matches the scheme indicated in the
    ; peer's CertificateVerify"; 4.1.3's last step: the credential's key verifies it)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_PEER_DC
    jz      .leaf_key
    lea     rdi, [rsp + VF_READ]
    mov     rsi, [rsp + VF_EXT + httpasm_tls_extensions.data + HTTPASM_TLS_EXT_DELEGATED_CREDENTIAL * 8]
    movzx   edx, word [rsp + VF_EXT + httpasm_tls_extensions.length + HTTPASM_TLS_EXT_DELEGATED_CREDENTIAL * 2]
    call    ha_tls_dc_read
    test    eax, eax
    jnz     .internal                       ; (never: ha_tls_peer_leaf checked it from these octets)
    mov     eax, [rsp + VF_READ + DR_SCHEME]
    cmp     eax, [rsp + VF_SCHEME]
    jne     .illegal                        ; another scheme than the credential's
    lea     rdi, [rsp + VF_KEY]
    mov     rsi, [rsp + VF_READ + DR_SPKI]
    mov     rdx, [rsp + VF_READ + DR_SPKI_LENGTH]
    jmp     .key_read
.leaf_key:
    lea     rdi, [rsp + VF_KEY]
    mov     rsi, [rsp + VF_CERT + httpasm_certificate.spki]
    mov     rdx, [rsp + VF_CERT + httpasm_certificate.spki_length]
.key_read:
    call    httpasm_public_key_read
    test    eax, eax
    js      .internal                       ; (never, likewise: the check read the credential's)
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_ON
    jnz     .content12
    ; what the peer signed: a client's context string to a server, a server's to a client
    lea     rdi, [rsp + VF_CONTENT]
    mov     al, 0x20
    mov     ecx, 64
    rep     stosb
    lea     rsi, [rel sg_client]
    test    dword [rbx + httpasm_tls13_connection.flags], TF_CLIENT
    jz      .context
    lea     rsi, [rel sg_context]           ; (4d: we are the client, the server signed)
.context:
    mov     ecx, 34                         ; the string and its 0 octet
    rep     movsb
    call    ha_tls_transcript_hash          ; (rdi: right after them)
    ; one part, the job
    lea     rax, [rsp + VF_CONTENT]
    mov     [rsp + VF_PART], rax
    movzx   eax, byte [rbx + httpasm_tls13_connection.hash_length]
    add     eax, SG_FIXED
    mov     [rsp + VF_PART + 8], rax
    lea     rax, [rsp + VF_KEY]
    mov     [rsp + VF_JOB + VJ_KEY], rax
    mov     eax, [rsp + VF_SCHEME]
    mov     [rsp + VF_JOB + VJ_SCHEME], eax
    mov     dword [rsp + VF_JOB + VJ_COUNT], 1
    lea     rax, [rsp + VF_PART]
    mov     [rsp + VF_JOB + VJ_PARTS], rax
    lea     rdi, [rsp + VF_JOB]
    call    ha_tls_verify_parts
.done:
    add     rsp, VF_FRAME
    pop     rbp
    ret
.content12:
    ; (M3 step 9, RFC 5246 7.4.8) TLS 1.2's content: every handshake message before this one,
    ; hashed under the scheme's own hash - SHA-384 for ha_tls12_request's 0x0503, 0x0501 and
    ; rsa_pss_*_sha384, SHA-256 for the rest of its list (the scheme is one of its 8: checked
    ; above) - as the transcript has run it; the job then verifies that digest (no parts) under
    ; TLS 1.2's meaning of the code
    mov     eax, [rsp + VF_SCHEME]
    mov     esi, HTTPASM_HASH_SHA384
    cmp     ah, 5
    je      .hash12                         ; (0x0501, 0x0503)
    cmp     eax, HTTPASM_TLS_SCHEME_RSA_PSS_RSAE_SHA384
    je      .hash12
    cmp     eax, HTTPASM_TLS_SCHEME_RSA_PSS_PSS_SHA384
    je      .hash12
    mov     esi, HTTPASM_HASH_SHA256
.hash12:
    lea     rdi, [rsp + VF_CONTENT]
    call    ha_tls_transcript_digest
    test    eax, eax
    jz      .internal                       ; (never: a server asks only with both hashes running)
    lea     rax, [rsp + VF_CONTENT]
    mov     [rsp + VF_JOB + VJ_PARTS], rax  ; (no parts: the pointer is the digest itself)
    mov     dword [rsp + VF_JOB + VJ_COUNT], 0
    lea     rax, [rsp + VF_KEY]
    mov     [rsp + VF_JOB + VJ_KEY], rax
    mov     eax, [rsp + VF_SCHEME]
    or      eax, HA_TLS12
    mov     [rsp + VF_JOB + VJ_SCHEME], eax
    lea     rdi, [rsp + VF_JOB]
    call    ha_tls_verify_parts
    jmp     .done
.illegal:
    mov     eax, -HTTPASM_TLS_ALERT_ILLEGAL_PARAMETER
    jmp     .done
.internal:
    mov     eax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
    jmp     .done
.end:

; -----------------------------------------------------------------------------
; ha_tls_verify_parts: rdi = a verification job (engine.inc's VJ_*: the public key, the scheme,
;   the content in parts, the signature) -> eax = 0 (it verifies), or minus an alert:
;     illegal_parameter  a scheme the key does not make (4.5.2-16#1: an ECDSA scheme of the key's
;                        own curve; rsae - and RFC 9963's legacy PKCS#1 v1.5 ones - for an
;                        rsaEncryption key; pss for an RSASSA-PSS key whose parameters allow that
;                        hash and a salt of its length; ed25519 and ed448 for theirs), or a
;                        scheme this engine does not verify;
;     decrypt_error      the signature does not verify (4.5.2-19), counting an ECDSA signature
;                        whose DER is not strict (.der_raw) and an EdDSA one of the wrong length.
;   (M3 step 9) A scheme with HA_TLS12 set takes TLS 1.2's meaning (engine.inc): ECDSA under the
;   code's hash with the key's own curve (illegal_parameter for a key of no EC kind), rsa_pkcs1_*
;   RSASSA-PKCS1-v1_5 for an rsaEncryption key, illegal_parameter for a hash other than SHA-256,
;   -384 and -512 (RFC 9155: no SHA-1, no MD5); a job of no parts verifies over the digest its
;   parts' pointer holds.
;   Whether the scheme was one the peer could use (our lists) is the caller's check. The parts'
;   concatenation is verified, never built: ECDSA and the RSA schemes over their hash
;   (ha_tls_hash_parts), EdDSA over the parts themselves (the _parts entries). All of it is
;   public: nothing is wiped and nothing needs constant time. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
global ha_tls_verify_parts:function hidden (ha_tls_verify_parts.end - ha_tls_verify_parts)
align 16
ha_tls_verify_parts:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, VP_FRAME
    mov     rbx, rdi                        ; the job
    mov     rax, [rbx + VJ_KEY]
    mov     r15d, [rax + httpasm_public_key.kind]
    mov     r12, [rbx + VJ_SIGNATURE]
    mov     r13, [rbx + VJ_SIGNATURE_LENGTH]
    ; the scheme against the key's kind, then the verification
    mov     eax, [rbx + VJ_SCHEME]
    test    eax, HA_TLS12
    jnz     .tls12                          ; (M3 step 9) TLS 1.2's meaning of the code
.dispatch:
    cmp     eax, HTTPASM_TLS_SCHEME_ED25519
    je      .ed25519
    cmp     eax, HTTPASM_TLS_SCHEME_ED448
    je      .ed448
    cmp     eax, HTTPASM_TLS_SCHEME_ECDSA_SECP256R1_SHA256
    je      .p256
    cmp     eax, HTTPASM_TLS_SCHEME_ECDSA_SECP384R1_SHA384
    je      .p384
    cmp     eax, HTTPASM_TLS_SCHEME_ECDSA_SECP521R1_SHA512
    je      .p521
    cmp     eax, HTTPASM_TLS_SCHEME_RSA_PKCS1_SHA256_LEGACY
    je      .pkcs1
    cmp     eax, HTTPASM_TLS_SCHEME_RSA_PKCS1_SHA384_LEGACY
    je      .pkcs1
    cmp     eax, HTTPASM_TLS_SCHEME_RSA_PKCS1_SHA512_LEGACY
    je      .pkcs1
    ; RSASSA-PSS: rsae 0x0804-0x0806 or pss 0x0809-0x080B, the hash by the scheme's last digit;
    ; any other scheme is none this engine verifies
    mov     ecx, HTTPASM_KEY_RSA
    lea     edx, [rax - HTTPASM_TLS_SCHEME_RSA_PSS_RSAE_SHA256]
    cmp     edx, 2
    jbe     .rsa
    mov     ecx, HTTPASM_KEY_RSA_PSS
    lea     edx, [rax - HTTPASM_TLS_SCHEME_RSA_PSS_PSS_SHA256]
    cmp     edx, 2
    ja      .illegal
.rsa:
    cmp     r15d, ecx
    jne     .illegal                        ; rsae for rsaEncryption, pss for RSASSA-PSS
    lea     ebp, [rdx + HTTPASM_HASH_SHA256] ; SHA-256, -384, -512 (consecutive codes)
    shl     edx, 4
    add     edx, 32
    mov     r14d, edx                       ; hLen: the digest's octets and the salt's
    cmp     r15d, HTTPASM_KEY_RSA_PSS
    jne     .rsa_hash
    mov     rax, [rbx + VJ_KEY]
    mov     eax, [rax + httpasm_public_key.pss_hash]
    test    eax, eax
    jz      .rsa_salt                       ; any hash
    cmp     eax, ebp
    jne     .illegal                        ; the key's parameters bind another hash
.rsa_salt:
    mov     rax, [rbx + VJ_KEY]
    cmp     [rax + httpasm_public_key.pss_salt], r14d
    ja      .illegal                        ; a minimum salt over TLS's (the hash's length)
.rsa_hash:
    lea     rdx, [rsp + VP_DIGEST]
    call    .digest                         ; (ebp: the hash)
    mov     rdi, [rbx + VJ_KEY]             ; verify_pss(key, hash, digest, salt, s, n)
    add     rdi, httpasm_public_key.rsa
    mov     esi, ebp
    lea     rdx, [rsp + VP_DIGEST]
    mov     ecx, r14d
    mov     r8, r12
    mov     r9, r13
    call    httpasm_rsa_verify_pss
    jmp     .verdict

.pkcs1:
    ; RFC 9963's legacy code points (4f2; listed only when the server offered them): an
    ; rsaEncryption key (an RSASSA-PSS key makes PSS alone: RFC 4055), RSASSA-PKCS1-v1_5 over the
    ; content's hash - SHA-256, -384, -512 by the scheme's high octet (4, 5, 6) - verified by RFC
    ; 8017 8.2.2, the DigestInfo compared whole with its NULL parameter (9963 4.2: a signature
    ; without it, or in any other encoding, is rejected)
    cmp     r15d, HTTPASM_KEY_RSA
    jne     .illegal
    shr     eax, 8                          ; 4, 5, 6
    lea     ebp, [rax - 4 + HTTPASM_HASH_SHA256]   ; SHA-256, -384, -512 (consecutive codes)
.pkcs1_hashed:
    lea     rdx, [rsp + VP_DIGEST]
    call    .digest                         ; (ebp: the hash)
    mov     rdi, [rbx + VJ_KEY]             ; verify_pkcs1(key, hash, digest, s, n)
    add     rdi, httpasm_public_key.rsa
    mov     esi, ebp
    lea     rdx, [rsp + VP_DIGEST]
    mov     rcx, r12
    mov     r8, r13
    call    httpasm_rsa_verify_pkcs1
    jmp     .verdict

.tls12:
    ; (M3 step 9, RFC 5246 7.4.1.4.1) a SignatureAndHashAlgorithm: the low octet the signature (3
    ; ECDSA, 1 RSASSA-PKCS1-v1_5), the high one the hash (4 SHA-256, 5 SHA-384, 6 SHA-512 - no
    ; other: RFC 9155 retires SHA-1 and MD5, and SHA-224 is no hash this engine verifies under);
    ; RSASSA-PSS and EdDSA are TLS 1.3's codes with TLS 1.3's work (RFC 9846 4.2.3). ECDSA's curve
    ; is the key's, whatever hash the code names (TLS 1.2 binds none to it)
    and     eax, 0xFFFF
    movzx   ecx, al
    cmp     ecx, 3
    je      .tls12_hash
    cmp     ecx, 1
    jne     .dispatch
.tls12_hash:
    movzx   edx, ah
    sub     edx, 4
    cmp     edx, 2
    ja      .illegal
    lea     ebp, [rdx + HTTPASM_HASH_SHA256] ; SHA-256, -384, -512 (consecutive codes)
    cmp     ecx, 1
    je      .tls12_pkcs1
    mov     r14d, 32                        ; the scalars' octets, by the key's curve
    cmp     r15d, HTTPASM_KEY_P256
    je      .ecdsa
    mov     r14d, 48
    cmp     r15d, HTTPASM_KEY_P384
    je      .ecdsa
    mov     r14d, 66
    cmp     r15d, HTTPASM_KEY_P521
    je      .ecdsa
    jmp     .illegal                        ; ECDSA named for a key of another kind
.tls12_pkcs1:
    cmp     r15d, HTTPASM_KEY_RSA
    jne     .illegal                        ; (an RSASSA-PSS key makes PSS alone: RFC 4055)
    ; (M3 step 9d) TLS 1.2's digitally-signed takes the DigestInfo with its NULL parameters or
    ; without them (RFC 5246 4.7: "implementations MUST accept both"): each a fixed encoding
    ; compared whole (crypto/rsa.asm). TLS 1.3's legacy code points above keep NULL's alone
    ; (RFC 9963 4.2: any other encoding is rejected)
    lea     rdx, [rsp + VP_DIGEST]
    call    .digest                         ; (ebp: the hash)
    mov     rdi, [rbx + VJ_KEY]             ; verify_pkcs1_either(key, hash, digest, s, n)
    add     rdi, httpasm_public_key.rsa
    mov     esi, ebp
    lea     rdx, [rsp + VP_DIGEST]
    mov     rcx, r12
    mov     r8, r13
    call    ha_rsa_verify_pkcs1_either
    jmp     .verdict

.p256:
    cmp     r15d, HTTPASM_KEY_P256
    jne     .illegal
    mov     ebp, HTTPASM_HASH_SHA256
    mov     r14d, 32                        ; the scalars' octets
    jmp     .ecdsa
.p384:
    cmp     r15d, HTTPASM_KEY_P384
    jne     .illegal
    mov     ebp, HTTPASM_HASH_SHA384
    mov     r14d, 48
    jmp     .ecdsa
.p521:
    cmp     r15d, HTTPASM_KEY_P521
    jne     .illegal
    mov     ebp, HTTPASM_HASH_SHA512
    mov     r14d, 66
.ecdsa:
    ; the DER (ECDSA-Sig-Value) to r || s, then the digest of what was signed, then the curve's
    ; verification (which checks 0 < r, s < n itself)
    call    .der_raw
    test    eax, eax
    jnz     .decrypt
    lea     rdx, [rsp + VP_DIGEST]
    call    .digest
    mov     rdi, [rbx + VJ_KEY]             ; verify(point, digest, n, r || s)
    add     rdi, httpasm_public_key.point
    lea     rsi, [rsp + VP_DIGEST]
    mov     edx, 32                         ; (SHA-256's 32, -384's 48, -512's 64: the scheme's)
    cmp     ebp, HTTPASM_HASH_SHA384
    jb      .ecdsa_call
    mov     edx, 48
    je      .ecdsa_call
    mov     edx, 64
.ecdsa_call:
    lea     rcx, [rsp + VP_RAW]
    cmp     r15d, HTTPASM_KEY_P384
    je      .verify_p384
    cmp     r15d, HTTPASM_KEY_P521
    je      .verify_p521
    call    httpasm_p256_verify
    jmp     .verdict
.verify_p384:
    call    httpasm_p384_verify
    jmp     .verdict
.verify_p521:
    call    httpasm_p521_verify
    jmp     .verdict

.ed25519:
    cmp     r15d, HTTPASM_KEY_ED25519
    jne     .illegal
    ; (M3 step 9) pure EdDSA verifies over the content itself, never a digest: a job of no parts
    ; (HA_TLS12's digest form) names a scheme this form cannot verify
    cmp     dword [rbx + VJ_COUNT], 0
    je      .illegal
    cmp     r13, 64
    jne     .decrypt                        ; (not a signature of this scheme: it does not verify)
    mov     rdi, [rbx + VJ_KEY]             ; verify(key, parts, count, signature)
    add     rdi, httpasm_public_key.point
    mov     rsi, [rbx + VJ_PARTS]
    mov     edx, [rbx + VJ_COUNT]
    mov     rcx, r12
    call    ha_ed25519_verify_parts
    jmp     .verdict
.ed448:
    cmp     r15d, HTTPASM_KEY_ED448
    jne     .illegal
    cmp     dword [rbx + VJ_COUNT], 0       ; (no digest form: as Ed25519's)
    je      .illegal
    cmp     r13, 114
    jne     .decrypt
    mov     rdi, [rbx + VJ_KEY]             ; verify(key, parts, count, no context, s)
    add     rdi, httpasm_public_key.point
    mov     rsi, [rbx + VJ_PARTS]
    mov     edx, [rbx + VJ_COUNT]
    xor     ecx, ecx
    xor     r8d, r8d
    mov     r9, r12
    call    ha_ed448_verify_parts

.verdict:
    test    eax, eax
    jnz     .decrypt
    xor     eax, eax
.done:
    add     rsp, VP_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.illegal:
    mov     eax, -HTTPASM_TLS_ALERT_ILLEGAL_PARAMETER
    jmp     .done
.decrypt:
    mov     eax, -HTTPASM_TLS_ALERT_DECRYPT_ERROR
    jmp     .done

; .digest: rdx = out, ebp = HTTPASM_HASH_SHA256/384/512: the hash of the job's parts (rbx); a job
; of no parts (M3 step 9: engine.inc's HA_TLS12 note) gives the digest itself, copied. (Called
; from the aligned body, it jumps on: ha_tls_hash_parts is entered as if called from there.)
.digest:
    mov     rdi, [rbx + VJ_PARTS]
    mov     esi, [rbx + VJ_COUNT]
    test    esi, esi
    jz      .digest_given
    mov     rcx, rdx
    mov     edx, ebp
    jmp     ha_tls_hash_parts
.digest_given:
    mov     rsi, rdi                        ; the digest made by the caller: its hash's octets
    mov     rdi, rdx
    lea     ecx, [rbp - HTTPASM_HASH_SHA256]
    shl     ecx, 4
    add     ecx, 32                         ; 32, 48, 64
    rep     movsb
    ret

; .der_raw: r12 = the signature, r13 = its octets, r14d = the curve's scalar octets: DER's
; ECDSA-Sig-Value { r INTEGER, s INTEGER } (RFC 3279 2.2.3) read strictly into r || s at VP_RAW
; (each left-padded to r14d octets) -> eax = 0, or -1 when it is not exactly that: the tag
; 30, a minimal length (short, or 81 and 128 or more), the content all of the signature; each
; INTEGER tag 02 with a short length, minimal (no 00 before an octet under 80), non-negative (no
; first octet of 80 or more), its value r14d octets at most; nothing after s. Called from
; ha_tls_verify_parts' body (rsp then 8 below its frame: VP_ offsets move by 8). A leaf: clobbers
; rax, rcx, rdx, rsi, rdi, r8, r9, r10, r11.
.der_raw:
    mov     rsi, r12
    lea     r8, [r12 + r13]                 ; the end
    cmp     r13, 2
    jb      .der_bad
    cmp     byte [rsi], 0x30
    jne     .der_bad
    movzx   ecx, byte [rsi + 1]
    add     rsi, 2
    cmp     ecx, 0x80
    jb      .der_length
    cmp     ecx, 0x81
    jne     .der_bad                        ; (two scalars of 66 octets take 138 at most)
    cmp     rsi, r8
    jae     .der_bad
    movzx   ecx, byte [rsi]
    inc     rsi
    cmp     ecx, 0x80
    jb      .der_bad                        ; 81 before a length under 128: not minimal
.der_length:
    lea     rax, [rsi + rcx]
    cmp     rax, r8
    jne     .der_bad                        ; the SEQUENCE is the whole signature, exactly
    lea     rdi, [rsp + 8 + VP_RAW]         ; r, then s
    call    .der_integer
    test    eax, eax
    jnz     .der_bad
    lea     rdi, [rsp + 8 + VP_RAW + r14]
    call    .der_integer
    test    eax, eax
    jnz     .der_bad
    cmp     rsi, r8
    jne     .der_bad                        ; something after s
    xor     eax, eax
    ret
.der_bad:
    mov     eax, -1
    ret

; .der_integer: rsi = an INTEGER's tag, r8 = the end, rdi = where its value goes (r14d octets,
; left-padded with zeros) -> eax = 0 with rsi past it, or -1. A leaf (of .der_raw): clobbers
; rax, rcx, rdx, rdi, and moves rsi.
.der_integer:
    lea     rax, [rsi + 2]
    cmp     rax, r8
    ja      .integer_bad                    ; no room for the tag and the length
    cmp     byte [rsi], 0x02
    jne     .integer_bad
    movzx   ecx, byte [rsi + 1]             ; its length (short form only: 67 octets at most)
    add     rsi, 2
    test    ecx, ecx
    jz      .integer_bad                    ; an INTEGER has one octet at least (X.690 8.3.1)
    cmp     ecx, 0x80
    jae     .integer_bad
    lea     rax, [rsi + rcx]
    cmp     rax, r8
    ja      .integer_bad                    ; past the signature
    test    byte [rsi], 0x80
    jnz     .integer_bad                    ; negative
    cmp     ecx, 1
    je      .integer_value
    cmp     byte [rsi], 0
    jne     .integer_value
    test    byte [rsi + 1], 0x80
    jz      .integer_bad                    ; a 00 not needed for the sign: not minimal (8.3.2)
    inc     rsi                             ; the sign's 00 is not the value's
    dec     ecx
.integer_value:
    cmp     ecx, r14d
    ja      .integer_bad                    ; longer than the curve's scalars
    mov     edx, r14d
    sub     edx, ecx                        ; the zeros before it
    xor     eax, eax
.integer_pad:
    test    edx, edx
    jz      .integer_copy
    mov     byte [rdi], 0
    inc     rdi
    dec     edx
    jmp     .integer_pad
.integer_copy:
    rep     movsb                           ; (rsi past the value: the next element)
    xor     eax, eax
    ret
.integer_bad:
    mov     eax, -1
    ret
.end:
