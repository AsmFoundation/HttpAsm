; =============================================================================
; quic/quic_protect.asm - QUIC's packet protection (M4 step 2; RFC 9001 5, 6; RFC 9369 3.3): the
; keys a version derives from a TLS secret, header protection one packet at a time and a burst at
; a time, sealing and opening a packet in place, the key update, the Retry integrity tag, and the
; two tokens a server hands out - stateless reset tokens (RFC 9000 10.3.2) and address-validation
; tokens (RFC 9000 8.1) - sealed under keys of the server's own.
;
; Versions. A key remembers the version whose labels made it (httpasm_quic_key.version), because
; the key update's label differs too:
;   v1 (RFC 9001)  initial salt 38762cf7...cbb7f0a, labels "quic key", "quic iv", "quic hp",
;                  "quic ku"; the Retry tag under be0c690b...68c84e with nonce 461599d3...825bb
;   v2 (RFC 9369)  initial salt 0dede3de...9bd2ed9, labels "quicv2 key", "quicv2 iv", "quicv2 hp",
;                  "quicv2 ku"; the Retry tag under 8fb4b01b...7ccc92 with d86969bc...efb04a
; HKDF-Expand-Label is TLS 1.3's (tls/schedule.asm), which adds the "tls13 " prefix itself: RFC
; 9001 A.1 shows "tls13 quic key" inside the HkdfLabel.
;
; Header protection (RFC 9001 5.4): a mask from a 16-octet sample of the protected payload, taken
; 4 octets after the packet number's start whatever its length; AES-ECB of the sample under the
; hp key for the AES suites, ChaCha20 keyed by it - counter the sample's first 4 octets read
; little-endian, nonce its other 12 - over five zero octets for ChaCha20-Poly1305. The burst
; form, httpasm_quic_hp_masks, is the flagship's: a packet's mask is one AES block, a chain of
; dependent rounds that leaves AES-NI's pipeline mostly idle, so eight samples go through the
; rounds side by side (AES-NI: eight registers a round, with no frame, so one sample costs what
; eight do and a single mask is as cheap as OpenSSL's; v1: crypto/aes.asm's bitsliced cipher,
; eight blocks a pass by construction). ChaCha20's masks are crypto/chacha20_poly1305.asm's
; ha_chacha20_masks: one block per packet, two at once side by side for one or two packets,
; vertical steps of four (SSE) or eight (AVX2) packets for more.
;
; Side channels (RFC 9001 9.5). Sending: the mask is applied to the first octet and to all four
; octets after the packet number's start under a length mask, so the time never depends on the
; packet number's length (RFC9001-9.5-2). Receiving: httpasm_quic_unprotect removes the mask,
; recovers the packet number's length and value, and writes the unmasked octets back without a
; branch or an address that depends on them; the length it returns then sets the AEAD's lengths
; in httpasm_quic_open, whose time follows them at the AEAD's 16-octet block granularity - the
; residual docs/DESIGN.md's M4 step 2 recorded (RFC9001-9.5-1 asks for none). Since M4 step 10e
; the receive path (quic_recv.asm) takes the length-oblivious pair instead, which leaves none:
; httpasm_quic_unprotect_ct keeps the length secret, and httpasm_quic_open_ct moves the
; ciphertext to where the longest number would leave it (ha_quic_ct_move), checks the tag with
; every count the longest number's and the uncertain blocks chosen by mask (crypto/gcm.asm's
; ha_gcm_verify_ct, crypto/chacha20_poly1305.asm's ha_chacha20_poly1305_verify_ct), and decrypts
; - over the region's public length - only after a tag that verified. The step-by-step pair stays
; for the callers that know the length (the tests' references, the C ABI's users).
;
; AEAD limits (RFC 9001 6.6). The AES-GCM suites may seal 2^23 packets under one key
; (confidentiality); ChaCha20-Poly1305's limit is past the packet number space. httpasm_quic_seal
; refuses with -2 at the limit: update the key first. Packets that fail to open are counted
; (httpasm_quic_key.forged) for the connection's integrity limit, 2^52 for AES-GCM and 2^36 for
; ChaCha20-Poly1305 across every key of a connection (the key update carries the count on).
; =============================================================================
default rel
%include "httpasm_core.inc"

; (httpasm_core.inc declares httpasm_aes_init, ha_aes_ct_expand, ha_aes_ct_encrypt8 and
; ha_chacha20_masks already)
extern httpasm_tls13_extract
extern httpasm_tls13_expand_label
extern httpasm_aes_gcm_init
extern httpasm_aes_gcm_seal
extern httpasm_aes_gcm_open
extern httpasm_chacha20_poly1305_seal
extern httpasm_chacha20_poly1305_open
extern httpasm_hmac_sha256
extern httpasm_quic_pn_decode               ; quic/quic_wire.asm: RFC 9000 A.3, branch-free
extern ha_gcm_verify_ct                     ; crypto/gcm.asm: (10e) AES-GCM's tag checked, length-oblivious
extern ha_gcm_ctr                           ; crypto/gcm.asm: (10e) GCM's counter mode alone, after the tag
extern ha_chacha20_poly1305_verify_ct       ; crypto/chacha20_poly1305.asm: (10e) Poly1305's, likewise
extern ha_chacha20_ct_decrypt               ; crypto/chacha20_poly1305.asm: (10e) ChaCha20's, after the tag

QP_GCM_LIMIT    equ 1 << 23                 ; AES-GCM's confidentiality limit, packets (6.6)

section .rodata
align 16
qp_salt_v1:     db 0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17
                db 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a
qp_salt_v2:     db 0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93
                db 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9
qp_retry_key_v1: db 0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a
                 db 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e
qp_retry_key_v2: db 0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2
                 db 0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92
qp_retry_nonce_v1: db 0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb
qp_retry_nonce_v2: db 0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a
qp_client_in:   db "client in"              ; RFC 9001 5.2
qp_server_in:   db "server in"
; The labels per version: v1's, then v2's, at offsets QL_* inside each version's row.
qp_labels_v1:   db "quic key", "quic iv", "quic hp", "quic ku"
qp_labels_v2:   db "quicv2 key", "quicv2 iv", "quicv2 hp", "quicv2 ku"
; (M4 step 10e) ha_quic_ct_move's constants (16-aligned: legacy SSE's memory operands): each octet's index, the
; shifts 0 .. 3 in every octet (v1's candidates' masks), and 15 and 16 in every octet (v2's).
align 16
qm_iota:        db 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
qm_k0:          times 16 db 0
qm_k1:          times 16 db 1
qm_k2:          times 16 db 2
qm_k3:          times 16 db 3
qm_k15:         times 16 db 15
qm_k16:         times 16 db 16

section .text

; -----------------------------------------------------------------------------
; qp_labels: the label row of version edi.
;   Out: rax = the row's first label ("quic key" or "quicv2 key"), ecx = the row's extra octets
;   per label (0 for v1, 2 for v2's "v2"), or rax = 0 for an unknown version. The labels sit
;   back to back: key (8 + x), iv (7 + x), hp (7 + x), ku (7 + x). A leaf: clobbers rax, rcx.
; -----------------------------------------------------------------------------
align 16
qp_labels:
    xor     eax, eax
    xor     ecx, ecx
    cmp     edi, HTTPASM_QUIC_V1
    je      .v1
    cmp     edi, HTTPASM_QUIC_V2
    jne     .done
    lea     rax, [rel qp_labels_v2]
    mov     ecx, 2
    ret
.v1:
    lea     rax, [rel qp_labels_v1]
.done:
    ret

; -----------------------------------------------------------------------------
; int httpasm_quic_initial_secrets(uint32_t version, const uint8_t *dcid, size_t dcid_length,
;                                  uint8_t client[32], uint8_t server[32])
;   The Initial packets' secrets (RFC 9001 5.2; RFC 9369 3.3.1): initial_secret =
;   HKDF-Extract(the version's salt, the client's first Destination Connection ID), then
;   client = HKDF-Expand-Label(initial_secret, "client in", "", 32) and server with "server in"
;   (SHA-256: the Initial packets' suite is AES-128-GCM-SHA256). The intermediate secret is wiped.
;   Returns 0, or -1 (nothing written) for a version other than 1 or 2, or a CID over 20 octets
;   (RFC 9000 17.2: a long header's CIDs are 0 to 20 octets; the client's first must be 8 or
;   more, which the transport judges). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
IS_ARGS         equ 0                       ; expand_label's two stack arguments
IS_SECRET       equ 16                      ; initial_secret, 32 octets
IS_FRAME        equ 48                      ; five pushes + 48: rsp 16-aligned for the calls

global httpasm_quic_initial_secrets:function (httpasm_quic_initial_secrets.end - httpasm_quic_initial_secrets)
align 16
httpasm_quic_initial_secrets:
    cmp     rdx, 20
    ja      .bad
    lea     rax, [rel qp_salt_v1]
    cmp     edi, HTTPASM_QUIC_V1
    je      .version
    lea     rax, [rel qp_salt_v2]
    cmp     edi, HTTPASM_QUIC_V2
    jne     .bad
.version:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, IS_FRAME
    mov     r12, rcx                        ; client
    mov     r13, r8                         ; server
    ; initial_secret = HKDF-Extract(salt, dcid)
    mov     rcx, rsi                        ; ikm = dcid
    mov     r8, rdx                         ; its length
    mov     rsi, rax                        ; the salt
    mov     edx, 20
    mov     edi, HTTPASM_HASH_SHA256
    lea     r9, [rsp + IS_SECRET]
    call    httpasm_tls13_extract
    ; client = HKDF-Expand-Label(initial_secret, "client in", "", 32)
    lea     rbx, [rel qp_client_in]
    mov     r14, r12
    xor     r15d, r15d                      ; twice: the client's, then the server's
.expand:
    mov     [rsp + IS_ARGS], r14
    mov     qword [rsp + IS_ARGS + 8], 32
    mov     edi, HTTPASM_HASH_SHA256
    lea     rsi, [rsp + IS_SECRET]
    mov     rdx, rbx
    mov     ecx, 9                          ; "client in" and "server in" alike
    xor     r8d, r8d
    xor     r9d, r9d
    call    httpasm_tls13_expand_label
    lea     rbx, [rel qp_server_in]
    mov     r14, r13
    inc     r15d
    cmp     r15d, 2
    jb      .expand
    pxor    xmm0, xmm0                      ; initial_secret is a secret: wiped
    movdqu  [rsp + IS_SECRET], xmm0
    movdqu  [rsp + IS_SECRET + 16], xmm0
    xor     eax, eax
    add     rsp, IS_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.bad:
    mov     eax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; qp_key_parts: one key's AEAD key and IV from a secret, and with ebp set its hp key too.
;   In: rbx = the httpasm_quic_key (suite and version already set, the rest zero), r12 = the
;   secret (the suite hash's length), ebp = 1 to make the hp key, 0 to leave it (a key update
;   copies the old one). Out: eax = 0, or -1 for an unknown suite or version.
;   The raw keys HKDF-Expand-Label makes sit in this routine's own frame (QK_*) and are wiped
;   before it returns. The flag in ebp is read back from where its push left it, because ebp
;   holds the version's extra label octets meanwhile. Keeps rbx, rbp, r12-r15. Clobbers the
;   rest.
; -----------------------------------------------------------------------------
QK_ARGS         equ 0                       ; expand_label's stack arguments
QK_KEY          equ 16                      ; the AEAD key, 32 octets at most
QK_HP           equ 48                      ; the hp key, 32 octets at most
QK_FRAME        equ 88                      ; four pushes + 88 + the return: aligned for calls

align 16
qp_key_parts:
    push    r13
    push    r14
    push    r15
    push    rbp
    sub     rsp, QK_FRAME
    ; the suite: its hash (r13d), its key's length (r14)
    mov     eax, [rbx + httpasm_quic_key.suite]
    mov     r13d, HTTPASM_HASH_SHA256
    mov     r14d, 16
    cmp     eax, HTTPASM_TLS_AES_128_GCM_SHA256
    je      .suite
    mov     r14d, 32
    cmp     eax, HTTPASM_TLS_CHACHA20_POLY1305_SHA256
    je      .suite
    mov     r13d, HTTPASM_HASH_SHA384
    cmp     eax, HTTPASM_TLS_AES_256_GCM_SHA384
    jne     .bad
.suite:
    mov     edi, [rbx + httpasm_quic_key.version]
    call    qp_labels
    test    rax, rax
    jz      .bad
    mov     r15, rax                        ; the row's first label
    mov     ebp, ecx                        ; v2's extra octets
    ; key = HKDF-Expand-Label(secret, "quic key", "", key_length)
    lea     rax, [rsp + QK_KEY]
    mov     [rsp + QK_ARGS], rax
    mov     [rsp + QK_ARGS + 8], r14
    mov     edi, r13d
    mov     rsi, r12
    mov     rdx, r15
    lea     ecx, [rbp + 8]
    xor     r8d, r8d
    xor     r9d, r9d
    call    httpasm_tls13_expand_label
    ; iv = HKDF-Expand-Label(secret, "quic iv", "", 12)
    lea     rax, [rbx + httpasm_quic_key.iv]
    mov     [rsp + QK_ARGS], rax
    mov     qword [rsp + QK_ARGS + 8], 12
    mov     edi, r13d
    mov     rsi, r12
    lea     rdx, [r15 + rbp + 8]            ; after "quic key" (8 + x octets)
    lea     ecx, [rbp + 7]
    xor     r8d, r8d
    xor     r9d, r9d
    call    httpasm_tls13_expand_label
    ; the AEAD: AES-GCM's key schedule, or ChaCha20-Poly1305's raw key
    lea     rdi, [rbx + httpasm_quic_key.aead]
    cmp     dword [rbx + httpasm_quic_key.suite], HTTPASM_TLS_CHACHA20_POLY1305_SHA256
    je      .chacha
    lea     rsi, [rsp + QK_KEY]
    mov     rdx, r14
    call    httpasm_aes_gcm_init            ; (0: 16 or 32 octets)
    jmp     .hp
.chacha:
    movdqu  xmm0, [rsp + QK_KEY]
    movdqu  xmm1, [rsp + QK_KEY + 16]
    movdqu  [rdi], xmm0
    movdqu  [rdi + 16], xmm1
.hp:
    cmp     dword [rsp + QK_FRAME], 0       ; the caller's ebp (pushed last): make hp?
    je      .wipe
    ; hp = HKDF-Expand-Label(secret, "quic hp", "", key_length) (RFC 9001 5.4: the hp key is
    ; as long as the AEAD key; AES-128 or AES-256 for the AES suites, ChaCha20's key otherwise)
    lea     rax, [rsp + QK_HP]
    mov     [rsp + QK_ARGS], rax
    mov     [rsp + QK_ARGS + 8], r14
    mov     edi, r13d
    mov     rsi, r12
    lea     rdx, [r15 + 2 * rbp + 15]       ; after "quic key" and "quic iv"
    lea     ecx, [rbp + 7]
    xor     r8d, r8d
    xor     r9d, r9d
    call    httpasm_tls13_expand_label
    lea     rdi, [rbx + httpasm_quic_key.hp]
    cmp     dword [rbx + httpasm_quic_key.suite], HTTPASM_TLS_CHACHA20_POLY1305_SHA256
    je      .hp_chacha
    lea     rsi, [rsp + QK_HP]
    mov     rdx, r14
    call    httpasm_aes_init                ; (0: 16 or 32 octets)
    jmp     .wipe
.hp_chacha:
    movdqu  xmm0, [rsp + QK_HP]
    movdqu  xmm1, [rsp + QK_HP + 16]
    movdqu  [rdi], xmm0
    movdqu  [rdi + 16], xmm1
.wipe:
    pxor    xmm0, xmm0                      ; the raw keys are the secrets: wiped
    pxor    xmm1, xmm1
    movdqu  [rsp + QK_KEY], xmm0
    movdqu  [rsp + QK_KEY + 16], xmm0
    movdqu  [rsp + QK_HP], xmm0
    movdqu  [rsp + QK_HP + 16], xmm0
    xor     eax, eax
.done:
    add     rsp, QK_FRAME
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    ret
.bad:
    mov     eax, -1
    jmp     .done

; -----------------------------------------------------------------------------
; int httpasm_quic_key_init(httpasm_quic_key *key, uint32_t version, int suite,
;                           const uint8_t *secret)
;   One direction's packet protection at one encryption level (RFC 9001 5.1) from a secret (the
;   suite hash's length: 32 octets for AES-128-GCM-SHA256 and ChaCha20-Poly1305-SHA256, 48 for
;   AES-256-GCM-SHA384) under `version`'s labels: the AEAD key and IV, and the header protection
;   key, made ready for their ciphers; both counts 0. Returns 0, or -1 for an unknown version
;   or suite, the key then all zeros. The key's octets are secret: wipe it when done
;   (explicit_bzero). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_quic_key_init:function (httpasm_quic_key_init.end - httpasm_quic_key_init)
align 16
httpasm_quic_key_init:
    push    rbx
    push    r12
    push    rbp
    mov     rbx, rdi
    mov     r12, rcx                        ; the secret
    mov     r8d, esi                        ; the version
    mov     r9d, edx                        ; the suite
    xor     eax, eax                        ; all zeros first: a refused key is left so
    mov     ecx, httpasm_quic_key_size / 8
    rep     stosq
    mov     [rbx + httpasm_quic_key.version], r8d
    mov     [rbx + httpasm_quic_key.suite], r9d
    mov     ebp, 1                          ; with the hp key
    call    qp_key_parts
    test    eax, eax
    jz      .done
    mov     rdi, rbx                        ; refused: all zeros again (the suite and version
    xor     eax, eax                        ; written above, an AEAD key half made)
    mov     ecx, httpasm_quic_key_size / 8
    rep     stosq
    mov     eax, -1
.done:
    pop     rbp
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_quic_key_update(const httpasm_quic_key *current, const uint8_t *secret,
;                             uint8_t *next_secret, httpasm_quic_key *next)
;   The next generation of 1-RTT keys (RFC 9001 6.1): next_secret = HKDF-Expand-Label(secret,
;   "quic ku" - "quicv2 ku" under v2 -, "", Hash.length), and next made from it - a new AEAD key
;   and IV, the header protection key copied from current, unchanged (RFC9001-6-5: "The header
;   protection key is not updated"). next's sealed count starts at 0 (confidentiality is per
;   key); its forged count continues current's (the integrity limit counts across keys,
;   RFC 9001 6.6). secret is current's secret (Hash.length octets); next_secret receives as many;
;   neither may overlap the keys. Returns 0, or -1 (nothing written) when current's suite or
;   version is unknown. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
KU_ARGS         equ 0
KU_FRAME        equ 16                      ; five pushes + 16: aligned for the calls

global httpasm_quic_key_update:function (httpasm_quic_key_update.end - httpasm_quic_key_update)
align 16
httpasm_quic_key_update:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    rbp
    sub     rsp, KU_FRAME
    mov     r13, rdi                        ; current
    mov     r14, rsi                        ; its secret
    mov     r12, rdx                        ; next_secret
    mov     rbx, rcx                        ; next
    mov     eax, [r13 + httpasm_quic_key.suite]
    mov     ebp, 32                         ; Hash.length
    mov     esi, HTTPASM_HASH_SHA256
    cmp     eax, HTTPASM_TLS_AES_128_GCM_SHA256
    je      .suite
    cmp     eax, HTTPASM_TLS_CHACHA20_POLY1305_SHA256
    je      .suite
    mov     ebp, 48
    mov     esi, HTTPASM_HASH_SHA384
    cmp     eax, HTTPASM_TLS_AES_256_GCM_SHA384
    jne     .bad
.suite:
    mov     edi, [r13 + httpasm_quic_key.version]
    push    rsi                             ; (the hash across qp_labels; two pushes keep the
    push    rsi                             ; alignment)
    call    qp_labels
    pop     rsi
    pop     rsi
    test    rax, rax
    jz      .bad
    ; next_secret = HKDF-Expand-Label(secret, "quic ku", "", Hash.length): the row's fourth
    ; label, after key (8 + x), iv (7 + x) and hp (7 + x)
    lea     rdx, [rax + 2 * rcx + 22]
    add     rdx, rcx                        ; three labels' extra octets
    mov     [rsp + KU_ARGS], r12
    mov     [rsp + KU_ARGS + 8], rbp
    mov     edi, esi
    mov     rsi, r14
    lea     ecx, [rcx + 7]
    xor     r8d, r8d
    xor     r9d, r9d
    call    httpasm_tls13_expand_label
    ; next: zeros, the suite and version, the forged count carried on
    mov     rdi, rbx
    xor     eax, eax
    mov     ecx, httpasm_quic_key_size / 8
    rep     stosq
    mov     eax, [r13 + httpasm_quic_key.suite]
    mov     [rbx + httpasm_quic_key.suite], eax
    mov     eax, [r13 + httpasm_quic_key.version]
    mov     [rbx + httpasm_quic_key.version], eax
    mov     rax, [r13 + httpasm_quic_key.forged]
    mov     [rbx + httpasm_quic_key.forged], rax
    xor     ebp, ebp                        ; no hp key: copied below (Hash.length is no longer
                                            ; needed; the caller's rbp comes back at the pops)
    call    qp_key_parts                    ; (rbx = next, r12 = next_secret: the suite and
                                            ; version were checked, so it answers 0)
    ; the header protection key, as it was
    lea     rsi, [r13 + httpasm_quic_key.hp]
    lea     rdi, [rbx + httpasm_quic_key.hp]
    mov     ecx, httpasm_aes_key_size / 8
    rep     movsq
    xor     eax, eax
.done:
    add     rsp, KU_FRAME
    pop     rbp
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.bad:
    mov     eax, -1
    jmp     .done
.end:

; -----------------------------------------------------------------------------
; qp_masks_ni: httpasm_quic_hp_masks's AES path with AES-NI, and no frame at all: up to eight
; samples a pass loaded straight from their stride into xmm0-xmm7, each round key loaded once a
; pass (movdqu: the key need not be aligned) and applied to all eight, whose chains are
; independent - so a pass takes about the latency of one block's ten (or fourteen) aesenc, and
; one sample costs what eight do. Each block's first five octets are its mask (RFC 9001 5.4.3:
; AES-ECB of the sample). Lanes past the last sample run on whatever they held and are dropped.
;   The first form gathered the samples into a 2,056-octet frame (v1's below still does: its
;   bitsliced cipher reads its blocks from memory) and wiped all of it on every call: 74 ns for
;   one mask against OpenSSL's 17 (benchmarks/README.md, M4 step 2); this form is that pass with
;   only registers.
;   In: rdi = the hp key (httpasm_aes_key), rsi = the samples, rdx = the stride, rcx = count,
;   r8 = masks. Clobbers rax, rcx, rsi, r8, r9, xmm0-xmm8, the flags; the vector registers it
;   used are cleared before it returns (the round keys passed through xmm8, the blocks are
;   the masks and what the dropped lanes made).
; -----------------------------------------------------------------------------
align 16
qp_masks_ni:
    test    rcx, rcx
    jz      .done
    mov     r9d, [rdi + httpasm_aes_key.rounds]
    shl     r9d, 4                          ; the last round key's offset
.group:
    movdqu  xmm0, [rsi]                     ; the group's first sample (one at least)
    add     rsi, rdx
%assign i 1
%rep 7
    cmp     rcx, i
    jbe     .loaded                         ; no sample i: its lane runs on what it held
    movdqu  xmm%[i], [rsi]
    add     rsi, rdx
  %assign i i + 1
%endrep
.loaded:
    movdqu  xmm8, [rdi + httpasm_aes_key.round_keys]
%assign i 0
%rep 8
    pxor    xmm%[i], xmm8                   ; AddRoundKey(0)
  %assign i i + 1
%endrep
    mov     eax, 16
.round:
    movdqu  xmm8, [rdi + httpasm_aes_key.round_keys + rax]
%assign i 0
%rep 8
    aesenc  xmm%[i], xmm8
  %assign i i + 1
%endrep
    add     eax, 16
    cmp     eax, r9d
    jb      .round
    movdqu  xmm8, [rdi + httpasm_aes_key.round_keys + rax]
%assign i 0
%rep 8
    aesenclast xmm%[i], xmm8
  %assign i i + 1
%endrep
    ; The masks: each made block's octets 0-3 (movd), then its octet 4 (shifted down to 0).
    movd    [r8], xmm0
    psrldq  xmm0, 4
    movd    eax, xmm0
    mov     [r8 + 4], al
    add     r8, 5
%assign i 1
%rep 7
    cmp     rcx, i
    jbe     .stored
    movd    [r8], xmm%[i]
    psrldq  xmm%[i], 4
    movd    eax, xmm%[i]
    mov     [r8 + 4], al
    add     r8, 5
  %assign i i + 1
%endrep
.stored:
    sub     rcx, 8
    ja      .group                          ; more than eight were left
.done:
%assign i 0
%rep 9
    pxor    xmm%[i], xmm%[i]
  %assign i i + 1
%endrep
    ret

; -----------------------------------------------------------------------------
; void httpasm_quic_hp_masks(const httpasm_quic_key *key, const uint8_t *samples, size_t stride,
;                            size_t count, uint8_t *masks)
;   The header protection masks (RFC 9001 5.4) of `count` packets whose 16-octet samples are at
;   samples + i * stride - a GSO burst's packets, all of one size and header form, have theirs
;   at one stride - into masks[5 * i .. 5 * i + 5). masks must not overlap the samples. Three
;   versions, none of which branches on or indexes by a sample or the key:
;   - AES with AES-NI: qp_masks_ni, eight samples a pass in registers;
;   - AES without (v1): v1's bitsliced cipher, which takes eight blocks a pass anyway, its round
;     keys expanded once into the frame, the samples gathered there; the frame is wiped after;
;   - ChaCha20 (RFC 9001 5.4.4: counter = the sample's first four octets little-endian, nonce the
;     other twelve, the mask the block's first five octets): ha_chacha20_masks, two blocks side
;     by side for one or two samples and vertical steps of four or eight for more.
;   Clobbers the caller-saved registers.
;   Frame (v1 only): v1's expanded keys at HM_KEYS (15 * 128 octets, 16-aligned), the eight
;   blocks at HM_BLOCKS; six pushes + HM_FRAME keep rsp aligned (under the 4,032 octets a frame
;   may take without a probe).
; -----------------------------------------------------------------------------
HM_KEYS         equ 0
HM_BLOCKS       equ HM_KEYS + 15 * 128
HM_FRAME        equ HM_BLOCKS + 128 + 8

global httpasm_quic_hp_masks:function (httpasm_quic_hp_masks.end - httpasm_quic_hp_masks)
align 16
httpasm_quic_hp_masks:
    cmp     dword [rdi + httpasm_quic_key.suite], HTTPASM_TLS_CHACHA20_POLY1305_SHA256
    lea     rdi, [rdi + httpasm_quic_key.hp]    ; (lea leaves the flags alone)
    je      ha_chacha20_masks               ; the same arguments, the key the hp key's 32 octets
    HA_CPU_PICK1 HTTPASM_CPU_AESNI, qp_masks_ni
    ; v1: no AES-NI
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, HM_FRAME
    mov     rbx, rdi                        ; the hp key
    mov     r12, rsi                        ; the next sample
    mov     r13, rdx                        ; the stride
    mov     r14, rcx                        ; samples left
    mov     r15, r8                         ; the next mask
    test    r14, r14
    jz      .done                           ; nothing written to the frame: nothing to wipe
    lea     rsi, [rsp + HM_KEYS]            ; (rdi = the hp key)
    call    ha_aes_ct_expand
.group:
    ; up to eight samples into the blocks, zeros after the last
    xor     ecx, ecx
    mov     rsi, r12
.gather:
    pxor    xmm0, xmm0
    cmp     rcx, r14
    jae     .slot
    movdqu  xmm0, [rsi]
    add     rsi, r13
.slot:
    mov     rax, rcx
    shl     rax, 4
    movdqa  [rsp + HM_BLOCKS + rax], xmm0
    inc     ecx
    cmp     ecx, 8
    jb      .gather
    mov     r12, rsi                        ; past the samples taken
    lea     rdi, [rsp + HM_KEYS]
    mov     esi, [rbx + httpasm_aes_key.rounds]
    lea     rdx, [rsp + HM_BLOCKS]
    mov     rcx, rdx
    call    ha_aes_ct_encrypt8
    ; each block's first five octets are its mask
    mov     ecx, 8
    cmp     r14, rcx
    cmovb   rcx, r14                        ; the masks this group made
    sub     r14, rcx
    xor     edx, edx
.out:
    mov     rax, rdx
    shl     rax, 4
    mov     esi, [rsp + HM_BLOCKS + rax]
    mov     [r15], esi
    mov     al, [rsp + HM_BLOCKS + rax + 4]
    mov     [r15 + 4], al
    add     r15, 5
    inc     edx
    cmp     edx, ecx
    jb      .out
    test    r14, r14
    jnz     .group
    ; v1's expanded keys are the key's, and the blocks hold masks and samples: wiped (a loop:
    ; HM_FRAME is an equ, which the coverage build's preprocessor cannot count a %rep with)
    pxor    xmm0, xmm0
    xor     eax, eax
.wipe_loop:
    movdqa  [rsp + rax], xmm0
    add     eax, 16
    cmp     eax, HM_FRAME - 8
    jb      .wipe_loop
.done:
    add     rsp, HM_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_quic_hp_mask(const httpasm_quic_key *key, const uint8_t sample[16],
;                           uint8_t mask[5])
;   One packet's header protection mask (RFC 9001 5.4): httpasm_quic_hp_masks with one sample.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_quic_hp_mask:function (httpasm_quic_hp_mask.end - httpasm_quic_hp_mask)
align 16
httpasm_quic_hp_mask:
    mov     r8, rdx                         ; the mask
    mov     edx, 16                         ; (a stride no second sample uses)
    mov     ecx, 1
    jmp     httpasm_quic_hp_masks
.end:

; QP_NONCE key, frame, pn: the per-packet nonce (RFC 9001 5.3) at [rsp + frame]: the IV xored
; with the packet number, left-padded to 12 octets, in network byte order. Clobbers rax.
%macro QP_NONCE 3
    mov     eax, [%1 + httpasm_quic_key.iv]
    mov     [rsp + %2], eax
    mov     rax, %3
    bswap   rax
    xor     rax, [%1 + httpasm_quic_key.iv + 4]
    mov     [rsp + %2 + 4], rax
%endmacro

; -----------------------------------------------------------------------------
; int64_t httpasm_quic_seal(httpasm_quic_key *key, uint8_t *packet, size_t header_length,
;                           size_t payload_length, uint64_t pn)
;   Protects a packet in place (RFC 9001 5.3, 5.4): packet[0..header_length) is its header,
;   unprotected, ending with the packet number's octets (their count in the first octet's low
;   two bits: RFC 9000 17.2, 17.3); packet[header_length .. + payload_length) is the payload,
;   encrypted in place with the header as the AEAD's associated data and the nonce from pn, the
;   full packet number; the tag follows it; then header protection masks the first octet's low
;   four bits (long header) or five (short) and the packet number's octets, from the sample 4
;   octets after the packet number's start. The mask covers all four octets after that start
;   under a length mask, so the time does not depend on the packet number's length
;   (RFC9001-9.5-2). Returns the protected packet's length (header + payload + 16); -1 (nothing
;   changed) when the header cannot hold its packet number, or the packet number's and the
;   payload's octets come to fewer than 4, leaving no sample (RFC 9001 5.4.2: pad first); -2
;   when the key sealed AES-GCM's 2^23 packets already (RFC 9001 6.6: update the key first).
;   Clobbers the caller-saved registers.
;   Frame: the AEAD's stack arguments at SE_ARGS, the nonce at SE_NONCE, the mask at SE_MASK.
; -----------------------------------------------------------------------------
SE_ARGS         equ 0
SE_NONCE        equ 16
SE_MASK         equ 32
SE_FRAME        equ 56                      ; six pushes + 56: aligned for the calls

global httpasm_quic_seal:function (httpasm_quic_seal.end - httpasm_quic_seal)
align 16
httpasm_quic_seal:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, SE_FRAME
    mov     rbx, rdi                        ; the key
    mov     r12, rsi                        ; the packet
    mov     r13, rdx                        ; header_length
    mov     r14, rcx                        ; payload_length
    mov     r15, r8                         ; pn
    movzx   ebp, byte [r12]
    and     ebp, 3
    inc     ebp                             ; the packet number's octets (1 to 4)
    lea     rax, [rbp + 1]
    cmp     r13, rax
    jb      .bad                            ; no room for the first octet and the number
    lea     rax, [r14 + rbp]
    cmp     rax, 4
    jb      .bad                            ; no sample 4 octets after the number's start
    cmp     dword [rbx + httpasm_quic_key.suite], HTTPASM_TLS_CHACHA20_POLY1305_SHA256
    je      .limit_ok                       ; ChaCha20: no limit within the number space
    cmp     qword [rbx + httpasm_quic_key.sealed], QP_GCM_LIMIT
    jae     .spent
.limit_ok:
    QP_NONCE rbx, SE_NONCE, r15
    lea     rax, [r12 + r13]                ; the payload, in place
    mov     [rsp + SE_ARGS], rax            ; out
    lea     rcx, [rax + r14]
    mov     [rsp + SE_ARGS + 8], rcx        ; the tag after it
    lea     rdi, [rbx + httpasm_quic_key.aead]
    lea     rsi, [rsp + SE_NONCE]
    mov     rdx, r12                        ; the header: the associated data
    mov     rcx, r13
    mov     r8, rax
    mov     r9, r14
    cmp     dword [rbx + httpasm_quic_key.suite], HTTPASM_TLS_CHACHA20_POLY1305_SHA256
    je      .chacha
    call    httpasm_aes_gcm_seal
    jmp     .sealed
.chacha:
    call    httpasm_chacha20_poly1305_seal
.sealed:
    inc     qword [rbx + httpasm_quic_key.sealed]
    ; header protection: the sample 4 octets after the number's start
    mov     rdi, rbx
    lea     rsi, [r12 + r13 + 4]
    sub     rsi, rbp                        ; header_length - pn_length + 4
    lea     rdx, [rsp + SE_MASK]
    call    httpasm_quic_hp_mask
    ; the first octet: four bits under a long header, five under a short (RFC 9001 5.4.1)
    movzx   eax, byte [r12]
    mov     ecx, 0x1F
    mov     edx, 0x0F
    test    al, 0x80
    cmovnz  ecx, edx                        ; the header form bit is never masked
    and     cl, [rsp + SE_MASK]
    xor     [r12], cl
    ; the number's octets: all four after its start, the mask's octets 1..4 cut to its length
    mov     eax, [rsp + SE_MASK + 1]        ; mask[1..5), little-endian as loaded: mask[1] low
    lea     ecx, [rbp * 8]
    mov     edx, 1
    shl     rdx, cl
    dec     edx                             ; the low pn_length octets' bits
    and     eax, edx
    lea     rcx, [r12 + r13]
    sub     rcx, rbp                        ; the number's start
    xor     [rcx], eax                      ; (the payload's first octets beyond it: xor 0)
    pxor    xmm0, xmm0
    movdqa  [rsp + SE_NONCE], xmm0          ; the nonce and the mask: wiped
    movdqa  [rsp + SE_MASK], xmm0
    lea     rax, [r13 + r14 + 16]
.done:
    add     rsp, SE_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.bad:
    mov     rax, -1
    jmp     .done
.spent:
    mov     rax, -2
    jmp     .done
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_quic_seals(httpasm_quic_key *key, const httpasm_quic_seal_item *items, size_t count)
;   (M4 step 10) Protects count packets in place under one key, a burst at a time - the transport's shape the
;   architecture approved (DESIGN.md, M4: "header protection and the AEADs a burst at a time"): every item checked
;   first, as httpasm_quic_seal checks its one; then each packet's AEAD; then the header protection masks of up to
;   QS_GROUP packets a pass (ha_quic_hp_apply: their samples gathered on a frame at one stride - a burst's items need
;   not lie at one - for one httpasm_quic_hp_masks call, which takes eight samples through the rounds side by side
;   where one packet's mask is one block's whole latency: DESIGN.md 4a-1, 1 mask 14.3 ns, 8 masks 18.0), each packet's
;   first octet and number masked as httpasm_quic_seal masks them. The packets come out octet for octet as count
;   calls of httpasm_quic_seal would leave them, and the key's sealed count grows by count.
;   Returns 0 (count 0 included); -1 (nothing changed) when an item cannot hold its packet number and first octet, or
;   its number's and payload's octets come to fewer than 4 (no sample: httpasm_quic_seal's -1); -2 (nothing changed)
;   when sealing the burst would take an AES-GCM key past its 2^23 packets (RFC 9001 6.6) - the burst as a whole,
;   where httpasm_quic_seal judges a packet at a time: update the key first. Footgun: items must not overlap one
;   another (each packet is sealed in place; an overlap seals octets twice). Clobbers the caller-saved registers.
;   Frame: the AEAD's stack arguments at SS_ARGS, the nonce at SS_NONCE (wiped before the return: the IV's output).
; -----------------------------------------------------------------------------
QS_GROUP        equ 64                      ; the packets one masks pass takes: a 64 KB GSO train's at 1,024 octets
SS_ARGS         equ 0
SS_NONCE        equ 16
SS_FRAME        equ 40                      ; six pushes + this: aligned for the calls

global httpasm_quic_seals:function (httpasm_quic_seals.end - httpasm_quic_seals)
align 16
httpasm_quic_seals:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, SS_FRAME
    mov     rbx, rdi                        ; the key
    mov     r12, rsi                        ; the items
    mov     r13, rdx                        ; their count
    ; Every item checked before anything is sealed (httpasm_quic_seal's -1, item by item): the number's octets from
    ; the first octet's low two bits; the header holding them and the first octet; 4 octets of the number and the
    ; payload together, the sample's start. One bad item leaves the whole burst as it came - so a caller's records of
    ; what it sent never disagree with what was sealed.
    xor     ecx, ecx
    mov     rsi, r12
.check:
    cmp     rcx, r13
    jae     .checked
    mov     rdi, [rsi + httpasm_quic_seal_item.packet]
    movzx   eax, byte [rdi]
    and     eax, 3
    inc     eax                             ; the number's octets (1 to 4)
    lea     edx, [rax + 1]
    cmp     [rsi + httpasm_quic_seal_item.header_length], edx
    jb      .bad                            ; no room for the first octet and the number
    mov     edx, [rsi + httpasm_quic_seal_item.payload_length]
    add     rax, rdx                        ; (64 bits: no 32-bit wrap can pass a short payload)
    cmp     rax, 4
    jb      .bad                            ; no sample 4 octets after the number's start
    inc     rcx
    add     rsi, httpasm_quic_seal_item_size
    jmp     .check
.checked:
    ; AES-GCM's limit for the burst as a whole (RFC 9001 6.6): count more packets only while sealed + count stays
    ; within QP_GCM_LIMIT - httpasm_quic_seal's test (sealed below the limit) for each of them. (The key never passes
    ; the limit, so the subtraction is never negative.) ChaCha20-Poly1305 has none within the number space.
    cmp     dword [rbx + httpasm_quic_key.suite], HTTPASM_TLS_CHACHA20_POLY1305_SHA256
    je      .aeads
    mov     rax, QP_GCM_LIMIT
    sub     rax, [rbx + httpasm_quic_key.sealed]
    cmp     r13, rax
    ja      .spent
.aeads:
    ; Each packet's AEAD, as httpasm_quic_seal makes it: the nonce from its number, the header the associated data,
    ; the payload sealed in place, the tag after it.
    xor     r14d, r14d
    mov     r15, r12
.aead:
    cmp     r14, r13
    jae     .aeads_done
    QP_NONCE rbx, SS_NONCE, [r15 + httpasm_quic_seal_item.pn]
    mov     rdx, [r15 + httpasm_quic_seal_item.packet]    ; the header: the associated data
    mov     ecx, [r15 + httpasm_quic_seal_item.header_length]
    mov     r9d, [r15 + httpasm_quic_seal_item.payload_length]
    lea     r8, [rdx + rcx]                 ; the payload, in place
    mov     [rsp + SS_ARGS], r8             ; out
    lea     rax, [r8 + r9]
    mov     [rsp + SS_ARGS + 8], rax        ; the tag after it
    lea     rdi, [rbx + httpasm_quic_key.aead]
    lea     rsi, [rsp + SS_NONCE]
    cmp     dword [rbx + httpasm_quic_key.suite], HTTPASM_TLS_CHACHA20_POLY1305_SHA256
    je      .chacha
    call    httpasm_aes_gcm_seal
    jmp     .aead_next
.chacha:
    call    httpasm_chacha20_poly1305_seal
.aead_next:
    inc     r14
    add     r15, httpasm_quic_seal_item_size
    jmp     .aead
.aeads_done:
    add     [rbx + httpasm_quic_key.sealed], r13
    pxor    xmm0, xmm0
    movdqa  [rsp + SS_NONCE], xmm0          ; the nonce: wiped (a count of 0 never wrote it)
    mov     rdi, rbx
    mov     rsi, r12
    mov     rdx, r13
    call    ha_quic_hp_apply
    xor     eax, eax
.done:
    add     rsp, SS_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.bad:
    mov     rax, -1
    jmp     .done
.spent:
    mov     rax, -2
    jmp     .done
.end:

; -----------------------------------------------------------------------------
; ha_quic_hp_apply - (M4 step 10) the header protection of count packets whose AEADs are done (RFC 9001 5.4): QS_GROUP
; packets a pass - each one's sample (16 octets from 4 past its number's start, httpasm_quic_seal's) gathered onto the
; frame, one httpasm_quic_hp_masks call over them, then each packet's first octet (its low four bits under a long
; header, five under a short) and its number's octets masked, all four octets after the number's start under a length
; mask, as httpasm_quic_seal masks its one (RFC9001-9.5-2: no time follows the number's length). httpasm_quic_seals'
; second half, and what httpasm_quic_send's masks passes run over the 1-RTT packets ha_quic_packet_out sealed but for
; this (quic_send.asm's ha_quic_hp_flush). Nothing is checked: the items are packets their sealer built and checked.
; The header protection key is the same in every key generation (RFC 9001 5.4: it is never updated), so a burst that
; spans a key update takes the masks of either generation's key.
;   In: rdi the key (its header protection key is used), rsi the items (httpasm_quic_seal_item: .packet and
;   .header_length read), rdx their count (0: nothing). Clobbers the caller-saved registers.
;   Frame: a pass's samples at SA_SAMPLES and its masks at SA_MASKS; what the passes used of them is wiped before the
;   return (the masks are the header protection key's output).
; -----------------------------------------------------------------------------
SA_SAMPLES      equ 0
SA_MASKS        equ SA_SAMPLES + QS_GROUP * HTTPASM_QUIC_SAMPLE
SA_FRAME        equ SA_MASKS + QS_GROUP * HTTPASM_QUIC_MASK + 8 ; six pushes + this: aligned for the calls

global ha_quic_hp_apply:function hidden (ha_quic_hp_apply.end - ha_quic_hp_apply)
align 16
ha_quic_hp_apply:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, SA_FRAME
    mov     rbx, rdi                        ; the key
    mov     r15, rsi                        ; the pass's first item
    mov     r13, rdx                        ; the count (kept for the wipe)
    mov     r14, rdx                        ; items left
.group:
    test    r14, r14
    jz      .masked
    mov     ebp, QS_GROUP
    cmp     r14, rbp
    cmovb   rbp, r14                        ; this pass's packets
    xor     ecx, ecx
    mov     rsi, r15
.gather:
    mov     rdi, [rsi + httpasm_quic_seal_item.packet]
    movzx   eax, byte [rdi]
    and     eax, 3                          ; the number's octets, less one
    mov     edx, [rsi + httpasm_quic_seal_item.header_length]
    sub     rdx, rax                        ; header_length - (pn_length - 1): the sample is 3 octets on
    movdqu  xmm0, [rdi + rdx + 3]           ; (header_length - pn_length + 4: httpasm_quic_seal's)
    mov     eax, ecx
    shl     eax, 4
    movdqa  [rsp + SA_SAMPLES + rax], xmm0
    inc     ecx
    add     rsi, httpasm_quic_seal_item_size
    cmp     ecx, ebp
    jb      .gather
    mov     rdi, rbx
    lea     rsi, [rsp + SA_SAMPLES]
    mov     edx, HTTPASM_QUIC_SAMPLE        ; the stride: the frame's
    mov     rcx, rbp
    lea     r8, [rsp + SA_MASKS]
    call    httpasm_quic_hp_masks
    xor     r11d, r11d
    mov     rsi, r15
.apply:
    mov     rdi, [rsi + httpasm_quic_seal_item.packet]
    lea     r10, [r11 + r11 * 4]            ; the packet's mask: 5 octets each
    ; the first octet: four bits under a long header, five under a short (RFC 9001 5.4.1)
    movzx   eax, byte [rdi]
    mov     r8d, 0x1F
    mov     edx, 0x0F
    test    al, 0x80                        ; the header form bit is never masked
    cmovnz  r8d, edx
    and     r8b, [rsp + SA_MASKS + r10]
    xor     [rdi], r8b
    ; the number's octets: all four after its start under the mask's octets 1..4 cut to its length (its length
    ; from the first octet as it was before its mask: eax)
    and     eax, 3
    inc     eax                             ; the number's octets (1 to 4)
    lea     ecx, [rax * 8]
    mov     edx, 1
    shl     rdx, cl
    dec     edx                             ; the low pn_length octets' bits
    and     edx, [rsp + SA_MASKS + r10 + 1] ; mask[1..5), little-endian as loaded: mask[1] low
    mov     ecx, [rsi + httpasm_quic_seal_item.header_length]
    sub     rcx, rax                        ; the number's start
    xor     [rdi + rcx], edx                ; (the payload's first octets beyond it: xor 0)
    inc     r11
    add     rsi, httpasm_quic_seal_item_size
    cmp     r11, rbp
    jb      .apply
    sub     r14, rbp
    imul    rax, rbp, httpasm_quic_seal_item_size
    add     r15, rax
    jmp     .group
.masked:
    ; What the passes used of the samples and masks: wiped - the first pass was the largest (min(count, QS_GROUP)
    ; packets), a loop of 16-octet stores over [SA_SAMPLES, + 16 n) and the masks' [SA_MASKS, + 5 n) rounded up to 16
    ; (within the masks' QS_GROUP * 5 octets, a multiple of 16 that 5 n never passes; a count of 0 wipes nothing).
    pxor    xmm0, xmm0
    mov     ecx, QS_GROUP
    cmp     r13, rcx
    cmovb   rcx, r13                        ; the first pass's packets
    mov     rdx, rcx
    shl     rdx, 4                          ; their samples' octets
    xor     eax, eax
.wipe_samples:
    cmp     rax, rdx
    jae     .wipe_masks
    movdqa  [rsp + SA_SAMPLES + rax], xmm0
    add     rax, 16
    jmp     .wipe_samples
.wipe_masks:
    lea     rdx, [rcx + rcx * 4]            ; their masks' octets
    xor     eax, eax
.wipe_mask:
    cmp     rax, rdx
    jae     .wiped
    movdqu  [rsp + SA_MASKS + rax], xmm0
    add     rax, 16
    jmp     .wipe_mask
.wiped:
    add     rsp, SA_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_seal_aead - (M4 step 10) httpasm_quic_seal's AEAD alone: the payload at packet + header_length sealed in
; place under the key with the header as the associated data and the nonce from pn, the tag after it, the key's sealed
; count one more - the header protection left for a masks pass over the burst (ha_quic_hp_apply). httpasm_quic_send's
; 1-RTT packets go this way (ha_quic_packet_out); nothing is checked: the caller built the packet and judged the key's
; limit before it (ha_quic_wants keeps a spent key out, counting each packet as this does).
;   In: rdi the key, rsi the packet, rdx header_length, rcx payload_length, r8 pn. Out: rax the packet's length
;   (header + payload + 16). Clobbers the caller-saved registers.
;   Frame: the AEAD's stack arguments at SA1_ARGS, the nonce at SA1_NONCE (wiped before the return).
; -----------------------------------------------------------------------------
SA1_ARGS        equ 0
SA1_NONCE       equ 16
SA1_FRAME       equ 32                      ; four pushes + this + the return: aligned for the call

global ha_quic_seal_aead:function hidden (ha_quic_seal_aead.end - ha_quic_seal_aead)
align 16
ha_quic_seal_aead:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, SA1_FRAME + 8
    mov     rbx, rdi                        ; the key
    mov     r12, rsi                        ; the packet
    mov     r13, rdx                        ; header_length
    mov     r14, rcx                        ; payload_length
    QP_NONCE rbx, SA1_NONCE, r8
    lea     rax, [r12 + r13]                ; the payload, in place
    mov     [rsp + SA1_ARGS], rax           ; out
    lea     rcx, [rax + r14]
    mov     [rsp + SA1_ARGS + 8], rcx       ; the tag after it
    lea     rdi, [rbx + httpasm_quic_key.aead]
    lea     rsi, [rsp + SA1_NONCE]
    mov     rdx, r12                        ; the header: the associated data
    mov     rcx, r13
    mov     r8, rax
    mov     r9, r14
    cmp     dword [rbx + httpasm_quic_key.suite], HTTPASM_TLS_CHACHA20_POLY1305_SHA256
    je      .chacha
    call    httpasm_aes_gcm_seal
    jmp     .sealed
.chacha:
    call    httpasm_chacha20_poly1305_seal
.sealed:
    inc     qword [rbx + httpasm_quic_key.sealed]
    pxor    xmm0, xmm0
    movdqa  [rsp + SA1_NONCE], xmm0         ; the nonce: wiped
    lea     rax, [r13 + r14 + 16]
    add     rsp, SA1_FRAME + 8
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_quic_unprotect(const httpasm_quic_key *key, uint8_t *packet, size_t length,
;                                size_t pn_offset, int64_t largest, uint64_t *pn)
;   Removes header protection in place (RFC 9001 5.4) from the packet at packet[0..length) - a
;   long header packet's own octets as its Length field framed them, or a short header packet,
;   the datagram's rest - whose packet number starts at pn_offset (after a long header's Length
;   field, or a short header's Destination Connection ID), and recovers the packet number
;   (RFC 9000 A.3) given `largest`, the largest one processed in its space so far (-1: none):
;   *pn gets it, the first octet and the number's octets are written back unmasked, and the
;   header's length (pn_offset + the number's octets) is returned for httpasm_quic_open. No
;   branch and no address depends on the mask, the number's length or its value (RFC9001-9.5-1,
;   up to the length then given to the AEAD: this file's header). Returns -1 (nothing changed)
;   when the packet is too short to hold the sample (RFC 9001 5.4.2). Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
UP_MASK         equ 0
UP_FRAME        equ 24                      ; six pushes + 24: aligned for the calls

global httpasm_quic_unprotect:function (httpasm_quic_unprotect.end - httpasm_quic_unprotect)
align 16
httpasm_quic_unprotect:
    lea     rax, [rcx + 20]
    cmp     rdx, rax
    jb      .short                          ; no 16-octet sample 4 octets after the start
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, UP_FRAME
    mov     r12, rsi                        ; the packet
    mov     r13, rcx                        ; pn_offset
    mov     r14, r8                         ; largest
    mov     r15, r9                         ; *pn
    lea     rsi, [r12 + r13 + 4]
    lea     rdx, [rsp + UP_MASK]
    call    httpasm_quic_hp_mask            ; (rdi = the key, kept from the entry)
    ; the first octet unmasked: four bits under a long header, five under a short
    movzx   eax, byte [r12]
    mov     ecx, 0x1F
    mov     edx, 0x0F
    test    al, 0x80                        ; the form bit: public, never masked
    cmovnz  ecx, edx
    and     cl, [rsp + UP_MASK]
    xor     al, cl
    mov     [r12], al
    and     eax, 3
    lea     ebp, [rax + 1]                  ; the number's octets, from the unmasked bits
    ; The four octets after the start, unmasked as a whole; then the number's own octets kept
    ; and the others restored, with masks: no branch or address follows ebp.
    mov     eax, [r12 + r13]                ; network order: the first octet lowest
    mov     edx, [rsp + UP_MASK + 1]
    xor     edx, eax                        ; all four unmasked
    lea     ecx, [rbp * 8]
    mov     r8d, 1
    shl     r8, cl
    dec     r8d                             ; the low (first) pn_length octets' bits
    mov     r9d, r8d
    not     r9d
    and     eax, r9d                        ; the octets after the number: as they were
    mov     r10d, edx
    and     r10d, r8d
    or      eax, r10d
    mov     [r12 + r13], eax
    bswap   edx                             ; the four octets as a big-endian number
    mov     ecx, 4
    sub     ecx, ebp
    shl     ecx, 3
    shr     edx, cl                         ; the truncated number: its first pn_length octets
    ; the full number (RFC 9000 A.3, branch-free)
    mov     rdi, r14
    mov     esi, edx
    mov     edx, ebp
    call    httpasm_quic_pn_decode
    mov     [r15], rax
    pxor    xmm0, xmm0
    movdqa  [rsp + UP_MASK], xmm0           ; the mask: wiped
    lea     rax, [r13 + rbp]                ; the header's length
    ; The AEAD's lengths follow from it in httpasm_quic_open: made public here on purpose,
    ; for the constant-time check, as the residual this file's header records.
    HA_DECLASSIFY rax
    add     rsp, UP_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.short:
    mov     rax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_quic_unprotect_ct(const httpasm_quic_key *key, uint8_t *packet, size_t length,
;                               size_t pn_offset, int64_t largest, uint64_t *pn, uint32_t *pn_length)
;   (M4 step 10e) httpasm_quic_unprotect's work - the first octet and the number's octets unmasked in place
;   (RFC 9001 5.4), the number recovered (RFC 9000 A.3) - with nothing of it made public: the full number into
;   *pn and its octets (1 to 4) into *pn_length, both secret until httpasm_quic_open_ct's tag verified
;   (RFC9001-9.5-1: header protection removal, packet number recovery and packet protection removal "applied
;   together without timing and other side channels"; httpasm_quic_unprotect declassifies the header's length
;   for httpasm_quic_open's sake - the residual DESIGN.md's step 2 recorded). The same instructions as
;   httpasm_quic_unprotect's, so the same guarantees: no branch and no address follows the mask, the number's
;   length or its value. Returns 0, or -1 (nothing changed) when the packet is too short to hold the sample
;   (RFC 9001 5.4.2) - judged on public lengths alone, before anything secret exists. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
UC_ARG_LEN      equ UP_FRAME + 6 * 8 + 8    ; the seventh argument, *pn_length, past the frame, pushes, return

global httpasm_quic_unprotect_ct:function (httpasm_quic_unprotect_ct.end - httpasm_quic_unprotect_ct)
align 16
httpasm_quic_unprotect_ct:
    lea     rax, [rcx + 20]
    cmp     rdx, rax
    jb      .short                          ; no 16-octet sample 4 octets after the start
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, UP_FRAME
    mov     r12, rsi                        ; the packet
    mov     r13, rcx                        ; pn_offset
    mov     r14, r8                         ; largest
    mov     r15, r9                         ; *pn
    lea     rsi, [r12 + r13 + 4]
    lea     rdx, [rsp + UP_MASK]
    call    httpasm_quic_hp_mask            ; (rdi = the key, kept from the entry)
    ; the first octet unmasked: four bits under a long header, five under a short
    movzx   eax, byte [r12]
    mov     ecx, 0x1F
    mov     edx, 0x0F
    test    al, 0x80                        ; the form bit: public, never masked
    cmovnz  ecx, edx
    and     cl, [rsp + UP_MASK]
    xor     al, cl
    mov     [r12], al
    and     eax, 3
    lea     ebp, [rax + 1]                  ; the number's octets, from the unmasked bits (secret)
    ; The four octets after the start, unmasked as a whole; then the number's own octets kept and the others
    ; restored, with masks: no branch or address follows ebp.
    mov     eax, [r12 + r13]                ; network order: the first octet lowest
    mov     edx, [rsp + UP_MASK + 1]
    xor     edx, eax                        ; all four unmasked
    lea     ecx, [rbp * 8]
    mov     r8d, 1
    shl     r8, cl
    dec     r8d                             ; the low (first) pn_length octets' bits
    mov     r9d, r8d
    not     r9d
    and     eax, r9d                        ; the octets after the number: as they were
    mov     r10d, edx
    and     r10d, r8d
    or      eax, r10d
    mov     [r12 + r13], eax
    bswap   edx                             ; the four octets as a big-endian number
    mov     ecx, 4
    sub     ecx, ebp
    shl     ecx, 3
    shr     edx, cl                         ; the truncated number: its first pn_length octets
    ; the full number (RFC 9000 A.3, branch-free)
    mov     rdi, r14
    mov     esi, edx
    mov     edx, ebp
    call    httpasm_quic_pn_decode
    mov     [r15], rax
    mov     rax, [rsp + UC_ARG_LEN]
    mov     [rax], ebp                      ; the number's octets: kept secret (httpasm_quic_open_ct takes them)
    pxor    xmm0, xmm0
    movdqa  [rsp + UP_MASK], xmm0           ; the mask: wiped
    xor     eax, eax
    add     rsp, UP_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.short:
    mov     eax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; QM_REALIGN dst, a, b, t (v = 2 or 1): dst = the sixteen octets s .. s + 15 of the 32 at a then b (s the
; shift, secret, 0 to 3), with no branch or address on s - the realigning step of ha_quic_ct_move.
;   v2 (SSSE3): two pshufb under masks made from s once (xmm6: s + i, or past 15 bit 7 set - a zero; xmm7:
;   s + i - 16, below 16 negative - a zero), or-ed. v1 (SSE2: no variable shuffle): the four shifts by
;   0 .. 3 octets (immediates), each and-ed with its mask (xmm4 .. xmm7: all ones where s is its k), or-ed.
;   Clobbers t (and, at v1, xmm3).
; -----------------------------------------------------------------------------
%macro QM_REALIGN_V2 4
    movdqa      %1, %2
    pshufb      %1, xmm6
    movdqa      %4, %3
    pshufb      %4, xmm7
    por         %1, %4
%endmacro
%macro QM_REALIGN_V1 4
    movdqa      %1, %2
    pand        %1, xmm4                    ; k = 0: a itself
%assign k 1
%rep 3
    movdqa      %4, %2
    psrldq      %4, k
    movdqa      xmm3, %3
    pslldq      xmm3, 16 - k
    por         %4, xmm3                    ; a's octets k.., then b's first k
  %if k == 1
    pand        %4, xmm5
  %elif k == 2
    pand        %4, xmm6
  %else
    pand        %4, xmm7
  %endif
    por         %1, %4
  %assign k k + 1
%endrep
%endmacro

; -----------------------------------------------------------------------------
; ha_quic_ct_move - (M4 step 10e) the ciphertext moved to the place that does not follow the number's length:
; packet[h0 + s .. h0 + c_hi) - its c_hi - s octets, s = the number's octets less one (secret) - copied to
; packet[h0 + 3 .. h0 + 3 + c_hi - s), and the s octets after it, to h0 + 3 + c_hi, zeroed. Every load, store
; and count is c_hi's and h0's (public); the shift by s is done in registers (QM_REALIGN). The last blocks go
; first, through a zeroed local buffer (TIN) that holds their input - the ciphertext's last octets, never the
; tag's, so the s octets past the ciphertext come out as zeros - and is read whole before anything is written;
; then the rest, a block at a time from the last, each loading one new input block - the other, the next
; block's first, carried in a register from its load (see the loop: a reload would overlap the store just
; made) - so every octet is read before any store reaches it (the output starts 3 octets past the input).
; No load reaches the packet's end (the direct blocks' loads end at least 3 octets short of the tag; the local
; buffer takes the rest) and no store passes h0 + 3 + c_hi, which is the packet's length less 13: a coalesced
; datagram's next packet is never touched.
;   In: rdi the packet, rsi h0 (pn_offset + 1), rdx c_hi (the packet's length - 16 - h0: 3 at least), ecx s
;   (0 .. 3). Clobbers rax, rcx, rdx, rsi, rdi, r8 - r11, xmm0 - xmm10 (legacy SSE but v3's direct blocks, two a
;   step in YMM registers, which end with vzeroupper: a v3 caller cleans the upper halves first, and finds them
;   clean after) and the flags.
;   Frame: TIN (48 octets: the last blocks' input, zero past it) and TOUT (32: their output); wiped after.
; -----------------------------------------------------------------------------
QM_TIN          equ 0
QM_TOUT         equ 48
QM_FRAME        equ 80                      ; three pushes + 80: rsp 16-aligned (TIN and TOUT movdqa)

; (hidden, global: sized for tools that name routines - valgrind, the measurements that time it alone)
global ha_quic_ct_move:function hidden (ha_quic_ct_move.end - ha_quic_ct_move)
align 16
ha_quic_ct_move:
    push    rbx
    push    r12
    push    r13
    sub     rsp, QM_FRAME
    lea     r12, [rdi + rsi]                ; IN: where the shortest number's ciphertext starts (h0)
    lea     r13, [r12 + 3]                  ; OUT: where every payload starts here (pn_offset + 4)
    mov     rbx, rdx                        ; c_hi
    ; The masks, from s alone (no table: no address follows it).
    HA_CPU_PICK1 HTTPASM_CPU_V2, .masks_v2
    movd    xmm0, ecx
    punpcklbw xmm0, xmm0
    punpcklwd xmm0, xmm0
    pshufd  xmm0, xmm0, 0                   ; s in every octet
    movdqa  xmm4, xmm0
    pcmpeqb xmm4, [rel qm_k0]
    movdqa  xmm5, xmm0
    pcmpeqb xmm5, [rel qm_k1]
    movdqa  xmm6, xmm0
    pcmpeqb xmm6, [rel qm_k2]
    movdqa  xmm7, xmm0
    pcmpeqb xmm7, [rel qm_k3]
    jmp     .masked
.masks_v2:
    movd    xmm6, ecx
    pxor    xmm0, xmm0
    pshufb  xmm6, xmm0                      ; s in every octet
    paddb   xmm6, [rel qm_iota]             ; s + i
    movdqa  xmm7, xmm6
    psubb   xmm7, [rel qm_k16]              ; s + i - 16: negative (a zero) below 16
    movdqa  xmm0, xmm6
    pcmpgtb xmm0, [rel qm_k15]
    por     xmm6, xmm0                      ; s + i, or all ones (a zero) past 15
.masked:
    ; The tail: the blocks from j_tail on (j_tail = 0 when c_hi < 19, else (c_hi - 19) / 16 + 1: the first block
    ; whose input would pass the ciphertext's last 19 octets) - c_hi - 16 j_tail octets out (18 at most).
    xor     r10d, r10d
    cmp     rbx, 19
    jb      .tail_from
    lea     r10, [rbx - 19]
    shr     r10, 4
    inc     r10                             ; j_tail
.tail_from:
    pxor    xmm0, xmm0
    movdqa  [rsp + QM_TIN], xmm0
    movdqa  [rsp + QM_TIN + 16], xmm0
    movdqa  [rsp + QM_TIN + 32], xmm0
    mov     r11, r10
    shl     r11, 4                          ; 16 j_tail
    lea     rsi, [r12 + r11]
    lea     rdi, [rsp + QM_TIN]
    mov     rcx, rbx
    sub     rcx, r11                        ; the tail's octets: the ciphertext's, never the tag's
    call    ha_copy_short                   ; (keeps rcx, r11 and the masks: rax, rdx, xmm0 alone)
    movdqa  xmm0, [rsp + QM_TIN]
    movdqa  xmm1, [rsp + QM_TIN + 16]
    movdqa  xmm2, [rsp + QM_TIN + 32]
    HA_CPU_PICK1 HTTPASM_CPU_V2, .tail_v2
    QM_REALIGN_V1 xmm8, xmm0, xmm1, xmm9
    QM_REALIGN_V1 xmm10, xmm1, xmm2, xmm9
    jmp     .tail_out
.tail_v2:
    QM_REALIGN_V2 xmm8, xmm0, xmm1, xmm9
    QM_REALIGN_V2 xmm10, xmm1, xmm2, xmm9
.tail_out:
    movdqa  [rsp + QM_TOUT], xmm8
    movdqa  [rsp + QM_TOUT + 16], xmm10
    lea     rdi, [r13 + r11]
    lea     rsi, [rsp + QM_TOUT]
    call    ha_copy_short                   ; (rcx: the tail's octets still)
    ; The direct blocks, the last first: block j's input the two blocks at IN + 16 j, its output at OUT + 16 j.
    ; The second of the two is the first of block j + 1's, carried in xmm1 from that block's load rather than
    ; loaded again: a load of it now would overlap the store block j + 1 just made (the output runs 3 octets past
    ; the input), which the CPU cannot forward to it - a stall a block, until the store reached the cache (the
    ; first form loaded it: 1,200 octets took 1,012 ns to open at v3 against 249 for httpasm_quic_open) - and
    ; it would read octets already moved (those the realign then drops). Block j_tail's first 16 octets, the
    ; first carried, are the tail's input in TIN (at least the 3 a shift takes from them). The tier is chosen
    ; once: a loop each.
    movdqa  xmm1, [rsp + QM_TIN]
    HA_CPU_PICK1 HTTPASM_CPU_V3, .direct_v3
    HA_CPU_PICK1 HTTPASM_CPU_V2, .direct_v2
.direct_v1:
    test    r10, r10
    jz      .wipe
    dec     r10
    mov     r11, r10
    shl     r11, 4
    movdqu  xmm0, [r12 + r11]               ; block j's first input (its second: xmm1, carried)
    QM_REALIGN_V1 xmm8, xmm0, xmm1, xmm9
    movdqu  [r13 + r11], xmm8
    movdqa  xmm1, xmm0                      ; block j - 1's second
    jmp     .direct_v1
.direct_v2:
    test    r10, r10
    jz      .wipe
    dec     r10
    mov     r11, r10
    shl     r11, 4
    movdqu  xmm0, [r12 + r11]
    QM_REALIGN_V2 xmm8, xmm0, xmm1, xmm9
    movdqu  [r13 + r11], xmm8
    movdqa  xmm1, xmm0
    jmp     .direct_v2
.direct_v3:
    ; v3 (AVX2): two blocks a step, j and j + 1 - each lane realigned as v2's xmm (the masks in both
    ; lanes; pshufb works within a lane): the first inputs (in_j, in_j+1) one load, the second inputs
    ; (in_j+1, in_j+2) that load's high lane and the carried in_j+2 (the step above's first lane, or
    ; the tail's) put together by vperm2i128 - no load overlaps a store (the step above's starts 3
    ; octets past this one's input). Half the instructions of v2's octet for octet (measured: the
    ; xmm form moved 1,203 octets in 66 ns). A block left alone at the bottom (j_tail odd) goes as
    ; v2's. VEX throughout, the upper halves cleared before the legacy wipe.
    vinserti128 ymm6, ymm6, xmm6, 1
    vinserti128 ymm7, ymm7, xmm7, 1
.pairs_v3:
    cmp     r10, 2
    jb      .single_v3
    sub     r10, 2
    mov     r11, r10
    shl     r11, 4                          ; the pair's first block, 16 j
    vmovdqu ymm0, [r12 + r11]               ; (in_j, in_j+1)
    vperm2i128 ymm2, ymm0, ymm1, 0x21       ; (in_j+1, in_j+2): the high lane, then the carry's low
    vpshufb ymm8, ymm0, ymm6
    vpshufb ymm9, ymm2, ymm7
    vpor    ymm8, ymm8, ymm9
    vmovdqu [r13 + r11], ymm8
    vmovdqa ymm1, ymm0                      ; its low lane in_j: the pair below's in_j+2
    jmp     .pairs_v3
.single_v3:
    test    r10, r10
    jz      .direct_v3_done
    vmovdqu xmm0, [r12]                     ; block 0: in_0, and in_1 the carry's low lane
    vpshufb xmm8, xmm0, xmm6
    vpshufb xmm9, xmm1, xmm7
    vpor    xmm8, xmm8, xmm9
    vmovdqu [r13], xmm8
.direct_v3_done:
    vzeroupper
.wipe:
    pxor    xmm0, xmm0
    movdqa  [rsp + QM_TIN], xmm0
    movdqa  [rsp + QM_TIN + 16], xmm0
    movdqa  [rsp + QM_TIN + 32], xmm0
    movdqa  [rsp + QM_TOUT], xmm0
    movdqa  [rsp + QM_TOUT + 16], xmm0
    add     rsp, QM_FRAME
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_quic_open_ct(httpasm_quic_key *key, uint8_t *packet, size_t length, size_t pn_offset,
;                              uint32_t pn_length, uint64_t pn)
;   (M4 step 10e) Packet protection removed with nothing following the packet number's length - pn_length, as
;   httpasm_quic_unprotect_ct gave it, secret - until the tag verified (RFC9001-9.5-1; httpasm.h). In order:
;   - the tag (the packet's last 16 octets, a public place) saved, since the move may overwrite its first 3;
;   - the nonce from pn (RFC 9001 5.3: the IV xored with it - no branch, no address);
;   - the ciphertext moved to pn_offset + 4 (ha_quic_ct_move), the octets past it zeroed to length - 13;
;   - the tag checked by the suite's length-oblivious verifier (ha_gcm_verify_ct, ha_chacha20_poly1305_verify_ct):
;     the associated data packet[0 .. pn_offset + pn_length) and the ciphertext of length - 16 - pn_offset -
;     pn_length octets, every count and address the longest number's, the last blocks' shares chosen by mask;
;   - its verdict made public (it is: the packet is taken or dropped), and then - only for a packet that verified -
;     the payload decrypted over the region's public length (AES-GCM's counter mode alone, crypto/gcm.asm's
;     ha_gcm_ctr, from the counter the open's would start at; or ChaCha20 from counter 1 - its first 64 octets'
;     keystream the block the ChaCha20 verifier made beside the one-time key, ha_chacha20_ct_decrypt), its length -
;     now authentic - made public and returned, and the s octets after it (zeros the pass turned into keystream)
;     zeroed again. So no unauthenticated plaintext is ever written, and the payload sits at pn_offset + 4 whatever
;     the number's length: the caller reads its frames there.
;   A tag that does not verify zeroes the region (pn_offset + 4 to length - 13) and counts a forgery (RFC 9001 6.6:
;   the key's integrity limit); -1. Returns -1 without touching anything when the packet cannot hold its number, a
;   sample and the tag (length below pn_offset + 20: public). Clobbers the caller-saved registers.
;   Frame: the verifier's stack arguments at OC_ARGS (c_hi, the tag, the pair), the nonce at OC_NONCE (wiped before
;   the return), the saved tag at OC_TAG (public: it came off the wire), ChaCha20's keystream pair at OC_PAIR (blocks
;   0 and 1: wiped by the decryption, or here on a forgery).
; -----------------------------------------------------------------------------
OC_ARGS         equ 0
OC_NONCE        equ 32
OC_TAG          equ 48
OC_PAIR         equ 64                      ; 128 octets, 16-aligned (cc_hz2's output)
OC_FRAME        equ 200                     ; six pushes + 200: aligned for the calls

global httpasm_quic_open_ct:function (httpasm_quic_open_ct.end - httpasm_quic_open_ct)
align 16
httpasm_quic_open_ct:
    lea     rax, [rcx + 20]
    cmp     rdx, rax
    jb      .short                          ; no number, sample and tag (public lengths alone)
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, OC_FRAME
    mov     rbx, rdi                        ; the key
    mov     r12, rsi                        ; the packet
    mov     r13, rdx                        ; its length
    mov     r14, rcx                        ; pn_offset
    lea     ebp, [r8 - 1]
    and     ebp, 3                          ; s: the number's octets less one (secret; held to 0 .. 3)
    mov     r15, r9                         ; pn (secret)
    movdqu  xmm0, [r12 + r13 - 16]
    movdqa  [rsp + OC_TAG], xmm0            ; the tag, before the move reaches it
    QP_NONCE rbx, OC_NONCE, r15
    mov     rdi, r12
    lea     rsi, [r14 + 1]                  ; h0
    lea     rdx, [r13 - 17]
    sub     rdx, r14                        ; c_hi: length - 16 - h0
    mov     ecx, ebp
    call    ha_quic_ct_move
    ; The tag checked, length-oblivious, by the suite's verifier (the suite is public).
    lea     rdi, [rbx + httpasm_quic_key.aead]
    lea     rsi, [rsp + OC_NONCE]
    mov     rdx, r12                        ; the associated data: the header
    lea     rcx, [r14 + 1]                  ; h0
    mov     r8d, ebp                        ; s
    lea     r9, [r12 + r14 + 4]             ; the ciphertext, moved
    lea     rax, [r13 - 17]
    sub     rax, r14
    mov     [rsp + OC_ARGS], rax            ; c_hi
    lea     rax, [rsp + OC_TAG]
    mov     [rsp + OC_ARGS + 8], rax        ; the tag
    lea     rax, [rsp + OC_PAIR]
    mov     [rsp + OC_ARGS + 16], rax       ; ChaCha20's pair (AES-GCM's verifier reads two arguments)
    cmp     dword [rbx + httpasm_quic_key.suite], HTTPASM_TLS_CHACHA20_POLY1305_SHA256
    je      .verify_chacha
    call    ha_gcm_verify_ct
    jmp     .verified
.verify_chacha:
    call    ha_chacha20_poly1305_verify_ct
.verified:
    HA_DECLASSIFY rax                       ; the verdict: public by design (the packet is taken or dropped)
    test    eax, eax
    jnz     .forged
    ; Authentic: the payload decrypted in place over the region's public length.
    lea     r9, [r12 + r14 + 4]             ; the region
    lea     r8, [r13 - 17]
    sub     r8, r14                         ; its octets (c_hi)
    cmp     dword [rbx + httpasm_quic_key.suite], HTTPASM_TLS_CHACHA20_POLY1305_SHA256
    je      .decrypt_chacha
    lea     rdi, [rbx + httpasm_quic_key.aead]
    lea     rsi, [rsp + OC_NONCE]
    mov     rdx, r9                         ; in: the region
    mov     rcx, r8                         ; its octets
    mov     r8, r9                          ; out: in place
    call    ha_gcm_ctr
    jmp     .decrypted
.decrypt_chacha:
    lea     rdi, [rbx + httpasm_quic_key.aead]
    lea     rsi, [rsp + OC_NONCE]
    lea     rdx, [rsp + OC_PAIR]            ; block 1 for the first 64 octets (RFC 8439 2.8: counter 1)
    mov     rcx, r9                         ; the region, in place; r8 its octets already
    call    ha_chacha20_ct_decrypt          ; (wipes the pair)
.decrypted:
    lea     rax, [r13 - 16]
    sub     rax, r14
    sub     rax, rbp
    dec     rax                             ; the payload's octets: length - 16 - pn_offset - pn_length
    HA_DECLASSIFY rax                       ; authentic now: the packet's own length, made public
    ; The s octets after the payload were zeros the counter mode turned into keystream (it ran over
    ; the region's public length): zeroed again, now that their count is public too.
    mov     r15, rax
    lea     rdi, [r12 + r14 + 4]
    add     rdi, rax
    lea     rcx, [r13 - 17]
    sub     rcx, r14
    sub     rcx, rax                        ; s: 0 to 3
    xor     eax, eax
    rep     stosb
    mov     rax, r15
    jmp     .done
.forged:
    ; No unauthenticated plaintext was written (the region holds ciphertext): zeroed all the same, as
    ; httpasm_quic_open's failure zeroes its payload, and a forgery counted (the integrity limit).
    lea     rdi, [r12 + r14 + 4]
    lea     rcx, [r13 - 17]
    sub     rcx, r14
    xor     eax, eax
    rep     stosb
    lea     rdi, [rsp + OC_PAIR]            ; ChaCha20's pair, never decrypted with: wiped (AES-GCM's: unused)
    mov     ecx, 128
    rep     stosb
    inc     qword [rbx + httpasm_quic_key.forged]
    mov     rax, -1
.done:
    pxor    xmm0, xmm0
    movdqa  [rsp + OC_NONCE], xmm0          ; the nonce: wiped
    add     rsp, OC_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.short:
    mov     rax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_quic_open(httpasm_quic_key *key, uint8_t *packet, size_t header_length,
;                           size_t length, uint64_t pn)
;   Removes packet protection in place (RFC 9001 5.3) from packet[0..length) whose header,
;   packet[0..header_length), httpasm_quic_unprotect left unmasked and whose number it
;   recovered as pn: the AEAD opens packet[header_length .. length - 16) with the header as the
;   associated data and the tag in the last 16 octets. Returns the payload's length (the
;   plaintext at packet + header_length); -1 when there is no tag's room or the tag does not
;   verify - the payload's octets are then zeros, and the key's forged count grows (the
;   connection's integrity limit, RFC 9001 6.6). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
OP_ARGS         equ 0
OP_NONCE        equ 16
OP_FRAME        equ 32                      ; four pushes + 32 + the return: aligned

global httpasm_quic_open:function (httpasm_quic_open.end - httpasm_quic_open)
align 16
httpasm_quic_open:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, OP_FRAME + 8
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, rdx                        ; header_length
    lea     rax, [rdx + 16]
    cmp     rcx, rax
    jb      .bad
    lea     r14, [rcx - 16]
    sub     r14, rdx                        ; the ciphertext's length
    QP_NONCE rbx, OP_NONCE, r8
    lea     rax, [r12 + rcx - 16]
    mov     [rsp + OP_ARGS], rax            ; the tag
    lea     r8, [r12 + r13]                 ; in, and out (in place)
    mov     [rsp + OP_ARGS + 8], r8
    lea     rdi, [rbx + httpasm_quic_key.aead]
    lea     rsi, [rsp + OP_NONCE]
    mov     rdx, r12
    mov     rcx, r13
    mov     r9, r14
    cmp     dword [rbx + httpasm_quic_key.suite], HTTPASM_TLS_CHACHA20_POLY1305_SHA256
    je      .chacha
    call    httpasm_aes_gcm_open
    jmp     .opened
.chacha:
    call    httpasm_chacha20_poly1305_open
.opened:
    pxor    xmm0, xmm0
    movdqa  [rsp + OP_NONCE], xmm0
    ; The tag's verdict is public by design: the packet is taken or dropped.
    HA_DECLASSIFY rax
    test    eax, eax
    jnz     .forged
    mov     rax, r14
.done:
    add     rsp, OP_FRAME + 8
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.forged:
    inc     qword [rbx + httpasm_quic_key.forged]
.bad:
    mov     rax, -1
    jmp     .done
.end:

; -----------------------------------------------------------------------------
; qp_retry_gcm: the Retry Integrity Tag (RFC 9001 5.8; RFC 9369 3.3.3) of a Retry packet.
;   In: edi = the version, rsi = the original DCID, rdx = its length (20 at most), rcx = the
;   Retry packet without its tag, r8 = its length, r9 = the 16-octet tag's destination.
;   The Retry Pseudo-Packet - ODCID Length, ODCID, the Retry packet - is built on the frame and
;   is the associated data of AES-128-GCM under the version's fixed key and nonce, with no
;   plaintext: the tag is the output. Out: eax = 0, or -1 for an unknown version, a DCID over
;   20 octets or a pseudo-packet over RT_PSEUDO_MAX octets (a Retry that large is dropped:
;   real ones carry a token of tens of octets). Clobbers the caller-saved registers.
;   Frame: the GCM call's stack arguments at RT_ARGS, the fixed key's and nonce's addresses at
;   RT_KEYP and RT_NONCEP (callee-saved registers are all in use), the GCM key (1,024 octets) at
;   RT_KEY, the pseudo-packet at RT_PSEUDO; over a page, so taken by HA_STACK_DOWN and then
;   aligned down (rbx keeps the pushes' end to return to). The key here is RFC 9001's published
;   one and the pseudo-packet travels in the clear: nothing to wipe.
; -----------------------------------------------------------------------------
RT_PSEUDO_MAX   equ 4096
RT_ARGS         equ 0
RT_KEYP         equ 16
RT_NONCEP       equ 24
RT_KEY          equ 32
RT_PSEUDO       equ RT_KEY + 1024
RT_FRAME        equ RT_PSEUDO + RT_PSEUDO_MAX

align 16
qp_retry_gcm:
    cmp     rdx, 20
    ja      .bad
    lea     rax, [rdx + r8 + 1]
    cmp     rax, RT_PSEUDO_MAX
    ja      .bad
    lea     r10, [rel qp_retry_key_v1]
    lea     r11, [rel qp_retry_nonce_v1]
    cmp     edi, HTTPASM_QUIC_V1
    je      .version
    lea     r10, [rel qp_retry_key_v2]
    lea     r11, [rel qp_retry_nonce_v2]
    cmp     edi, HTTPASM_QUIC_V2
    jne     .bad
.version:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    mov     rbx, rsp                        ; the pushes' end, to return to
    HA_STACK_DOWN RT_FRAME, eax
    and     rsp, -16                        ; aligned for the calls
    mov     [rsp + RT_KEYP], r10
    mov     [rsp + RT_NONCEP], r11
    mov     r12, rsi                        ; the ODCID
    mov     r13, rdx
    mov     r14, rcx                        ; the Retry packet
    mov     r15, r8
    mov     rbp, r9                         ; the tag's destination
    ; the pseudo-packet: ODCID Length, ODCID, the Retry packet (RFC 9001 5.8)
    mov     [rsp + RT_PSEUDO], r13b
    lea     rdi, [rsp + RT_PSEUDO + 1]
    mov     rsi, r12
    mov     rcx, r13
    rep     movsb
    mov     rsi, r14
    mov     rcx, r15
    rep     movsb
    ; the version's fixed key, made ready
    lea     rdi, [rsp + RT_KEY]
    mov     rsi, [rsp + RT_KEYP]
    mov     edx, 16
    call    httpasm_aes_gcm_init
    ; the tag: AES-128-GCM over no plaintext, the pseudo-packet as the associated data
    mov     [rsp + RT_ARGS], rbp            ; out (nothing written there: no plaintext)
    mov     [rsp + RT_ARGS + 8], rbp        ; the tag
    lea     rdi, [rsp + RT_KEY]
    mov     rsi, [rsp + RT_NONCEP]
    lea     rdx, [rsp + RT_PSEUDO]
    lea     rcx, [r13 + r15 + 1]
    xor     r8d, r8d                        ; in: none
    xor     r9d, r9d                        ; no plaintext
    call    httpasm_aes_gcm_seal
    xor     eax, eax
    mov     rsp, rbx
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.bad:
    mov     eax, -1
    ret

; -----------------------------------------------------------------------------
; int httpasm_quic_retry_tag(uint32_t version, const uint8_t *odcid, size_t odcid_length,
;                            const uint8_t *retry, size_t length, uint8_t tag[16])
;   The Retry Integrity Tag (RFC 9001 5.8; RFC 9369 3.3.3) a server appends to a Retry packet
;   retry[0..length) (everything before the tag) for a client whose first Destination
;   Connection ID was odcid. Returns 0, or -1 (nothing written) for a version other than 1 or
;   2, an ODCID over 20 octets, or a pseudo-packet over 4,096 octets (1 + the ODCID's length +
;   length: a packet of at most 4,075 octets with a 20-octet ODCID, 4,095 with an empty one).
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_quic_retry_tag:function (httpasm_quic_retry_tag.end - httpasm_quic_retry_tag)
align 16
httpasm_quic_retry_tag:
    jmp     qp_retry_gcm                    ; the same arguments
.end:

; -----------------------------------------------------------------------------
; int httpasm_quic_retry_verify(uint32_t version, const uint8_t *odcid, size_t odcid_length,
;                               const uint8_t *retry, size_t length)
;   Whether the Retry packet retry[0..length), its tag the last 16 octets, carries the right
;   Retry Integrity Tag for the client's first Destination Connection ID odcid (RFC 9001 5.8:
;   a client "MUST discard a Retry packet that contains an invalid Retry Integrity Tag").
;   Returns 0 when it does; -1 when it does not, or for what httpasm_quic_retry_tag refuses, or a
;   packet shorter than its tag. The tags are compared in constant time. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_quic_retry_verify:function (httpasm_quic_retry_verify.end - httpasm_quic_retry_verify)
align 16
httpasm_quic_retry_verify:
    cmp     r8, 16
    jb      .bad
    push    rbx
    sub     rsp, 16                         ; the computed tag
    lea     rbx, [rcx + r8 - 16]            ; the received one
    sub     r8, 16
    mov     r9, rsp
    call    qp_retry_gcm
    test    eax, eax
    jnz     .out
    movdqu  xmm0, [rsp]
    movdqu  xmm1, [rbx]
    pcmpeqb xmm0, xmm1
    pmovmskb eax, xmm0
    xor     eax, 0xFFFF                     ; 0 when all sixteen octets match
    neg     eax
    sbb     eax, eax                        ; 0 or -1, with no branch on the tags
.out:
    add     rsp, 16
    pop     rbx
    ret
.bad:
    mov     eax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_quic_reset_token(const uint8_t *key, size_t key_length, const uint8_t *cid,
;                               size_t cid_length, uint8_t token[16])
;   The stateless reset token of connection ID cid (RFC 9000 10.3.2): the first 16 octets of
;   HMAC-SHA-256 over the CID under a static key of the server's - so any server instance that
;   knows the key can make it again for a connection it lost, and nobody without the key can
;   (RFC9000-10.3.2-2: "A static key ... the same key on every instance"). The full MAC is
;   wiped. The key should be 32 random octets, kept secret. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_quic_reset_token:function (httpasm_quic_reset_token.end - httpasm_quic_reset_token)
align 16
httpasm_quic_reset_token:
    push    rbx
    sub     rsp, 32                         ; the MAC (one push + 32: aligned)
    mov     rbx, r8
    mov     r8, rsp
    call    httpasm_hmac_sha256
    movdqu  xmm0, [rsp]
    movdqu  [rbx], xmm0
    pxor    xmm0, xmm0
    movdqu  [rsp], xmm0
    movdqu  [rsp + 16], xmm0
    add     rsp, 32
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_quic_reset_token_equal(const uint8_t a[16], const uint8_t b[16])
;   1 when the two tokens are equal, else 0, in the same time whatever they hold - the check of
;   a datagram's last 16 octets against the stateless reset tokens of the peer's connection IDs
;   (RFC 9000 10.3.1), which must not tell an attacker how close a guess came (RFC9000-10.3.1-4).
;   A leaf: clobbers rax, xmm0, xmm1.
; -----------------------------------------------------------------------------
global httpasm_quic_reset_token_equal:function (httpasm_quic_reset_token_equal.end - httpasm_quic_reset_token_equal)
align 16
httpasm_quic_reset_token_equal:
    movdqu  xmm0, [rdi]
    movdqu  xmm1, [rsi]
    pcmpeqb xmm0, xmm1
    pmovmskb eax, xmm0
    xor     eax, 0xFFFF                     ; 0 when equal
    sub     eax, 1                          ; borrow only from 0
    sbb     eax, eax                        ; -1 when equal, 0 otherwise
    neg     eax
    ; The verdict is public by design: a datagram that matches is a reset, and the endpoint
    ; drains (RFC 9000 10.3.1); only how close a non-matching guess came must not show.
    HA_DECLASSIFY rax
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_quic_token_seal(const httpasm_aes_gcm_key *key, const uint8_t nonce[12],
;                                 const uint8_t *address, size_t address_length,
;                                 const uint8_t *content, size_t content_length,
;                                 uint8_t *out, size_t capacity)
;   An address-validation token (RFC 9000 8.1.3, 8.1.4: a Retry's or a NEW_TOKEN frame's): the
;   nonce, then content encrypted under the server's token key with the client's address as the
;   associated data - so the token proves itself only from that address - then the tag. What
;   content says (when the token was made, the original DCID of a Retry) is the transport's.
;   The nonce must never repeat under the key: a counter, or 12 random octets. Returns the
;   token's length (12 + content_length + 16), or -1 (nothing written) when it does not fit in
;   capacity. out must not overlap the inputs. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
TS_ARGS         equ 0
TS_FRAME        equ 16                      ; two pushes + 16 + the return: rsp 8 off; +8

global httpasm_quic_token_seal:function (httpasm_quic_token_seal.end - httpasm_quic_token_seal)
align 16
httpasm_quic_token_seal:
    mov     rax, [rsp + 8]                  ; out
    mov     r10, [rsp + 16]                 ; capacity
    lea     r11, [r9 + 28]
    cmp     r10, r11
    jb      .bad
    push    rbx
    push    r12
    sub     rsp, TS_FRAME + 8
    mov     rbx, rax
    mov     r12, r11                        ; the token's length
    movq    xmm0, [rsi]                     ; the nonce first, in the clear
    mov     r10d, [rsi + 8]
    movq    [rbx], xmm0
    mov     [rbx + 8], r10d
    lea     rsi, [rbx]                      ; the nonce, as written
    lea     rax, [rbx + 12]
    mov     [rsp + TS_ARGS], rax            ; the ciphertext
    lea     rax, [rax + r9]
    mov     [rsp + TS_ARGS + 8], rax        ; the tag
    call    httpasm_aes_gcm_seal            ; rdi key, rsi nonce, rdx the address (the
                                            ; associated data), rcx its length, r8 content,
                                            ; r9 its length: the entry's registers as they were
    mov     rax, r12
    add     rsp, TS_FRAME + 8
    pop     r12
    pop     rbx
    ret
.bad:
    mov     rax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_quic_token_open(const httpasm_aes_gcm_key *key, const uint8_t *address,
;                                 size_t address_length, uint8_t *token, size_t length)
;   Opens an address-validation token (httpasm_quic_token_seal's) that a client presented from
;   `address`, in place: the content is then at token + 12. Returns the content's length; -1
;   when the token is shorter than its nonce and tag, or does not verify - from another
;   address, under another key, or altered - with its content's octets then zeros. The tag is
;   checked in constant time. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
TO_ARGS         equ 0
TO_FRAME        equ 16

global httpasm_quic_token_open:function (httpasm_quic_token_open.end - httpasm_quic_token_open)
align 16
httpasm_quic_token_open:
    cmp     r8, 28
    jb      .bad
    push    rbx
    push    r12
    sub     rsp, TO_FRAME + 8
    lea     r12, [r8 - 28]                  ; the content's length
    lea     rax, [rcx + r8 - 16]
    mov     [rsp + TO_ARGS], rax            ; the tag
    lea     r8, [rcx + 12]                  ; the ciphertext, opened in place
    mov     [rsp + TO_ARGS + 8], r8
    mov     r9, r12
    mov     rax, rcx                        ; the nonce: the token's first 12 octets
    mov     rcx, rdx                        ; aad = the address
    mov     rdx, rsi
    mov     rsi, rax
    call    httpasm_aes_gcm_open
    ; The verdict is public by design: the token is honoured or not.
    HA_DECLASSIFY rax
    test    eax, eax
    jnz     .refused
    mov     rax, r12
    add     rsp, TO_FRAME + 8
    pop     r12
    pop     rbx
    ret
.refused:
    add     rsp, TO_FRAME + 8
    pop     r12
    pop     rbx
.bad:
    mov     rax, -1
    ret
.end:
