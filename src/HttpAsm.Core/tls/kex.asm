; =============================================================================
; tls/kex.asm - TLS 1.3's key exchange (RFC 9846 4.3.8, 7.4; RFC 7919; RFC 10024), both sides:
; the server's answer to a client's key share in each group the engine negotiates, and the
; client's shares and its secret from the server's answer (4d); each the shared secret the key
; schedule takes as its (EC)DHE input.
;
;   group               client share                 our share                    secret
;   x25519              32                           32                           32
;   x448                56                           56                           56
;   secp256r1           65 (04 || x || y)            65                           32 (x of dQ)
;   secp384r1           97                           97                           48
;   secp521r1           133                          133                          66
;   ffdhe2048..8192     p's size, left-padded        p's size                     p's size (7.4.1)
;   X25519MLKEM768      ek 1184 || x25519 32         ct 1088 || x25519 32         ML-KEM || X25519 (64)
;   SecP256r1MLKEM768   P-256 65 || ek 1184          P-256 65 || ct 1088          ECDH || ML-KEM (64)
;   SecP384r1MLKEM1024  P-384 97 || ek 1568          P-384 97 || ct 1568          ECDH || ML-KEM (80)
;
; Every check of the peer's share is the primitive's own: X25519 and X448 refuse an all-zero
; secret (7.4.2: a small-order point), the NIST curves' ECDH a point not on the curve or not
; uncompressed (4.3.8.2), FFDHE a value outside 1 < Y < p - 1 (RFC 7919 5.1), ML-KEM an
; encapsulation key failing FIPS 203 7.2's modulus check (RFC 10024 4.2): each is
; illegal_parameter, as is a share of the wrong length. The private parts are drawn from the
; configuration's random source in the order our share carries them (an ECDH scalar drawn again
; while it is out of range, which happens about once in 2^32 draws at P-256), live in this
; frame only, and are wiped before the return, whatever the outcome.
;
; The client's private parts must outlive the call that makes its share (the server answers a
; round trip later), so they live in the connection's peer-chain span until the ServerHello
; (tls/client.asm wipes them there): per group, in its share's order,
;   x25519, x448                 the scalar (32, 56)
;   secp256r1/384r1/521r1        the scalar (32, 48, 66)
;   ffdhe2048..8192              the exponent (RFC 7919 Appendix A's advised length)
;   X25519MLKEM768               ML-KEM-768's decapsulation key (2400), then X25519's scalar
;   SecP256r1MLKEM768            P-256's scalar, then ML-KEM-768's decapsulation key
;   SecP384r1MLKEM1024           P-384's scalar, then ML-KEM-1024's decapsulation key (3168)
; A decapsulation key holds its encapsulation key (FIPS 203 7.1: dk_PKE || ek || H(ek) || z),
; so a second hello that repeats a share rebuilds it from what is kept; ML-KEM's key generation
; seed (64 octets) lives in the frame only. kx_shares sizes it all, one table for every caller.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "tls/engine.inc"

extern ha_tls_draw
extern httpasm_x25519
extern httpasm_x25519_public_key
extern httpasm_x448
extern httpasm_x448_public_key
extern httpasm_p256_public_key
extern httpasm_p256_ecdh
extern httpasm_p384_public_key
extern httpasm_p384_ecdh
extern httpasm_p521_public_key
extern httpasm_p521_ecdh
extern httpasm_ffdhe_size
extern httpasm_ffdhe_public_key
extern httpasm_ffdhe_shared
extern httpasm_mlkem768_encaps
extern httpasm_mlkem1024_encaps
extern httpasm_mlkem768_keypair
extern httpasm_mlkem1024_keypair
extern httpasm_mlkem768_decaps
extern httpasm_mlkem1024_decaps

KX_PRIVATE      equ 0                       ; the ECDH scalar, or FFDHE's exponent (66 at most)
KX_MESSAGE      equ 80                      ; ML-KEM's m (32)
KX_WIPE         equ 112                     ; the octets wiped: the private parts' slots
KX_FRAME        equ 128                     ; (five pushes + 128: rsp 16-aligned at the calls);
                                            ; its last 8 octets hold the group (public)
KX_TRIES        equ 8                       ; ECDH scalars drawn at most (a failure: 2^-256 at P-256)
KX_ENTRY        equ 8                       ; a kx_shares entry's octets: four uint16s

; The client's frame (ha_tls_kex_client_share): ML-KEM's key generation seed, wiped before the
; return
KC_SEED         equ 0                       ; d || z (FIPS 203: 64 octets)
KC_FRAME        equ 64                      ; (five pushes + 64: rsp 16-aligned at the calls)

; RFC 7919 Appendix A's advised exponent lengths, in octets (225, 275, 325, 375 and 400 bits,
; rounded up): the least httpasm_ffdhe_* take, and the exchange's cost follows them; both sides'
; draws and the client's private parts' size (kx_shares) come from these
KX_FFDHE2048_X  equ 29
KX_FFDHE3072_X  equ 35
KX_FFDHE4096_X  equ 41
KX_FFDHE6144_X  equ 47
KX_FFDHE8192_X  equ 50

section .text

; KX_ECDH public_fn, ecdh_fn, scalar, point, share_at, secret_at, top_mask: our ECDH half: a
; scalar drawn (its first octet masked by top_mask: P-521's 66 octets carry 521 bits) until
; public_fn takes it, our point written at r14 + share_at, the secret (ecdh_fn against the
; client's point at r12) at r15 + secret_at. Jumps to .internal or .illegal; rbp counts the tries.
%macro KX_ECDH 7
    mov     ebp, KX_TRIES
%%draw:
    lea     rdi, [rsp + KX_PRIVATE]
    mov     esi, %3
    call    ha_tls_draw
    test    eax, eax
    jnz     .done
%if %7 != 0xFF
    and     byte [rsp + KX_PRIVATE], %7
%endif
    lea     rdi, [r14 + %5]
    lea     rsi, [rsp + KX_PRIVATE]
    call    %1
    test    eax, eax
    jz      %%drawn
    dec     ebp
    jnz     %%draw
    jmp     .internal                       ; (never: KX_TRIES scalars out of range)
%%drawn:
    lea     rdi, [r15 + %6]
    lea     rsi, [rsp + KX_PRIVATE]
    mov     rdx, r12
    call    %2
    test    eax, eax
    jnz     .illegal                        ; not a point of the curve (4.3.8.2)
%endmacro

; KX_KEM encaps_fn, ek_at, ct_at, secret_at: ML-KEM's half: m drawn, encapsulated to the client's
; key at r12 + ek_at, the ciphertext written at r14 + ct_at and the secret at r15 + secret_at.
%macro KX_KEM 4
    lea     rdi, [rsp + KX_MESSAGE]
    mov     esi, 32
    call    ha_tls_draw
    test    eax, eax
    jnz     .done
    lea     rdi, [r14 + %3]
    lea     rsi, [r15 + %4]
    lea     rdx, [r12 + %2]
    lea     rcx, [rsp + KX_MESSAGE]
    call    %1
    test    eax, eax
    jnz     .illegal                        ; the modulus check failed (RFC 10024 4.2)
%endmacro

; -----------------------------------------------------------------------------
; ha_tls_kex_server: rbx = the connection (its random source), edi = the group, rsi = the
;   client's key_exchange, rdx = its octets, rcx = where our key_exchange goes (1665 octets at
;   most: SecP384r1MLKEM1024's), r8 = where the shared secret goes (1024 at most: ffdhe8192's)
;   -> rax = our share's octets | the secret's octets << 32; or minus an alert: illegal_parameter
;   for a share the group refuses, internal_error when the random source fails (or for a group
;   the engine lacks, which the configuration never offers). Clobbers the caller-saved
;   registers; rbx kept.
; -----------------------------------------------------------------------------
global ha_tls_kex_server:function hidden (ha_tls_kex_server.end - ha_tls_kex_server)
align 16
ha_tls_kex_server:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, KX_FRAME
    mov     r12, rsi                        ; the client's share
    mov     r13, rdx
    mov     r14, rcx                        ; ours
    mov     r15, r8                         ; the secret
    mov     [rsp + KX_FRAME - 8], edi       ; the group (kept for FFDHE's calls)
    cmp     edi, HTTPASM_TLS_GROUP_X25519
    je      .x25519
    cmp     edi, HTTPASM_TLS_GROUP_X25519MLKEM768
    je      .x25519mlkem768
    cmp     edi, HTTPASM_TLS_GROUP_SECP256R1
    je      .p256
    cmp     edi, HTTPASM_TLS_GROUP_X448
    je      .x448
    cmp     edi, HTTPASM_TLS_GROUP_SECP384R1
    je      .p384
    cmp     edi, HTTPASM_TLS_GROUP_SECP521R1
    je      .p521
    cmp     edi, HTTPASM_TLS_GROUP_SECP256R1MLKEM768
    je      .p256mlkem768
    cmp     edi, HTTPASM_TLS_GROUP_SECP384R1MLKEM1024
    je      .p384mlkem1024
    lea     eax, [rdi - HTTPASM_TLS_GROUP_FFDHE2048]
    cmp     eax, HTTPASM_TLS_GROUP_FFDHE8192 - HTTPASM_TLS_GROUP_FFDHE2048
    jbe     .ffdhe
    jmp     .internal

.x25519:
    cmp     r13, 32
    jne     .illegal
    lea     rdi, [rsp + KX_PRIVATE]
    mov     esi, 32
    call    ha_tls_draw                     ; (any 32 octets: X25519 clamps them)
    test    eax, eax
    jnz     .done
    mov     rdi, r14
    lea     rsi, [rsp + KX_PRIVATE]
    call    httpasm_x25519_public_key
    mov     rdi, r15
    lea     rsi, [rsp + KX_PRIVATE]
    mov     rdx, r12
    call    httpasm_x25519
    test    eax, eax
    jnz     .illegal                        ; an all-zero secret (7.4.2)
    mov     rax, (32 << 32) | 32
    jmp     .done

.x448:
    cmp     r13, 56
    jne     .illegal
    lea     rdi, [rsp + KX_PRIVATE]
    mov     esi, 56
    call    ha_tls_draw
    test    eax, eax
    jnz     .done
    mov     rdi, r14
    lea     rsi, [rsp + KX_PRIVATE]
    call    httpasm_x448_public_key
    mov     rdi, r15
    lea     rsi, [rsp + KX_PRIVATE]
    mov     rdx, r12
    call    httpasm_x448
    test    eax, eax
    jnz     .illegal
    mov     rax, (56 << 32) | 56
    jmp     .done

.p256:
    cmp     r13, 65
    jne     .illegal
    KX_ECDH httpasm_p256_public_key, httpasm_p256_ecdh, 32, 65, 0, 0, 0xFF
    mov     rax, (32 << 32) | 65
    jmp     .done

.p384:
    cmp     r13, 97
    jne     .illegal
    KX_ECDH httpasm_p384_public_key, httpasm_p384_ecdh, 48, 97, 0, 0, 0xFF
    mov     rax, (48 << 32) | 97
    jmp     .done

.p521:
    cmp     r13, 133
    jne     .illegal
    KX_ECDH httpasm_p521_public_key, httpasm_p521_ecdh, 66, 133, 0, 0, 0x01
    mov     rax, (66 << 32) | 133
    jmp     .done

.ffdhe:
    ; the share is p's size exactly (4.3.8.1: left-padded); the exponent RFC 7919 Appendix A's
    ; advised length: 29, 35, 41, 47, 50 octets for the five groups
    call    httpasm_ffdhe_size              ; (edi = the group)
    cmp     r13, rax
    jne     .illegal
    mov     r13, rax                        ; p's size: our share's and the secret's
    mov     edi, [rsp + KX_FRAME - 8]
    lea     ecx, [rdi - HTTPASM_TLS_GROUP_FFDHE2048]
    lea     rdx, [rel kx_ffdhe_exponent]
    movzx   ebp, byte [rdx + rcx]
    lea     rdi, [rsp + KX_PRIVATE]
    mov     esi, ebp
    call    ha_tls_draw
    test    eax, eax
    jnz     .done
    mov     edi, [rsp + KX_FRAME - 8]       ; public_key(group, out, x, x_length)
    mov     rsi, r14
    lea     rdx, [rsp + KX_PRIVATE]
    mov     ecx, ebp
    call    httpasm_ffdhe_public_key
    test    eax, eax
    jnz     .internal
    mov     edi, [rsp + KX_FRAME - 8]       ; shared(group, out, x, x_length, peer)
    mov     rsi, r15
    lea     rdx, [rsp + KX_PRIVATE]
    mov     ecx, ebp
    mov     r8, r12
    call    httpasm_ffdhe_shared
    test    eax, eax
    jnz     .illegal                        ; Y outside 1 < Y < p - 1 (RFC 7919 5.1)
    mov     rax, r13
    shl     rax, 32
    or      rax, r13
    jmp     .done

.x25519mlkem768:
    ; ML-KEM first in this group's shares and secret (RFC 10024 4.1, 4.3: its historical order)
    cmp     r13, 1184 + 32
    jne     .illegal
    KX_KEM  httpasm_mlkem768_encaps, 0, 0, 0
    lea     rdi, [rsp + KX_PRIVATE]
    mov     esi, 32
    call    ha_tls_draw
    test    eax, eax
    jnz     .done
    lea     rdi, [r14 + 1088]
    lea     rsi, [rsp + KX_PRIVATE]
    call    httpasm_x25519_public_key
    lea     rdi, [r15 + 32]
    lea     rsi, [rsp + KX_PRIVATE]
    lea     rdx, [r12 + 1184]
    call    httpasm_x25519
    test    eax, eax
    jnz     .illegal
    mov     rax, (64 << 32) | (1088 + 32)
    jmp     .done

.p256mlkem768:
    cmp     r13, 65 + 1184
    jne     .illegal
    KX_ECDH httpasm_p256_public_key, httpasm_p256_ecdh, 32, 65, 0, 0, 0xFF
    KX_KEM  httpasm_mlkem768_encaps, 65, 65, 32
    mov     rax, (64 << 32) | (65 + 1088)
    jmp     .done

.p384mlkem1024:
    cmp     r13, 97 + 1568
    jne     .illegal
    KX_ECDH httpasm_p384_public_key, httpasm_p384_ecdh, 48, 97, 0, 0, 0xFF
    KX_KEM  httpasm_mlkem1024_encaps, 97, 97, 48
    mov     rax, (80 << 32) | (97 + 1568)
    jmp     .done

.illegal:
    mov     rax, -HTTPASM_TLS_ALERT_ILLEGAL_PARAMETER
    jmp     .done
.internal:
    mov     rax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
.done:
    ; the private parts wiped, whatever the outcome (rax kept)
    mov     r8, rax
    lea     rdi, [rsp + KX_PRIVATE]
    xor     eax, eax
    mov     ecx, KX_WIPE
    rep     stosb
    mov     rax, r8
    add     rsp, KX_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_kex_share_length: edi = a group -> eax = the octets of our key_exchange in it (the
;   file's header's table), 0 for a group the engine lacks. The one table the ServerHello's room
;   (tls/server.asm) and a configuration's output_min (tls/config.asm) are sized from, so the two
;   cannot disagree. A leaf: clobbers rax, rcx.
; -----------------------------------------------------------------------------
global ha_tls_kex_share_length:function hidden (ha_tls_kex_share_length.end - ha_tls_kex_share_length)
align 16
ha_tls_kex_share_length:
    lea     rcx, [rel kx_shares]
.next:
    movzx   eax, word [rcx]
    test    eax, eax
    jz      .none
    cmp     eax, edi
    je      .found
    add     rcx, KX_ENTRY
    jmp     .next
.found:
    movzx   eax, word [rcx + 2]
    ret
.none:
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_kex_client_length: edi = a group -> eax = the octets of a client's key_exchange in it,
;   edx = those of its private parts (the file's header's layout); both 0 for a group the engine
;   lacks. From the table the server's sizes come from, so the client's hello, its room
;   (tls/config.asm) and its private parts' span cannot disagree. A leaf: clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
global ha_tls_kex_client_length:function hidden (ha_tls_kex_client_length.end - ha_tls_kex_client_length)
align 16
ha_tls_kex_client_length:
    lea     rcx, [rel kx_shares]
.next:
    movzx   eax, word [rcx]
    test    eax, eax
    jz      .none
    cmp     eax, edi
    je      .found
    add     rcx, KX_ENTRY
    jmp     .next
.found:
    movzx   eax, word [rcx + 4]
    movzx   edx, word [rcx + 6]
    ret
.none:
    xor     eax, eax
    xor     edx, edx
    ret
.end:

; KC_ECDH public_fn, octets, top_mask, private_at, share_at: a client's ECDH half: with r15d set,
; a scalar drawn into r12 + private_at (its first octet masked by top_mask: P-521's 66 octets
; carry 521 bits) until public_fn takes it; then (or straight away with r15d clear, the scalar
; kept from the first hello) our point written at r14 + share_at. Jumps to .done (the random
; source failed: rax its alert) or .internal; ebp counts the tries.
%macro KC_ECDH 5
    test    r15d, r15d
    jz      %%rebuild
    mov     ebp, KX_TRIES
%%draw:
    lea     rdi, [r12 + %4]
    mov     esi, %2
    call    ha_tls_draw
    test    rax, rax
    jnz     .done
%if %3 != 0xFF
    and     byte [r12 + %4], %3
%endif
    lea     rdi, [r14 + %5]
    lea     rsi, [r12 + %4]
    call    %1
    test    eax, eax
    jz      %%made
    dec     ebp
    jnz     %%draw
    jmp     .internal                       ; (never: KX_TRIES scalars out of range)
%%rebuild:
    lea     rdi, [r14 + %5]
    lea     rsi, [r12 + %4]
    call    %1
    test    eax, eax
    jnz     .internal                       ; (never: this scalar made a point before)
%%made:
%endmacro

; KC_KEM keypair_fn, ek_offset, ek_octets, dk_at, ek_at: a client's ML-KEM half: with r15d set,
; a seed d || z drawn into the frame and ML-KEM.KeyGen run on it (the encapsulation key at r14 +
; ek_at: our share's part; the decapsulation key at r12 + dk_at: kept); with r15d clear, the
; encapsulation key copied out of the kept decapsulation key, where FIPS 203 7.1 puts it (at
; ek_offset: after dk_PKE). Jumps to .done when the random source fails.
%macro KC_KEM 5
    test    r15d, r15d
    jz      %%rebuild
    lea     rdi, [rsp + KC_SEED]
    mov     esi, 64
    call    ha_tls_draw
    test    rax, rax
    jnz     .done
    lea     rdi, [r14 + %5]                 ; keypair(ek, dk, seed)
    lea     rsi, [r12 + %4]
    lea     rdx, [rsp + KC_SEED]
    call    %1
    jmp     %%made
%%rebuild:
    lea     rdi, [r14 + %5]
    lea     rsi, [r12 + %4 + %2]
    mov     ecx, %3
    rep     movsb
%%made:
%endmacro

; -----------------------------------------------------------------------------
; ha_tls_kex_client_share: rbx = the connection (its random source), edi = the group, rsi =
;   where its private parts go (the peer-chain span; the file's header's layout), rdx = where our
;   key_exchange goes, ecx = 1 to draw new private parts (a share of the first hello, or the one a
;   retry names), 0 to rebuild the share from the private parts kept (a second hello that repeats
;   the first's shares, after a retry that named no group) -> rax = the share's octets, or minus
;   an alert: internal_error when the random source fails (or a group the engine lacks, which
;   the configuration never names). The draws follow the share's order: X25519MLKEM768's ML-KEM
;   seed then X25519's scalar; the SecP hybrids' ECDH scalar (again while out of range) then
;   their ML-KEM seed. The seed is wiped from the frame before the return; the private parts stay
;   where they went, for ha_tls_kex_client_secret. Clobbers the caller-saved registers; rbx kept.
; -----------------------------------------------------------------------------
global ha_tls_kex_client_share:function hidden (ha_tls_kex_client_share.end - ha_tls_kex_client_share)
align 16
ha_tls_kex_client_share:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, KC_FRAME
    mov     r12, rsi                        ; our private parts
    mov     r13d, edi                       ; the group
    mov     r14, rdx                        ; our share
    mov     r15d, ecx                       ; draw them, or rebuild from them
    cmp     edi, HTTPASM_TLS_GROUP_X25519
    je      .x25519
    cmp     edi, HTTPASM_TLS_GROUP_X25519MLKEM768
    je      .x25519mlkem768
    cmp     edi, HTTPASM_TLS_GROUP_SECP256R1
    je      .p256
    cmp     edi, HTTPASM_TLS_GROUP_X448
    je      .x448
    cmp     edi, HTTPASM_TLS_GROUP_SECP384R1
    je      .p384
    cmp     edi, HTTPASM_TLS_GROUP_SECP521R1
    je      .p521
    cmp     edi, HTTPASM_TLS_GROUP_SECP256R1MLKEM768
    je      .p256mlkem768
    cmp     edi, HTTPASM_TLS_GROUP_SECP384R1MLKEM1024
    je      .p384mlkem1024
    lea     eax, [rdi - HTTPASM_TLS_GROUP_FFDHE2048]
    cmp     eax, HTTPASM_TLS_GROUP_FFDHE8192 - HTTPASM_TLS_GROUP_FFDHE2048
    jbe     .ffdhe
    jmp     .internal

.x25519:
    test    r15d, r15d
    jz      .x25519_public
    mov     rdi, r12
    mov     esi, 32
    call    ha_tls_draw                     ; (any 32 octets: X25519 clamps them)
    test    rax, rax
    jnz     .done
.x25519_public:
    mov     rdi, r14
    mov     rsi, r12
    call    httpasm_x25519_public_key
    mov     eax, 32
    jmp     .done

.x448:
    test    r15d, r15d
    jz      .x448_public
    mov     rdi, r12
    mov     esi, 56
    call    ha_tls_draw
    test    rax, rax
    jnz     .done
.x448_public:
    mov     rdi, r14
    mov     rsi, r12
    call    httpasm_x448_public_key
    test    eax, eax
    jnz     .internal                       ; (never: X448 takes any 56 octets, clamped)
    mov     eax, 56
    jmp     .done

.p256:
    KC_ECDH httpasm_p256_public_key, 32, 0xFF, 0, 0
    mov     eax, 65
    jmp     .done

.p384:
    KC_ECDH httpasm_p384_public_key, 48, 0xFF, 0, 0
    mov     eax, 97
    jmp     .done

.p521:
    KC_ECDH httpasm_p521_public_key, 66, 0x01, 0, 0
    mov     eax, 133
    jmp     .done

.ffdhe:
    ; the exponent of RFC 7919's advised length; the share p's size, left-padded (4.3.8.1)
    lea     ecx, [r13 - HTTPASM_TLS_GROUP_FFDHE2048]
    lea     rdx, [rel kx_ffdhe_exponent]
    movzx   ebp, byte [rdx + rcx]
    test    r15d, r15d
    jz      .ffdhe_public
    mov     rdi, r12
    mov     esi, ebp
    call    ha_tls_draw
    test    rax, rax
    jnz     .done
.ffdhe_public:
    mov     edi, r13d                       ; public_key(group, out, x, x_length)
    mov     rsi, r14
    mov     rdx, r12
    mov     ecx, ebp
    call    httpasm_ffdhe_public_key
    test    eax, eax
    jnz     .internal                       ; (never: the group and the length are its own)
    mov     edi, r13d
    call    httpasm_ffdhe_size
    jmp     .done

.x25519mlkem768:
    ; ML-KEM first in this group's shares and secret (RFC 10024 4.1, 4.3: its historical order)
    KC_KEM  httpasm_mlkem768_keypair, 1152, HTTPASM_MLKEM768_EK, 0, 0
    test    r15d, r15d
    jz      .x25519mlkem768_public
    lea     rdi, [r12 + HTTPASM_MLKEM768_DK]
    mov     esi, 32
    call    ha_tls_draw
    test    rax, rax
    jnz     .done
.x25519mlkem768_public:
    lea     rdi, [r14 + HTTPASM_MLKEM768_EK]
    lea     rsi, [r12 + HTTPASM_MLKEM768_DK]
    call    httpasm_x25519_public_key
    mov     eax, HTTPASM_MLKEM768_EK + 32
    jmp     .done

.p256mlkem768:
    KC_ECDH httpasm_p256_public_key, 32, 0xFF, 0, 0
    KC_KEM  httpasm_mlkem768_keypair, 1152, HTTPASM_MLKEM768_EK, 32, 65
    mov     eax, 65 + HTTPASM_MLKEM768_EK
    jmp     .done

.p384mlkem1024:
    KC_ECDH httpasm_p384_public_key, 48, 0xFF, 0, 0
    KC_KEM  httpasm_mlkem1024_keypair, 1536, HTTPASM_MLKEM1024_EK, 48, 97
    mov     eax, 97 + HTTPASM_MLKEM1024_EK
    jmp     .done

.internal:
    mov     rax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
.done:
    ; the seed wiped, whatever the outcome (rax kept)
    mov     r8, rax
    lea     rdi, [rsp + KC_SEED]
    xor     eax, eax
    mov     ecx, 64
    rep     stosb
    mov     rax, r8
    add     rsp, KC_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_kex_client_secret: rbx = the connection, edi = the group (one we sent a share for), rsi
;   = our private parts for it, rdx = the server's key_exchange, rcx = its octets, r8 = where the
;   shared secret goes (1024 at most: ffdhe8192's) -> rax = the secret's octets, or minus an
;   alert: illegal_parameter for a share of the wrong length (the file's header's table) or one
;   the group refuses (X25519's and X448's all-zero secret, 7.4.2; a point off the curve,
;   4.3.8.2; an FFDHE value outside 1 < Y < p - 1, RFC 7919 5.1); internal_error for a group the
;   engine lacks (never: the caller's group is one of ours). ML-KEM's decapsulation takes any
;   ciphertext of its length (an altered one gives an implicit rejection's secret, which the
;   handshake's Finished then refuses). The private parts are the caller's to wipe. Clobbers the
;   caller-saved registers; rbx kept.
; -----------------------------------------------------------------------------
global ha_tls_kex_client_secret:function hidden (ha_tls_kex_client_secret.end - ha_tls_kex_client_secret)
align 16
ha_tls_kex_client_secret:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15                             ; (five pushes: rsp 16-aligned at the calls)
    mov     r12, rsi                        ; our private parts
    mov     r13, rdx                        ; the server's share
    mov     r14, rcx                        ; its octets
    mov     r15, r8                         ; the secret
    mov     ebp, edi                        ; the group
    cmp     edi, HTTPASM_TLS_GROUP_X25519
    je      .x25519
    cmp     edi, HTTPASM_TLS_GROUP_X25519MLKEM768
    je      .x25519mlkem768
    cmp     edi, HTTPASM_TLS_GROUP_SECP256R1
    je      .p256
    cmp     edi, HTTPASM_TLS_GROUP_X448
    je      .x448
    cmp     edi, HTTPASM_TLS_GROUP_SECP384R1
    je      .p384
    cmp     edi, HTTPASM_TLS_GROUP_SECP521R1
    je      .p521
    cmp     edi, HTTPASM_TLS_GROUP_SECP256R1MLKEM768
    je      .p256mlkem768
    cmp     edi, HTTPASM_TLS_GROUP_SECP384R1MLKEM1024
    je      .p384mlkem1024
    lea     eax, [rdi - HTTPASM_TLS_GROUP_FFDHE2048]
    cmp     eax, HTTPASM_TLS_GROUP_FFDHE8192 - HTTPASM_TLS_GROUP_FFDHE2048
    jbe     .ffdhe
    jmp     .internal

.x25519:
    cmp     r14, 32
    jne     .illegal
    mov     rdi, r15                        ; x25519(out, scalar, point)
    mov     rsi, r12
    mov     rdx, r13
    call    httpasm_x25519
    test    eax, eax
    jnz     .illegal                        ; an all-zero secret (7.4.2)
    mov     eax, 32
    jmp     .done

.x448:
    cmp     r14, 56
    jne     .illegal
    mov     rdi, r15
    mov     rsi, r12
    mov     rdx, r13
    call    httpasm_x448
    test    eax, eax
    jnz     .illegal
    mov     eax, 56
    jmp     .done

.p256:
    cmp     r14, 65
    jne     .illegal
    mov     rdi, r15                        ; ecdh(out, scalar, point)
    mov     rsi, r12
    mov     rdx, r13
    call    httpasm_p256_ecdh
    test    eax, eax
    jnz     .illegal                        ; not a point of the curve (4.3.8.2)
    mov     eax, 32
    jmp     .done

.p384:
    cmp     r14, 97
    jne     .illegal
    mov     rdi, r15
    mov     rsi, r12
    mov     rdx, r13
    call    httpasm_p384_ecdh
    test    eax, eax
    jnz     .illegal
    mov     eax, 48
    jmp     .done

.p521:
    cmp     r14, 133
    jne     .illegal
    mov     rdi, r15
    mov     rsi, r12
    mov     rdx, r13
    call    httpasm_p521_ecdh
    test    eax, eax
    jnz     .illegal
    mov     eax, 66
    jmp     .done

.ffdhe:
    ; the server's share is p's size exactly (4.3.8.1: left-padded)
    call    httpasm_ffdhe_size              ; (edi = the group)
    cmp     r14, rax
    jne     .illegal
    lea     ecx, [rbp - HTTPASM_TLS_GROUP_FFDHE2048]
    lea     rdx, [rel kx_ffdhe_exponent]
    movzx   ecx, byte [rdx + rcx]           ; our exponent's octets
    mov     edi, ebp                        ; shared(group, out, x, x_length, peer)
    mov     rsi, r15
    mov     rdx, r12
    mov     r8, r13
    call    httpasm_ffdhe_shared
    test    eax, eax
    jnz     .illegal                        ; Y outside 1 < Y < p - 1 (RFC 7919 5.1)
    mov     rax, r14                        ; the secret: p's size, as the share
    jmp     .done

.x25519mlkem768:
    cmp     r14, HTTPASM_MLKEM768_CT + 32
    jne     .illegal
    mov     rdi, r15                        ; decaps(shared, dk, c)
    mov     rsi, r12
    mov     rdx, r13
    call    httpasm_mlkem768_decaps
    test    eax, eax
    jnz     .illegal                        ; (its one refusal: a malformed key, not ours)
    lea     rdi, [r15 + 32]
    lea     rsi, [r12 + HTTPASM_MLKEM768_DK]
    lea     rdx, [r13 + HTTPASM_MLKEM768_CT]
    call    httpasm_x25519
    test    eax, eax
    jnz     .illegal
    mov     eax, 64
    jmp     .done

.p256mlkem768:
    cmp     r14, 65 + HTTPASM_MLKEM768_CT
    jne     .illegal
    mov     rdi, r15
    mov     rsi, r12
    mov     rdx, r13
    call    httpasm_p256_ecdh
    test    eax, eax
    jnz     .illegal
    lea     rdi, [r15 + 32]
    lea     rsi, [r12 + 32]
    lea     rdx, [r13 + 65]
    call    httpasm_mlkem768_decaps
    test    eax, eax
    jnz     .illegal
    mov     eax, 64
    jmp     .done

.p384mlkem1024:
    cmp     r14, 97 + HTTPASM_MLKEM1024_CT
    jne     .illegal
    mov     rdi, r15
    mov     rsi, r12
    mov     rdx, r13
    call    httpasm_p384_ecdh
    test    eax, eax
    jnz     .illegal
    lea     rdi, [r15 + 48]
    lea     rsi, [r12 + 48]
    lea     rdx, [r13 + 97]
    call    httpasm_mlkem1024_decaps
    test    eax, eax
    jnz     .illegal
    mov     eax, 80
    jmp     .done

.illegal:
    mov     rax, -HTTPASM_TLS_ALERT_ILLEGAL_PARAMETER
    jmp     .done
.internal:
    mov     rax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret
.end:

section .rodata
; the FFDHE exponents' octets, for ffdhe2048 .. ffdhe8192, by the group's offset from ffdhe2048
kx_ffdhe_exponent:  db KX_FFDHE2048_X, KX_FFDHE3072_X, KX_FFDHE4096_X, KX_FFDHE6144_X, KX_FFDHE8192_X
align 2
; (group, the server's key_exchange octets, the client's, the client's private parts') for every
; group, then 0 (KX_ENTRY octets each)
kx_shares:
    dw HTTPASM_TLS_GROUP_X25519, 32, 32, 32
    dw HTTPASM_TLS_GROUP_X448, 56, 56, 56
    dw HTTPASM_TLS_GROUP_SECP256R1, 65, 65, 32
    dw HTTPASM_TLS_GROUP_SECP384R1, 97, 97, 48
    dw HTTPASM_TLS_GROUP_SECP521R1, 133, 133, 66
    dw HTTPASM_TLS_GROUP_FFDHE2048, 256, 256, KX_FFDHE2048_X
    dw HTTPASM_TLS_GROUP_FFDHE3072, 384, 384, KX_FFDHE3072_X
    dw HTTPASM_TLS_GROUP_FFDHE4096, 512, 512, KX_FFDHE4096_X
    dw HTTPASM_TLS_GROUP_FFDHE6144, 768, 768, KX_FFDHE6144_X
    dw HTTPASM_TLS_GROUP_FFDHE8192, 1024, 1024, KX_FFDHE8192_X
    dw HTTPASM_TLS_GROUP_X25519MLKEM768, 1088 + 32, HTTPASM_MLKEM768_EK + 32, HTTPASM_MLKEM768_DK + 32
    dw HTTPASM_TLS_GROUP_SECP256R1MLKEM768, 65 + 1088, 65 + HTTPASM_MLKEM768_EK, 32 + HTTPASM_MLKEM768_DK
    dw HTTPASM_TLS_GROUP_SECP384R1MLKEM1024, 97 + 1568, 97 + HTTPASM_MLKEM1024_EK, 48 + HTTPASM_MLKEM1024_DK
    dw 0, 0, 0, 0
