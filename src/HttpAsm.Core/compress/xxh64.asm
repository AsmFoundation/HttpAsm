; =============================================================================
; compress/xxh64.asm - XXH64 (Collet's xxHash, 64-bit), the checksum a Zstandard frame may end
; with (RFC 8878 3.1.1: Content_Checksum, the hash's low 32 bits, seed 0). M2 step 4g.
;
; Four lanes of 64-bit multiply-rotate rounds over 32-octet stripes, merged, then the tail in 8-,
; 4- and 1-octet steps, then the avalanche. Scalar: the lanes' dependency chains are already four
; wide (a vector version needs AVX-512's 64-bit multiply to win). Nothing here is secret.
; =============================================================================
default rel
%include "httpasm_core.inc"

XXH_P1          equ 0x9E3779B185EBCA87
XXH_P2          equ 0xC2B2AE3D27D4EB4F
XXH_P3          equ 0x165667B19E3779F9
XXH_P4          equ 0x85EBCA77C2B2AE63
XXH_P5          equ 0x27D4EB2F165667C5

section .text

; XXH_ROUND acc, lane, tmp: acc = rotl(acc + lane * P2, 31) * P1 (lane clobbered with tmp).
%macro XXH_ROUND 3
    mov     %3, XXH_P2
    imul    %2, %3
    add     %1, %2
    rol     %1, 31
    mov     %3, XXH_P1
    imul    %1, %3
%endmacro

; -----------------------------------------------------------------------------
; ha_xxh64: rdi = octets, rsi = their count, rdx = the seed -> rax = their XXH64. A leaf:
;   clobbers rax, rcx, rdx, rsi, rdi, r8-r11.
; -----------------------------------------------------------------------------
global ha_xxh64:function hidden (ha_xxh64.end - ha_xxh64)
align 16
ha_xxh64:
    push    rbx
    push    rbp
    push    r12
    mov     r12, rsi                        ; the length (added in whole below)
    lea     rbx, [rdi + rsi]                ; the end
    cmp     rsi, 32
    jb      .short
    ; v1 = seed + P1 + P2, v2 = seed + P2, v3 = seed, v4 = seed - P1
    mov     r8, XXH_P1
    mov     r9, XXH_P2
    lea     rax, [rdx + r9]
    add     rax, r8                         ; v1
    lea     rcx, [rdx + r9]                 ; v2
    mov     rbp, rdx                        ; v3
    mov     r11, rdx
    sub     r11, r8                         ; v4
    lea     rsi, [rbx - 32]                 ; the last stripe's start
.stripe:
    cmp     rdi, rsi
    ja      .stripes_done
    mov     r10, [rdi]
    XXH_ROUND rax, r10, r8
    mov     r10, [rdi + 8]
    XXH_ROUND rcx, r10, r8
    mov     r10, [rdi + 16]
    XXH_ROUND rbp, r10, r8
    mov     r10, [rdi + 24]
    XXH_ROUND r11, r10, r8
    add     rdi, 32
    jmp     .stripe
.stripes_done:
    ; h = rotl(v1, 1) + rotl(v2, 7) + rotl(v3, 12) + rotl(v4, 18), each lane merged in
    mov     rdx, rax
    rol     rdx, 1
    mov     r10, rcx
    rol     r10, 7
    add     rdx, r10
    mov     r10, rbp
    rol     r10, 12
    add     rdx, r10
    mov     r10, r11
    rol     r10, 18
    add     rdx, r10
%macro XXH_MERGE 1
    xor     r9d, r9d
    XXH_ROUND r9, %1, r8                    ; round(0, v)
    xor     rdx, r9
    mov     r8, XXH_P1
    imul    rdx, r8
    mov     r8, XXH_P4
    add     rdx, r8
%endmacro
    XXH_MERGE rax
    XXH_MERGE rcx
    XXH_MERGE rbp
    XXH_MERGE r11
    jmp     .tail
.short:
    mov     r8, XXH_P5
    add     rdx, r8                         ; h = seed + P5
.tail:
    add     rdx, r12                        ; h += length
.tail8:
    lea     rax, [rdi + 8]
    cmp     rax, rbx
    ja      .tail4
    mov     r10, [rdi]
    xor     r9d, r9d
    XXH_ROUND r9, r10, r8
    xor     rdx, r9
    rol     rdx, 27
    mov     r8, XXH_P1
    imul    rdx, r8
    mov     r8, XXH_P4
    add     rdx, r8
    add     rdi, 8
    jmp     .tail8
.tail4:
    lea     rax, [rdi + 4]
    cmp     rax, rbx
    ja      .tail1
    mov     r10d, [rdi]
    mov     r8, XXH_P1
    imul    r10, r8
    xor     rdx, r10
    rol     rdx, 23
    mov     r8, XXH_P2
    imul    rdx, r8
    mov     r8, XXH_P3
    add     rdx, r8
    add     rdi, 4
.tail1:
    cmp     rdi, rbx
    jae     .avalanche
    movzx   r10d, byte [rdi]
    mov     r8, XXH_P5
    imul    r10, r8
    xor     rdx, r10
    rol     rdx, 11
    mov     r8, XXH_P1
    imul    rdx, r8
    inc     rdi
    jmp     .tail1
.avalanche:
    mov     rax, rdx
    shr     rax, 33
    xor     rdx, rax
    mov     r8, XXH_P2
    imul    rdx, r8
    mov     rax, rdx
    shr     rax, 29
    xor     rdx, rax
    mov     r8, XXH_P3
    imul    rdx, r8
    mov     rax, rdx
    shr     rax, 32
    xor     rax, rdx
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; uint64_t httpasm_xxh64(const uint8_t *p, size_t n, uint64_t seed)
;   XXH64 of p[0..n) with the seed (Zstandard's content checksum: seed 0, the low 32 bits). p may
;   be NULL when n is 0. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_xxh64:function (httpasm_xxh64.end - httpasm_xxh64)
align 16
httpasm_xxh64:
    jmp     ha_xxh64
.end:
