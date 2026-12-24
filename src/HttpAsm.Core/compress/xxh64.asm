; =============================================================================
; compress/xxh64.asm - XXH64 (Collet's xxHash, 64-bit), the checksum a Zstandard frame may end
; with (RFC 8878 3.1.1: Content_Checksum, the hash's low 32 bits, seed 0). M2 step 4g.
;
; Four lanes of 64-bit multiply-rotate rounds over 32-octet stripes, merged, then the tail in 8-,
; 4- and 1-octet steps, then the avalanche. Scalar: the lanes' dependency chains are already four
; wide (a vector version needs AVX-512's 64-bit multiply to win). Nothing here is secret.
;
; Twice: ha_xxh64 over octets that lie together, and ha_xxh64_begin, _update and _end over octets
; that come one piece after another (compress/coding_zstd.asm, M5's client, C5), with the same end.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "compress/xxh64.inc"

extern ha_coding_copy                       ; (compress/coding.asm)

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
; ha_xxh64_begin: rdi = an ha_xxh64_state -> a hash with seed 0 begun there. A leaf: clobbers rax, rcx.
; -----------------------------------------------------------------------------
global ha_xxh64_begin:function hidden (ha_xxh64_begin.end - ha_xxh64_begin)
align 16
ha_xxh64_begin:
    mov     rcx, XXH_P2
    mov     [rdi + ha_xxh64_state.lanes + 8], rcx
    mov     rax, XXH_P1
    add     rcx, rax
    mov     [rdi + ha_xxh64_state.lanes], rcx
    neg     rax
    mov     [rdi + ha_xxh64_state.lanes + 24], rax
    xor     eax, eax
    mov     [rdi + ha_xxh64_state.lanes + 16], rax
    mov     [rdi + ha_xxh64_state.total], rax
    mov     [rdi + ha_xxh64_state.held], eax
    ret
.end:

; XXH_LANE acc, place: XXH_ROUND with the 8 octets at rsi + place, r8 = P1 and r11 = P2. Clobbers r10.
%macro XXH_LANE 2
    mov     r10, r11
    imul    r10, [rsi + %2]
    add     %1, r10
    rol     %1, 31
    imul    %1, r8
%endmacro

; -----------------------------------------------------------------------------
; ha_xxh64_update: rdi = a hash begun, rsi = the next octets, rdx = their count -> the hash gone on over them. What
;   does not fill a stripe of 32 octets is held for the next call. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_xxh64_update:function hidden (ha_xxh64_update.end - ha_xxh64_update)
align 16
ha_xxh64_update:
    push    rbx
    push    rbp
    push    r12
    mov     rbx, rdi
    mov     r9, rdx                         ; the octets left
    add     [rbx + ha_xxh64_state.total], rdx
    mov     r10d, [rbx + ha_xxh64_state.held]
    lea     rax, [r10 + r9]
    cmp     rax, 32
    jb      .hold                           ; still no stripe
    test    r10d, r10d
    jz      .stripes
    ; the stripe that was begun
    lea     rdi, [rbx + ha_xxh64_state.octets + r10]
    mov     edx, 32
    sub     edx, r10d
    sub     r9, rdx
    lea     r12, [rsi + rdx]
    call    ha_coding_copy                  ; (keeps r8-r11)
    lea     rsi, [rbx + ha_xxh64_state.octets]
    mov     dword [rbx + ha_xxh64_state.held], 0
    mov     rbp, r9
    mov     r9d, 32
    call    .lanes
    mov     rsi, r12
    mov     r9, rbp
.stripes:
    cmp     r9, 32
    jb      .hold_new
    call    .lanes
.hold_new:
    xor     r10d, r10d
.hold:
    ; r9 octets at rsi behind the r10 that are held
    lea     rdi, [rbx + ha_xxh64_state.octets + r10]
    add     r10d, r9d
    mov     [rbx + ha_xxh64_state.held], r10d
    mov     rdx, r9
    call    ha_coding_copy
    pop     r12
    pop     rbp
    pop     rbx
    ret
; .lanes: the whole stripes of the r9 octets at rsi, one at the least, into the state's lanes -> rsi and r9 behind them.
; Eight multiplications a stripe, one a cycle, are all it waits for, with the two constants in registers. Clobbers rax,
; rcx, rdx, rdi, r8, r10, r11.
.lanes:
    mov     rax, [rbx + ha_xxh64_state.lanes]
    mov     rcx, [rbx + ha_xxh64_state.lanes + 8]
    mov     rdx, [rbx + ha_xxh64_state.lanes + 16]
    mov     rdi, [rbx + ha_xxh64_state.lanes + 24]
    mov     r8, XXH_P1
    mov     r11, XXH_P2
align 16
.stripe:
    XXH_LANE rax, 0
    XXH_LANE rcx, 8
    XXH_LANE rdx, 16
    XXH_LANE rdi, 24
    add     rsi, 32
    sub     r9, 32
    cmp     r9, 32
    jae     .stripe
    mov     [rbx + ha_xxh64_state.lanes], rax
    mov     [rbx + ha_xxh64_state.lanes + 8], rcx
    mov     [rbx + ha_xxh64_state.lanes + 16], rdx
    mov     [rbx + ha_xxh64_state.lanes + 24], rdi
    ret
.end:

; -----------------------------------------------------------------------------
; ha_xxh64_end: rdi = a hash begun -> rax = the XXH64 (seed 0) of all octets it went over; the state is as it was. Goes
;   on inside ha_xxh64, where that has read its stripes. Clobbers rax, rcx, rdx, rsi, rdi, r8-r11.
; -----------------------------------------------------------------------------
global ha_xxh64_end:function hidden (ha_xxh64_end.end - ha_xxh64_end)
align 16
ha_xxh64_end:
    push    rbx
    push    rbp
    push    r12
    mov     r12, [rdi + ha_xxh64_state.total]
    mov     ebx, [rdi + ha_xxh64_state.held]
    lea     rbx, [rdi + ha_xxh64_state.octets + rbx]        ; the held octets' end
    lea     rsi, [rdi + ha_xxh64_state.octets]
    mov     rax, [rdi + ha_xxh64_state.lanes]
    mov     rcx, [rdi + ha_xxh64_state.lanes + 8]
    mov     rbp, [rdi + ha_xxh64_state.lanes + 16]
    mov     r11, [rdi + ha_xxh64_state.lanes + 24]
    mov     rdi, rsi
    xor     edx, edx                        ; (the seed, for fewer than 32)
    cmp     r12, 32
    jb      ha_xxh64.short
    jmp     ha_xxh64.stripes_done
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
