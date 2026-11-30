; =============================================================================
; compress/adler32.asm - Adler-32 (RFC 1950 8.2), the checksum ending a ZLIB stream: a = 1 plus
; the octets' sum, b = the sum of every a after each octet, both modulo 65,521; b << 16 | a. M2
; step 4g: what httpasm_zlib_decompress checks a CompressedCertificate's output against, and
; httpasm_zlib_compress appends.
;
; Three versions, chosen once per call (cpu.inc): v1 (SSE2: any x86-64), v2 (SSSE3's pmaddubsw:
; one multiply-add of the octets by their weights where SSE2 widens them first) and v3 (AVX2: 32
; octets a step). Each takes the octets in chunks of N octets (a multiple of its step, 5,536 at
; most) and keeps per chunk three vector sums: S, the octets' sum (psadbw against zeros); P, the
; sum before each step, added up step by step (each later step weighs an earlier octet once more
; by the step's size); W, each octet times its weight inside its step (the step's size less its
; index: 16 down to 1, or 32 down to 1). Then, in 64 bits, b += N a + step P + W and a += S, both
; reduced modulo 65,521. The bound on N keeps every 32-bit lane exact: for 5,536 octets in steps
; of 16, a lane of P holds at most 2,040 x 346^2 < 2^28 and a lane of W at most 16,320 x 346 <
; 2^23 (zlib's NMAX, 5,552, bounds its scalar 32-bit sums the same way). The octets after the
; last whole step go one by one. Every version computes the same value for the same octets (the
; tests compare them on the same inputs); nothing here is secret (a certificate is public): no
; constant-time marks.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "cpu.inc"

AD_BASE         equ 65521                   ; the largest prime under 2^16 (RFC 1950 8.2)
AD_CHUNK        equ 5536                    ; octets per chunk: a multiple of 16 and of 32

section .rodata
align 32
ad_weights32:   db 32, 31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17
ad_weights16:   db 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1   ; (32..1 read whole by v3)
ad_words_hi:    dw 16, 15, 14, 13, 12, 11, 10, 9     ; (v1: the low half's weights, widened)
ad_words_lo:    dw 8, 7, 6, 5, 4, 3, 2, 1            ; (v1: the high half's)
align 32
ad_ones:        times 16 dw 1                         ; (v2, v3: pairs of words summed to dwords)

section .text

; AD_CHUNK_START step: the next chunk's N into r10 and r11 (rsi's octets rounded down to the
; step, AD_CHUNK at most; rsi less them), or a jump to .tail when under one step is left.
%macro AD_CHUNK_START 1
    cmp     rsi, %1
    jb      %%short
    mov     r10, rsi
    and     r10, -(%1)
    mov     eax, AD_CHUNK
    cmp     r10, rax
    cmova   r10, rax
    sub     rsi, r10
    mov     r11, r10
    jmp     %%go
%%short:
    jmp     .short
%%go:
%endmacro

; AD_REDUCE: (legacy SSE) xmm0's two qword lanes of S into r10, xmm2's dword lanes 0 and 2 of P
; into eax, xmm1's four dword lanes of W into edx. Clobbers xmm0-xmm3.
%macro AD_REDUCE 0
    pshufd  xmm3, xmm0, 0b01001110
    paddq   xmm0, xmm3
    movq    r10, xmm0
    pshufd  xmm3, xmm2, 0b01001110
    paddd   xmm2, xmm3
    movd    eax, xmm2
    pshufd  xmm3, xmm1, 0b01001110
    paddd   xmm1, xmm3
    pshufd  xmm3, xmm1, 0b10110001
    paddd   xmm1, xmm3
    movd    edx, xmm1
%endmacro

; -----------------------------------------------------------------------------
; ha_adler32: rdi = octets, rsi = their count, edx = the Adler-32 so far (1 to start: RFC 1950's
;   initial a = 1, b = 0) -> eax = the Adler-32 after them. Any count, any alignment; reads only
;   rdi[0..rsi). A leaf: clobbers rax, rcx, rdx, rsi, rdi, r8-r11 and xmm0-xmm7 (v3: ymm0-ymm7,
;   vzeroupper before it returns).
; -----------------------------------------------------------------------------
global ha_adler32:function hidden (ha_adler32.end - ha_adler32)
align 16
ha_adler32:
    mov     r8d, edx
    and     r8d, 0xFFFF                     ; a
    mov     r9d, edx
    shr     r9d, 16                         ; b
    HA_CPU_PICK1 HTTPASM_CPU_V3, .v3
    HA_CPU_PICK1 HTTPASM_CPU_V2, .v2
    ; ---- v1: SSE2, 16 octets a step (the weights widened to words: punpck, pmaddwd)
    pxor    xmm7, xmm7
    movdqa  xmm5, [rel ad_words_hi]
    movdqa  xmm6, [rel ad_words_lo]
.v1_chunk:
    AD_CHUNK_START 16
    pxor    xmm0, xmm0                      ; S (two qword lanes)
    pxor    xmm1, xmm1                      ; W (four dword lanes)
    pxor    xmm2, xmm2                      ; P (dword lanes 0 and 2: S's low halves)
.v1_step:
    paddd   xmm2, xmm0                      ; the octets before this step, once more each
    movdqu  xmm3, [rdi]
    add     rdi, 16
    movdqa  xmm4, xmm3
    psadbw  xmm4, xmm7
    paddq   xmm0, xmm4
    movdqa  xmm4, xmm3
    punpcklbw xmm4, xmm7
    pmaddwd xmm4, xmm5
    paddd   xmm1, xmm4
    punpckhbw xmm3, xmm7
    pmaddwd xmm3, xmm6
    paddd   xmm1, xmm3
    sub     r10, 16
    jnz     .v1_step
    AD_REDUCE
    mov     ecx, 4                          ; step 16: P x 16
    call    .fold
    jmp     .v1_chunk

    ; ---- v2: SSSE3, 16 octets a step (pmaddubsw: the octets by their byte weights in one)
.v2:
    pxor    xmm7, xmm7
    movdqa  xmm5, [rel ad_weights16]
    movdqa  xmm6, [rel ad_ones]
.v2_chunk:
    AD_CHUNK_START 16
    pxor    xmm0, xmm0
    pxor    xmm1, xmm1
    pxor    xmm2, xmm2
.v2_step:
    paddd   xmm2, xmm0
    movdqu  xmm3, [rdi]
    add     rdi, 16
    movdqa  xmm4, xmm3
    psadbw  xmm4, xmm7
    paddq   xmm0, xmm4
    pmaddubsw xmm3, xmm5                    ; pairs of octet x weight: 8,160 at most a word
    pmaddwd xmm3, xmm6                      ; pairs of words: dwords
    paddd   xmm1, xmm3
    sub     r10, 16
    jnz     .v2_step
    AD_REDUCE
    mov     ecx, 4
    call    .fold
    jmp     .v2_chunk

    ; ---- v3: AVX2, 32 octets a step; its own reduction in VEX encodings (no legacy SSE
    ; instruction meets the YMM state: no transition)
.v3:
    vpxor   xmm7, xmm7, xmm7
    vmovdqu ymm5, [rel ad_weights32]        ; 32 down to 1 (the two tables lie together)
    vmovdqa ymm6, [rel ad_ones]
.v3_chunk:
    cmp     rsi, 32
    jb      .v3_done
    mov     r10, rsi
    and     r10, -32
    mov     eax, AD_CHUNK
    cmp     r10, rax
    cmova   r10, rax
    sub     rsi, r10
    mov     r11, r10
    vpxor   xmm0, xmm0, xmm0                ; S (four qword lanes)
    vpxor   xmm1, xmm1, xmm1                ; W (eight dword lanes)
    vpxor   xmm2, xmm2, xmm2                ; P (dword lanes 0, 2, 4, 6)
.v3_step:
    vpaddd  ymm2, ymm2, ymm0
    vmovdqu ymm3, [rdi]
    add     rdi, 32
    vpsadbw ymm4, ymm3, ymm7
    vpaddq  ymm0, ymm0, ymm4
    vpmaddubsw ymm3, ymm3, ymm5             ; (16,320 at most a word: 2 x 255 x 32)
    vpmaddwd ymm3, ymm3, ymm6
    vpaddd  ymm1, ymm1, ymm3
    sub     r10, 32
    jnz     .v3_step
    vextracti128 xmm3, ymm0, 1
    vpaddq  xmm0, xmm0, xmm3
    vpshufd xmm3, xmm0, 0b01001110
    vpaddq  xmm0, xmm0, xmm3
    vmovq   r10, xmm0                       ; S
    vextracti128 xmm3, ymm2, 1
    vpaddd  xmm2, xmm2, xmm3
    vpshufd xmm3, xmm2, 0b01001110
    vpaddd  xmm2, xmm2, xmm3
    vmovd   eax, xmm2                       ; P
    vextracti128 xmm3, ymm1, 1
    vpaddd  xmm1, xmm1, xmm3
    vpshufd xmm3, xmm1, 0b01001110
    vpaddd  xmm1, xmm1, xmm3
    vpshufd xmm3, xmm1, 0b10110001
    vpaddd  xmm1, xmm1, xmm3
    vmovd   edx, xmm1                       ; W
    mov     ecx, 5                          ; step 32: P x 32
    call    .fold
    jmp     .v3_chunk
.v3_done:
    vzeroupper
    jmp     .tail

; .fold: one chunk into a and b. r10 = S, eax = P, edx = W, r11 = N, ecx = log2 of the step;
; r8 = a, r9 = b -> a += S, b += N a + (P << ecx) + W (under 2^35), each modulo 65,521. Scalar
; only. Clobbers rax, rcx, rdx, r10.
.fold:
    shl     rax, cl
    add     rax, rdx
    mov     rdx, r11
    imul    rdx, r8                         ; N a
    add     rax, rdx
    add     rax, r9
    xor     edx, edx
    mov     ecx, AD_BASE
    div     rcx
    mov     r9, rdx
    lea     rax, [r8 + r10]                 ; a + S
    xor     edx, edx
    div     rcx
    mov     r8, rdx
    ret

.short:
    ; (from AD_CHUNK_START: under one step left)
    ; ---- the last octets, one at a time (fewer than a step)
.tail:
    test    rsi, rsi
    jz      .final
    movzx   eax, byte [rdi]
    inc     rdi
    add     r8, rax
    add     r9, r8
    dec     rsi
    jmp     .tail
.final:
    mov     rax, r8
    xor     edx, edx
    mov     ecx, AD_BASE
    div     rcx
    mov     r8, rdx
    mov     rax, r9
    xor     edx, edx
    div     rcx
    mov     eax, edx
    shl     eax, 16
    or      eax, r8d
    ret
.end:

; -----------------------------------------------------------------------------
; uint32_t httpasm_adler32(uint32_t adler, const uint8_t *p, size_t n)
;   The Adler-32 of p[0..n) continued from adler (1 for a new checksum: RFC 1950's a = 1, b = 0;
;   a previous call's answer to go on over more octets), zlib's adler32() in argument order. p
;   may be NULL when n is 0 (the answer is then adler, reduced: each half modulo 65,521). Clobbers
;   the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_adler32:function (httpasm_adler32.end - httpasm_adler32)
align 16
httpasm_adler32:
    mov     eax, edi                        ; (ha_adler32: rdi = octets, rsi = count, edx = adler)
    mov     rdi, rsi
    mov     rsi, rdx
    mov     edx, eax
    jmp     ha_adler32
.end:
