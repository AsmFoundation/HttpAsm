; =============================================================================
; compress/crc32.asm - CRC-32 (RFC 1952 8, ISO 3309's and V.42's), the check a gzip member ends with
; over its uncompressed octets, and, its low 16 bits, over its header (FHCRC). M5's client, C5: what the
; content codings' decoder (compress/coding.asm) checks a "gzip" body against.
;
; Two versions, chosen once per call (cpu.inc), over any count of octets:
;   - v1: eight octets a step through eight tables of 256 (the CRC of each octet value at each of the
;     eight places before the end: "slicing by 8"), so a step is eight loads that wait for nothing but
;     the remainder's last four octets;
;   - clmul (PCLMULQDQ, SSE encodings: any level): 64 octets a step in four lanes of 128 bits, each lane
;     multiplied forward over the 512 bits it skips (two carry-less multiplications by x^544 and x^480
;     modulo the polynomial) and added to the octets it lands on; then the lanes into one, 16 octets a
;     step, and Barrett's reduction of the 128 bits left. Octets past the last 16 go through a table, one
;     at a time. From 64 octets up.
;
; Both come in two forms from one macro: ha_crc32 reads, ha_crc32_copy also writes each octet read to
; another place, for the price of the store alone: a decoder that hands its output on touches it once.
;
; The polynomial is read from the end that comes first (bit 0 of an octet is the highest power), so a
; remainder's bit 31 is x^0. Every constant and table entry below is computed by NASM from the one number
; RFC 1952 8 gives, 0xEDB88320; none is typed in. Nothing here is secret: no constant-time marks.
; =============================================================================
default rel
%include "httpasm_core.inc"

CRC_POLY        equ 0xEDB88320              ; RFC 1952 8's sample code: x^32 left out, x^31 in bit 0

; CRC_POWER name, n: name = x^n modulo the polynomial, as the fold wants its multipliers: the 32-bit
; remainder shifted up by one, because the product of two such reversed numbers comes out one place low.
%macro CRC_POWER 2
  %assign crc_r 0x80000000                  ; x^0
  %rep %2
    %if crc_r & 1
      %assign crc_r (crc_r >> 1) ^ 0xEDB88320
    %else
      %assign crc_r crc_r >> 1
    %endif
  %endrep
  %assign %1 crc_r << 1
%endmacro
CRC_POWER crc_512a, 512 + 32                ; a lane's low half over the 512 bits of a 64-octet step
CRC_POWER crc_512b, 512 - 32                ; its high half (64 bits nearer its place already)
CRC_POWER crc_128a, 128 + 32                ; the same over one lane, 128 bits
CRC_POWER crc_128b, 128 - 32
CRC_POWER crc_64, 64                        ; the last 32 bits past the 64 that Barrett's reduction takes

; Barrett's multiplier, the quotient of x^64 by the polynomial (33 bits, x^32's first: bit 0): a long
; division, whose remainder after the first step is the polynomial without x^32. (Its bit 32 is part of the number and
; of no use here: it only makes bits above the 32 that .reduce keeps of the product.)
%assign crc_mu 1
%assign crc_r 0xEDB88320
%assign crc_i 1
%rep 32
  %if crc_r & 1
    %assign crc_mu crc_mu | (1 << crc_i)
    %assign crc_r (crc_r >> 1) ^ 0xEDB88320
  %else
    %assign crc_r crc_r >> 1
  %endif
  %assign crc_i crc_i + 1
%endrep

section .rodata
align 16
crc_fold512:    dq crc_512a, crc_512b
crc_fold128:    dq crc_128a, crc_128b
crc_fold64:     dq crc_64, 0
crc_barrett:    dq crc_mu, (0xEDB88320 << 1) | 1        ; the multiplier, the polynomial whole
crc_low32:      dd -1, 0, 0, 0
; Table 0: an octet's CRC (the remainder of the octet times x^32). Table t: the same octet with t zero
; octets after it, table t - 1's entry run through one more octet of zeros.
align 64
crc_tables:
%assign crc_v 0
%rep 256
  %assign crc_r crc_v
  %rep 8
    %if crc_r & 1
      %assign crc_r (crc_r >> 1) ^ 0xEDB88320
    %else
      %assign crc_r crc_r >> 1
    %endif
  %endrep
  %assign crc_t0_%[crc_v] crc_r
                dd crc_r
  %assign crc_v crc_v + 1
%endrep
%assign crc_t 1
%rep 7
  %assign crc_v 0
  %assign crc_p crc_t - 1
  %rep 256
    %assign crc_r crc_t%[crc_p]_%[crc_v]
    %assign crc_o crc_r & 0xFF
    %assign crc_r (crc_r >> 8) ^ crc_t0_%[crc_o]
    %assign crc_t%[crc_t]_%[crc_v] crc_r
                dd crc_r
    %assign crc_v crc_v + 1
  %endrep
  %assign crc_t crc_t + 1
%endrep

section .text

; CRC_NEXT xmm, scratch, offset, copying: a lane multiplied forward by the multipliers in xmm5 and added to
; the 16 octets at rsi + offset, which also go to rdi + offset when copying.
%macro CRC_NEXT 4
    movdqa  %2, %1
    pclmulqdq %1, xmm5, 0x00
    pclmulqdq %2, xmm5, 0x11
    pxor    %1, %2
    movdqu  %2, [rsi + %3]
  %if %4
    movdqu  [rdi + %3], %2
  %endif
    pxor    %1, %2
%endmacro

; CRC_JOIN lane: xmm0 multiplied forward over 128 bits, by the multipliers in xmm5, and added to the lane.
; Clobbers xmm4.
%macro CRC_JOIN 1
    movdqa  xmm4, xmm0
    pclmulqdq xmm0, xmm5, 0x00
    pclmulqdq xmm4, xmm5, 0x11
    pxor    xmm0, xmm4
    pxor    xmm0, %1
%endmacro

; CRC_BODY copying: the routine. rsi = octets, rdx = their count, eax = the CRC-32 so far (and, copying,
; rdi = where they go) -> eax = the CRC-32 after them.
%macro CRC_BODY 1
    not     eax                             ; the remainder: RFC 1952's CRC keeps its complement
    cmp     rdx, 64
    jb      .eights                         ; (setting up the fold costs more than it saves)
    HA_CPU_PICK1 HTTPASM_CPU_CLMUL, .fold
.eights:
    ; ---- eight octets a step through the tables (v1, and what the fold leaves)
    lea     r8, [rel crc_tables]
.eight:
    cmp     rdx, 8
    jb      .ones
    mov     r9, [rsi]
  %if %1
    mov     [rdi], r9
    add     rdi, 8
  %endif
    add     rsi, 8
    sub     rdx, 8
    xor     r9d, eax                        ; (the upper half of r9 is dropped: it is read apart)
    mov     r10d, [rsi - 4]
    movzx   ecx, r9b
    mov     eax, [r8 + 7 * 1024 + rcx * 4]  ; the octet seven places before the step's end
    shr     r9d, 8
    movzx   ecx, r9b
    xor     eax, [r8 + 6 * 1024 + rcx * 4]
    shr     r9d, 8
    movzx   ecx, r9b
    xor     eax, [r8 + 5 * 1024 + rcx * 4]
    shr     r9d, 8
    xor     eax, [r8 + 4 * 1024 + r9 * 4]
    movzx   ecx, r10b
    xor     eax, [r8 + 3 * 1024 + rcx * 4]
    shr     r10d, 8
    movzx   ecx, r10b
    xor     eax, [r8 + 2 * 1024 + rcx * 4]
    shr     r10d, 8
    movzx   ecx, r10b
    xor     eax, [r8 + 1 * 1024 + rcx * 4]
    shr     r10d, 8
    xor     eax, [r8 + r10 * 4]
    jmp     .eight
.ones:
    test    edx, edx
    jz      .done
.one:
    movzx   ecx, byte [rsi]
  %if %1
    mov     [rdi], cl
    inc     rdi
  %endif
    inc     rsi
    xor     cl, al
    shr     eax, 8
    xor     eax, [r8 + rcx * 4]
    dec     edx
    jnz     .one
.done:
    not     eax
    ret

.fold:
    ; ---- 64 octets a step: the remainder so far goes into the first four octets, as in every CRC
    movd    xmm4, eax
    movdqu  xmm0, [rsi]
    movdqu  xmm1, [rsi + 16]
    movdqu  xmm2, [rsi + 32]
    movdqu  xmm3, [rsi + 48]
  %if %1
    movdqu  [rdi], xmm0
    movdqu  [rdi + 16], xmm1
    movdqu  [rdi + 32], xmm2
    movdqu  [rdi + 48], xmm3
    add     rdi, 64
  %endif
    pxor    xmm0, xmm4
    add     rsi, 64
    sub     rdx, 64
    movdqa  xmm5, [rel crc_fold512]
    cmp     rdx, 64
    jb      .lanes
.step64:
    CRC_NEXT xmm0, xmm4, 0, %1
    CRC_NEXT xmm1, xmm4, 16, %1
    CRC_NEXT xmm2, xmm4, 32, %1
    CRC_NEXT xmm3, xmm4, 48, %1
    add     rsi, 64
  %if %1
    add     rdi, 64
  %endif
    sub     rdx, 64
    cmp     rdx, 64                         ; (.step16 would take the last 64 as well, in four steps)
    jae     .step64
.lanes:
    ; the four lanes into one: each over the 128 bits to the next
    movdqa  xmm5, [rel crc_fold128]
    CRC_JOIN xmm1
    CRC_JOIN xmm2
    CRC_JOIN xmm3
    cmp     rdx, 16
    jb      .reduce
.step16:
    CRC_NEXT xmm0, xmm4, 0, %1
    add     rsi, 16
  %if %1
    add     rdi, 16
  %endif
    sub     rdx, 16
    cmp     rdx, 16
    jae     .step16
.reduce:
    ; 128 bits to 64: the low half forward over 96 bits, then the low 32 bits of what is left over 64
    movdqa  xmm1, xmm0
    pclmulqdq xmm0, xmm5, 0x10
    psrldq  xmm1, 8
    pxor    xmm0, xmm1
    movdqa  xmm3, [rel crc_low32]
    movdqa  xmm1, xmm0
    pand    xmm0, xmm3
    pclmulqdq xmm0, [rel crc_fold64], 0x00
    psrldq  xmm1, 4
    pxor    xmm0, xmm1
    ; Barrett: the quotient of those 64 bits by the polynomial, estimated by one multiplication, times the
    ; polynomial, taken away: the remainder is what stands above the low 32 bits
    movdqa  xmm1, xmm0
    pand    xmm0, xmm3
    movdqa  xmm2, [rel crc_barrett]
    pclmulqdq xmm0, xmm2, 0x00
    pand    xmm0, xmm3
    pclmulqdq xmm0, xmm2, 0x10
    pxor    xmm0, xmm1
    psrldq  xmm0, 4
    movd    eax, xmm0
    jmp     .eights                         ; (under 16 octets left: a step of eight, then one at a time)
%endmacro

; -----------------------------------------------------------------------------
; ha_crc32: edi = the CRC-32 so far (0 to start), rsi = octets, rdx = their count -> eax = the CRC-32 after
;   them. Reads only rsi[0..rdx). A leaf: clobbers rax, rcx, rdx, rsi, r8-r10, xmm0-xmm5.
; -----------------------------------------------------------------------------
global ha_crc32:function hidden (ha_crc32.end - ha_crc32)
align 16
ha_crc32:
    mov     eax, edi
    CRC_BODY 0
.end:

; -----------------------------------------------------------------------------
; ha_crc32_copy: rdi = where the octets go, rsi = octets, rdx = their count, ecx = the CRC-32 so far -> eax =
;   the CRC-32 after them, rdi[0..count) the octets. The two places do not overlap. Reads only
;   rsi[0..count), writes only rdi[0..count). A leaf: clobbers rax, rcx, rdx, rsi, rdi, r8-r10, xmm0-xmm5.
; -----------------------------------------------------------------------------
global ha_crc32_copy:function hidden (ha_crc32_copy.end - ha_crc32_copy)
align 16
ha_crc32_copy:
    mov     eax, ecx
    CRC_BODY 1
.end:

; -----------------------------------------------------------------------------
; uint32_t httpasm_crc32(uint32_t crc, const uint8_t *p, size_t n)
;   The CRC-32 of p[0..n) continued from crc (0 for a new one; a previous call's answer to go on over more
;   octets), zlib's crc32() in argument order. p may be NULL when n is 0 (the answer is then crc). Clobbers
;   the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_crc32:function (httpasm_crc32.end - httpasm_crc32)
align 16
httpasm_crc32:
    jmp     ha_crc32
.end:
