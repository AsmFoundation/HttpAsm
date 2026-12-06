; =============================================================================
; compress/inflate.asm - DEFLATE (RFC 1951) and ZLIB (RFC 1950) decompression, M2 step 4g: TLS
; certificate compression's "zlib" (RFC 8879 4), whose CompressedCertificate carries a ZLIB
; stream of the Certificate message. The whole output is the caller's buffer: no window apart
; from it (a distance reaches back into what was written), its capacity the bound (RFC 8879 5:
; output past the uncompressed length announced is refused, never written).
;
; What is accepted is what zlib 1.3's inflate accepts for a stream without a preset dictionary
; (the differential fuzzer holds the two to the same verdict and output on every input): a ZLIB
; header of CM 8, CINFO 7 or less, FCHECK right, FDICT clear (RFC 8879 defines no dictionary);
; DEFLATE blocks of type 0 (LEN and NLEN one's complements), 1 (RFC 1951 3.2.6's codes;
; literal/length symbols 286 and 287 and distance symbols 30 and 31 invalid when read) and 2
; (HLIT at most 286, HDIST at most 30; the code length code complete; a repeat of the previous
; length with none before it, or past the lengths, refused; end-of-block's code present; a code
; over-subscribed refused, an incomplete one taken only when it is a single code of one bit - the
; other bit then invalid when read - and a code of no lengths decoding nothing); distances no
; further back than the output written; the Adler-32 of the output after the final block.
; Stricter than zlib in one place: octets after the Adler-32 are refused (RFC 8879's message is
; the stream whole); the differential fuzzer counts zlib's taking a stream with octets left over
; as a refusal.
;
; Decoding: a 64-bit bit buffer; while 8 input octets remain, the fast path refills it once per
; symbol with one load and shift (libdeflate's branchless refill: 56 bits or more after it, the
; 48 a match's codes and extra bits take at most) and reads each code through a table of its
; first 10 bits (literal/length) or 8 (distance): one load for every code that short, nearly all
; of a real stream's. A longer code, and every symbol near the input's end, go the careful path:
; each field's bits made sure of (.need), a longer code read canonically, bit by bit (RFC 1951
; 3.2.2's counts and length-sorted symbols: puff's walk). Matches with 16 octets of slack after
; them in the output go 16 octets a step (SSE2: every x86-64 has it) when their distance allows,
; a run of one octet as a broadcast; others by rep movsb (its byte-by-byte semantics are LZ77's
; for overlapping copies). Octets past a match's end, up to 15, may be written in the slack: the
; output's octets past the length returned are scratch. Nothing here is secret (a certificate is
; public): no constant-time marks.
; =============================================================================
default rel
%include "httpasm_core.inc"

extern ha_adler32

section .rodata
align 16
if_length_base:     dw 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31
                    dw 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
if_dist_base:       dw 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193
                    dw 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577
if_length_extra:    db 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
if_dist_extra:      db 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
if_clen_order:      db 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15

section .text

; A code's tables (ha_inflate's frame): the fast table, 2^root u16 entries, each (symbol << 4) |
; its length for the codes of root bits or fewer, indexed by those bits as they arrive (DEFLATE
; sends a code's bits from its most significant: the table's index is the code bit-reversed),
; 0 where no code that short matches (a longer code, or none: the walk decides); and for the
; walk, count[16] (u16: the codes of each length) then symbol[] (u16: the symbols sorted by
; length, then by value).
IF_LIT_ROOT     equ 10
IF_DIST_ROOT    equ 8
IF_CLEN_ROOT    equ 7
IF_KIND_LIT     equ 0                       ; (.build's kinds, zlib's LENS, DISTS and CODES:
IF_KIND_DIST    equ 1                       ;  incomplete codes taken by the first two only)
IF_KIND_CLEN    equ 2

IF_LIT_TABLE    equ 0                                       ; 1,024 u16
IF_DIST_TABLE   equ IF_LIT_TABLE + (2 << IF_LIT_ROOT)       ; 256 u16
IF_CLEN_TABLE   equ IF_DIST_TABLE + (2 << IF_DIST_ROOT)     ; 128 u16
IF_LIT_COUNT    equ IF_CLEN_TABLE + (2 << IF_CLEN_ROOT)     ; 16 u16, then 288 u16
IF_DIST_COUNT   equ IF_LIT_COUNT + 32 + 2 * 288             ; 16 u16, then 32 u16
IF_CLEN_COUNT   equ IF_DIST_COUNT + 32 + 2 * 32             ; 16 u16, then 19 u16 (24 kept)
IF_LENS         equ IF_CLEN_COUNT + 32 + 2 * 24             ; 320 octets: the lengths read
IF_OFFS         equ IF_LENS + 320                           ; 17 u16: .build's offsets (48 kept)
IF_OUT_START    equ IF_OFFS + 48                            ; the output's start
IF_IN_START     equ IF_OUT_START + 8                        ; the input's start
IF_FINAL        equ IF_IN_START + 8                         ; the block's BFINAL
IF_HLIT         equ IF_FINAL + 8                            ; a dynamic block's HLIT + 257
IF_HDIST        equ IF_HLIT + 8                             ; its HDIST + 1
IF_READ         equ IF_HDIST + 8                            ; the code lengths read so far
IF_LENGTH       equ IF_READ + 8                             ; a match's length (careful path)
IF_FRAME        equ (IF_LENGTH + 8 + 15) / 16 * 16 + 8      ; (six pushes + this: rsp 16-aligned)

; -----------------------------------------------------------------------------
; ha_inflate: rdi = out, rsi = its capacity, rdx = a raw DEFLATE stream, rcx = the octets that may
;   hold it -> rax = the octets written, rdx = the octets the stream took (through its final
;   block, the last octet's unused bits counted); rax = -1 when the stream does not read (the
;   file's header has every rule) or ends early; -2 when it would write past capacity (out then
;   holds the output up to the literal, match or stored block that did not fit, none of which
;   is copied in part). Reads no octet past rdx + rcx; writes no octet past out + capacity (the
;   octets past the length returned are scratch). Clobbers the caller-saved registers and xmm0.
; -----------------------------------------------------------------------------
global ha_inflate:function hidden (ha_inflate.end - ha_inflate)
align 16
ha_inflate:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    HA_STACK_DOWN IF_FRAME, rax             ; (past a page: probed on the way down)
    mov     [rsp + IF_OUT_START], rdi
    mov     [rsp + IF_IN_START], rdx
    mov     r12, rdi                        ; the output's cursor
    lea     r13, [rdi + rsi]                ; its end
    mov     r14, rdx                        ; the input's cursor: the buffer's bit 0 lies ebp
    lea     r15, [rdx + rcx]                ;  bits before it (the refills keep it so)
    xor     ebx, ebx                        ; the bit buffer (bits past ebp: the next octets'
    xor     ebp, ebp                        ;  own, as a refill loaded them, or zeros)
.block:
    mov     ecx, 3
    call    .need
    jc      .malformed
    mov     eax, ebx
    and     eax, 1
    mov     [rsp + IF_FINAL], rax
    mov     eax, ebx
    shr     eax, 1
    and     eax, 3                          ; BTYPE
    shr     rbx, 3
    sub     ebp, 3
    test    eax, eax
    jz      .stored
    cmp     eax, 1
    je      .fixed
    cmp     eax, 2
    je      .dynamic
    jmp     .malformed                      ; 3: reserved

.stored:
    ; to the stream's octet boundary (the buffer's bit 0 lies ebp bits before r14, an octet's
    ; start: ebp mod 8 bits are the rest of the octet the header ended in), the whole octets
    ; still in the buffer given back, then LEN, NLEN and LEN octets copied as they are
    mov     ecx, ebp
    and     ecx, 7
    shr     rbx, cl
    sub     ebp, ecx
    mov     eax, ebp
    shr     eax, 3
    sub     r14, rax
    xor     ebx, ebx
    xor     ebp, ebp
    lea     rax, [r14 + 4]
    cmp     rax, r15
    ja      .malformed
    movzx   ecx, word [r14]                 ; LEN (little-endian, RFC 1951 3.1.1)
    movzx   eax, word [r14 + 2]             ; NLEN
    xor     eax, 0xFFFF
    cmp     eax, ecx
    jne     .malformed
    add     r14, 4
    ; Which end comes first decides the answer, as for a decoder that copies octet by octet
    ; (zlib's): LEN past the input is a cut stream (-1) only when the room holds every octet the
    ; input still has - when the room ends before them, it ran out first (-2). Checking the input
    ; alone first answered -1 for a block both cut short and too large (CI's fuzzing on ci-m4,
    ; 2026-12-06: LEN 1,863, 463 octets left, room 84).
    mov     rax, r15
    sub     rax, r14                        ; the input left
    mov     rdx, r13
    sub     rdx, r12                        ; the room left
    cmp     rcx, rax
    jbe     .stored_held                    ; the input holds the block
    cmp     rax, rdx
    ja      .full                           ; the room ends inside the octets there are
    jmp     .malformed                      ; the input ends first: cut short
.stored_held:
    cmp     rcx, rdx
    ja      .full
    mov     rdi, r12
    mov     rsi, r14
    add     r12, rcx
    add     r14, rcx
    rep     movsb
    jmp     .block_done

.fixed:
    ; RFC 1951 3.2.6: literal/length 0-143 8 bits, 144-255 9, 256-279 7, 280-287 8; distance
    ; 0-31 5 bits (30 and 31 invalid when read, as zlib's)
    lea     rdi, [rsp + IF_LENS]
    mov     al, 8
    mov     ecx, 144
    rep     stosb
    mov     al, 9
    mov     ecx, 112
    rep     stosb
    mov     al, 7
    mov     ecx, 24
    rep     stosb
    mov     al, 8
    mov     ecx, 8
    rep     stosb
    mov     al, 5
    mov     ecx, 32
    rep     stosb
    lea     rdi, [rsp + IF_LENS]
    mov     esi, 288
    mov     edx, IF_KIND_LIT
    lea     rcx, [rsp + IF_LIT_TABLE]
    mov     r8d, IF_LIT_ROOT
    lea     r9, [rsp + IF_LIT_COUNT]
    call    .build                          ; (the fixed codes are complete: never refused)
    lea     rdi, [rsp + IF_LENS + 288]
    mov     esi, 32
    mov     edx, IF_KIND_DIST
    lea     rcx, [rsp + IF_DIST_TABLE]
    mov     r8d, IF_DIST_ROOT
    lea     r9, [rsp + IF_DIST_COUNT]
    call    .build
    jmp     .codes

.dynamic:
    ; HLIT, HDIST, HCLEN (RFC 1951 3.2.7)
    mov     ecx, 14
    call    .need
    jc      .malformed
    mov     eax, ebx
    and     eax, 31
    add     eax, 257
    mov     [rsp + IF_HLIT], rax
    mov     eax, ebx
    shr     eax, 5
    and     eax, 31
    inc     eax
    mov     [rsp + IF_HDIST], rax
    mov     r10d, ebx
    shr     r10d, 10
    and     r10d, 15
    add     r10d, 4                         ; HCLEN + 4
    shr     rbx, 14
    sub     ebp, 14
    cmp     qword [rsp + IF_HLIT], 286
    ja      .malformed                      ; (zlib: "too many length or distance symbols")
    cmp     qword [rsp + IF_HDIST], 30
    ja      .malformed
    ; the code length code's lengths, 3 bits each in if_clen_order's order; the rest 0
    lea     rdi, [rsp + IF_LENS]
    xor     eax, eax
    mov     ecx, 19
    rep     stosb
    xor     r8d, r8d                        ; the place in the order
.clen:
    cmp     r8d, r10d
    jae     .clen_read
    mov     ecx, 3
    call    .need
    jc      .malformed
    lea     rax, [rel if_clen_order]
    movzx   eax, byte [rax + r8]
    mov     edx, ebx
    and     edx, 7
    mov     [rsp + IF_LENS + rax], dl
    shr     rbx, 3
    sub     ebp, 3
    inc     r8d
    jmp     .clen
.clen_read:
    lea     rdi, [rsp + IF_LENS]
    mov     esi, 19
    mov     edx, IF_KIND_CLEN
    lea     rcx, [rsp + IF_CLEN_TABLE]
    mov     r8d, IF_CLEN_ROOT
    lea     r9, [rsp + IF_CLEN_COUNT]
    call    .build
    jc      .malformed                      ; (zlib: "invalid code lengths set")
    ; the literal/length and distance lengths as one run: 0-15 a length, 16 the previous one
    ; 3-6 times (2 bits), 17 zeros 3-10 times (3 bits), 18 zeros 11-138 times (7 bits)
    mov     qword [rsp + IF_READ], 0
.lengths:
    mov     rax, [rsp + IF_HLIT]
    add     rax, [rsp + IF_HDIST]
    cmp     [rsp + IF_READ], rax
    jae     .lengths_read
    lea     rdi, [rsp + IF_CLEN_TABLE]
    lea     rsi, [rsp + IF_CLEN_COUNT]
    mov     edx, IF_CLEN_ROOT
    call    .decode
    jc      .malformed
    cmp     eax, 16
    jb      .length_one
    je      .repeat_previous
    cmp     eax, 17
    je      .repeat_zeros
    mov     ecx, 7                          ; 18
    call    .need
    jc      .malformed
    mov     ecx, ebx
    and     ecx, 127
    shr     rbx, 7
    sub     ebp, 7
    add     ecx, 11
    xor     eax, eax
    jmp     .repeat
.repeat_zeros:
    mov     ecx, 3
    call    .need
    jc      .malformed
    mov     ecx, ebx
    and     ecx, 7
    shr     rbx, 3
    sub     ebp, 3
    add     ecx, 3
    xor     eax, eax
    jmp     .repeat
.repeat_previous:
    cmp     qword [rsp + IF_READ], 0
    je      .malformed                      ; no length before it (zlib: "invalid bit length repeat")
    mov     ecx, 2
    call    .need
    jc      .malformed
    mov     ecx, ebx
    and     ecx, 3
    shr     rbx, 2
    sub     ebp, 2
    add     ecx, 3
    mov     rdx, [rsp + IF_READ]
    movzx   eax, byte [rsp + IF_LENS + rdx - 1]
.repeat:
    ; al = the length, ecx = its count: within the lengths still to read, else refused
    mov     rdx, [rsp + IF_READ]
    lea     r8, [rdx + rcx]
    mov     r9, [rsp + IF_HLIT]
    add     r9, [rsp + IF_HDIST]
    cmp     r8, r9
    ja      .malformed                      ; past the lengths (zlib: "invalid bit length repeat")
    mov     [rsp + IF_READ], r8
    lea     rdi, [rsp + IF_LENS + rdx]
    rep     stosb
    jmp     .lengths
.length_one:
    mov     rdx, [rsp + IF_READ]
    mov     [rsp + IF_LENS + rdx], al
    inc     qword [rsp + IF_READ]
    jmp     .lengths
.lengths_read:
    cmp     byte [rsp + IF_LENS + 256], 0
    je      .malformed                      ; end-of-block has no code
    lea     rdi, [rsp + IF_LENS]
    mov     rsi, [rsp + IF_HLIT]
    mov     edx, IF_KIND_LIT
    lea     rcx, [rsp + IF_LIT_TABLE]
    mov     r8d, IF_LIT_ROOT
    lea     r9, [rsp + IF_LIT_COUNT]
    call    .build
    jc      .malformed
    mov     rax, [rsp + IF_HLIT]
    lea     rdi, [rsp + IF_LENS + rax]
    mov     rsi, [rsp + IF_HDIST]
    mov     edx, IF_KIND_DIST
    lea     rcx, [rsp + IF_DIST_TABLE]
    mov     r8d, IF_DIST_ROOT
    lea     r9, [rsp + IF_DIST_COUNT]
    call    .build
    jc      .malformed

.codes:
    ; ---- the block's symbols, to end-of-block. The fast path while 8 input octets remain:
    ; the refill first (56 bits or more after it), then every field read without a check
    mov     rax, r15
    sub     rax, r14
    cmp     rax, 8
    jb      .careful
    mov     rax, [r14]
    mov     ecx, ebp
    shl     rax, cl
    or      rbx, rax
    mov     eax, 63
    sub     eax, ebp
    shr     eax, 3                          ; the whole octets that fit
    add     r14, rax
    lea     ebp, [rbp + rax * 8]
    mov     eax, ebx
    and     eax, (1 << IF_LIT_ROOT) - 1
    movzx   eax, word [rsp + IF_LIT_TABLE + rax * 2]
    mov     ecx, eax
    and     ecx, 15
    jz      .careful                        ; a code past the table: the walk (nothing taken yet)
    shr     rbx, cl
    sub     ebp, ecx
    shr     eax, 4
    cmp     eax, 256
    jae     .fast_length
    cmp     r12, r13
    jae     .full
    mov     [r12], al
    inc     r12
    jmp     .codes
.fast_length:
    je      .block_done                     ; 256: end-of-block (the flags of cmp eax, 256)
    cmp     eax, 285
    ja      .malformed                      ; 286, 287 (the fixed code's): invalid
    lea     r8d, [rax - 257]
    lea     rax, [rel if_length_base]
    movzx   r10d, word [rax + r8 * 2]
    lea     rax, [rel if_length_extra]
    movzx   ecx, byte [rax + r8]
    mov     eax, 1                          ; its extra bits (0 to 5)
    shl     eax, cl
    dec     eax
    and     eax, ebx
    add     r10d, eax
    shr     rbx, cl
    sub     ebp, ecx
    mov     eax, ebx
    and     eax, (1 << IF_DIST_ROOT) - 1
    movzx   eax, word [rsp + IF_DIST_TABLE + rax * 2]
    mov     ecx, eax
    and     ecx, 15
    jz      .fast_distance_walk
    shr     rbx, cl
    sub     ebp, ecx
    shr     eax, 4
.fast_distance:
    cmp     eax, 29
    ja      .malformed                      ; 30, 31: invalid
    lea     rdx, [rel if_dist_base]
    movzx   r11d, word [rdx + rax * 2]
    lea     rdx, [rel if_dist_extra]
    movzx   ecx, byte [rdx + rax]
    mov     eax, 1                          ; its extra bits (0 to 13)
    shl     eax, cl
    dec     eax
    and     eax, ebx
    add     r11d, eax
    shr     rbx, cl
    sub     ebp, ecx
    jmp     .copy
.fast_distance_walk:
    ; a distance code past the table's 8 bits: read canonically (its bits are in the buffer:
    ; .walk's .need never loads); r10 kept across (.walk clobbers r10: saved)
    push    r10
    sub     rsp, 8
    lea     rsi, [rsp + 16 + IF_DIST_COUNT]
    call    .walk
    lea     rsp, [rsp + 8]                  ; (lea: the walk's CF kept)
    pop     r10
    jc      .malformed
    jmp     .fast_distance

.careful:
    ; ---- one symbol, each field's bits made sure of first (the input's last octets; a long
    ; literal/length code)
    lea     rdi, [rsp + IF_LIT_TABLE]
    lea     rsi, [rsp + IF_LIT_COUNT]
    mov     edx, IF_LIT_ROOT
    call    .decode
    jc      .malformed
    cmp     eax, 256
    jb      .careful_literal
    je      .block_done
    cmp     eax, 285
    ja      .malformed
    lea     r8d, [rax - 257]
    lea     rax, [rel if_length_base]
    movzx   r10d, word [rax + r8 * 2]
    lea     rax, [rel if_length_extra]
    movzx   ecx, byte [rax + r8]
    test    ecx, ecx
    jz      .careful_length
    call    .need
    jc      .malformed
    mov     eax, 1
    shl     eax, cl
    dec     eax
    and     eax, ebx
    add     r10d, eax
    shr     rbx, cl
    sub     ebp, ecx
.careful_length:
    mov     [rsp + IF_LENGTH], r10          ; (.decode clobbers r10)
    lea     rdi, [rsp + IF_DIST_TABLE]
    lea     rsi, [rsp + IF_DIST_COUNT]
    mov     edx, IF_DIST_ROOT
    call    .decode
    jc      .malformed
    cmp     eax, 29
    ja      .malformed
    lea     rdx, [rel if_dist_base]
    movzx   r11d, word [rdx + rax * 2]
    lea     rdx, [rel if_dist_extra]
    movzx   ecx, byte [rdx + rax]
    test    ecx, ecx
    jz      .careful_distance
    call    .need
    jc      .malformed
    mov     eax, 1
    shl     eax, cl
    dec     eax
    and     eax, ebx
    add     r11d, eax
    shr     rbx, cl
    sub     ebp, ecx
.careful_distance:
    mov     r10, [rsp + IF_LENGTH]
    jmp     .copy
.careful_literal:
    cmp     r12, r13
    jae     .full
    mov     [r12], al
    inc     r12
    jmp     .codes

.copy:
    ; ---- a match: r10 = its length (3 to 258), r11 = its distance (1 to 32,768)
    mov     rax, r12
    sub     rax, [rsp + IF_OUT_START]
    cmp     r11, rax
    ja      .malformed                      ; before the output's start (no dictionary)
    mov     rax, r13
    sub     rax, r12
    cmp     r10, rax
    ja      .full
    mov     rsi, r12
    sub     rsi, r11                        ; the source
    lea     rdx, [r10 + 16]
    cmp     rdx, rax
    ja      .copy_exact                     ; under 16 octets of slack after it
    cmp     r11, 16
    jae     .copy_far
    cmp     r11, 1
    jne     .copy_exact
    ; a run of one octet: 16 copies of it a step (into the slack past the end)
    movzx   eax, byte [rsi]
    imul    eax, eax, 0x01010101
    movd    xmm0, eax
    pshufd  xmm0, xmm0, 0
.copy_run:
    movdqu  [r12], xmm0
    add     r12, 16
    sub     r10, 16
    jg      .copy_run
    add     r12, r10                        ; back to the match's end (r10: -15 to 0)
    jmp     .codes
.copy_far:
    ; 16 octets a step: each reads octets written before it (a distance of 16 or more)
    movdqu  xmm0, [rsi]
    movdqu  [r12], xmm0
    add     rsi, 16
    add     r12, 16
    sub     r10, 16
    jg      .copy_far
    add     r12, r10
    jmp     .codes
.copy_exact:
    ; rep movsb: byte by byte as LZ77 means an overlapping copy (fast strings where the two do
    ; not overlap)
    mov     rdi, r12
    mov     rcx, r10
    rep     movsb
    mov     r12, rdi
    jmp     .codes

.block_done:
    cmp     qword [rsp + IF_FINAL], 0
    je      .block
    ; the end: the whole octets read ahead given back (the last one's unused bits stay taken)
    mov     eax, ebp
    shr     eax, 3
    sub     r14, rax
    mov     rax, r12
    sub     rax, [rsp + IF_OUT_START]
    mov     rdx, r14
    sub     rdx, [rsp + IF_IN_START]
    jmp     .done
.full:
    mov     rax, -2
    jmp     .done
.malformed:
    mov     rax, -1
.done:
    add     rsp, IF_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; .need: ecx = bits wanted (15 at most) -> CF clear with that many in the buffer (rbx, ebp), or CF
; set when the input ends first (the buffer then holds all there was). Eight octets at a time
; while eight remain (the buffer then holds 56 bits or more: (63 - ebp) / 8 octets taken, the
; next octet's first bits loaded too and loaded again, the same, by the next refill), else one
; at a time. A leaf of the body: clobbers rax, rdx; keeps ecx.
.need:
    cmp     ebp, ecx
    jae     .have
    mov     rax, r15
    sub     rax, r14
    cmp     rax, 8
    jb      .need_octet
    mov     rax, [r14]
    mov     edx, ecx
    mov     ecx, ebp
    shl     rax, cl
    or      rbx, rax
    mov     eax, 63
    sub     eax, ebp
    shr     eax, 3
    add     r14, rax
    lea     ebp, [rbp + rax * 8]
    mov     ecx, edx
.have:
    clc
    ret
.need_octet:
    cmp     r14, r15
    jae     .short
    movzx   eax, byte [r14]
    inc     r14
    mov     edx, ecx
    mov     ecx, ebp
    shl     rax, cl
    or      rbx, rax
    add     ebp, 8
    mov     ecx, edx
    cmp     ebp, ecx
    jb      .need_octet
    clc
    ret
.short:
    stc
    ret

; .decode: rdi = a code's fast table, rsi = its count[16] (symbol[] right after), edx = its root
; bits -> eax = the symbol, CF clear; CF set when the input ends inside the code or no code of 15
; bits or fewer matches (zlib: "invalid code"). Through the table for codes of root bits or
; fewer (a code longer than the bits left, the input ending inside it, refused: no shorter code
; can be read from bits a longer one begins with), else .walk. Clobbers rax, rcx, rdx, r8-r10.
.decode:
    mov     r8d, edx
    mov     ecx, 15
    call    .need                           ; (15 bits when the input has them; else all there are)
    jnc     .decode_table
    test    ebp, ebp
    jz      .decode_fail
.decode_table:
    mov     ecx, r8d
    mov     eax, 1
    shl     eax, cl
    dec     eax
    and     eax, ebx
    movzx   eax, word [rdi + rax * 2]
    mov     ecx, eax
    and     ecx, 15                         ; the code's length (0: the walk)
    jz      .walk
    cmp     ecx, ebp
    ja      .decode_fail                    ; a code past the input's end
    shr     rbx, cl
    sub     ebp, ecx
    shr     eax, 4
    clc
    ret
.decode_fail:
    stc
    ret

; .walk: rsi = a code's count[16] (symbol[] right after) -> eax = the next code's symbol, read
; canonically one bit at a time (RFC 1951 3.2.2: the codes of each length follow those of the
; length before, doubled), CF clear; CF set when the input ends inside it or no code of 15 bits
; or fewer matches. Clobbers rax, rcx, rdx, r8-r10 (and .need's).
.walk:
    xor     eax, eax                        ; the code so far
    xor     edx, edx                        ; the first code of this length
    xor     r9d, r9d                        ; the index of its first symbol
    mov     r8d, 1                          ; the length
.walk_bit:
    test    ebp, ebp
    jnz     .walk_have
    push    rax
    push    rdx
    mov     ecx, 1
    call    .need
    pop     rdx
    pop     rax
    jc      .decode_fail
.walk_have:
    mov     ecx, ebx
    and     ecx, 1
    or      eax, ecx
    shr     rbx, 1
    dec     ebp
    movzx   ecx, word [rsi + r8 * 2]        ; count[length]
    mov     r10d, eax
    sub     r10d, edx                       ; code - first
    cmp     r10d, ecx
    jb      .walk_found
    add     r9d, ecx
    add     edx, ecx
    shl     edx, 1
    shl     eax, 1
    inc     r8d
    cmp     r8d, 15
    jbe     .walk_bit
    jmp     .decode_fail
.walk_found:
    add     r9d, r10d
    movzx   eax, word [rsi + 32 + r9 * 2]   ; symbol[index + code - first]
    clc
    ret

; .build: rdi = the code lengths (octets), esi = their symbols' count, edx = the kind (IF_KIND_*),
; rcx = the fast table, r8d = its root bits, r9 = count[16] then symbol[] -> CF clear with both
; made; CF set when the code is over-subscribed, or incomplete where zlib refuses it (anything
; but a single code of one bit; the code length code always). A code of no lengths makes tables
; of nothing (every read refused). Called from ha_inflate's body: the frame's IF_OFFS sits 32
; octets up (three pushes, the return address). Clobbers rax, rcx, rdx, rsi, rdi, r8-r11.
.build:
    push    r12
    push    r13
    push    r14
    mov     r12, rdi                        ; the lengths
    mov     r13d, esi                       ; their count
    mov     r14, rcx                        ; the fast table
    mov     r10d, edx                       ; the kind
    mov     rdi, r9                         ; count[]: zeroed, then counted
    xor     eax, eax
    mov     ecx, 16 / 2
    rep     stosd
    xor     ecx, ecx
.count:
    cmp     ecx, r13d
    jae     .counted
    movzx   eax, byte [r12 + rcx]
    inc     word [r9 + rax * 2]
    inc     ecx
    jmp     .count
.counted:
    mov     word [r9], 0                    ; (length 0: no code)
    mov     ecx, r8d                        ; the fast table: every entry "longer, or none"
    mov     eax, 1
    shl     eax, cl
    mov     ecx, eax
    mov     rdi, r14
    xor     eax, eax
    rep     stosw
    mov     r11d, 15                        ; the longest length present
.longest:
    cmp     word [r9 + r11 * 2], 0
    jne     .kraft_start
    dec     r11d
    jnz     .longest
    clc                                     ; no codes: tables of nothing
    jmp     .built
.kraft_start:
    ; RFC 1951 3.2.2's prefix rule as a Kraft sum: left = 1, doubled each length, less its codes
    mov     eax, 1
    mov     ecx, 1
.kraft:
    shl     eax, 1
    movzx   edx, word [r9 + rcx * 2]
    sub     eax, edx
    js      .bad_code                       ; over-subscribed
    inc     ecx
    cmp     ecx, 15
    jbe     .kraft
    test    eax, eax
    jz      .complete
    cmp     r10d, IF_KIND_CLEN
    je      .bad_code                       ; the code length code: complete only
    cmp     r11d, 1
    jne     .bad_code                       ; incomplete: only a single code of one bit
.complete:
    ; symbol[]: by length, then value (offs[1] = 0, offs[n + 1] = offs[n] + count[n], in the
    ; frame's IF_OFFS)
    lea     rdx, [rsp + 32 + IF_OFFS]
    xor     eax, eax
    mov     [rdx + 2], ax
    mov     ecx, 1
.offsets:
    movzx   eax, word [rdx + rcx * 2]
    add     ax, [r9 + rcx * 2]
    mov     [rdx + rcx * 2 + 2], ax
    inc     ecx
    cmp     ecx, 15
    jb      .offsets
    xor     ecx, ecx
.sort:
    cmp     ecx, r13d
    jae     .sorted
    movzx   eax, byte [r12 + rcx]
    test    eax, eax
    jz      .sort_next
    movzx   edi, word [rdx + rax * 2]
    inc     word [rdx + rax * 2]
    mov     [r9 + 32 + rdi * 2], cx
.sort_next:
    inc     ecx
    jmp     .sort
.sorted:
    ; the fast table: each code of root bits or fewer, its canonical value bit-reversed (the
    ; buffer's low bits are its first), written at every entry whose low bits are it
    mov     ecx, r8d
    mov     r13d, 1
    shl     r13d, cl                        ; 2^root (r13: the count no longer needed)
    xor     r10d, r10d                      ; the code
    xor     r11d, r11d                      ; the place in symbol[]
    mov     ecx, 1                          ; the length
.fill_length:
    cmp     ecx, r8d
    ja      .filled
    movzx   esi, word [r9 + rcx * 2]        ; this length's codes
.fill_code:
    test    esi, esi
    jz      .fill_next
    xor     edi, edi                        ; the code reversed
    mov     eax, r10d
    mov     edx, ecx
.reverse:
    shl     edi, 1
    shr     eax, 1
    adc     edi, 0
    dec     edx
    jnz     .reverse
    movzx   eax, word [r9 + 32 + r11 * 2]
    shl     eax, 4
    or      eax, ecx                        ; the entry: symbol << 4 | length
    mov     edx, 1
    shl     edx, cl                         ; the step: 2^length
.fill_entry:
    mov     [r14 + rdi * 2], ax
    add     edi, edx
    cmp     edi, r13d
    jb      .fill_entry
    inc     r10d
    inc     r11d
    dec     esi
    jmp     .fill_code
.fill_next:
    shl     r10d, 1
    inc     ecx
    jmp     .fill_length
.filled:
    clc
    jmp     .built
.bad_code:
    stc
.built:
    pop     r14
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_zlib_decompress(uint8_t *out, size_t capacity, const uint8_t *in, size_t length)
;   A ZLIB stream (RFC 1950) that is in[0..length) whole, decompressed into out[0..capacity): CMF's
;   method 8 (DEFLATE) with CINFO 7 or less, FCHECK making CMF * 256 + FLG a multiple of 31, FDICT
;   clear; the DEFLATE data (compress/inflate.asm's header has its rules); the Adler-32 of the
;   output, big-endian; no octet after it. Returns the octets written; -1 for a stream that does
;   not read, ends early or has octets after its end; -2 when its output would pass capacity
;   (nothing past capacity is written). out[returned..capacity) may hold scratch octets. out may
;   be NULL with a capacity of 0, in with a length of 0 (each pointer read only within its
;   length). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_zlib_decompress:function (httpasm_zlib_decompress.end - httpasm_zlib_decompress)
align 16
httpasm_zlib_decompress:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; (five pushes: rsp 16-aligned at the calls)
    mov     r12, rdi
    mov     r13, rsi
    mov     r14, rdx
    mov     r15, rcx
    mov     rbx, -1
    cmp     r15, 2
    jb      .done                           ; the header at the least
    movzx   ecx, byte [r14]                 ; CMF
    movzx   edx, byte [r14 + 1]             ; FLG
    mov     eax, ecx
    and     eax, 15
    cmp     eax, 8
    jne     .done                           ; CM 8: DEFLATE
    cmp     ecx, 0x7F
    ja      .done                           ; CINFO 7 at most (a 32 KiB window)
    test    edx, 0x20
    jnz     .done                           ; FDICT: no dictionary is defined here
    shl     ecx, 8
    or      ecx, edx
    mov     eax, ecx
    xor     edx, edx
    mov     ecx, 31
    div     ecx
    test    edx, edx
    jnz     .done                           ; FCHECK
    mov     rdi, r12
    mov     rsi, r13
    lea     rdx, [r14 + 2]
    lea     rcx, [r15 - 2]                  ; every octet after the header, as zlib reads them: a
    call    ha_inflate                      ;  stream cut short or damaged runs on as far as
                                            ;  zlib's does (its -1 or -2 where zlib's room or
                                            ;  input ends), the Adler-32's 4 octets then checked
    mov     rbx, rax
    test    rax, rax
    js      .done                           ; -1 or -2, as they are
    mov     rbx, -1
    lea     rcx, [rdx + 2 + 4]
    cmp     rcx, r15
    jne     .done                           ; not exactly the Adler-32 after the DEFLATE data
    mov     r13, rax                        ; (the capacity no longer needed: the length)
    mov     rdi, r12
    mov     rsi, rax
    mov     edx, 1
    call    ha_adler32
    mov     ecx, [r14 + r15 - 4]
    bswap   ecx
    cmp     eax, ecx
    jne     .done
    mov     rbx, r13
.done:
    mov     rax, rbx
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:
