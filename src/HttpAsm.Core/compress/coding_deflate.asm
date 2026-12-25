; =============================================================================
; compress/coding_deflate.asm - the content codings "gzip" (RFC 1952) and "deflate" (RFC 9110 8.4.1.2)
; undone as their octets come: the part of httpasm_decoder_decode (compress/coding.asm) that both share, for
; both are DEFLATE (RFC 1951) in a wrapper. M5's client, C5. compress/inflate.asm is the one-shot decoder of
; certificate compression; this one keeps its place between calls, and is built for speed on whole pages.
;
; WHAT IS TAKEN
;   gzip     members back to back (RFC 1952 2.2), each with its optional fields: the extra field, the name and
;            the comment passed over, the header's CRC-16 (FHCRC) checked; a reserved flag, another method than
;            8 or another magic refused; the CRC-32 and the length modulo 2^32 (ISIZE) of what was given out
;            checked. After a member octets that do not begin with 0x1F 0x8B are no other: the stream ended
;            before them, and they are left to the caller (what .NET's GZipStream does with octets after the last
;            member). A 0x1F that no 0x8B follows is used all the same: it may have come in an earlier call.
;   deflate  the ZLIB format (RFC 1950: method 8, a window of 32 KiB or less, FCHECK, no preset dictionary, the
;            Adler-32 at the end), and raw DEFLATE, which some servers send under that name: RFC 9110 8.4.1.2
;            notes it. They are told apart as .NET's handler tells them, by the first octet: a ZLIB header's
;            low four bits are 8, its method; a DEFLATE stream that began so would be a stored block with ones
;            in its fill bits, which no encoder writes.
;   DEFLATE  what zlib's inflate takes (compress/inflate.asm's header has the list): so a code that does not
;            use every string of bits only where it is one code of one bit, or no distance code at all.
;
; HOW IT GOES
;   A call goes round .turn: what stands decoded in the window is handed on, its check made on the way; then,
;   by the state, a header, a trailer, or DEFLATE's blocks until the input ends, there is enough for the
;   caller's room, or the member ends. A window of 64 KiB holds the last 32, where distances reach, and what
;   comes after them; once it is full the last 32 move down. A caller with a large room has the octets decoded
;   straight into it as long as the last 32 KiB lie there too (.region).
;
;   What the input ended inside is taken again whole: a header's few bits, or one symbol - a length, its
;   distance and both their extra bits, 48 bits at most -, whose bits wait in the bit buffer (64 bits). So at
;   the end of a call every octet of the input is used, the bits held are the beginning of one such thing, and
;   whatever whole octets were read past the end of a member came with this call and go back to its caller.
;
; WHAT MAKES IT FAST (the figures: docs/DESIGN.md, "C5, content codings")
;   - One table lookup a symbol: 2,048 entries for literals and lengths, 256 for distances, a second table for
;     the few longer codes. An entry has everything the loop needs: the bits it takes with its extra bits, so
;     that one shift takes both, where the extra bits begin, and the least length or distance.
;   - The next symbol's entry is read before the bit buffer is filled up again: 11 bits are always left, and
;     the load for the refill runs beside the lookup, not before it.
;   - In a block that goes on (CDF_JOIN_AFTER) the literals' entries are joined to what follows them, where
;     both codes fit in the table's 11 bits: to a second literal, or to a length. Most literals of a page stand
;     alone before a match, and whether the next symbol is one or the other is what a processor guesses wrong
;     most often in this loop: it then does not matter.
;   - A match is copied 64 octets at once, whatever its length (CD_SLACK is the room for it).
;   - With BMI2 (v3) shifts by a register's count and bzhi; the baseline has a loop of its own.
; Nothing here is secret: a response's octets are the caller's, and the decoder's time says no more of them
; than their length does.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "compress/coding.inc"

extern ha_adler32                           ; (compress/adler32.asm)
extern ha_crc32                             ; (compress/crc32.asm)
extern ha_crc32_copy
extern ha_coding_copy                       ; (compress/coding.asm)

CDF_HISTORY     equ 32768                   ; how far back a distance may reach (RFC 1951 2)
CDF_WINDOW_SIZE equ 65536                   ; the window
CDF_ROOM_LEAST  equ 1024                    ; with less left in it, what is needed of it moves down first
CDF_RUN_LEAST   equ 4096                    ; octets decoded at a time at the least, however small the room is
CDF_DIRECT_LEAST equ 32768                  ; a room this large is decoded into directly, where it can be
CDF_JOIN_AFTER  equ 6144                    ; octets of input into a block after which its literals are joined

CDF_ROOT        equ 11                      ; the bits the literals' and lengths' first table is read by
CDF_DIST_ROOT   equ 8                       ; the distances'
CDF_CLEN_ROOT   equ 7                       ; the code length code's: its longest code
; The most entries such tables can take with their second ones, over every code there is (zlib's
; examples/enough.c: "enough 288 11 15", "enough 32 8 15")
CDF_LITS        equ 2342
CDF_DISTS       equ 402

; An entry of the literals' and lengths' table. Bits 0-7 are the bits it takes, extra bits included; 8-12 those
; of its code (or codes), where a length's extra bits begin; 16-23 a literal; 24-31 a second one, or a match's
; least length less 3. CDF_E_OTHER marks what is no match: with CDF_E_LITERAL one literal, or two (CDF_E_PAIR);
; without it one of the rare: the end of the block, a string of bits that is no code, or a second table (16-31
; its first entry, 8-11 the bits it is read by). In a match's entry CDF_E_LITERAL says that a literal comes first.
CDF_E_PAIR      equ 1 << 13
CDF_E_LITERAL   equ 1 << 14
CDF_E_OTHER     equ 1 << 15
CDF_E_END       equ 0xFFFF0000              ; (16-31, beside CDF_E_OTHER)
CDF_E_NONE      equ 0xFFFE0000
; A distance's entry is the same without literals: 0-7, 8-11, CDF_E_OTHER (no code, or a second table), and in
; 16-31 its least distance.

; cd.state: where the stream stands
CDF_GZIP        equ 0                       ; a member's ten first octets
CDF_EXTRA_LENGTH equ 1                      ; its optional fields: the extra field's length,
CDF_EXTRA       equ 2                       ;  the field,
CDF_NAME        equ 3                       ;  the name, then the comment (each ends in a zero),
CDF_HEADER_CHECK equ 4                      ;  the header's CRC-16
CDF_ZLIB        equ 5                       ; "deflate"'s first two octets
CDF_BLOCK       equ 6                       ; a block's three first bits
CDF_STORED_LENGTH equ 7                     ; a stored block's LEN and NLEN
CDF_STORED      equ 8                       ;  its octets
CDF_COUNTS      equ 9                       ; a dynamic block's HLIT, HDIST and HCLEN,
CDF_CLENS       equ 10                      ;  its code length code,
CDF_LENS        equ 11                      ;  its codes' lengths
CDF_SYMBOLS     equ 12                      ; the symbols
CDF_TRAILER     equ 13                      ; the check after the data
CDF_DONE        equ 14

; cdf.format: the wrapper
CDF_RAW         equ 0
CDF_WRAP_ZLIB   equ 1
CDF_WRAP_GZIP   equ 2

; .build's flags
CDF_SHRINKS     equ 1                       ; fewer bits will do for a table whose longest code has fewer
CDF_WHOLE       equ 2                       ; every string of bits must be a code

; The decoder's memory
struc cdf
    .head:          resb cd_size
    .format:        resd 1
    .final:         resd 1      ; the block's BFINAL
    .flags:         resd 1      ; the optional fields of the member's header still to read (FLG's bits)
    .header_check:  resd 1      ; the CRC-32 of the header so far, where FHCRC asks for it
    .left:          resd 1      ; the octets still to come of the extra field, or of a stored block
    .hclen:         resd 1      ; HCLEN + 4
    .literals:      resd 1      ; HLIT + 257
    .lengths:       resd 1      ; and with HDIST + 1 added: all the lengths to read
    .have:          resd 1      ; the lengths read
    .root:          resd 1      ; the bits the first table is read by: CDF_ROOT, or the longest code's
    .mask:          resd 1      ; as many ones
    .joined:        resd 1      ; 1 once the block's literals are joined, or never will be
    .until_join:    resq 1      ; the octets of input until then
    .second:        resd 1      ; (.build) a second table's first entry
    alignb 16
    .counts:        resw 16     ; (.build, kept for .join) the codes of each length
    .lanes:         resw 4 * 16 ; (.build) the same in each quarter of the alphabet, then where they go
    .sorted:        resw 288    ; (kept for .join) the symbols by their codes' lengths, then by value,
    .codes:         resw 288    ;  and the codes of the first table, their first bit in bit 0
    .lens:          resb 288 + 32 + 32          ; the lengths as they are read, and zeros after them
    .dist_lens:     resb 32
    alignb 64
    .lit:           resd CDF_LITS
    alignb 64
    .dist:          resd CDF_DISTS      ; (the code length code's table before there is this one)
    alignb 64
    .window:        resb CDF_WINDOW_SIZE + CD_SLACK
endstruc

; The frame of a call: cf, and
struc cdff
    .head:          resb cf_size
    .direct:        resd 1      ; 1: what runs now decodes into the caller's room itself
    .stale:         resd 1      ; 1: the last octets are in the caller's room and not in the window
    .scratch:       resd 1
    .pad:           resd 1
    .from:          resq 1      ; the input where a loop began
endstruc
CDF_FRAME       equ ((cdff_size + 15) & ~15) + 8

section .rodata
align 64
; What .build makes entries of: each symbol's without its code's length, which it adds to both of the fields
; that hold it. Computed from RFC 1951 3.2.5's rule: from the ninth length and the fifth distance on every four
; (two) symbols have one extra bit more than those before, and each symbol begins where the last one ends.
cdf_literals:
%assign cdf_s 0
%rep 256
  %assign cdf_lit_%[cdf_s] (cdf_s << 16) | 0xC000               ; CDF_E_OTHER | CDF_E_LITERAL
    dd (cdf_s << 16) | 0xC000
  %assign cdf_s cdf_s + 1
%endrep
%assign cdf_lit_256 0xFFFF8000                                  ; CDF_E_END | CDF_E_OTHER
    dd 0xFFFF8000
%assign cdf_base 0                          ; (the length less 3)
%assign cdf_s 257
%rep 28
  %if cdf_s < 265
    %assign cdf_extra 0
  %else
    %assign cdf_extra ((cdf_s - 257) >> 2) - 1
  %endif
  %assign cdf_lit_%[cdf_s] (cdf_base << 24) | cdf_extra
    dd (cdf_base << 24) | cdf_extra
  %assign cdf_base cdf_base + (1 << cdf_extra)
  %assign cdf_s cdf_s + 1
%endrep
%assign cdf_lit_285 (258 - 3) << 24         ; 258, with a code of its own
%assign cdf_lit_286 0xFFFE8000              ; no meaning (3.2.6): CDF_E_NONE | CDF_E_OTHER
%assign cdf_lit_287 0xFFFE8000
    dd cdf_lit_285, cdf_lit_286, cdf_lit_287
cdf_distances:
%assign cdf_base 1
%assign cdf_s 0
%rep 30
  %if cdf_s < 4
    %assign cdf_extra 0
  %else
    %assign cdf_extra (cdf_s >> 1) - 1
  %endif
  %assign cdf_dist_%[cdf_s] (cdf_base << 16) | cdf_extra
    dd (cdf_base << 16) | cdf_extra
  %assign cdf_base cdf_base + (1 << cdf_extra)
  %assign cdf_s cdf_s + 1
%endrep
%assign cdf_dist_30 0xFFFE8000              ; (these two neither)
%assign cdf_dist_31 0xFFFE8000
    dd cdf_dist_30, cdf_dist_31
cdf_clen_symbols:                           ; (a twentieth: .build takes them by fours)
%assign cdf_s 0
%rep 20
    dd cdf_s << 16
  %assign cdf_s cdf_s + 1
%endrep

; The fixed codes' tables (3.2.6), ready made: small bodies have them, and building them would take longer than
; decoding such a body does. Read by 9 and by 5 bits; the codes lie in the order of their value, which has to
; be turned round, as their first bit comes first.
CDF_FIXED_ROOT  equ 9
; CDF_TURNED value, bits: cdf_c = the value's bits in the other order
%macro CDF_TURNED 2
  %assign cdf_c 0
  %assign cdf_i 0
  %rep %2
    %assign cdf_c (cdf_c << 1) | ((%1 >> cdf_i) & 1)
    %assign cdf_i cdf_i + 1
  %endrep
%endmacro
align 16
cdf_fixed_literals:
%assign cdf_v 0
%rep 1 << 9
  CDF_TURNED cdf_v, 9                ; the next nine bits as a number, the first the highest
  %if cdf_c < (0b0011000 << 2)              ; 256 to 279: seven bits from 0000000
    %assign cdf_s 256 + (cdf_c >> 2)
    %assign cdf_n 7
  %elif cdf_c < (0b11000000 << 1)           ; 0 to 143: eight from 00110000
    %assign cdf_s (cdf_c >> 1) - 0b00110000
    %assign cdf_n 8
  %elif cdf_c < (0b11001000 << 1)           ; 280 to 287: eight from 11000000
    %assign cdf_s 280 + (cdf_c >> 1) - 0b11000000
    %assign cdf_n 8
  %else                                     ; 144 to 255: nine from 110010000
    %assign cdf_s 144 + cdf_c - 0b110010000
    %assign cdf_n 9
  %endif
    dd cdf_lit_%[cdf_s] + cdf_n * 0x101
  %assign cdf_v cdf_v + 1
%endrep
cdf_fixed_distances:
%assign cdf_v 0
%rep 32
  CDF_TURNED cdf_v, 5
    dd cdf_dist_%[cdf_c] + 5 * 0x101
  %assign cdf_v cdf_v + 1
%endrep

; For a distance d under 16: the 16 octets it stands for, as a shuffle of those from the match's source on, of
; which only the first d are there yet; and how far back the octets after those 16 can be read, a multiple of d
; that is 16 at the least.
cdf_periods:
%assign cdf_d 0
%rep 16
  %assign cdf_i 0
  %rep 16
    %if cdf_d == 0
    db 0
    %else
    db cdf_i % cdf_d
    %endif
    %assign cdf_i cdf_i + 1
  %endrep
  %assign cdf_d cdf_d + 1
%endrep
cdf_period_back:
    db 0                                    ; (no distance is 0)
%assign cdf_d 1
%rep 15
    db ((15 / cdf_d) + 1) * cdf_d
  %assign cdf_d cdf_d + 1
%endrep
; The order in which a dynamic block gives its code length code's lengths (3.2.7)
cdf_clen_order: db 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
; A member's first octets (RFC 1952 2.3.1): ID1, ID2, CM
cdf_gzip_magic: db 0x1F, 0x8B, 8
align 8
; The lowest n bits, where there is no bzhi
cdf_masks:
%assign cdf_i 0
%rep 33
    dq (1 << cdf_i) - 1
  %assign cdf_i cdf_i + 1
%endrep

section .text align=64

; -----------------------------------------------------------------------------
; The registers of everything that reads DEFLATE: rbx, ebp, r13 and r14 as CD_ENTER has them, and
;   ebp   in a fast loop only its low octet says how many bits count, and rbx has the stream's bits above that
;         count too: the next refill puts the same ones there again
;   r12   where the next octet goes
;   r15   (a fast loop's) the last place of r14 from where 8 octets can be read; compared signed, as an input
;         of fewer lets it lie before the input, or below 0
;   r10   the oldest octet a distance may reach
;   r11   where to stop: a loop looks before each symbol, so it writes up to CD_SLACK octets past it
; -----------------------------------------------------------------------------

; CDF_REFILL: (BMI2) 56 bits or more counted in rbx, from the 8 octets at r14: one load, whatever is left
; (Fabian Giesen's "Reading bits in far too many ways", its branchless refill, and libdeflate's). r8d = 56.
; Clobbers rdx. (With 48 in r8d it would count two octets less at times, and decode the same: r14 moves on by
; what is counted, whatever that is, and a symbol takes 48 bits at the most.)
%macro CDF_REFILL 0
    shlx    rdx, [r14], rbp
    or      rbx, rdx
    andn    edx, ebp, r8d                   ; 56 less the whole octets' bits there are
    shr     edx, 3
    add     r14, rdx
    or      ebp, r8d
%endmacro

; CDF_REFILL_V1: the same without BMI2. Clobbers rcx, rdx.
%macro CDF_REFILL_V1 0
    mov     rdx, [r14]
    mov     ecx, ebp
    shl     rdx, cl
    or      rbx, rdx
    mov     edx, ebp
    not     edx
    shr     edx, 3
    and     edx, 7
    add     r14, rdx
    or      ebp, 56
%endmacro

; CDF_COPY64: a match's first 64 octets from rdx to r12, its distance 16 or more: 16 at a time, so that each is
; there when a later one is read from it. Clobbers xmm0.
%macro CDF_COPY64 0
%assign cdf_i 0
%rep 4
    movdqu  xmm0, [rdx + cdf_i]
    movdqu  [r12 + cdf_i], xmm0
  %assign cdf_i cdf_i + 16
%endrep
%endmacro

; CDF_LONG next: the rest of a match of more than 64 octets (esi its length, rdx its source, r12 its place).
; Clobbers rcx, rdx, rdi, xmm0; rax, the next symbol's entry, stays.
%macro CDF_LONG 1
    lea     rdi, [r12 + rsi]                ; its end
%%step:
    movdqu  xmm0, [rdx + 64]
    movdqu  [r12 + 64], xmm0
    movdqu  xmm0, [rdx + 80]
    movdqu  [r12 + 80], xmm0
    add     rdx, 32
    add     r12, 32
    lea     rcx, [r12 + 64]
    cmp     rcx, rdi
    jb      %%step
    mov     r12, rdi
    jmp     %1
%endmacro

; CDF_LOOP joined: the loop over a block's symbols with BMI2, for a table whose literals are joined (1) or not (0).
; Leaves by .fast_out (the input's or the output's end), .block_done, or .bad. Every bit it needs is there after
; one refill: a symbol takes 48 at most, and the 11 for the next one's entry are among the 64 that a refill puts
; in rbx.
%macro CDF_LOOP 1
    mov     r9d, [r13 + cdf.root]
    mov     r8d, 56
    CDF_REFILL
    bzhi    eax, ebx, r9d
    mov     eax, [r13 + cdf.lit + rax * 4]
    jmp     %%symbol
align 32
%%next:
    CDF_REFILL
%%symbol:                                   ; eax = its entry
    CD_BRANCH 11
    test    eax, CDF_E_OTHER
    jnz     %%other
    bzhi    rsi, rbx, rax                   ; (the count is the entry's lowest octet)
    shrx    rbx, rbx, rax
    sub     ebp, eax
    movzx   ecx, ah
    shrx    rsi, rsi, rcx                   ; the length's extra bits (the count: ah's low six bits)
%if %1
    shr     ecx, 6                          ; a literal before it: written whether it is one or not, and the
    rorx    edx, eax, 16                    ;  match written over it if not
    mov     [r12], dl
    add     r12, rcx
%endif
    shr     eax, 24
    lea     esi, [rsi + rax + 3]
    movzx   ecx, bl
    mov     ecx, [r13 + cdf.dist + rcx * 4]
    CD_BRANCH 12
    test    ecx, CDF_E_OTHER
    jnz     %%distance_other
%%distance:
    bzhi    rdi, rbx, rcx
    shrx    rbx, rbx, rcx
    sub     ebp, ecx
    movzx   edx, ch
    shrx    rdi, rdi, rdx
    shr     ecx, 16
    add     edi, ecx
    bzhi    eax, ebx, r9d                   ; the next symbol's entry, before the refill
    mov     eax, [r13 + cdf.lit + rax * 4]
    mov     rdx, r12
    sub     rdx, rdi
    CD_BRANCH 9
    cmp     rdx, r10
    jb      .bad                            ; before the member's first octet
    CD_BRANCH 9
    cmp     edi, 16
    jb      %%near
    CDF_COPY64
    CD_BRANCH 9
    cmp     esi, 64
    ja      %%long
    add     r12, rsi
%%go_on:
    CD_BRANCH 9
    cmp     r14, r15
    jg      %%out
    CD_BRANCH 9
    cmp     r12, r11
    jb      %%next
%%out:
    movzx   ebp, bpl
    jmp     .fast_out
align 16
%%other:
    CD_BRANCH 11
    test    eax, CDF_E_LITERAL
    jz      %%rare
    shrx    rbx, rbx, rax
    sub     ebp, eax
%if %1
    rorx    edx, eax, 16
    mov     [r12], dx                       ; two, the second written over where there is one alone
    shr     eax, 13                         ; CDF_E_PAIR
    and     eax, 1
    lea     r12, [r12 + rax + 1]
%else
    shr     eax, 16
    mov     [r12], al
    inc     r12
%endif
    bzhi    eax, ebx, r9d
    mov     eax, [r13 + cdf.lit + rax * 4]
    CD_BRANCH 5
    jmp     %%go_on
align 16
%%long:
    CDF_LONG %%go_on
align 16
%%near:
    ; a distance under 16: 16 octets of its period at once, the others from a whole number of periods back
    add     rsi, r12                        ; the match's end
    lea     rcx, [rel cdf_period_back]
    movzx   ecx, byte [rcx + rdi]
    neg     rcx
    add     rcx, r12
    shl     edi, 4
    movdqu  xmm0, [rdx]
    lea     rdx, [rel cdf_periods]
    pshufb  xmm0, [rdx + rdi]
    movdqu  [r12], xmm0
    add     r12, 16
%%near_step:
    cmp     r12, rsi
    jae     %%near_done
    movdqu  xmm0, [rcx + 16]
    movdqu  [r12], xmm0
    add     rcx, 16
    add     r12, 16
    jmp     %%near_step
%%near_done:
    mov     r12, rsi
    jmp     %%go_on
%%rare:
    cmp     eax, CDF_E_NONE
    jae     %%no_table
    shrx    rbx, rbx, rax                   ; the first table's bits taken, the second one's index after them
    sub     ebp, eax
    movzx   ecx, ah
    and     ecx, 15
    bzhi    ecx, ebx, ecx
    shr     eax, 16
    add     eax, ecx
    mov     eax, [r13 + cdf.lit + rax * 4]
    jmp     %%symbol
%%no_table:
    cmp     eax, CDF_E_END
    jb      .bad
    shrx    rbx, rbx, rax
    sub     ebp, eax
    movzx   ebp, bpl
    jmp     .block_done
%%distance_other:
    cmp     ecx, CDF_E_NONE
    jae     .bad
    shrx    rbx, rbx, rcx
    sub     ebp, ecx
    movzx   eax, ch
    and     eax, 15
    bzhi    eax, ebx, eax
    shr     ecx, 16
    add     ecx, eax
    mov     ecx, [r13 + cdf.dist + rcx * 4] ; (a distance always: a code that has second tables is whole, and symbols 30
    jmp     %%distance                      ;  and 31 are only in the fixed one, which has none)
%endmacro

; CDF_LOOP_V1 joined: the same loop for processors without BMI2: the shifts' counts in cl, the lowest bits by a table
; of masks, and no pshufb.
%macro CDF_LOOP_V1 1
    mov     r9d, [r13 + cdf.mask]
    lea     r8, [rel cdf_masks]
    CDF_REFILL_V1
    mov     eax, ebx
    and     eax, r9d
    mov     eax, [r13 + cdf.lit + rax * 4]
    jmp     %%symbol
align 32
%%next:
    CDF_REFILL_V1
%%symbol:                                   ; eax = its entry
    mov     ecx, eax
    CD_BRANCH 11
    test    eax, CDF_E_OTHER
    jnz     %%other
    mov     rsi, rbx
    shr     rbx, cl
    sub     ebp, eax
    movzx   edx, al
    and     rsi, [r8 + rdx * 8]
    movzx   ecx, ah
    shr     rsi, cl                         ; the length's extra bits (the count: cl's low six bits)
%if %1
    shr     ecx, 6                          ; a literal before it, as in the other loop
    mov     edx, eax
    shr     edx, 16
    mov     [r12], dl
    add     r12, rcx
%endif
    shr     eax, 24
    lea     esi, [rsi + rax + 3]            ; the length
    movzx   ecx, bl
    mov     ecx, [r13 + cdf.dist + rcx * 4]
    CD_BRANCH 12
    test    ecx, CDF_E_OTHER
    jnz     %%distance_other
%%distance:
    mov     rdi, rbx
    shr     rbx, cl
    sub     ebp, ecx
    movzx   edx, cl
    and     rdi, [r8 + rdx * 8]
    mov     edx, ecx
    movzx   ecx, ch
    shr     rdi, cl
    shr     edx, 16
    add     edi, edx                        ; the distance
    mov     eax, ebx
    and     eax, r9d
    mov     eax, [r13 + cdf.lit + rax * 4]
    mov     rdx, r12
    sub     rdx, rdi
    CD_BRANCH 9
    cmp     rdx, r10
    jb      .bad
    CD_BRANCH 9
    cmp     edi, 16
    jb      %%near
    CDF_COPY64
    CD_BRANCH 9
    cmp     esi, 64
    ja      %%long
    add     r12, rsi
%%go_on:
    CD_BRANCH 9
    cmp     r14, r15
    jg      %%out
    CD_BRANCH 9
    cmp     r12, r11
    jb      %%next
%%out:
    movzx   ebp, bpl
    jmp     .fast_out
align 16
%%other:
    CD_BRANCH 11
    test    eax, CDF_E_LITERAL
    jz      %%rare
    shr     rbx, cl
    sub     ebp, eax
    shr     ecx, 16
%if %1
    mov     [r12], cx
    shr     eax, 13
    and     eax, 1
    lea     r12, [r12 + rax + 1]
%else
    mov     [r12], cl
    inc     r12
%endif
    mov     eax, ebx
    and     eax, r9d
    mov     eax, [r13 + cdf.lit + rax * 4]
    CD_BRANCH 5
    jmp     %%go_on
align 16
%%long:
    CDF_LONG %%go_on
align 16
%%near:
    ; a distance under 16: the first 16 octets one by one, the others from a whole number of periods back
    add     rsi, r12
    lea     rcx, [rel cdf_period_back]
    movzx   ecx, byte [rcx + rdi]
    neg     rcx
    add     rcx, r12
    lea     rdi, [r12 + 16]
%%near_octet:
    movzx   r9d, byte [rdx]
    mov     [r12], r9b
    inc     rdx
    inc     r12
    cmp     r12, rdi
    jb      %%near_octet
    mov     r9d, [r13 + cdf.mask]
%%near_step:
    cmp     r12, rsi
    jae     %%near_done
    movdqu  xmm0, [rcx + 16]
    movdqu  [r12], xmm0
    add     rcx, 16
    add     r12, 16
    jmp     %%near_step
%%near_done:
    mov     r12, rsi
    jmp     %%go_on
%%rare:
    cmp     eax, CDF_E_NONE
    jae     %%no_table
    shr     rbx, cl
    sub     ebp, eax
    movzx   ecx, ah
    and     ecx, 15
    mov     ecx, [r8 + rcx * 8]
    and     ecx, ebx
    shr     eax, 16
    add     eax, ecx
    mov     eax, [r13 + cdf.lit + rax * 4]
    jmp     %%symbol
%%no_table:
    cmp     eax, CDF_E_END
    jb      .bad
    shr     rbx, cl
    sub     ebp, eax
    movzx   ebp, bpl
    jmp     .block_done
%%distance_other:
    cmp     ecx, CDF_E_NONE
    jae     .bad
    shr     rbx, cl
    sub     ebp, ecx
    movzx   eax, ch
    and     eax, 15
    mov     eax, [r8 + rax * 8]
    and     eax, ebx
    shr     ecx, 16
    add     ecx, eax
    mov     ecx, [r13 + cdf.dist + rcx * 4] ; (a distance always, as in the other loop)
    jmp     %%distance
%endmacro

; -----------------------------------------------------------------------------
; ha_coding_deflate: rdi = a decoder begun for gzip or deflate, rsi = httpasm_decoder_io -> eax =
;   HTTPASM_DECODER_INPUT, _OUTPUT or _DONE, or a negated HTTPASM_ERROR_CODING_*; the io moved on.
;   httpasm_decoder_decode's contract (compress/coding.asm). Reads only the input given, writes only the room
;   given. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_coding_deflate:function hidden (ha_coding_deflate.end - ha_coding_deflate)
align 16
ha_coding_deflate:
    CD_ENTER CDF_FRAME
    mov     qword [rsp + cdff.direct], 0    ; (and .stale)

.turn:
    ; ---- what stands decoded in the window goes to the caller first, as far as its room does
    mov     rdx, [r13 + cd.pos]
    mov     rsi, [r13 + cd.from]
    sub     rdx, rsi
    jz      .handed
    mov     rax, [rsp + cf.out_end]
    mov     rdi, [rsp + cf.out]
    sub     rax, rdi
    jz      .full
    cmp     rdx, rax
    cmova   rdx, rax
    add     [r13 + cd.from], rdx
    add     [r13 + cd.total], rdx
    add     [rsp + cf.out], rdx
    lea     rsi, [r13 + cdf.window + rsi]
    cmp     dword [r13 + cdf.format], CDF_WRAP_ZLIB
    jb      .hand_on
    je      .hand_on_zlib
    mov     ecx, [r13 + cd.check]
    call    ha_crc32_copy                   ; (the check and the copy in one pass)
    mov     [r13 + cd.check], eax
    jmp     .turn
.hand_on_zlib:
    push    rdi
    push    rsi
    push    rdx
    sub     rsp, 8
    mov     rdi, rsi
    mov     rsi, rdx
    mov     edx, [r13 + cd.check]
    call    ha_adler32
    mov     [r13 + cd.check], eax
    add     rsp, 8
    pop     rdx
    pop     rsi
    pop     rdi
.hand_on:
    call    ha_coding_copy
    jmp     .turn

.handed:
    cmp     dword [rsp + cf.starved], 0
    jne     .hungry
    mov     eax, [r13 + cd.state]
    cmp     eax, CDF_BLOCK
    jae     .in_blocks
    cmp     eax, CDF_ZLIB
    je      .zlib
    cmp     eax, CDF_EXTRA_LENGTH
    jb      .gzip
    je      .extra_length
    cmp     eax, CDF_NAME
    jb      .extra
    je      .name
    jmp     .header_check
.in_blocks:
    cmp     eax, CDF_TRAILER
    jb      .region
    je      .trailer
    cmp     eax, CDF_DONE
    je      .done
    mov     eax, [r13 + cd.error]           ; CD_FAILED
    jmp     .return

.region:
    ; ---- where the next octets go: straight into the caller's room when it is large and holds what a distance
    ; may reach - all of the member so far, or its last 32 KiB -, else into the window
    mov     rdi, [rsp + cf.out]
    mov     rcx, [rsp + cf.out_end]
    sub     rcx, rdi
    cmp     rcx, CDF_DIRECT_LEAST
    jb      .to_window
    mov     rdx, rdi
    sub     rdx, [rsp + cf.out_start]       ; what this call gave out: all of a member that began in it, or more
    mov     rax, [r13 + cd.total]
    cmp     rax, rdx
    jbe     .to_room
    cmp     rdx, CDF_HISTORY
    jb      .to_window
    mov     rax, rdx
.to_room:
    mov     dword [rsp + cdff.direct], 1
    mov     r12, rdi
    mov     r10, rdi
    sub     r10, rax
    lea     r11, [rdi + rcx - CD_SLACK]
    jmp     .run

.to_window:
    cmp     dword [rsp + cdff.stale], 0
    je      .window_holds
    call    .bring_back
.window_holds:
    mov     rax, [r13 + cd.pos]
    cmp     rax, CDF_WINDOW_SIZE - CDF_ROOM_LEAST
    jbe     .window_room
    ; the last 32 KiB (or the member's fewer) to the window's start. They come from 31 KiB up at the least, so
    ; what is written never reaches what is still to be read
    mov     rdx, rax
    sub     rdx, [r13 + cd.base]
    mov     ecx, CDF_HISTORY
    cmp     rdx, rcx
    cmova   rdx, rcx
    lea     rsi, [r13 + cdf.window + rax]
    sub     rsi, rdx
    lea     rdi, [r13 + cdf.window]
    mov     qword [r13 + cd.base], 0
    mov     [r13 + cd.pos], rdx
    mov     [r13 + cd.from], rdx
    call    ha_coding_copy
    mov     rax, [r13 + cd.pos]
.window_room:
    lea     r12, [r13 + cdf.window + rax]
    mov     r10, [r13 + cd.base]
    lea     r10, [r13 + cdf.window + r10]
    ; as many octets as the room takes and no more: what is decoded and handed on at once is still in the
    ; processor's nearest cache
    mov     rcx, [rsp + cf.out_end]
    sub     rcx, [rsp + cf.out]
    mov     edx, CDF_RUN_LEAST
    cmp     rcx, rdx
    cmovb   rcx, rdx
    mov     edx, CDF_WINDOW_SIZE
    sub     rdx, rax
    cmp     rcx, rdx
    cmova   rcx, rdx
    lea     r11, [r12 + rcx]
.run:
    mov     eax, [r13 + cd.state]
    cmp     eax, CDF_SYMBOLS
    je      .symbols
    cmp     eax, CDF_STORED_LENGTH
    jb      .block
    je      .stored_length
    cmp     eax, CDF_COUNTS
    jb      .stored
    je      .counts
    cmp     eax, CDF_CLENS
    je      .clens
    jmp     .lens

; .bring_back: the member's last octets, 32 KiB at the most, from the caller's room to the window: they were
; decoded there, and the room is the caller's again once the call returns. Called from the body, whose frame is
; at rsp + 8. Clobbers what ha_coding_copy does.
.bring_back:
    mov     dword [rsp + 8 + cdff.stale], 0
    mov     rdx, [r13 + cd.total]
    mov     ecx, CDF_HISTORY
    cmp     rdx, rcx
    cmova   rdx, rcx
    mov     qword [r13 + cd.base], 0
    mov     [r13 + cd.pos], rdx
    mov     [r13 + cd.from], rdx
    mov     rsi, [rsp + 8 + cf.out]
    sub     rsi, rdx
    lea     rdi, [r13 + cdf.window]
    jmp     ha_coding_copy

.starved:
    mov     dword [rsp + cf.starved], 1
.stop:
    ; ---- the blocks' reader stops, r12 past what it wrote
    cmp     dword [rsp + cdff.direct], 0
    jne     .stop_direct
    lea     rcx, [r13 + cdf.window]
    sub     r12, rcx
    mov     [r13 + cd.pos], r12
    jmp     .turn
.stop_direct:
    ; (in the caller's room already: only the check is left to make)
    mov     dword [rsp + cdff.direct], 0
    mov     dword [rsp + cdff.stale], 1
    mov     rsi, [rsp + cf.out]
    mov     rdx, r12
    sub     rdx, rsi
    mov     [rsp + cf.out], r12
    add     [r13 + cd.total], rdx
    cmp     dword [r13 + cdf.format], CDF_WRAP_ZLIB
    jb      .turn
    je      .check_zlib
    mov     edi, [r13 + cd.check]
    call    ha_crc32
    mov     [r13 + cd.check], eax
    jmp     .turn
.check_zlib:
    mov     rdi, rsi
    mov     rsi, rdx
    mov     edx, [r13 + cd.check]
    call    ha_adler32
    mov     [r13 + cd.check], eax
    jmp     .turn

.bad:
    ; (what came before the fault is whole, and is handed on first)
    mov     dword [r13 + cd.error], -HTTPASM_ERROR_CODING_DATA
    mov     dword [r13 + cd.state], CD_FAILED
    xor     ebx, ebx
    xor     ebp, ebp
    jmp     .stop

.block_done:
    cmp     dword [r13 + cdf.final], 0
    je      .block
    ; the last block's end: the rest of its octet means nothing, and the whole octets read ahead go back to the
    ; input. They came with this call: what an earlier one left in rbx was the beginning of something that
    ; ended since
    mov     dword [r13 + cd.state], CDF_TRAILER
    shr     ebp, 3
    sub     r14, rbp
    xor     ebp, ebp
    xor     ebx, ebx
    jmp     .stop

.block:
    ; ---- a block's header (3.2.3): BFINAL, BTYPE
    mov     dword [r13 + cd.state], CDF_BLOCK
    mov     ecx, 3
    call    .need
    jc      .starved
    mov     eax, ebx
    and     eax, 1
    mov     [r13 + cdf.final], eax
    mov     eax, ebx
    shr     eax, 1
    and     eax, 3
    shr     rbx, 3
    sub     ebp, 3
    cmp     eax, 1
    ja      .coded
    je      .fixed

    ; ---- a stored block (3.2.4): the rest of the octet passed over, LEN, NLEN, then LEN octets as they are
    mov     ecx, ebp
    and     ecx, 7
    shr     rbx, cl
    sub     ebp, ecx
.stored_length:
    mov     dword [r13 + cd.state], CDF_STORED_LENGTH
    mov     ecx, 32
    call    .need
    jc      .starved
    movzx   eax, bx
    mov     ecx, ebx
    shr     ecx, 16
    xor     ecx, 0xFFFF
    cmp     eax, ecx
    jne     .bad
    mov     [r13 + cdf.left], eax
    shr     ebp, 3                          ; (whole octets: what was read past NLEN goes back)
    sub     ebp, 4
    sub     r14, rbp
    xor     ebp, ebp
    xor     ebx, ebx
.stored:
    mov     dword [r13 + cd.state], CDF_STORED
    mov     edx, [r13 + cdf.left]
    test    edx, edx
    jz      .block_done
    mov     rax, [rsp + cf.in_end]
    sub     rax, r14
    jz      .starved
    cmp     rdx, rax
    cmova   rdx, rax
    mov     rax, r11
    sub     rax, r12
    jbe     .stop
    cmp     rdx, rax
    cmova   rdx, rax
    sub     [r13 + cdf.left], edx
    mov     rdi, r12
    mov     rsi, r14
    add     r12, rdx
    add     r14, rdx
    call    ha_coding_copy                  ; (keeps r8-r11)
    jmp     .stored

.coded:
    cmp     eax, 3
    je      .bad                            ; BTYPE 3: reserved
.counts:
    ; ---- a dynamic block's header (3.2.7): HLIT, HDIST, HCLEN, and the first of the code length code's lengths,
    ; of which there are four at the least: the 18 others then fit in one refill
    mov     dword [r13 + cd.state], CDF_COUNTS
    mov     ecx, 17
    call    .need
    jc      .starved
    mov     eax, ebx
    and     eax, 31
    cmp     eax, 286 - 257
    ja      .bad                            ; (zlib: "too many length or distance symbols")
    add     eax, 257
    mov     [r13 + cdf.literals], eax
    mov     ecx, ebx
    shr     ecx, 5
    and     ecx, 31
    cmp     ecx, 30 - 1
    ja      .bad
    lea     eax, [rax + rcx + 1]
    mov     [r13 + cdf.lengths], eax
    mov     eax, ebx
    shr     eax, 10
    and     eax, 15
    add     eax, 4
    mov     [r13 + cdf.hclen], eax
    pxor    xmm0, xmm0
    movdqu  [r13 + cdf.lens], xmm0
    movdqu  [r13 + cdf.lens + 16], xmm0
    mov     eax, ebx
    shr     eax, 14
    and     eax, 7
    mov     [r13 + cdf.lens + 16], al       ; (the first in cdf_clen_order is 16's)
    shr     rbx, 17
    sub     ebp, 17
.clens:
    mov     dword [r13 + cd.state], CDF_CLENS
    mov     ecx, [r13 + cdf.hclen]
    lea     ecx, [rcx + rcx * 2 - 3]
    call    .need
    jc      .starved
    sub     ebp, ecx
    lea     rdx, [rel cdf_clen_order]
    mov     ecx, 1
.clen:
    movzx   esi, byte [rdx + rcx]
    mov     eax, ebx
    and     eax, 7
    shr     rbx, 3
    mov     [r13 + cdf.lens + rsi], al
    inc     ecx
    cmp     ecx, [r13 + cdf.hclen]
    jb      .clen
    lea     rdi, [r13 + cdf.dist]
    lea     rsi, [r13 + cdf.lens]
    mov     edx, 20
    lea     rcx, [rel cdf_clen_symbols]
    mov     r8d, CDF_CLEN_ROOT
    mov     r9d, CDF_WHOLE
    call    .build
    jc      .bad
    mov     dword [r13 + cdf.have], 0
.lens:
    ; ---- the literals' and lengths' code's lengths and the distances', one run of both: 0 to 15 a length, 16 the
    ; one before it 3 to 6 times (2 bits), 17 zeros 3 to 10 times (3), 18 zeros 11 to 138 times (7)
    mov     dword [r13 + cd.state], CDF_LENS
    mov     r8d, [r13 + cdf.have]
    mov     r9d, [r13 + cdf.lengths]
.len:
    cmp     r8d, r9d
    jae     .lens_read
    mov     ecx, 14                         ; (a code of 7 bits and 7 more: fewer may do at the input's end)
    call    .need
    mov     eax, ebx
    and     eax, (1 << CDF_CLEN_ROOT) - 1
    mov     eax, [r13 + cdf.dist + rax * 4]
    movzx   ecx, al
    cmp     ecx, ebp
    ja      .lens_starved
    mov     edx, eax
    shr     edx, 16
    cmp     edx, 16
    jae     .len_repeat
    shr     rbx, cl
    sub     ebp, ecx
    mov     [r13 + cdf.lens + r8], dl
    inc     r8d
    jmp     .len
.len_repeat:
    mov     rsi, rbx
    shr     rsi, cl                         ; the repeat's extra bits
    mov     eax, 0                          ; (its length; mov, as the next compare's flags are wanted twice)
    cmp     edx, 17
    ja      .len_zeros_far
    jb      .len_previous
    and     esi, 7
    add     esi, 3
    add     ecx, 3
    jmp     .len_run
.len_zeros_far:
    and     esi, 127
    add     esi, 11
    add     ecx, 7
    jmp     .len_run
.len_previous:
    test    r8d, r8d
    jz      .bad                            ; none before it
    movzx   eax, byte [r13 + cdf.lens + r8 - 1]
    and     esi, 3
    add     esi, 3
    add     ecx, 2
.len_run:
    cmp     ecx, ebp
    ja      .lens_starved
    lea     edx, [r8 + rsi]
    cmp     edx, r9d
    ja      .bad                            ; past the last
    shr     rbx, cl
    sub     ebp, ecx
    lea     rdi, [r13 + cdf.lens + r8]
    mov     r8d, edx
    mov     ecx, esi
    rep     stosb
    jmp     .len
.lens_starved:
    mov     [r13 + cdf.have], r8d
    jmp     .starved
.lens_read:
    cmp     byte [r13 + cdf.lens + 256], 0
    je      .bad                            ; no code for the end of the block
    ; the distances' lengths to a place of their own, zeros after them and after the others: .build takes 32 and 288
    mov     eax, [r13 + cdf.literals]
    pxor    xmm2, xmm2
    movdqu  [r13 + cdf.lens + r9], xmm2
    movdqu  [r13 + cdf.lens + r9 + 16], xmm2
    movdqu  xmm0, [r13 + cdf.lens + rax]
    movdqu  xmm1, [r13 + cdf.lens + rax + 16]
    movdqu  [r13 + cdf.dist_lens], xmm0
    movdqu  [r13 + cdf.dist_lens + 16], xmm1
    movdqu  [r13 + cdf.lens + rax], xmm2
    movdqu  [r13 + cdf.lens + rax + 16], xmm2
    lea     rdi, [r13 + cdf.dist]
    lea     rsi, [r13 + cdf.dist_lens]
    mov     edx, 32
    lea     rcx, [rel cdf_distances]
    mov     r8d, CDF_DIST_ROOT
    xor     r9d, r9d
    call    .build
    jc      .bad
    lea     rdi, [r13 + cdf.lit]            ; (second: .join wants what .build leaves of this one)
    lea     rsi, [r13 + cdf.lens]
    mov     edx, 288
    lea     rcx, [rel cdf_literals]
    mov     r8d, CDF_ROOT
    mov     r9d, CDF_SHRINKS
    call    .build
    jc      .bad
    mov     dword [r13 + cdf.joined], 0
    mov     qword [r13 + cdf.until_join], CDF_JOIN_AFTER
.tables_made:
    mov     [r13 + cdf.root], eax
    mov     ecx, eax
    mov     eax, 1
    shl     eax, cl
    dec     eax
    mov     [r13 + cdf.mask], eax
    mov     dword [r13 + cd.state], CDF_SYMBOLS
    jmp     .symbols
.fixed:
    ; ---- a block in the fixed codes: their tables, ready made, to where the loops read them
    lea     rsi, [rel cdf_fixed_literals]
    lea     rdi, [r13 + cdf.lit]
    mov     edx, 4 << CDF_FIXED_ROOT
    call    ha_coding_copy
    lea     rsi, [rel cdf_fixed_distances]
    lea     rdi, [r13 + cdf.dist]
    mov     edx, 1 << (CDF_DIST_ROOT - 5)   ; (once for each value of the bits after a code's five)
.fixed_distances:
%assign cdf_i 0
%rep 8
    movdqu  xmm0, [rsi + cdf_i]
    movdqu  [rdi + cdf_i], xmm0
  %assign cdf_i cdf_i + 16
%endrep
    add     rdi, 32 * 4
    dec     edx
    jnz     .fixed_distances
    mov     dword [r13 + cdf.joined], 1     ; (.build made nothing for .join: they stay as they are)
    mov     eax, CDF_FIXED_ROOT
    jmp     .tables_made

.symbols:
    ; ---- a block's symbols: the fast loop while 8 octets of input can be read and the output is short of where to
    ; stop, one symbol with every bound looked at where they cannot
    cmp     r12, r11
    jae     .stop
    mov     r15, [rsp + cf.in_end]          ; (here, not once a call: a block's loop may have had it nearer)
    sub     r15, 8
    cmp     r14, r15
    jg      .careful
    mov     [rsp + cdff.from], r14
    cmp     dword [r13 + cdf.joined], 0
    jne     .fast_joined
    ; not joined yet: the loop runs no further than to where that is to be done
    mov     rax, r15
    sub     rax, r14
    cmp     rax, [r13 + cdf.until_join]
    jle     .fast
    mov     r15, r14
    add     r15, [r13 + cdf.until_join]
.fast:
    HA_CPU_PICK1 HTTPASM_CPU_BMI2, .fast_bmi2
    jmp     .fast_v1
.fast_joined:
    HA_CPU_PICK1 HTTPASM_CPU_BMI2, .fast_joined_bmi2
    jmp     .fast_joined_v1
align 32
.fast_bmi2:
    CDF_LOOP 0
align 32
.fast_joined_bmi2:
    CDF_LOOP 1
align 32
.fast_v1:
    CDF_LOOP_V1 0
align 32
.fast_joined_v1:
    CDF_LOOP_V1 1

.fast_out:
    ; (a fast loop's end: no more input for it, enough output, or time to join)
    cmp     dword [r13 + cdf.joined], 0
    jne     .symbols
    mov     rax, r14
    sub     rax, [rsp + cdff.from]
    sub     [r13 + cdf.until_join], rax
    jg      .symbols
    call    .join
    jmp     .symbols

.careful:
    ; ---- one symbol: a match with its distance, or nothing of either. rsi and edx are the bits and their count as
    ; they will be after it, which only a whole symbol makes them
    mov     ecx, 48
    call    .need                           ; (or all there are)
    mov     eax, ebx
    and     eax, [r13 + cdf.mask]
    mov     eax, [r13 + cdf.lit + rax * 4]
    mov     rsi, rbx
    mov     edx, ebp
    test    eax, CDF_E_OTHER
    jz      .c_match
    test    eax, CDF_E_LITERAL
    jnz     .c_literal
    cmp     eax, CDF_E_NONE
    jae     .c_no_table
    movzx   ecx, al
    sub     edx, ecx
    jb      .starved
    shr     rsi, cl
    movzx   ecx, ah
    and     ecx, 15
    mov     edi, 1
    shl     edi, cl
    dec     edi
    and     edi, esi
    shr     eax, 16
    add     eax, edi
    mov     eax, [r13 + cdf.lit + rax * 4]
    test    eax, CDF_E_OTHER
    jz      .c_match
    test    eax, CDF_E_LITERAL
    jz      .c_no_table
.c_literal:
    mov     r9d, eax
    movzx   ecx, al
    sub     edx, ecx
    jb      .c_short
    shr     rsi, cl
    mov     rbx, rsi
    mov     ebp, edx
    mov     edx, eax
    shr     edx, 16
    mov     [r12], dx                       ; (one or two: joined entries are read here too)
    shr     eax, 13
    and     eax, 1
    lea     r12, [r12 + rax + 1]
    jmp     .symbols
.c_no_table:
    movzx   ecx, al
    sub     edx, ecx
    jb      .starved
    cmp     eax, CDF_E_END
    jb      .bad
    shr     rsi, cl
    mov     rbx, rsi
    mov     ebp, edx
    jmp     .block_done
.c_match:
    mov     r9d, eax                        ; (a literal may come first: written once the distance is there)
    movzx   ecx, al
    sub     edx, ecx
    jb      .c_short
    mov     rdi, rsi
    shr     rsi, cl
    lea     r8, [rel cdf_masks]
    and     rdi, [r8 + rcx * 8]
    movzx   ecx, ah
    and     ecx, 31
    shr     rdi, cl
    shr     eax, 24
    lea     edi, [rdi + rax + 3]
    mov     [rsp + cdff.scratch], edi         ; the length
    movzx   ecx, sil
    mov     eax, [r13 + cdf.dist + rcx * 4]
    test    eax, CDF_E_OTHER
    jz      .c_distance
    movzx   ecx, al
    sub     edx, ecx
    jb      .c_short
    cmp     eax, CDF_E_NONE
    jae     .c_distance_none
    shr     rsi, cl
    movzx   ecx, ah
    and     ecx, 15
    mov     edi, 1
    shl     edi, cl
    dec     edi
    and     edi, esi
    shr     eax, 16
    add     eax, edi
    mov     eax, [r13 + cdf.dist + rax * 4] ; (a distance always, as in the loops)
    jmp     .c_distance
.c_distance_none:
    ; (a literal joined to such a match is one of the octets before the fault)
    call    .c_literal_first
    jmp     .bad
.c_distance:
    movzx   ecx, al
    sub     edx, ecx
    jb      .c_short
    mov     rdi, rsi
    shr     rsi, cl
    and     rdi, [r8 + rcx * 8]
    movzx   ecx, ah
    shr     rdi, cl
    shr     eax, 16
    add     edi, eax                        ; the distance
    mov     rbx, rsi
    mov     ebp, edx
    call    .c_literal_first
    mov     rsi, r12
    sub     rsi, rdi
    cmp     rsi, r10
    jb      .bad
    mov     ecx, [rsp + cdff.scratch]
    mov     rdi, r12
    rep     movsb                           ; (octet by octet: what a match that reaches into itself means)
    mov     r12, rdi
    jmp     .symbols
.c_short:
    ; the input ends inside what an entry stands for, r9d. If that is two symbols, the first is a literal, which may be
    ; all there: it goes out, so that a body cut short gives all the content it has
    mov     eax, CDF_E_LITERAL
    mov     ecx, CDF_E_PAIR
    test    r9d, CDF_E_OTHER
    cmovnz  eax, ecx
    test    r9d, eax
    jz      .starved
    shr     r9d, 16
    movzx   eax, r9b
    movzx   ecx, byte [r13 + cdf.lens + rax]        ; (what its code's length was read to)
    cmp     ebp, ecx
    jb      .starved
    sub     ebp, ecx
    shr     rbx, cl
    mov     [r12], al
    inc     r12
    jmp     .symbols
; .c_literal_first: r9d = a match's entry -> the literal joined before it written, if there is one. Clobbers rcx, r9.
.c_literal_first:
    mov     ecx, r9d
    shr     ecx, 16
    mov     [r12], cl
    shr     r9d, 14
    and     r9d, 1
    add     r12, r9
    ret

    CD_NEED

; -----------------------------------------------------------------------------
; .build: the table of a prefix code (RFC 1951 3.2.2) from its symbols' code lengths. rdi = the table; rsi = the
;   lengths, an octet each (0: no code; 15 at most); edx = how many, a multiple of 4, 288 at most; rcx = the
;   symbols' entries without their codes' lengths; r8d = the bits the first table is read by; r9d = CDF_SHRINKS,
;   CDF_WHOLE -> CF clear and eax = the bits the first table is read by; or CF set for lengths that no code has.
;   Without CDF_WHOLE zlib's two exceptions hold: no code at all, and one code of one bit, whose other bit then
;   is no code. Leaves cdf.counts, .sorted and .codes as .join wants them. Clobbers rax, rcx, rdx, rsi, rdi, r8,
;   r9, xmm0-xmm3; keeps r10, r11.
;
;   A code's first bit is the lowest of the table's index, so the places of a code of n bits lie 2^n apart.
;   Writing them all would cost each code as many stores; instead (libdeflate's way) the table is made as if it
;   were read by one bit, then by two, and so on: the codes of that length get one entry each, and what is there
;   is doubled for the next.
; -----------------------------------------------------------------------------
.build:
    push    rbx
    push    rbp
    push    r10
    push    r11
    push    r12
    push    r14
    push    r15
    push    r9
    push    r8
    push    rdi
    mov     r12, rcx
    ; the symbols of each length counted, in four quarters side by side: in one row each count would wait until the
    ; one before it is stored, and most symbols have the length of their neighbour
    lea     r9, [r13 + cdf.lanes]
    pxor    xmm0, xmm0
%assign cdf_i 0
%rep 8
    movdqu  [r9 + cdf_i], xmm0
  %assign cdf_i cdf_i + 16
%endrep
    shr     edx, 2                          ; a quarter's symbols
    mov     r10, rsi
    lea     r11, [rsi + rdx]
    lea     r14, [rsi + rdx * 2]
    lea     r15, [r11 + rdx * 2]
    xor     ecx, ecx
.b_count:
    movzx   eax, byte [r10 + rcx]
    movzx   ebx, byte [r11 + rcx]
    movzx   ebp, byte [r14 + rcx]
    movzx   esi, byte [r15 + rcx]
    inc     word [r9 + rax * 2]
    inc     word [r9 + 32 + rbx * 2]
    inc     word [r9 + 64 + rbp * 2]
    inc     word [r9 + 96 + rsi * 2]
    inc     ecx
    cmp     ecx, edx
    jb      .b_count
    movdqu  xmm0, [r9]
    movdqu  xmm1, [r9 + 16]
%assign cdf_i 32
%rep 3
    movdqu  xmm2, [r9 + cdf_i]
    movdqu  xmm3, [r9 + cdf_i + 16]
    paddw   xmm0, xmm2
    paddw   xmm1, xmm3
  %assign cdf_i cdf_i + 32
%endrep
    movdqu  [r13 + cdf.counts], xmm0
    movdqu  [r13 + cdf.counts + 16], xmm1
    mov     ebp, 15
.b_longest:
    cmp     word [r13 + cdf.counts + rbp * 2], 0
    jne     .b_places
    dec     ebp
    jnz     .b_longest
    ; no codes at all: a table that knows none
    test    dword [rsp + 16], CDF_WHOLE
    jnz     .b_refused
    pop     rdi
    mov     ecx, [rsp]
    mov     edx, 1
    shl     edx, cl
    mov     ecx, edx
    mov     eax, CDF_E_NONE | CDF_E_OTHER | 1
    rep     stosd
    jmp     .b_made
.b_places:
    ; how many codes of each length there can still be once the shorter ones have theirs: two of one bit, and twice as
    ; many a bit further. The codes there are may not be more, nor in the end fewer but where zlib takes that
    mov     eax, 1
    mov     ecx, 1
.b_place:
    add     eax, eax
    movzx   ebx, word [r13 + cdf.counts + rcx * 2]
    sub     eax, ebx
    js      .b_refused
    inc     ecx
    cmp     ecx, ebp
    jbe     .b_place
    test    eax, eax
    jz      .b_whole
    test    dword [rsp + 16], CDF_WHOLE
    jnz     .b_refused
    cmp     ebp, 1
    jne     .b_refused
    ; one code, of one bit: 0 is the symbol, 1 is nothing
    xor     eax, eax
.b_only:
    cmp     byte [r10 + rax], 0
    jne     .b_only_found
    inc     eax
    jmp     .b_only
.b_only_found:
    mov     eax, [r12 + rax * 4]
    add     eax, 0x101
    pop     rdi
    mov     ecx, [rsp]
    mov     edx, 4
    shl     edx, cl
    add     rdx, rdi
.b_only_entry:
    mov     [rdi], eax
    mov     dword [rdi + 4], CDF_E_NONE | CDF_E_OTHER | 1
    add     rdi, 8
    cmp     rdi, rdx
    jb      .b_only_entry
.b_made:
    pop     rax
    pop     r9
    clc
    jmp     .b_return
.b_whole:
    ; the symbols in the order of their codes: by length, then by value. Where the first of each length and quarter
    ; goes, then every symbol to its place, the quarters side by side again
    xor     eax, eax
    xor     ecx, ecx
.b_firsts:
%assign cdf_i 0
%rep 4
    movzx   edi, word [r9 + rcx * 2 + cdf_i]
    mov     [r9 + rcx * 2 + cdf_i], ax
    add     eax, edi
  %assign cdf_i cdf_i + 32
%endrep
    inc     ecx
    cmp     ecx, 16
    jb      .b_firsts
    lea     rsi, [r13 + cdf.sorted]
    xor     ecx, ecx
.b_sort:
    movzx   eax, byte [r10 + rcx]
    movzx   ebx, word [r9 + rax * 2]
    inc     word [r9 + rax * 2]
    mov     [rsi + rbx * 2], cx
    movzx   eax, byte [r11 + rcx]
    movzx   ebx, word [r9 + 32 + rax * 2]
    inc     word [r9 + 32 + rax * 2]
    lea     edi, [rcx + rdx]
    mov     [rsi + rbx * 2], di
    movzx   eax, byte [r14 + rcx]
    movzx   ebx, word [r9 + 64 + rax * 2]
    inc     word [r9 + 64 + rax * 2]
    add     edi, edx
    mov     [rsi + rbx * 2], di
    movzx   eax, byte [r15 + rcx]
    movzx   ebx, word [r9 + 96 + rax * 2]
    inc     word [r9 + 96 + rax * 2]
    add     edi, edx
    mov     [rsi + rbx * 2], di
    inc     ecx
    cmp     ecx, edx
    jb      .b_sort
    pop     rdi
    pop     r8
    pop     r9
    test    r9d, CDF_SHRINKS
    jz      .b_root
    cmp     r8d, ebp
    cmova   r8d, ebp
.b_root:
    ; the first table: r8d its bits, ebx a code's length, r11d the codes of that length there could be, r10d the
    ; code, its first bit in bit 0
    movzx   eax, word [r13 + cdf.counts]    ; (the symbols without a code stand first)
    lea     r14, [r13 + cdf.sorted + rax * 2]
    xor     r10d, r10d
    mov     ebx, 1
    mov     r11d, 2
.b_length:
    movzx   r15d, word [r13 + cdf.counts + rbx * 2]
    test    r15d, r15d
    jz      .b_longer
    imul    esi, ebx, 0x101
.b_symbol:
    movzx   eax, word [r14]
    mov     [r14 + cdf.codes - cdf.sorted], r10w
    add     r14, 2
    mov     eax, [r12 + rax * 4]
    add     eax, esi
    mov     [rdi + r10 * 4], eax
    ; the next code is one more, its last bit the highest: the last 0 becomes a 1, and the ones after it 0
    lea     edx, [r11 - 1]
    xor     edx, r10d
    jz      .b_last
    bsr     edx, edx
    xor     eax, eax
    bts     eax, edx
    lea     edx, [rax - 1]
    and     r10d, edx
    or      r10d, eax
    dec     r15d
    jnz     .b_symbol
.b_longer:
    inc     ebx
    cmp     ebx, r8d
    ja      .b_seconds
    call    .b_double
    jmp     .b_length
.b_last:
    ; the last code of all: the table doubled up to its size
    cmp     ebx, r8d
    jae     .b_done
    inc     ebx
    call    .b_double
    jmp     .b_last
.b_seconds:
    ; codes longer than the first table's bits: for each beginning a second table, behind what is there, read by as
    ; many bits as its longest code has beyond the first
    mov     ebp, r11d                       ; the entries in use: the first table's
    add     r11d, r11d
    mov     r9d, -1                         ; the beginning the last one was made for
.b_s_length:
    movzx   r15d, word [r13 + cdf.counts + rbx * 2]
    test    r15d, r15d
    jz      .b_s_longer
.b_s_symbol:
    mov     ecx, r8d
    mov     edx, 1
    shl     edx, cl
    dec     edx
    and     edx, r10d
    cmp     edx, r9d
    je      .b_s_entry
    mov     r9d, edx
    mov     [r13 + cdf.second], ebp
    ; its bits: as many as the codes left fill, those of this length first, then the longer ones
    mov     ecx, ebx
    sub     ecx, r8d
    mov     esi, r15d
.b_s_size:
    mov     eax, 1
    shl     eax, cl
    cmp     esi, eax
    jae     .b_s_sized
    inc     ecx
    lea     eax, [r8 + rcx]
    movzx   eax, word [r13 + cdf.counts + rax * 2]
    lea     esi, [rax + rsi * 2]
    jmp     .b_s_size
.b_s_sized:
    mov     esi, ebp
    add     ebp, eax
    shl     esi, 16
    shl     ecx, 8
    lea     esi, [rsi + rcx + CDF_E_OTHER]
    or      esi, r8d
    mov     [rdi + r9 * 4], esi
.b_s_entry:
    movzx   eax, word [r14]
    add     r14, 2
    mov     eax, [r12 + rax * 4]
    mov     ecx, ebx
    sub     ecx, r8d
    imul    edx, ecx, 0x101
    add     eax, edx
    mov     esi, 1
    shl     esi, cl                         ; from one place of the code to its next
    mov     ecx, r8d
    mov     edx, r10d
    shr     edx, cl
    add     edx, [r13 + cdf.second]
.b_s_place:
    mov     [rdi + rdx * 4], eax
    add     edx, esi
    cmp     edx, ebp
    jb      .b_s_place
    lea     edx, [r11 - 1]                  ; the next code, as above
    xor     edx, r10d
    jz      .b_done
    bsr     edx, edx
    xor     eax, eax
    bts     eax, edx
    lea     edx, [rax - 1]
    and     r10d, edx
    or      r10d, eax
    dec     r15d
    jnz     .b_s_symbol
.b_s_longer:
    inc     ebx
    add     r11d, r11d
    jmp     .b_s_length
.b_done:
    mov     eax, r8d
    clc
    jmp     .b_return
.b_refused:
    add     rsp, 24
    stc
.b_return:
    pop     r15
    pop     r14
    pop     r12
    pop     r11
    pop     r10
    pop     rbp
    pop     rbx
    ret
; .b_double: rdi = the table, r11d = its entries so far, 2 or more -> the same again after them, r11d twice as many.
; Clobbers rax, rcx, xmm0.
.b_double:
    lea     ecx, [r11 * 4]
    lea     rax, [rdi + rcx]
    add     r11d, r11d
    sub     ecx, 16
    jb      .b_d_two
.b_d_step:
    movdqu  xmm0, [rdi + rcx]
    movdqu  [rax + rcx], xmm0
    sub     ecx, 16
    jae     .b_d_step
    ret
.b_d_two:
    movq    xmm0, [rdi]
    movq    [rax], xmm0
    ret

; -----------------------------------------------------------------------------
; .join: the literals' entries of cdf.lit joined to what follows them, where both codes are whole in the bits the
;   table is read by: a literal and a length become a match with CDF_E_LITERAL, two literals one entry with
;   CDF_E_PAIR. Wants cdf.counts, .sorted and .codes as .build left them for this table. Clobbers rax, rcx,
;   rdx, rsi, rdi, r8, r9; about 2 KiB of stack.
;
;   For all literals whose codes have one length the entries after them are the same but for the literal's octet:
;   so they are made once for each length, before any entry changes, and then written for each literal.
; -----------------------------------------------------------------------------
%define CDF_JOIN_LEAST 3                    ; a literal's code shorter than this stays as it is: such literals (%define: a %rep asks)
                                            ;  come in runs, and theirs would be the most entries
CDF_JOIN_ROOM   equ 4 << (CDF_ROOT - CDF_JOIN_LEAST + 1)
.join:
    push    rbx
    push    rbp
    push    r10
    push    r11
    push    r12
    push    r14
    push    r15
    sub     rsp, CDF_JOIN_ROOM
    mov     dword [r13 + cdf.joined], 1
    lea     rsi, [r13 + cdf.lit]
    mov     ebx, [r13 + cdf.root]
    xor     ecx, ecx
.j_shortest:
    inc     ecx
    cmp     word [r13 + cdf.counts + rcx * 2], 0
    je      .j_shortest
    sub     ebx, ecx                        ; the longest code of a literal that leaves bits for the shortest
    mov     rdi, rsp
    mov     ebp, CDF_JOIN_LEAST
.j_length:
    cmp     ebp, ebx
    ja      .j_entries
    mov     [r13 + cdf.lanes + rbp * 8], rdi
    cmp     word [r13 + cdf.counts + rbp * 2], 0
    je      .j_longer
    mov     ecx, [r13 + cdf.root]
    sub     ecx, ebp                        ; the bits left
    mov     r9d, 1
    shl     r9d, cl                         ; and what they can be
    imul    r8d, ebp, 0x101
    lea     r12d, [r8 + CDF_E_OTHER + CDF_E_LITERAL]    ; the literal alone
    xor     r10d, r10d
.j_follower:
    mov     eax, [rsi + r10 * 4]
    mov     r11d, r12d
    movzx   edx, ah
    and     edx, 31
    cmp     edx, ecx
    ja      .j_made                         ; its code has more bits than are left
    test    eax, CDF_E_OTHER
    jnz     .j_no_match
    lea     r11d, [rax + r8 + CDF_E_LITERAL]
    jmp     .j_made
.j_no_match:
    test    eax, CDF_E_LITERAL
    jz      .j_made                         ; the end of the block: read on its own
    movzx   edx, al
    and     eax, 0x00FF0000
    shl     eax, 8
    lea     r11d, [r12 + rax + CDF_E_PAIR]
    add     r11d, edx
.j_made:
    mov     [rdi + r10 * 4], r11d
    inc     r10d
    cmp     r10d, r9d
    jb      .j_follower
    lea     rdi, [rdi + r9 * 4]
.j_longer:
    inc     ebp
    jmp     .j_length
.j_entries:
    movzx   eax, word [r13 + cdf.counts]    ; the first symbol with a code of that length
%assign cdf_i 1
%rep CDF_JOIN_LEAST - 1
    movzx   ecx, word [r13 + cdf.counts + cdf_i * 2]
    add     eax, ecx
  %assign cdf_i cdf_i + 1
%endrep
    lea     r14, [r13 + cdf.sorted + rax * 2]
    mov     ebp, CDF_JOIN_LEAST
.j_codes:
    cmp     ebp, ebx
    ja      .j_done
    movzx   r12d, word [r13 + cdf.counts + rbp * 2]
    test    r12d, r12d
    jz      .j_codes_longer
    mov     r15, [r13 + cdf.lanes + rbp * 8]
    mov     ecx, [r13 + cdf.root]
    sub     ecx, ebp
    mov     r9d, 1
    shl     r9, cl
    lea     r15, [r15 + r9 * 4]
    neg     r9                              ; (counted up to 0)
    mov     ecx, ebp
    mov     r8d, 4
    shl     r8d, cl                         ; from one entry of a literal to its next
.j_symbol:
    movzx   eax, word [r14]
    movzx   edx, word [r14 + cdf.codes - cdf.sorted]
    add     r14, 2
    cmp     eax, 256
    jae     .j_symbol_done
    shl     eax, 16
    lea     rdi, [rsi + rdx * 4]
    mov     r10, r9
.j_entry:                                   ; (two at a time: one bit is left at the least)
    mov     r11d, [r15 + r10 * 4]
    or      r11d, eax
    mov     [rdi], r11d
    mov     r11d, [r15 + r10 * 4 + 4]
    or      r11d, eax
    mov     [rdi + r8], r11d
    lea     rdi, [rdi + r8 * 2]
    add     r10, 2
    jnz     .j_entry
.j_symbol_done:
    dec     r12d
    jnz     .j_symbol
.j_codes_longer:
    inc     ebp
    jmp     .j_codes
.j_done:
    add     rsp, CDF_JOIN_ROOM
    pop     r15
    pop     r14
    pop     r12
    pop     r11
    pop     r10
    pop     rbp
    pop     rbx
    ret

.gzip:
    ; ---- a member's header (RFC 1952 2.3): the usual ten octets, with no optional field, at once
    mov     ecx, [r13 + cd.gathered]
    test    ecx, ecx
    jnz     .gzip_octet
    mov     rax, [rsp + cf.in_end]
    sub     rax, r14
    cmp     rax, 10
    jb      .gzip_octet
    cmp     dword [r14], 0x00088B1F         ; ID1, ID2, CM 8, FLG 0
    jne     .gzip_octet
    add     r14, 10
    jmp     .member
.gzip_octet:
    ; one octet of them, ecx its place
    cmp     r14, [rsp + cf.in_end]
    jae     .gzip_cut
    movzx   edx, byte [r14]
    cmp     ecx, 3
    ja      .gzip_passed                    ; MTIME, XFL, OS: nothing to a decoder
    je      .gzip_flags
    lea     rax, [rel cdf_gzip_magic]
    cmp     dl, [rax + rcx]
    je      .gzip_next
    cmp     ecx, 2
    je      .header_bad                     ; a member, by its magic, but not DEFLATE's
    cmp     dword [r13 + cd.members], 0
    je      .header_bad
    jmp     .whole                          ; no member begins here: the last one's end was the stream's, for good
.gzip_flags:
    test    edx, 0xE0
    jnz     .header_bad                     ; a reserved flag (2.3.1.2: "must give an error indication")
    mov     [r13 + cdf.flags], edx
    ; the four octets there were, for FHCRC
    shl     edx, 24
    or      edx, 0x00088B1F
    mov     [r13 + cd.gather], edx
    xor     edi, edi
    lea     rsi, [r13 + cd.gather]
    mov     edx, 4
    call    ha_crc32
    mov     [r13 + cdf.header_check], eax
    mov     ecx, 3
    jmp     .gzip_next
.gzip_passed:
    mov     rsi, r14
    mov     edx, 1
    call    .header_octets
    mov     ecx, [r13 + cd.gathered]
.gzip_next:
    inc     r14
    inc     ecx
    mov     [r13 + cd.gathered], ecx
    cmp     ecx, 10
    jb      .gzip_octet
.fields:
    ; the optional fields, in the order they stand in
    mov     dword [r13 + cd.gathered], 0
    test    dword [r13 + cdf.flags], 4      ; FEXTRA
    jnz     .extra_length
    test    dword [r13 + cdf.flags], 8 | 16 ; FNAME, FCOMMENT
    jnz     .name
    test    dword [r13 + cdf.flags], 2      ; FHCRC
    jnz     .header_check
.member:
    ; ---- a member's data begin
    mov     dword [r13 + cd.gathered], 0
    mov     dword [r13 + cd.check], 0
.data:
    ; no distance reaches what came before them, in the window or in the caller's room
    mov     qword [r13 + cd.total], 0
    mov     rax, [r13 + cd.pos]
    mov     [r13 + cd.base], rax
    mov     dword [rsp + cdff.stale], 0
    mov     dword [r13 + cd.state], CDF_BLOCK
    jmp     .region
.gzip_cut:
    test    ecx, ecx
    jnz     .hungry
    cmp     dword [r13 + cd.members], 0
    jne     .done                           ; whole members, and no octet after them
    jmp     .hungry

.extra_length:
    mov     dword [r13 + cd.state], CDF_EXTRA_LENGTH
    mov     ecx, 2
    call    .gather
    jc      .hungry
    lea     rsi, [r13 + cd.gather]
    mov     edx, 2
    call    .header_octets
    movzx   eax, word [r13 + cd.gather]
    mov     [r13 + cdf.left], eax
    mov     dword [r13 + cd.state], CDF_EXTRA
.extra:
    mov     edx, [r13 + cdf.left]
    mov     rax, [rsp + cf.in_end]
    sub     rax, r14
    cmp     rdx, rax
    cmova   rdx, rax
    sub     [r13 + cdf.left], edx
    mov     rsi, r14
    add     r14, rdx
    call    .header_octets
    cmp     dword [r13 + cdf.left], 0
    jne     .hungry
    and     dword [r13 + cdf.flags], ~4
    jmp     .fields
.name:
    ; the name or the comment: up to its zero
    mov     dword [r13 + cd.state], CDF_NAME
    mov     rsi, r14
    mov     rax, [rsp + cf.in_end]
.name_octet:
    cmp     r14, rax
    jae     .name_cut
    movzx   ecx, byte [r14]
    inc     r14
    test    ecx, ecx
    jnz     .name_octet
    mov     rdx, r14
    sub     rdx, rsi
    call    .header_octets
    mov     eax, [r13 + cdf.flags]          ; the lower of the two flags is off: FNAME's, then FCOMMENT's
    mov     ecx, eax
    and     ecx, 8 | 16
    neg     ecx
    and     ecx, eax
    and     ecx, 8 | 16
    xor     eax, ecx
    mov     [r13 + cdf.flags], eax
    jmp     .fields
.name_cut:
    mov     rdx, r14
    sub     rdx, rsi
    call    .header_octets
    jmp     .hungry
.header_check:
    mov     dword [r13 + cd.state], CDF_HEADER_CHECK
    mov     ecx, 2
    call    .gather
    jc      .hungry
    movzx   eax, word [r13 + cd.gather]
    cmp     ax, [r13 + cdf.header_check]
    je      .member
.header_bad:
    mov     eax, -HTTPASM_ERROR_CODING_HEADER
.failed:
    ; (nothing decoded waits here: the answer at once, and at every call after this one)
    mov     [r13 + cd.error], eax
    mov     dword [r13 + cd.state], CD_FAILED
    jmp     .return

; .header_octets: rsi = octets of a member's header, rdx = their count -> the header's CRC-32 gone on over them,
; where FHCRC asks for it. Clobbers what ha_crc32 does.
.header_octets:
    test    dword [r13 + cdf.flags], 2
    jz      .header_passed
    mov     edi, [r13 + cdf.header_check]
    call    ha_crc32
    mov     [r13 + cdf.header_check], eax
.header_passed:
    ret

.zlib:
    ; ---- "deflate": RFC 1950's header, or none (this file's header says how they are told apart)
    cmp     dword [r13 + cd.gathered], 0
    jne     .zlib_header
    cmp     r14, [rsp + cf.in_end]
    jae     .hungry
    mov     al, [r14]
    and     al, 15
    cmp     al, 8
    je      .zlib_header
    mov     dword [r13 + cdf.format], CDF_RAW
    jmp     .data
.zlib_header:
    mov     ecx, 2
    call    .gather
    jc      .hungry
    mov     dword [r13 + cd.gathered], 0
    movzx   eax, word [r13 + cd.gather]
    cmp     al, 0x78
    ja      .header_bad                     ; CINFO past 7: a window over 32 KiB
    rol     ax, 8                           ; CMF * 256 + FLG, a multiple of 31
    movzx   edi, ax
    mov     eax, edi
    xor     edx, edx
    mov     ecx, 31
    div     ecx
    test    edx, edx
    jnz     .header_bad
    mov     eax, -HTTPASM_ERROR_CODING_DICTIONARY
    test    edi, 0x20
    jnz     .failed                         ; FDICT
    mov     dword [r13 + cd.check], 1       ; (an Adler-32 begins at 1)
    jmp     .data

.trailer:
    ; ---- all of the member's octets are given out: the check after them
    mov     eax, [r13 + cdf.format]
    cmp     eax, CDF_WRAP_ZLIB
    jb      .whole                          ; raw: there is none
    ja      .trailer_gzip
    mov     ecx, 4
    call    .gather
    jc      .hungry
    mov     eax, [r13 + cd.gather]
    bswap   eax
    cmp     eax, [r13 + cd.check]
    jne     .check_bad
.whole:
    mov     dword [r13 + cd.state], CDF_DONE
.done:
    mov     eax, HTTPASM_DECODER_DONE
    jmp     .return
.trailer_gzip:
    mov     ecx, 8
    call    .gather
    jc      .hungry
    mov     eax, [r13 + cd.gather]
    cmp     eax, [r13 + cd.check]
    jne     .check_bad
    mov     eax, [r13 + cd.gather + 4]
    cmp     eax, [r13 + cd.total]           ; (its low 32 bits: ISIZE is modulo 2^32)
    jne     .check_bad
    mov     dword [r13 + cd.members], 1
    mov     dword [r13 + cd.gathered], 0
    mov     dword [r13 + cd.state], CDF_GZIP
    jmp     .gzip                           ; another member, or the end
.check_bad:
    mov     eax, -HTTPASM_ERROR_CODING_CHECK
    jmp     .failed

    CD_GATHER

.hungry:
    mov     r12d, HTTPASM_DECODER_INPUT
    jmp     .leave
.full:
    ; more stands decoded than the room took
    CD_GIVE_BACK
    mov     r12d, HTTPASM_DECODER_OUTPUT
.leave:
    cmp     dword [rsp + cdff.stale], 0
    je      .left
    call    .bring_back                     ; (the caller's room is not ours any more)
.left:
    mov     eax, r12d
.return:
    CD_LEAVE CDF_FRAME
.end:

; -----------------------------------------------------------------------------
; ha_coding_deflate_init: rdi = memory of ha_coding_deflate_room octets, its cd zeros but for .coding and .room ->
;   the decoder begun for that coding. A leaf: clobbers nothing.
; -----------------------------------------------------------------------------
global ha_coding_deflate_init:function hidden (ha_coding_deflate_init.end - ha_coding_deflate_init)
align 16
ha_coding_deflate_init:
    cmp     dword [rdi + cd.coding], HTTPASM_CODING_GZIP
    jne     .deflate
    mov     dword [rdi + cdf.format], CDF_WRAP_GZIP
    mov     dword [rdi + cd.state], CDF_GZIP
    ret
.deflate:
    mov     dword [rdi + cdf.format], CDF_WRAP_ZLIB
    mov     dword [rdi + cd.state], CDF_ZLIB
    ret
.end:

; -----------------------------------------------------------------------------
; ha_coding_deflate_room: -> rax = the octets of memory either coding's decoder works in, its window among them. A
;   leaf: clobbers nothing else.
; -----------------------------------------------------------------------------
global ha_coding_deflate_room:function hidden (ha_coding_deflate_room.end - ha_coding_deflate_room)
align 16
ha_coding_deflate_room:
    mov     eax, cdf_size
    ret
.end:
