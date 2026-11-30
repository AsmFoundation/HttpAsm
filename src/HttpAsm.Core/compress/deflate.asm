; =============================================================================
; compress/deflate.asm - DEFLATE (RFC 1951) and ZLIB (RFC 1950) compression, M2 step 4g: what a
; TLS endpoint sends as its CompressedCertificate under "zlib" (RFC 8879 4). Speed is secondary:
; a configuration compresses its certificate messages once, at init; the ratio is what a
; handshake saves.
;
; The stream: one block, the smallest of three (each measured in bits from the same symbols):
; dynamic codes (RFC 1951 3.2.7: length-limited Huffman codes from the symbols' counts), the
; fixed codes (3.2.6), or stored octets (3.2.4: blocks of 65,535 at most). The symbols: LZ77
; over an 8 KiB window, hash chains on 3 octets (4,096 heads, 128 links followed at most) with
; one step of lazy matching (zlib's: a match under 32 octets is held while the next position's
; is looked for, and dropped for a literal when that one is longer). Two passes over the input:
; the first counts the symbols, the second sends them with the codes the counts made - the same
; parse both times (the tables reset between), so no symbol is kept between them and the frame
; stays small (~29 KiB).
;
; The codes (.huffman): Moffat and Katajainen's in-place minimum-redundancy lengths over the
; symbols sorted by count, then limited (15 bits for literal/length and distance, 7 for the code
; length code) by moving codes down until Kraft's sum is whole again (miniz's
; tdefl_huffman_enforce_max_code_size), then given to the symbols by count (the most frequent
; the shortest); a code of fewer than two symbols gets symbols 0 and 1 (count 1) added first, as
; zlib does, so every code sent is complete. Nothing here is secret (a certificate is public):
; no constant-time marks.
; =============================================================================
default rel
%include "httpasm_core.inc"

extern ha_adler32

section .rodata
align 16
df_length_base:     dw 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31
                    dw 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
df_dist_base:       dw 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193
                    dw 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577
df_length_extra:    db 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
df_dist_extra:      db 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
df_clen_order:      db 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
; the fixed literal/length code's 288 lengths (RFC 1951 3.2.6): its canonical codes count all
; of them, 286 and 287 too (two 8-bit codes before every 9-bit one)
df_fixed_lengths:   times 144 db 8
                    times 112 db 9
                    times 24 db 7
                    times 8 db 8
; a length's symbol less 257, by length - 3 (0 to 255)
align 16
df_length_symbol:
%assign len 3
%rep 256
  %if len < 11
    db len - 3
  %elif len < 19
    db 8 + (len - 11) / 2
  %elif len < 35
    db 12 + (len - 19) / 4
  %elif len < 67
    db 16 + (len - 35) / 8
  %elif len < 131
    db 20 + (len - 67) / 16
  %elif len < 258
    db 24 + (len - 131) / 32
  %else
    db 28
  %endif
  %assign len len + 1
%endrep

section .text

DF_WINDOW       equ 8192                    ; how far back a match may reach (a power of two)
DF_HASH_BITS    equ 12
DF_CHAIN        equ 128                     ; links followed per search at most
DF_LAZY         equ 32                      ; a match this long is taken without looking further
DF_LIT_SYMBOLS  equ 286
DF_DIST_SYMBOLS equ 30

DF_HEAD         equ 0                                   ; 4,096 u16: hash -> (position + 1) mod 2^16
DF_PREV         equ DF_HEAD + 2 * (1 << DF_HASH_BITS)   ; 8,192 u16: position mod 8,192 -> the link
DF_FREQ         equ DF_PREV + 2 * DF_WINDOW             ; u32 counts: 286 literal/length, 30 distance, 19 code length (336 kept)
DF_FREQ_DIST    equ DF_FREQ + 4 * DF_LIT_SYMBOLS
DF_FREQ_CLEN    equ DF_FREQ_DIST + 4 * DF_DIST_SYMBOLS
DF_LENS         equ DF_FREQ + 4 * 336                   ; octets: 286 + 30 lengths (one run: the
DF_LENS_DIST    equ DF_LENS + DF_LIT_SYMBOLS            ;  header sends them as one), 19 code length
DF_LENS_CLEN    equ DF_LENS + 320                       ; (24 kept)
DF_CODES        equ DF_LENS_CLEN + 24                   ; u16 codes, bit-reversed: 288 literal/length
DF_CODES_DIST   equ DF_CODES + 2 * 288                  ;  (the fixed code's two unused ones too),
DF_CODES_CLEN   equ DF_CODES_DIST + 2 * 32              ;  30 distance (32 kept), 19 code length (24)
DF_SORT         equ DF_CODES_CLEN + 2 * 24              ; .huffman's (count, symbol) pairs: 288 x 8
DF_COUNTS       equ DF_SORT + 8 * 288                   ; .huffman's codes per length: 33 u32 (36 kept)
DF_RLE          equ DF_COUNTS + 4 * 36                  ; the lengths' run: (symbol, extra) u8 pairs, 316 at most
DF_IN           equ DF_RLE + 2 * 320                    ; the input
DF_LENGTH       equ DF_IN + 8                           ; its octets
DF_OUT          equ DF_LENGTH + 8                       ; the output's start
DF_RLE_COUNT    equ DF_OUT + 8                          ; the run's pairs
DF_HLIT         equ DF_RLE_COUNT + 8                    ; literal/length lengths sent (257 to 286)
DF_HDIST        equ DF_HLIT + 8                         ; distance lengths sent (1 to 30)
DF_HCLEN        equ DF_HDIST + 8                        ; code length lengths sent (4 to 19)
DF_MATCH        equ DF_HCLEN + 8                        ; the parse's match: its length
DF_MATCH_DIST   equ DF_MATCH + 8                        ;  and its distance
DF_RUN_END      equ DF_MATCH_DIST + 8                   ; the position a match's insertions end at
DF_FRAME        equ (DF_RUN_END + 8 + 15) / 16 * 16 + 8 ; (six pushes + this: rsp 16-aligned)

; -----------------------------------------------------------------------------
; ha_deflate: rdi = out, rsi = its capacity, rdx = the input, rcx = its octets -> rax = the octets
;   of a raw DEFLATE stream of it (one final block), or -2 when that does not fit capacity (out's
;   octets then unspecified). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_deflate:function hidden (ha_deflate.end - ha_deflate)
align 16
ha_deflate:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    HA_STACK_DOWN DF_FRAME, rax             ; (past several pages: probed on the way down)
    mov     [rsp + DF_OUT], rdi
    mov     r12, rdi                        ; the output's cursor
    lea     r13, [rdi + rsi]                ; its end
    mov     [rsp + DF_IN], rdx
    mov     [rsp + DF_LENGTH], rcx
    ; ---- pass 1: the symbols counted (end-of-block once)
    lea     rdi, [rsp + DF_FREQ]
    xor     eax, eax
    mov     ecx, 336
    rep     stosd
    mov     dword [rsp + DF_FREQ + 4 * 256], 1
    xor     r15d, r15d                      ; the pass: 0 counts, 1 sends
    call    .parse
    ; ---- the dynamic codes from the counts
    lea     rdi, [rsp + DF_FREQ]
    mov     esi, DF_LIT_SYMBOLS
    mov     edx, 15
    lea     rcx, [rsp + DF_LENS]
    call    .huffman
    lea     rdi, [rsp + DF_FREQ_DIST]
    mov     esi, DF_DIST_SYMBOLS
    mov     edx, 15
    lea     rcx, [rsp + DF_LENS_DIST]
    call    .huffman
    ; HLIT, HDIST: the lengths up to the last that is not 0 (257 and 1 at the least)
    mov     eax, DF_LIT_SYMBOLS
.hlit:
    cmp     eax, 257
    jbe     .hlit_found
    cmp     byte [rsp + DF_LENS + rax - 1], 0
    jne     .hlit_found
    dec     eax
    jmp     .hlit
.hlit_found:
    mov     [rsp + DF_HLIT], rax
    mov     eax, DF_DIST_SYMBOLS
.hdist:
    cmp     eax, 1
    jbe     .hdist_found
    cmp     byte [rsp + DF_LENS_DIST + rax - 1], 0
    jne     .hdist_found
    dec     eax
    jmp     .hdist
.hdist_found:
    mov     [rsp + DF_HDIST], rax
    call    .runs                           ; the lengths' run, its counts
    lea     rdi, [rsp + DF_FREQ_CLEN]
    mov     esi, 19
    mov     edx, 7
    lea     rcx, [rsp + DF_LENS_CLEN]
    call    .huffman
    ; HCLEN: the code length lengths in their order, to the last that is not 0 (4 at the least)
    mov     eax, 19
.hclen:
    cmp     eax, 4
    jbe     .hclen_found
    lea     rdx, [rel df_clen_order]
    movzx   edx, byte [rdx + rax - 1]
    cmp     byte [rsp + DF_LENS_CLEN + rdx], 0
    jne     .hclen_found
    dec     eax
    jmp     .hclen
.hclen_found:
    mov     [rsp + DF_HCLEN], rax
    ; ---- the three sizes, in bits: dynamic (r14), fixed (r8), stored (r9)
    call    .measure                        ; -> rax = the symbols' bits under the dynamic codes
    mov     r14, rax
    mov     rax, [rsp + DF_HCLEN]
    lea     rax, [rax + rax * 2 + 3 + 5 + 5 + 4]
    add     r14, rax                        ; the header, HCLEN x 3
    xor     ecx, ecx
.clen_bits:
    cmp     rcx, [rsp + DF_RLE_COUNT]
    jae     .dynamic_measured
    movzx   eax, byte [rsp + DF_RLE + rcx * 2]
    movzx   edx, byte [rsp + DF_LENS_CLEN + rax]
    add     r14, rdx
    ; the repeats' extra bits: 16 two, 17 three, 18 seven
    cmp     eax, 16
    jb      .clen_next
    mov     edx, 2
    je      .clen_extra
    mov     edx, 3
    cmp     eax, 17
    je      .clen_extra
    mov     edx, 7
.clen_extra:
    add     r14, rdx
.clen_next:
    inc     rcx
    jmp     .clen_bits
.dynamic_measured:
    call    .fixed_lengths                  ; the fixed codes' lengths in place of the dynamic
    call    .measure
    lea     r8, [rax + 3]
    ; stored: 5 octets per block of 65,535 (at least one), and the octets
    mov     rax, [rsp + DF_LENGTH]
    lea     rcx, [rax + 65534]
    xor     edx, edx
    push    rax
    mov     rax, rcx
    mov     ecx, 65535
    div     rcx                             ; blocks, rounded up (0 octets: 0, made 1 below)
    mov     rcx, rax
    pop     rax
    test    rcx, rcx
    jnz     .stored_blocks
    inc     ecx
.stored_blocks:
    lea     rcx, [rcx + rcx * 4]
    add     rax, rcx
    lea     r9, [rax * 8]
    ; the smallest: stored when it is (strictly) under both; else fixed when under dynamic
    cmp     r9, r8
    jae     .not_stored
    cmp     r9, r14
    jb      .stored
.not_stored:
    cmp     r8, r14
    jb      .send_fixed
    ; ---- dynamic: the codes back from DF_LENS (.fixed_lengths overwrote them: made again)
    lea     rdi, [rsp + DF_FREQ]
    mov     esi, DF_LIT_SYMBOLS
    mov     edx, 15
    lea     rcx, [rsp + DF_LENS]
    call    .huffman
    lea     rdi, [rsp + DF_FREQ_DIST]
    mov     esi, DF_DIST_SYMBOLS
    mov     edx, 15
    lea     rcx, [rsp + DF_LENS_DIST]
    call    .huffman
    lea     rsi, [rsp + DF_LENS]
    mov     edx, DF_LIT_SYMBOLS
    call    .codes                          ; the canonical codes of all three
    xor     ebx, ebx                        ; the bit buffer
    xor     ebp, ebp                        ; its bits
    mov     eax, 1 | (2 << 1)               ; BFINAL, BTYPE 2
    mov     ecx, 3
    call    .put
    mov     rax, [rsp + DF_HLIT]
    sub     eax, 257
    mov     ecx, 5
    call    .put
    mov     rax, [rsp + DF_HDIST]
    dec     eax
    mov     ecx, 5
    call    .put
    mov     rax, [rsp + DF_HCLEN]
    sub     eax, 4
    mov     ecx, 4
    call    .put
    xor     r14d, r14d
.send_clen:
    cmp     r14, [rsp + DF_HCLEN]
    jae     .send_runs
    lea     rax, [rel df_clen_order]
    movzx   eax, byte [rax + r14]
    movzx   eax, byte [rsp + DF_LENS_CLEN + rax]
    mov     ecx, 3
    call    .put
    inc     r14
    jmp     .send_clen
.send_runs:
    xor     r14d, r14d
.send_run:
    cmp     r14, [rsp + DF_RLE_COUNT]
    jae     .send_symbols
    movzx   edx, byte [rsp + DF_RLE + r14 * 2]
    movzx   eax, word [rsp + DF_CODES_CLEN + rdx * 2]
    movzx   ecx, byte [rsp + DF_LENS_CLEN + rdx]
    call    .put
    movzx   edx, byte [rsp + DF_RLE + r14 * 2]
    movzx   eax, byte [rsp + DF_RLE + r14 * 2 + 1]
    xor     ecx, ecx
    cmp     edx, 16
    jb      .run_extra
    mov     ecx, 2
    je      .run_extra
    mov     ecx, 3
    cmp     edx, 17
    je      .run_extra
    mov     ecx, 7
.run_extra:
    call    .put
    inc     r14
    jmp     .send_run
.send_fixed:
    call    .fixed_lengths
    lea     rsi, [rel df_fixed_lengths]     ; (all 288: see df_fixed_lengths)
    mov     edx, 288
    call    .codes
    xor     ebx, ebx
    xor     ebp, ebp
    mov     eax, 1 | (1 << 1)               ; BFINAL, BTYPE 1
    mov     ecx, 3
    call    .put
.send_symbols:
    ; ---- pass 2: the same parse, each symbol sent, then end-of-block
    mov     r15d, 1
    call    .parse
    jc      .full
    movzx   eax, word [rsp + DF_CODES + 256 * 2]
    movzx   ecx, byte [rsp + DF_LENS + 256]
    call    .put
    jc      .full
    ; the last bits, whole octets
.flush:
    test    ebp, ebp
    jz      .sent
    cmp     r12, r13
    jae     .full
    mov     [r12], bl
    inc     r12
    shr     rbx, 8
    sub     ebp, 8
    jg      .flush
.sent:
    mov     rax, r12
    sub     rax, [rsp + DF_OUT]
    jmp     .done
.stored:
    ; ---- stored blocks: a header octet (BFINAL on the last; BTYPE 0, then the padding), LEN,
    ; NLEN, the octets
    mov     rsi, [rsp + DF_IN]
    mov     r14, [rsp + DF_LENGTH]
.stored_block:
    mov     rcx, r14
    mov     eax, 65535
    cmp     rcx, rax
    cmova   rcx, rax
    lea     rax, [r12 + rcx + 5]
    cmp     rax, r13
    ja      .full
    xor     eax, eax
    cmp     rcx, r14
    sete    al                              ; BFINAL: the last block
    mov     [r12], al
    mov     [r12 + 1], cx
    mov     eax, ecx
    not     eax
    mov     [r12 + 3], ax
    lea     rdi, [r12 + 5]
    sub     r14, rcx
    lea     r12, [rdi + rcx]
    rep     movsb
    test    r14, r14
    jnz     .stored_block
    jmp     .sent
.full:
    mov     rax, -2
.done:
    add     rsp, DF_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; .put: eax = bits (the first sent in bit 0), ecx = their count (31 at most) -> CF clear, the
; buffer (rbx, ebp) holding them, a whole dword written out when 32 bits gathered; CF set when
; the output cannot take it. A leaf of the body: clobbers rax, rcx, rdx.
.put:
    mov     edx, eax
    mov     eax, 1
    shl     rax, cl
    dec     rax
    and     rax, rdx                        ; (only count bits: the caller's may carry more)
    xchg    ecx, ebp
    shl     rax, cl
    or      rbx, rax
    add     ecx, ebp
    mov     ebp, ecx
    cmp     ebp, 32
    jb      .put_done
    lea     rax, [r12 + 4]
    cmp     rax, r13
    ja      .put_full
    mov     [r12], ebx
    mov     r12, rax
    shr     rbx, 32
    sub     ebp, 32
.put_done:
    clc
    ret
.put_full:
    stc
    ret

; .parse: the LZ77 parse of the input, r15d the pass: 0 counts each symbol into DF_FREQ, 1 sends
; it with DF_CODES (-> CF set when the output is full). The hash tables reset first, so both
; passes find the same matches. Called from the body (its frame 8 up); what it keeps across its
; calls goes in frame slots (DF_MATCH, DF_RUN_END), never pushed, so each subroutine finds the
; frame at one depth. Clobbers rax, rcx, rdx, rsi, rdi, r8-r11, r14.
.parse:
    lea     rdi, [rsp + 8 + DF_HEAD]
    xor     eax, eax
    mov     ecx, (2 * (1 << DF_HASH_BITS) + 2 * DF_WINDOW) / 8
    rep     stosq
    xor     r14d, r14d                      ; the position
.parse_next:
    cmp     r14, [rsp + 8 + DF_LENGTH]
    jae     .parse_done
    mov     rdi, r14
    call    .find                           ; -> eax = the length (0: none), edx = the distance
    cmp     eax, 3
    jb      .parse_literal
    cmp     eax, DF_LAZY
    jae     .parse_match
    ; lazy: the match held while the next position's is looked for (this one inserted first)
    mov     [rsp + 8 + DF_MATCH], rax
    mov     [rsp + 8 + DF_MATCH_DIST], rdx
    mov     rdi, r14
    call    .insert
    lea     rdi, [r14 + 1]
    call    .find
    cmp     rax, [rsp + 8 + DF_MATCH]
    jbe     .lazy_kept
    ; the next one is longer: a literal here, its match from the next position on (that
    ; position not yet inserted: the run below inserts from it)
    mov     [rsp + 8 + DF_MATCH], rax
    mov     [rsp + 8 + DF_MATCH_DIST], rdx
    call    .symbol_literal
    jc      .parse_full
    inc     r14
    mov     rax, [rsp + 8 + DF_MATCH]
    mov     rdx, [rsp + 8 + DF_MATCH_DIST]
    jmp     .parse_match
.lazy_kept:
    mov     rax, [rsp + 8 + DF_MATCH]
    mov     rdx, [rsp + 8 + DF_MATCH_DIST]
    call    .symbol_match
    jc      .parse_full
    ; positions r14 + 1 .. r14 + length - 1 inserted (r14 already was)
    mov     rax, [rsp + 8 + DF_MATCH]
    add     rax, r14
    mov     [rsp + 8 + DF_RUN_END], rax
    inc     r14
    jmp     .insert_run
.parse_match:
    mov     [rsp + 8 + DF_MATCH], rax
    call    .symbol_match
    jc      .parse_full
    mov     rax, [rsp + 8 + DF_MATCH]       ; positions r14 .. r14 + length - 1 inserted
    add     rax, r14
    mov     [rsp + 8 + DF_RUN_END], rax
.insert_run:
    cmp     r14, [rsp + 8 + DF_RUN_END]
    jae     .parse_next
    mov     rdi, r14
    call    .insert
    inc     r14
    jmp     .insert_run
.parse_literal:
    call    .symbol_literal
    jc      .parse_full
    mov     rdi, r14
    call    .insert
    inc     r14
    jmp     .parse_next
.parse_done:
    clc
    ret
.parse_full:
    stc
    ret

; .symbol_literal: the octet at r14, counted or sent (r15d). Called two deep (the frame 16 up).
; -> CF set when the output is full. Clobbers rax, rcx, rdx.
.symbol_literal:
    mov     rax, [rsp + 16 + DF_IN]
    movzx   eax, byte [rax + r14]
    test    r15d, r15d
    jnz     .literal_send
    inc     dword [rsp + 16 + DF_FREQ + rax * 4]
    clc
    ret
.literal_send:
    movzx   ecx, byte [rsp + 16 + DF_LENS + rax]
    movzx   eax, word [rsp + 16 + DF_CODES + rax * 2]
    jmp     .put

; .symbol_match: eax = a length (3 to 258), edx = a distance (1 to 8,192), counted or sent
; (r15d). Called two deep (the frame 16 up). -> CF set when the output is full. Clobbers rax,
; rcx, rdx, rsi, rdi, r8-r11.
.symbol_match:
    lea     rcx, [rel df_length_symbol]
    movzx   r8d, byte [rcx + rax - 3]       ; the length's symbol - 257
    lea     rcx, [rel df_length_base]
    movzx   ecx, word [rcx + r8 * 2]
    sub     eax, ecx
    mov     r9d, eax                        ; the length's extra value
    ; the distance's symbol: 0-3 as it is less 1, else 2 log2(d - 1) and the next bit
    lea     eax, [rdx - 1]
    mov     r10d, eax
    cmp     eax, 4
    jb      .distance_symbol
    bsr     ecx, eax                        ; floor(log2(d - 1)), 2 at least
    mov     esi, eax
    dec     ecx
    shr     esi, cl                         ; the top two bits: 2 or 3
    and     esi, 1
    lea     eax, [rcx * 2 + 2]
    add     eax, esi
.distance_symbol:
    mov     r11d, eax                       ; the distance's symbol
    lea     rcx, [rel df_dist_base]
    movzx   ecx, word [rcx + rax * 2]
    sub     edx, ecx
    mov     esi, edx                        ; the distance's extra value
    test    r15d, r15d
    jnz     .match_send
    inc     dword [rsp + 16 + DF_FREQ + 4 * 257 + r8 * 4]
    inc     dword [rsp + 16 + DF_FREQ_DIST + r11 * 4]
    clc
    ret
.match_send:
    push    rsi                             ; (the frame now 24 up)
    movzx   ecx, byte [rsp + 24 + DF_LENS + 257 + r8]
    movzx   eax, word [rsp + 24 + DF_CODES + 2 * 257 + r8 * 2]
    call    .put
    jc      .match_full
    lea     rcx, [rel df_length_extra]
    movzx   ecx, byte [rcx + r8]
    mov     eax, r9d
    call    .put
    jc      .match_full
    movzx   ecx, byte [rsp + 24 + DF_LENS_DIST + r11]
    movzx   eax, word [rsp + 24 + DF_CODES_DIST + r11 * 2]
    call    .put
    jc      .match_full
    lea     rcx, [rel df_dist_extra]
    movzx   ecx, byte [rcx + r11]
    pop     rax
    jmp     .put
.match_full:
    pop     rax
    stc
    ret

; .hash: rsi = the input, rdi = a position with two octets after it -> eax = the hash of its
; three octets (Fibonacci hashing: the 24-bit value times 2654435761, the top 12 bits). A leaf:
; clobbers rax, rcx.
.hash:
    movzx   eax, word [rsi + rdi]
    movzx   ecx, byte [rsi + rdi + 2]
    shl     ecx, 16
    or      eax, ecx
    imul    eax, eax, 0x9E3779B1
    shr     eax, 32 - DF_HASH_BITS
    ret

; .insert: rdi = a position: linked into its hash's chain (a position without two octets after
; it has no hash: not inserted). Called two deep (the frame 16 up). Clobbers rax, rcx, rdx, rsi.
.insert:
    lea     rax, [rdi + 2]
    cmp     rax, [rsp + 16 + DF_LENGTH]
    jae     .insert_none
    mov     rsi, [rsp + 16 + DF_IN]
    call    .hash
    movzx   ecx, word [rsp + 16 + DF_HEAD + rax * 2]
    mov     edx, edi
    and     edx, DF_WINDOW - 1
    mov     [rsp + 16 + DF_PREV + rdx * 2], cx
    lea     ecx, [rdi + 1]
    mov     [rsp + 16 + DF_HEAD + rax * 2], cx   ; (position + 1) mod 2^16: 0 is "none"
.insert_none:
    ret

; .find: rdi = a position -> eax = the longest match's length there (0 when none of 3 or more),
; edx = its distance. The chain of its hash followed from the newest: each link's position
; recovered from its low 16 bits (the nearest earlier position with them), dropped once the
; distance passes the window or stops growing (a link overwritten: the chain's end), DF_CHAIN
; links at most; candidates compared 8 octets at a time (within the octets from here: never
; past the input). Called two deep (the frame 16 up). Clobbers rax, rcx, rdx, rsi, r8-r11.
.find:
    xor     eax, eax
    mov     r8, [rsp + 16 + DF_LENGTH]
    sub     r8, rdi                         ; the octets from here
    cmp     r8, 3
    jb      .find_none
    mov     eax, 258
    cmp     r8, rax
    cmova   r8, rax                         ; the longest a match may be
    push    rbx                             ; (the frame 24 up)
    push    rbp                             ; (32 up)
    mov     rsi, [rsp + 32 + DF_IN]
    call    .hash
    movzx   ecx, word [rsp + 32 + DF_HEAD + rax * 2]
    xor     r9d, r9d                        ; the best length
    xor     r10d, r10d                      ; its distance
    xor     r11d, r11d                      ; the last distance (the chain only goes back)
    mov     ebx, DF_CHAIN
.find_link:
    test    ecx, ecx
    jz      .find_end
    lea     eax, [rdi + 1]
    sub     eax, ecx
    and     eax, 0xFFFF                     ; the distance to the link's position
    jz      .find_end
    cmp     eax, r11d
    jbe     .find_end                       ; not further back: an overwritten link
    cmp     eax, DF_WINDOW
    ja      .find_end
    cmp     rax, rdi
    ja      .find_end                       ; before the input's start
    mov     r11d, eax
    ; the candidate at rdi - eax against rdi: 8 octets a step
    mov     rdx, rdi
    sub     rdx, rax                        ; the candidate
    xor     ebp, ebp                        ; the octets equal
.compare:
    lea     rax, [rbp + 8]
    cmp     rax, r8
    ja      .compare_tail
    lea     rax, [rsi + rdx]
    mov     rax, [rax + rbp]
    lea     rcx, [rsi + rdi]
    xor     rax, [rcx + rbp]
    jnz     .compare_differs
    add     ebp, 8
    jmp     .compare
.compare_differs:
    bsf     rax, rax
    shr     eax, 3
    add     ebp, eax
    jmp     .compared
.compare_tail:
    cmp     rbp, r8
    jae     .compared
    lea     rax, [rsi + rdx]
    movzx   eax, byte [rax + rbp]
    lea     rcx, [rsi + rdi]
    cmp     al, [rcx + rbp]
    jne     .compared
    inc     ebp
    jmp     .compare_tail
.compared:
    cmp     ebp, r9d
    jbe     .find_follow
    mov     r9d, ebp
    mov     r10d, r11d
    cmp     rbp, r8
    jae     .find_end                       ; as long as it may be
.find_follow:
    dec     ebx
    jz      .find_end
    mov     eax, edx
    and     eax, DF_WINDOW - 1
    movzx   ecx, word [rsp + 32 + DF_PREV + rax * 2]
    jmp     .find_link
.find_end:
    xor     eax, eax
    cmp     r9d, 3
    jb      .find_popped
    mov     eax, r9d
    mov     edx, r10d
.find_popped:
    pop     rbp
    pop     rbx
.find_none:
    ret

; .measure: -> rax = the bits of the counted symbols under DF_LENS's lengths: each count times
; its code's length, the lengths' and distances' extra bits. Called from the body (8 up).
; Clobbers rax, rcx, rdx, rsi.
.measure:
    xor     eax, eax
    xor     ecx, ecx
.measure_literal:
    mov     edx, [rsp + 8 + DF_FREQ + rcx * 4]
    movzx   esi, byte [rsp + 8 + DF_LENS + rcx]
    imul    rdx, rsi
    add     rax, rdx
    cmp     ecx, 257
    jb      .measure_next
    lea     rsi, [rel df_length_extra]
    movzx   esi, byte [rsi + rcx - 257]
    mov     edx, [rsp + 8 + DF_FREQ + rcx * 4]
    imul    rdx, rsi
    add     rax, rdx
.measure_next:
    inc     ecx
    cmp     ecx, DF_LIT_SYMBOLS
    jb      .measure_literal
    xor     ecx, ecx
.measure_distance:
    mov     edx, [rsp + 8 + DF_FREQ_DIST + rcx * 4]
    movzx   esi, byte [rsp + 8 + DF_LENS_DIST + rcx]
    lea     r10, [rel df_dist_extra]
    movzx   r10d, byte [r10 + rcx]
    add     esi, r10d
    imul    rdx, rsi
    add     rax, rdx
    inc     ecx
    cmp     ecx, DF_DIST_SYMBOLS
    jb      .measure_distance
    ret

; .fixed_lengths: DF_LENS and DF_LENS_DIST as the fixed codes' (RFC 1951 3.2.6; distances 5
; bits). Called from the body (8 up). Clobbers rax, rcx, rdi.
.fixed_lengths:
    lea     rdi, [rsp + 8 + DF_LENS]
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
    mov     ecx, DF_LIT_SYMBOLS - 280
    rep     stosb
    lea     rdi, [rsp + 8 + DF_LENS_DIST]
    mov     al, 5
    mov     ecx, DF_DIST_SYMBOLS
    rep     stosb
    ret

; .codes: rsi = the literal/length lengths, edx = their count (DF_LENS and 286 for a dynamic
; block; df_fixed_lengths and 288 for the fixed code, whose canonical codes count its two unused
; symbols) -> DF_CODES' three runs (literal/length, distance from DF_LENS_DIST's 30, code length
; from DF_LENS_CLEN's 19): canonical codes (RFC 1951 3.2.2), stored bit-reversed (sent from
; their most significant bit). Called from the body (8 up). Clobbers rax, rcx, rdx, rsi, rdi,
; r8-r11.
.codes:
    lea     rdi, [rsp + 8 + DF_CODES]
    call    .canonical
    lea     rsi, [rsp + 8 + DF_LENS_DIST]
    lea     rdi, [rsp + 8 + DF_CODES_DIST]
    mov     edx, DF_DIST_SYMBOLS
    call    .canonical
    lea     rsi, [rsp + 8 + DF_LENS_CLEN]
    lea     rdi, [rsp + 8 + DF_CODES_CLEN]
    mov     edx, 19
    ; (fall through)

; .canonical: rsi = lengths (octets), rdi = codes (u16), edx = the symbols -> each code, bit-
; reversed: every length counted, the codes of each length given in symbol order. A leaf:
; clobbers rax, rcx, r8-r11 (the counts and next codes kept in the red zone).
.canonical:
    ; counts per length, then the first code of each length, in the red zone (16 u16 each)
    lea     r8, [rsp - 64]                  ; next[16]
    lea     r9, [rsp - 32]                  ; count[16]
    xor     eax, eax
    mov     [r9], rax
    mov     [r9 + 8], rax
    mov     [r9 + 16], rax
    mov     [r9 + 24], rax
    xor     ecx, ecx
.canonical_count:
    cmp     ecx, edx
    jae     .canonical_next
    movzx   eax, byte [rsi + rcx]
    inc     word [r9 + rax * 2]
    inc     ecx
    jmp     .canonical_count
.canonical_next:
    mov     word [r9], 0
    xor     eax, eax                        ; code
    mov     ecx, 1
.canonical_first:
    movzx   r10d, word [r9 + rcx * 2 - 2]
    add     eax, r10d
    shl     eax, 1
    mov     [r8 + rcx * 2], ax
    inc     ecx
    cmp     ecx, 16
    jb      .canonical_first
    xor     ecx, ecx
.canonical_symbol:
    cmp     ecx, edx
    jae     .canonical_done
    movzx   r10d, byte [rsi + rcx]
    test    r10d, r10d
    jz      .canonical_zero
    movzx   eax, word [r8 + r10 * 2]
    inc     word [r8 + r10 * 2]
    ; reversed: r10d bits of eax, the first sent its most significant
    xor     r11d, r11d
.canonical_reverse:
    shl     r11d, 1
    shr     eax, 1
    adc     r11d, 0
    dec     r10d
    jnz     .canonical_reverse
    mov     [rdi + rcx * 2], r11w
    inc     ecx
    jmp     .canonical_symbol
.canonical_zero:
    mov     word [rdi + rcx * 2], 0
    inc     ecx
    jmp     .canonical_symbol
.canonical_done:
    ret

; .runs: DF_RLE from the HLIT + HDIST lengths as one run (RFC 1951 3.2.7: 16 repeats the
; previous length 3-6 times, 17 zeros 3-10 times, 18 zeros 11-138 times, as zlib's send_tree
; groups them), DF_RLE_COUNT its pairs, DF_FREQ_CLEN their counts. Called from the body (8 up).
; Clobbers rax, rcx, rdx, rsi, rdi, r8-r11.
.runs:
    lea     rdi, [rsp + 8 + DF_FREQ_CLEN]
    xor     eax, eax
    mov     ecx, 19
    rep     stosd
    ; the lengths sent as one run: HLIT literal/length lengths then HDIST distance lengths, laid
    ; together in DF_RLE's tail is too small: read them in place, index by index
    mov     r8, [rsp + 8 + DF_HLIT]
    mov     r9, [rsp + 8 + DF_HDIST]
    lea     r10, [r8 + r9]                  ; the lengths in all
    xor     ecx, ecx                        ; the index
    xor     edi, edi                        ; the pairs written
.run:
    cmp     rcx, r10
    jae     .runs_done
    call    .length_at                      ; eax = the length at rcx
    mov     esi, eax                        ; the run's length
    mov     r11, rcx                        ; its start
.run_extend:
    inc     rcx
    cmp     rcx, r10
    jae     .run_measured
    call    .length_at
    cmp     eax, esi
    je      .run_extend
.run_measured:
    mov     rdx, rcx
    sub     rdx, r11                        ; the run's count
    test    esi, esi
    jnz     .run_nonzero
.zeros:
    cmp     rdx, 11
    jb      .zeros_short
    mov     eax, 138
    cmp     rdx, rax
    cmovb   eax, edx
    sub     rdx, rax
    sub     eax, 11
    mov     byte [rsp + 8 + DF_RLE + rdi * 2], 18
    mov     [rsp + 8 + DF_RLE + rdi * 2 + 1], al
    inc     dword [rsp + 8 + DF_FREQ_CLEN + 18 * 4]
    inc     edi
    jmp     .zeros
.zeros_short:
    cmp     rdx, 3
    jb      .singles
    lea     eax, [rdx - 3]
    mov     byte [rsp + 8 + DF_RLE + rdi * 2], 17
    mov     [rsp + 8 + DF_RLE + rdi * 2 + 1], al
    inc     dword [rsp + 8 + DF_FREQ_CLEN + 17 * 4]
    inc     edi
    jmp     .run
.run_nonzero:
    ; the length once, then repeats of 3-6
    mov     [rsp + 8 + DF_RLE + rdi * 2], sil
    mov     byte [rsp + 8 + DF_RLE + rdi * 2 + 1], 0
    inc     dword [rsp + 8 + DF_FREQ_CLEN + rsi * 4]
    inc     edi
    dec     rdx
.repeats:
    cmp     rdx, 3
    jb      .singles
    mov     eax, 6
    cmp     rdx, rax
    cmovb   eax, edx
    sub     rdx, rax
    sub     eax, 3
    mov     byte [rsp + 8 + DF_RLE + rdi * 2], 16
    mov     [rsp + 8 + DF_RLE + rdi * 2 + 1], al
    inc     dword [rsp + 8 + DF_FREQ_CLEN + 16 * 4]
    inc     edi
    jmp     .repeats
.singles:
    test    rdx, rdx
    jz      .run
    mov     [rsp + 8 + DF_RLE + rdi * 2], sil
    mov     byte [rsp + 8 + DF_RLE + rdi * 2 + 1], 0
    inc     dword [rsp + 8 + DF_FREQ_CLEN + rsi * 4]
    inc     edi
    dec     rdx
    jmp     .singles
.runs_done:
    mov     [rsp + 8 + DF_RLE_COUNT], rdi
    ret

; .length_at: rcx = an index into the HLIT + HDIST lengths (r8 = HLIT) -> eax = that length.
; Called from .runs (the frame 16 up). Clobbers rax.
.length_at:
    cmp     rcx, r8
    jae     .length_distance
    movzx   eax, byte [rsp + 16 + DF_LENS + rcx]
    ret
.length_distance:
    mov     rax, rcx
    sub     rax, r8
    movzx   eax, byte [rsp + 16 + DF_LENS_DIST + rax]
    ret

; .huffman: rdi = u32 counts, esi = the symbols, edx = the longest code allowed, rcx = where
; the lengths go (octets) -> the lengths of a length-limited minimum-redundancy code: 0 for a
; symbol never counted; a code of under two symbols completed with symbols 0 and 1 counted once
; (zlib's rule: every code sent complete). Called from the body (8 up). Clobbers rax, rcx, rdx,
; rsi, rdi, r8-r11.
.huffman:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14                             ; (the frame 48 up)
    mov     r12, rdi                        ; counts
    mov     r13d, esi                       ; symbols
    mov     r14d, edx                       ; the limit
    mov     rbp, rcx                        ; lengths
    mov     rdi, rcx
    xor     eax, eax
    mov     ecx, esi
    rep     stosb
    ; the counted symbols as (count, symbol) pairs
    xor     ecx, ecx
    xor     ebx, ebx                        ; pairs
.gather:
    cmp     ecx, r13d
    jae     .gathered
    mov     eax, [r12 + rcx * 4]
    test    eax, eax
    jz      .gather_next
    mov     [rsp + 48 + DF_SORT + rbx * 8], eax
    mov     [rsp + 48 + DF_SORT + rbx * 8 + 4], ecx
    inc     ebx
.gather_next:
    inc     ecx
    jmp     .gather
.gathered:
    ; under two: symbols 0 and 1 (those not counted) added with a count of 1
    xor     ecx, ecx
.complete:
    cmp     ebx, 2
    jae     .sort
    cmp     dword [r12 + rcx * 4], 0
    jne     .complete_next
    mov     dword [rsp + 48 + DF_SORT + rbx * 8], 1
    mov     [rsp + 48 + DF_SORT + rbx * 8 + 4], ecx
    inc     ebx
.complete_next:
    inc     ecx
    jmp     .complete
.sort:
    ; ascending by count, then by symbol (insertion sort: 286 pairs at most)
    mov     ecx, 1
.sort_outer:
    cmp     ecx, ebx
    jae     .sorted
    mov     rax, [rsp + 48 + DF_SORT + rcx * 8]     ; (count low, symbol high)
    mov     edx, ecx
.sort_inner:
    test    edx, edx
    jz      .sort_place
    mov     r8, [rsp + 48 + DF_SORT + rdx * 8 - 8]
    ; compare (count, symbol): count first
    cmp     r8d, eax
    jb      .sort_place
    ja      .sort_shift
    mov     r9, r8
    shr     r9, 32
    mov     r10, rax
    shr     r10, 32
    cmp     r9d, r10d
    jbe     .sort_place
.sort_shift:
    mov     [rsp + 48 + DF_SORT + rdx * 8], r8
    dec     edx
    jmp     .sort_inner
.sort_place:
    mov     [rsp + 48 + DF_SORT + rdx * 8], rax
    inc     ecx
    jmp     .sort_outer
.sorted:
    ; Moffat and Katajainen's in-place lengths on the counts (the pairs' low dwords)
    lea     rdi, [rsp + 48 + DF_SORT]
    mov     esi, ebx
    call    .minimum_redundancy
    ; codes per length (33 kept: a length is at most n - 1 <= 287 deep in principle, counted
    ; into 32 at most - every length past the limit is moved to it next)
    lea     rdi, [rsp + 48 + DF_COUNTS]
    xor     eax, eax
    mov     ecx, 36
    rep     stosd
    xor     ecx, ecx
.count_lengths:
    cmp     ecx, ebx
    jae     .limit
    mov     eax, [rsp + 48 + DF_SORT + rcx * 8]
    mov     edx, 32
    cmp     eax, edx
    cmova   eax, edx
    inc     dword [rsp + 48 + DF_COUNTS + rax * 4]
    inc     ecx
    jmp     .count_lengths
.limit:
    ; every code past the limit at the limit, then codes moved deeper until Kraft's sum (in
    ; units of 2^-limit) is whole: one taken from the limit, one at the deepest shorter length
    ; split into two one deeper
    mov     ecx, r14d
    inc     ecx
.fold:
    cmp     ecx, 32
    ja      .folded
    mov     eax, [rsp + 48 + DF_COUNTS + rcx * 4]
    add     [rsp + 48 + DF_COUNTS + r14 * 4], eax
    mov     dword [rsp + 48 + DF_COUNTS + rcx * 4], 0
    inc     ecx
    jmp     .fold
.folded:
    xor     r8d, r8d                        ; the total
    mov     ecx, r14d
.kraft:
    mov     eax, [rsp + 48 + DF_COUNTS + rcx * 4]
    mov     edx, r14d
    sub     edx, ecx
    xchg    ecx, edx
    shl     rax, cl
    xchg    ecx, edx
    add     r8, rax
    dec     ecx
    jnz     .kraft
    mov     ecx, r14d
    mov     r9d, 1
    shl     r9, cl                          ; 2^limit
.over:
    cmp     r8, r9
    jbe     .assign
    dec     dword [rsp + 48 + DF_COUNTS + r14 * 4]
    lea     ecx, [r14 - 1]
.over_split:
    cmp     dword [rsp + 48 + DF_COUNTS + rcx * 4], 0
    jne     .over_found
    dec     ecx
    jnz     .over_split
    jmp     .over_next                      ; (never: a code of two symbols or more fits)
.over_found:
    dec     dword [rsp + 48 + DF_COUNTS + rcx * 4]
    add     dword [rsp + 48 + DF_COUNTS + rcx * 4 + 4], 2
.over_next:
    dec     r8
    jmp     .over
.assign:
    ; the lengths to the symbols: the least counted (first in the sort) the longest
    xor     ecx, ecx                        ; the place in the sort
    mov     edx, r14d                       ; the length being given
.assign_length:
    test    edx, edx
    jz      .assigned
    mov     eax, [rsp + 48 + DF_COUNTS + rdx * 4]
.assign_one:
    test    eax, eax
    jz      .assign_shorter
    mov     esi, [rsp + 48 + DF_SORT + rcx * 8 + 4]  ; the symbol
    mov     [rbp + rsi], dl
    inc     ecx
    dec     eax
    jmp     .assign_one
.assign_shorter:
    dec     edx
    jmp     .assign_length
.assigned:
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; .minimum_redundancy: rdi = n (count, symbol) pairs sorted ascending by count (u32 counts in
; each pair's low dword), esi = n (2 at least) -> each pair's low dword its code's length
; (Moffat and Katajainen, "In-Place Calculation of Minimum-Redundancy Codes", 1995: the tree's
; internal nodes built over the leaves' own slots, then their depths, then the leaves'). A leaf:
; clobbers rax, rcx, rdx, r8-r11.
.minimum_redundancy:
    ; phase 1: A[0] += A[1]; then each next node from the two smallest of roots and leaves
    mov     eax, [rdi + 8]
    add     [rdi], eax
    xor     r8d, r8d                        ; root
    mov     r9d, 2                          ; leaf
    mov     r10d, 1                         ; next
.mr_next:
    lea     eax, [rsi - 1]
    cmp     r10d, eax
    jae     .mr_depths
    ; the first child
    cmp     r9d, esi
    jae     .mr_root1
    mov     eax, [rdi + r8 * 8]
    cmp     eax, [rdi + r9 * 8]
    jae     .mr_leaf1
.mr_root1:
    mov     eax, [rdi + r8 * 8]
    mov     [rdi + r10 * 8], eax
    mov     [rdi + r8 * 8], r10d
    inc     r8d
    jmp     .mr_second
.mr_leaf1:
    mov     eax, [rdi + r9 * 8]
    mov     [rdi + r10 * 8], eax
    inc     r9d
.mr_second:
    cmp     r9d, esi
    jae     .mr_root2_check
    cmp     r8d, r10d
    jae     .mr_leaf2
    mov     eax, [rdi + r8 * 8]
    cmp     eax, [rdi + r9 * 8]
    jae     .mr_leaf2
    jmp     .mr_root2
.mr_root2_check:
    ; (the leaves spent: the second child is a root, one below next always being there)
.mr_root2:
    mov     eax, [rdi + r8 * 8]
    add     [rdi + r10 * 8], eax
    mov     [rdi + r8 * 8], r10d
    inc     r8d
    inc     r10d
    jmp     .mr_next
.mr_leaf2:
    mov     eax, [rdi + r9 * 8]
    add     [rdi + r10 * 8], eax
    inc     r9d
    inc     r10d
    jmp     .mr_next
.mr_depths:
    ; phase 2: the internal nodes' depths (A[n - 2] the root: 0)
    lea     ecx, [rsi - 2]
    mov     dword [rdi + rcx * 8], 0
    dec     ecx
.mr_depth:
    test    ecx, ecx
    js      .mr_leaves
    mov     eax, [rdi + rcx * 8]            ; the parent's index
    mov     eax, [rdi + rax * 8]
    inc     eax
    mov     [rdi + rcx * 8], eax
    dec     ecx
    jmp     .mr_depth
.mr_leaves:
    ; phase 3: the leaves' depths, from the internal nodes' counts per depth
    mov     r8d, 1                          ; avbl
    xor     r9d, r9d                        ; used
    xor     r10d, r10d                      ; depth
    lea     ecx, [rsi - 2]                  ; root
    lea     edx, [rsi - 1]                  ; next
.mr_level:
    test    r8d, r8d
    jz      .mr_done
.mr_used:
    test    ecx, ecx
    js      .mr_assign
    cmp     [rdi + rcx * 8], r10d
    jne     .mr_assign
    inc     r9d
    dec     ecx
    jmp     .mr_used
.mr_assign:
    cmp     r8d, r9d
    jbe     .mr_deeper
    mov     [rdi + rdx * 8], r10d
    dec     edx
    dec     r8d
    jmp     .mr_assign
.mr_deeper:
    lea     r8d, [r9 * 2]
    inc     r10d
    xor     r9d, r9d
    jmp     .mr_level
.mr_done:
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_zlib_compress(uint8_t *out, size_t capacity, const uint8_t *in, size_t length)
;   A ZLIB stream (RFC 1950) of in[0..length) into out[0..capacity): CMF 0x78 (DEFLATE, a 32 KiB
;   window - the matches reach 8 KiB at most), FLG 0x9C (the default level, FCHECK), one DEFLATE
;   block (compress/deflate.asm's header), the Adler-32 big-endian. Returns its octets, or -2
;   when capacity cannot hold it (out's octets then unspecified): httpasm_zlib_compress_bound's
;   octets always suffice. in may be NULL with a length of 0. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
global httpasm_zlib_compress:function (httpasm_zlib_compress.end - httpasm_zlib_compress)
align 16
httpasm_zlib_compress:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; (five pushes: rsp 16-aligned at the calls)
    mov     r12, rdi
    mov     r13, rsi
    mov     r14, rdx
    mov     r15, rcx
    mov     rbx, -2
    cmp     r13, 2 + 4
    jb      .done
    mov     word [r12], 0x9C78              ; 78 9C
    lea     rdi, [r12 + 2]
    lea     rsi, [r13 - 2 - 4]
    mov     rdx, r14
    mov     rcx, r15
    call    ha_deflate
    test    rax, rax
    js      .done
    lea     rbx, [rax + 2]                  ; header and data
    mov     rdi, r14
    mov     rsi, r15
    mov     edx, 1
    call    ha_adler32
    bswap   eax
    mov     [r12 + rbx], eax
    add     rbx, 4
.done:
    mov     rax, rbx
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; size_t httpasm_zlib_compress_bound(size_t length)
;   The most octets httpasm_zlib_compress writes for length octets of input: the stored form's -
;   the header (2), 5 octets per stored block of 65,535 (one block at least: an empty input's),
;   the octets, the Adler-32 (4). The encoder never passes it: ha_deflate sends the stored form
;   whenever the codes' bits would not be fewer, and codes of no more bits make no more octets.
;   A capacity of this many never answers -2 (RFC 8879's sender sizes its buffer by it).
;   SIZE_MAX when the sum would pass it (no input that long fits in memory). A leaf: clobbers
;   rax, rcx, rdx.
; -----------------------------------------------------------------------------
global httpasm_zlib_compress_bound:function (httpasm_zlib_compress_bound.end - httpasm_zlib_compress_bound)
align 16
httpasm_zlib_compress_bound:
    mov     rax, rdi
    xor     edx, edx
    mov     ecx, 65535
    div     rcx                             ; rax = the whole blocks, rdx = the rest
    cmp     rdx, 1
    sbb     rax, -1                         ; + 1 for a partial block (CF set: none)
    cmp     rax, 1
    adc     rax, 0                          ; one block at least (the empty input's)
    lea     rax, [rax + rax * 4]            ; their headers (at most 5 x 2^48: no overflow)
    add     rax, 2 + 4                      ; the stream's header and its Adler-32
    add     rax, rdi
    jnc     .done
    mov     rax, -1                         ; past SIZE_MAX: saturated
.done:
    ret
.end:
