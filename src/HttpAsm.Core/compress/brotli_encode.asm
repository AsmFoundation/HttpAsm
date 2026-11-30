; =============================================================================
; compress/brotli_encode.asm - Brotli compression (RFC 7932), M2 step 4g: what a TLS endpoint
; sends as its CompressedCertificate under "brotli" (RFC 8879 4). Like compress/deflate.asm,
; ratio before speed: a configuration compresses its certificate messages once, at init.
;
; The stream: the smallest window that holds the input (WBITS 10 to 24), then one compressed
; meta-block (ISLAST) - one block type per category, NPOSTFIX 0, NDIRECT 0, one literal code and
; one distance code (no context maps: every context names code 0), the insert-and-copy code -
; or, when that is larger or the input passes one meta-block's 2^24 octets, uncompressed
; meta-blocks then an empty last one. No static dictionary reference is made: a stream's words
; stay valid whatever precedes them (the TLS layer frames a message's header before a body
; compressed alone), and no literal context is used (code 0 for every context).
;
; the commands: LZ77 over an 8 KiB window (compress/deflate.asm's matcher: hash chains on 3
; octets, 4,096 heads, 128 links, one step of lazy matching; matches up to 65,535 octets), each
; command an insert of the literals before a match and the match; a match at the last distance
; uses the implicit distance 0 when its insert and copy codes allow (cells 0 and 1, RFC 7932 5),
; else distance code 0; a distance the decoder's ring of four names (its older entries, or the
; last two within 3) a short code; any other an explicit code (16 + x: NPOSTFIX 0). The last literals go in a command whose
; copy the meta-block's end makes the decoder ignore. Two passes, as deflate.asm's: the first
; counts the symbols, the second sends them.
;
; The codes: length-limited minimum-redundancy lengths (15 bits; 5 for the code length code: the
; same algorithm as deflate.asm's .huffman), sent simple (RFC 7932 3.4) when 1 to 4 symbols are
; used - one symbol is a code of zero bits - else complex (3.5): the code length code's lengths
; in their order from HSKIP on to the last that is not zero, then the lengths with 16 and 17
; repeats grouped as the reference encoder groups them (runs of 3 or more; a repeat that follows
; itself extends the count, so a run is written high digit first). Nothing here is secret (a
; certificate is public): no constant-time marks.
; =============================================================================
default rel
%include "httpasm_core.inc"

section .rodata
align 16
be_insert_base:     dd 0, 1, 2, 3, 4, 5, 6, 8, 10, 14, 18, 26, 34, 50, 66, 98, 130, 194, 322, 578, 1090, 2114, 6210, 22594
be_copy_base:       dd 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 18, 22, 30, 38, 54, 70, 102, 134, 198, 326, 582, 1094, 2118
be_insert_extra:    db 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 12, 14, 24
be_copy_extra:      db 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 24
be_clen_order:      db 1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15
; the code length code's lengths as written (3.5): value | bit count << 8
be_clen_write:      dw 0 | (2 << 8), 7 | (4 << 8), 3 | (3 << 8), 2 | (2 << 8), 1 | (2 << 8), 15 | (4 << 8)
; the short distance codes 4-15 (4): the ring's entry (0 the last, 1 the second-to-last) and
; the delta each adds
be_short_index:     db 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1
be_short_delta:     db -1, 1, -2, 2, -3, 3, -1, 1, -2, 2, -3, 3
; the insert-and-copy cells (5) by (insert code >> 3) * 3 + (copy code >> 3): with a distance
; code; the implicit-distance cells are 0 and 1 (insert codes 0-7, copy codes 0-15)
be_cell:            db 2, 3, 6, 4, 5, 8, 7, 9, 10

section .text

BE_WINDOW       equ 8192
BE_HASH_BITS    equ 12
BE_CHAIN        equ 128
BE_LAZY         equ 32
BE_MAX_MATCH    equ 65535                   ; (copy lengths reach 2^24: long runs in one command)
BE_META_MAX     equ 1 << 24                 ; MLEN's largest (MNIBBLES 6)

BE_HEAD         equ 0                                   ; 4,096 u16
BE_PREV         equ BE_HEAD + 2 * (1 << BE_HASH_BITS)   ; 8,192 u16
BE_FREQ_L       equ BE_PREV + 2 * BE_WINDOW             ; u32 counts: 256 literal
BE_FREQ_I       equ BE_FREQ_L + 4 * 256                 ;  704 insert-and-copy
BE_FREQ_D       equ BE_FREQ_I + 4 * 704                 ;  64 distance
BE_FREQ_C       equ BE_FREQ_D + 4 * 64                  ;  18 code length (24 kept)
BE_LENS_L       equ BE_FREQ_C + 4 * 24                  ; octets: 256, 704, 64, 18 (24 kept)
BE_LENS_I       equ BE_LENS_L + 256
BE_LENS_D       equ BE_LENS_I + 704
BE_LENS_C       equ BE_LENS_D + 64
BE_CODES_L      equ BE_LENS_C + 24                      ; u16 codes, bit-reversed
BE_CODES_I      equ BE_CODES_L + 2 * 256
BE_CODES_D      equ BE_CODES_I + 2 * 704
BE_CODES_C      equ BE_CODES_D + 2 * 64
BE_SORT         equ BE_CODES_C + 2 * 24                 ; .huffman's (count, symbol) pairs: 704
BE_COUNTS       equ BE_SORT + 8 * 704                   ; .huffman's codes per length: 36 u32
BE_RLE          equ BE_COUNTS + 4 * 36                  ; a code's lengths as written: (symbol, extra) pairs
BE_IN           equ BE_RLE + 2 * 720
BE_LENGTH       equ BE_IN + 8
BE_OUT          equ BE_LENGTH + 8
BE_RING         equ BE_OUT + 8                          ; 4 u64: the decoder's last distances, the last first
BE_INSERT_FROM  equ BE_RING + 32                        ; the pending insert's first literal
BE_MATCH        equ BE_INSERT_FROM + 8
BE_MATCH_DIST   equ BE_MATCH + 8
BE_RUN_END      equ BE_MATCH_DIST + 8
BE_RLE_COUNT    equ BE_RUN_END + 8
BE_WBITS        equ BE_RLE_COUNT + 8
BE_HUFF_TWO     equ BE_WBITS + 8                        ; (.huffman: complete a code to two symbols)
BE_FRAME        equ (BE_HUFF_TWO + 8 + 15) / 16 * 16 + 8    ; (six pushes + this: rsp 16-aligned)

; -----------------------------------------------------------------------------
; ha_brotli_compress: rdi = out, rsi = its capacity, rdx = the input, rcx = its octets -> rax =
;   the octets of a Brotli stream of it, or -2 when that does not fit capacity (out's octets then
;   unspecified). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_brotli_compress:function hidden (ha_brotli_compress.end - ha_brotli_compress)
align 16
ha_brotli_compress:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    HA_STACK_DOWN BE_FRAME, rax
    mov     [rsp + BE_OUT], rdi
    mov     r12, rdi                        ; the output's cursor
    lea     r13, [rdi + rsi]                ; its end
    mov     [rsp + BE_IN], rdx
    mov     [rsp + BE_LENGTH], rcx
    xor     ebx, ebx                        ; the bit buffer
    xor     ebp, ebp                        ; its bits
    ; ---- WBITS: the smallest window (1 << WBITS) - 16 holding the input, 10 to 24
    mov     eax, 10
.wbits:
    cmp     eax, 24
    jae     .wbits_found
    mov     ecx, eax
    mov     edx, 1
    shl     rdx, cl
    sub     rdx, 16
    cmp     rdx, [rsp + BE_LENGTH]
    jae     .wbits_found
    inc     eax
    jmp     .wbits
.wbits_found:
    mov     [rsp + BE_WBITS], rax
    cmp     qword [rsp + BE_LENGTH], 0
    je      .empty
    cmp     qword [rsp + BE_LENGTH], BE_META_MAX
    ja      .uncompressed                   ; past one meta-block: stored as it is
    ; ---- pass 1: the commands counted
    lea     rdi, [rsp + BE_FREQ_L]
    xor     eax, eax
    mov     ecx, (BE_FREQ_C - BE_FREQ_L) / 4
    rep     stosd
    xor     r15d, r15d                      ; the pass: 0 counts, 1 sends
    call    .parse
    ; ---- the codes
    lea     rdi, [rsp + BE_FREQ_L]
    mov     esi, 256
    mov     edx, 15
    lea     rcx, [rsp + BE_LENS_L]
    call    .huffman
    lea     rdi, [rsp + BE_FREQ_I]
    mov     esi, 704
    mov     edx, 15
    lea     rcx, [rsp + BE_LENS_I]
    call    .huffman
    lea     rdi, [rsp + BE_FREQ_D]
    mov     esi, 64
    mov     edx, 15
    lea     rcx, [rsp + BE_LENS_D]
    call    .huffman
    ; ---- the stream header and the meta-block's
    call    .stream_header
    mov     eax, 1                          ; ISLAST
    mov     ecx, 1
    call    .put
    jc      .uncompressed
    xor     eax, eax                        ; ISLASTEMPTY 0
    mov     ecx, 1
    call    .put
    jc      .uncompressed
    mov     rax, [rsp + BE_LENGTH]
    call    .mlen
    jc      .uncompressed
    ; NBLTYPESL, NBLTYPESI, NBLTYPESD: 1 each (one 0 bit); NPOSTFIX 0, NDIRECT 0 (6 bits); the
    ; context mode of type 0 (2 bits: LSB6); NTREESL 1, NTREESD 1 (one 0 bit each)
    xor     eax, eax
    mov     ecx, 1 + 1 + 1 + 6 + 2 + 1 + 1
    call    .put
    jc      .uncompressed
    lea     rsi, [rsp + BE_LENS_L]
    mov     edx, 256
    call    .write_code
    jc      .uncompressed
    lea     rsi, [rsp + BE_LENS_I]
    mov     edx, 704
    call    .write_code
    jc      .uncompressed
    lea     rsi, [rsp + BE_LENS_D]
    mov     edx, 64
    call    .write_code
    jc      .uncompressed
    ; the canonical codes, after .write_code zeroed a one-symbol code's length (zero bits)
    lea     rsi, [rsp + BE_LENS_L]
    lea     rdi, [rsp + BE_CODES_L]
    mov     edx, 256
    call    .canonical
    lea     rsi, [rsp + BE_LENS_I]
    lea     rdi, [rsp + BE_CODES_I]
    mov     edx, 704
    call    .canonical
    lea     rsi, [rsp + BE_LENS_D]
    lea     rdi, [rsp + BE_CODES_D]
    mov     edx, 64
    call    .canonical
    ; ---- pass 2: the commands sent
    mov     r15d, 1
    call    .parse
    jc      .uncompressed
    call    .flush
    jc      .uncompressed
    ; the compressed form only when it is smaller than the uncompressed one
    mov     rax, r12
    sub     rax, [rsp + BE_OUT]
    mov     rcx, [rsp + BE_LENGTH]
    add     rcx, 4                          ; (an uncompressed form: the octets and ~4 more)
    cmp     rax, rcx
    jae     .uncompressed
    jmp     .done

.empty:
    ; the stream header, then ISLAST and ISLASTEMPTY: one octet or two
    call    .stream_header
    mov     eax, 3
    mov     ecx, 2
    call    .put
    jc      .full
    call    .flush
    jc      .full
    jmp     .sent

.uncompressed:
    ; ---- meta-blocks of 2^24 octets at most, each uncompressed (not last: ISLAST 0, MNIBBLES,
    ; MLEN - 1, ISUNCOMPRESSED 1, the fill bits, the octets), then ISLAST and ISLASTEMPTY
    mov     r12, [rsp + BE_OUT]
    xor     ebx, ebx
    xor     ebp, ebp
    call    .stream_header
    mov     r14, [rsp + BE_IN]
    mov     r15, [rsp + BE_LENGTH]
.stored_block:
    test    r15, r15
    jz      .stored_end
    mov     rax, r15
    mov     ecx, BE_META_MAX
    cmp     rax, rcx
    cmova   rax, rcx
    push    rax
    xor     eax, eax                        ; ISLAST 0
    mov     ecx, 1
    call    .put
    pop     rax
    jc      .full
    push    rax
    call    .mlen
    pop     rax
    jc      .full
    push    rax
    mov     eax, 1                          ; ISUNCOMPRESSED
    mov     ecx, 1
    call    .put
    pop     rax
    jc      .full
    push    rax
    call    .flush                          ; (whole octets out, the fill bits zero)
    pop     rcx
    jc      .full
    lea     rax, [r12 + rcx]
    cmp     rax, r13
    ja      .full
    mov     rsi, r14
    mov     rdi, r12
    add     r14, rcx
    sub     r15, rcx
    mov     r12, rax
    rep     movsb
    jmp     .stored_block
.stored_end:
    mov     eax, 3                          ; ISLAST, ISLASTEMPTY
    mov     ecx, 2
    call    .put
    jc      .full
    call    .flush
    jc      .full
.sent:
    mov     rax, r12
    sub     rax, [rsp + BE_OUT]
    jmp     .done
.full:
    mov     rax, -2
.done:
    add     rsp, BE_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; .stream_header: WBITS (9.1) put: 16 as one 0 bit; 17 as 0000001; 18-24 as 1 and WBITS - 17 in
; three bits; 10-15 as 1, 000, WBITS - 8 in three bits. Called from the body (the frame 8 up).
; The output's room is checked at the next flush. Clobbers rax, rcx, rdx.
.stream_header:
    mov     rax, [rsp + 8 + BE_WBITS]
    cmp     eax, 16
    je      .wbits_16
    cmp     eax, 17
    je      .wbits_17
    ja      .wbits_high
    sub     eax, 8                          ; 10-15: 1, 000, WBITS - 8
    shl     eax, 4
    or      eax, 1
    mov     ecx, 7
    jmp     .put
.wbits_16:
    xor     eax, eax
    mov     ecx, 1
    jmp     .put
.wbits_17:
    mov     eax, 1
    mov     ecx, 7
    jmp     .put
.wbits_high:
    sub     eax, 17                         ; 18-24: 1, WBITS - 17
    shl     eax, 1
    or      eax, 1
    mov     ecx, 4
    jmp     .put

; .mlen: rax = MLEN (1 to 2^24) -> MNIBBLES (2 bits: 4, 5, 6 as 00, 01, 10) and MLEN - 1 in that
; many nibbles, the fewest that hold it (4 at least: past four the top nibble is not zero, as
; 9.2 requires). -> CF on a full output. Clobbers rax, rcx, rdx, r8.
.mlen:
    lea     r8, [rax - 1]
    mov     ecx, 4
    cmp     r8, 1 << 16
    jb      .mlen_nibbles
    mov     ecx, 5
    cmp     r8, 1 << 20
    jb      .mlen_nibbles
    mov     ecx, 6
.mlen_nibbles:
    push    rcx
    lea     eax, [rcx - 4]
    mov     ecx, 2
    call    .put
    pop     rcx
    jc      .mlen_done
    shl     ecx, 2
    mov     rax, r8
    jmp     .put
.mlen_done:
    ret

; .put: eax = bits (the first sent in bit 0), ecx = their count (32 at most) -> CF clear, the
; buffer holding them, whole dwords written out at 32 bits; CF set when the output is full. A
; leaf of the body: clobbers rax, rcx, rdx.
.put:
    mov     edx, eax
    mov     eax, 1
    shl     rax, cl
    dec     rax
    and     rax, rdx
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

; .flush: the buffer's bits out as whole octets (the last padded with zeros: RFC 7932's fill
; bits) -> CF on a full output. Clobbers rax.
.flush:
    test    ebp, ebp
    jle     .flushed
    cmp     r12, r13
    jae     .put_full
    mov     [r12], bl
    inc     r12
    shr     rbx, 8
    sub     ebp, 8
    jmp     .flush
.flushed:
    xor     ebx, ebx
    xor     ebp, ebp
    clc
    ret

; .parse: the LZ77 parse as commands, r15d the pass: 0 counts each command's symbols, 1 sends
; them (-> CF set when the output is full). The hash tables and the decoder's last distance
; reset first, so both passes make the same commands. Called from the body (its frame 8 up);
; what it keeps across calls goes in frame slots. Clobbers rax, rcx, rdx, rsi, rdi, r8-r11, r14.
.parse:
    lea     rdi, [rsp + 8 + BE_HEAD]
    xor     eax, eax
    mov     ecx, (2 * (1 << BE_HASH_BITS) + 2 * BE_WINDOW) / 8
    rep     stosq
    mov     qword [rsp + 8 + BE_RING], 4    ; the decoder's ring: 4, 11, 15, 16
    mov     qword [rsp + 8 + BE_RING + 8], 11
    mov     qword [rsp + 8 + BE_RING + 16], 15
    mov     qword [rsp + 8 + BE_RING + 24], 16
    mov     qword [rsp + 8 + BE_INSERT_FROM], 0
    xor     r14d, r14d                      ; the position
.parse_next:
    cmp     r14, [rsp + 8 + BE_LENGTH]
    jae     .parse_end
    mov     rdi, r14
    call    .find                           ; -> eax = the length (0: none), edx = the distance
    cmp     eax, 3
    jb      .parse_literal
    cmp     eax, BE_LAZY
    jae     .parse_match
    mov     [rsp + 8 + BE_MATCH], rax
    mov     [rsp + 8 + BE_MATCH_DIST], rdx
    mov     rdi, r14
    call    .insert
    lea     rdi, [r14 + 1]
    call    .find
    cmp     rax, [rsp + 8 + BE_MATCH]
    jbe     .lazy_kept
    ; the next one longer: this octet a literal of the insert, its match from the next position
    mov     [rsp + 8 + BE_MATCH], rax
    mov     [rsp + 8 + BE_MATCH_DIST], rdx
    inc     r14
    mov     rax, [rsp + 8 + BE_MATCH]
    mov     rdx, [rsp + 8 + BE_MATCH_DIST]
    jmp     .parse_match
.lazy_kept:
    mov     rax, [rsp + 8 + BE_MATCH]
    mov     rdx, [rsp + 8 + BE_MATCH_DIST]
    call    .command                        ; the insert pending and this match
    jc      .parse_full
    mov     rax, [rsp + 8 + BE_MATCH]
    add     rax, r14
    mov     [rsp + 8 + BE_RUN_END], rax
    inc     r14
    jmp     .insert_run
.parse_match:
    mov     [rsp + 8 + BE_MATCH], rax
    call    .command
    jc      .parse_full
    mov     rax, [rsp + 8 + BE_MATCH]
    add     rax, r14
    mov     [rsp + 8 + BE_RUN_END], rax
.insert_run:
    cmp     r14, [rsp + 8 + BE_RUN_END]
    jae     .run_done
    mov     rdi, r14
    call    .insert
    inc     r14
    jmp     .insert_run
.run_done:
    mov     [rsp + 8 + BE_INSERT_FROM], r14 ; the next insert starts after the match
    jmp     .parse_next
.parse_literal:
    mov     rdi, r14
    call    .insert
    inc     r14
    jmp     .parse_next
.parse_end:
    ; the last literals, if any, in a command whose copy is ignored (the meta-block ends)
    mov     rax, [rsp + 8 + BE_LENGTH]
    cmp     rax, [rsp + 8 + BE_INSERT_FROM]
    je      .parse_done
    xor     eax, eax                        ; (no match: .command's copy code 0, implicit)
    xor     edx, edx
    call    .command
    jc      .parse_full
.parse_done:
    clc
    ret
.parse_full:
    stc
    ret

; .command: the insert from BE_INSERT_FROM to r14 and a match there (eax = its length 3-65535,
; edx = its distance; eax 0: none - the stream's last command), counted or sent (r15d): the
; insert-and-copy symbol, the insert's and the copy's extra bits, the literals, the distance's
; code and extra bits (none for the implicit 0). Called two deep (the frame 16 up). -> CF when
; the output is full. Clobbers rax, rcx, rdx, rsi, rdi, r8-r11.
.command:
    sub     rsp, 56                         ; locals: +0 insert, +8 copy, +16 distance,
                                            ; +24 insert code, +32 copy code, +40 dcode, +48 extra
    mov     rcx, r14
    sub     rcx, [rsp + 56 + 16 + BE_INSERT_FROM]
    mov     [rsp], rcx                      ; the insert's literals
    mov     [rsp + 8], rax
    mov     [rsp + 16], rdx
    ; the insert code: the last base not above the insert
    mov     rax, rcx
    lea     rsi, [rel be_insert_base]
    mov     ecx, 23
.insert_code:
    cmp     eax, [rsi + rcx * 4]
    jae     .insert_found
    dec     ecx
    jmp     .insert_code
.insert_found:
    mov     [rsp + 24], rcx
    ; the copy code (no match: 0, a length of 2 the decoder never copies)
    mov     rax, [rsp + 8]
    xor     ecx, ecx
    test    rax, rax
    jz      .copy_found
    lea     rsi, [rel be_copy_base]
    mov     ecx, 23
.copy_code:
    cmp     eax, [rsi + rcx * 4]
    jae     .copy_found
    dec     ecx
    jmp     .copy_code
.copy_found:
    mov     [rsp + 32], rcx
    ; the distance: the last one, implicit (cells 0, 1) when the codes allow, else code 0 (not
    ; pushed); one the ring's short codes name (1-3: the older entries; 4-15: the last or the
    ; second-to-last within 3), that code; another, an explicit code (16 + x, NPOSTFIX 0,
    ; NDIRECT 0: v = distance + 3, k = log2(v) - 1 extra bits, x = 2 (k - 1) + the bit under v's
    ; top, extra = v's low k bits); none for the last command (its distance never read). Every
    ; code but 0 pushed onto the ring, as the decoder pushes it
    mov     qword [rsp + 40], -2            ; -2: none (the last command: its distance never read)
    mov     rax, [rsp + 8]
    test    rax, rax
    jz      .symbol
    mov     qword [rsp + 40], -1            ; -1: implicit
    mov     qword [rsp + 48], 0             ; (no extra bits but an explicit code's)
    mov     rax, [rsp + 16]
    cmp     rax, [rsp + 56 + 16 + BE_RING]
    jne     .short
    cmp     qword [rsp + 24], 8
    jae     .last_explicit
    cmp     qword [rsp + 32], 16
    jb      .symbol                         ; implicit 0
.last_explicit:
    mov     qword [rsp + 40], 0             ; code 0: the last distance (not pushed)
    jmp     .symbol
.short:
    mov     ecx, 1                          ; 1-3: the older entries
.short_entry:
    cmp     rax, [rsp + 56 + 16 + BE_RING + rcx * 8]
    je      .short_found
    inc     ecx
    cmp     ecx, 4
    jb      .short_entry
    xor     ecx, ecx                        ; 4-15: an entry and a delta
.short_delta:
    lea     rdx, [rel be_short_index]
    movzx   edx, byte [rdx + rcx]
    mov     rdx, [rsp + 56 + 16 + BE_RING + rdx * 8]
    lea     r8, [rel be_short_delta]
    movsx   r8, byte [r8 + rcx]
    add     rdx, r8
    cmp     rax, rdx
    je      .short_delta_found
    inc     ecx
    cmp     ecx, 12
    jb      .short_delta
    jmp     .explicit
.short_delta_found:
    add     ecx, 4
.short_found:
    mov     [rsp + 40], rcx
    jmp     .push
.explicit:
    lea     rdx, [rax + 3]                  ; v
    bsr     rcx, rdx
    dec     ecx                             ; k: the extra bits
    mov     r8, rdx
    shr     r8, cl
    and     r8d, 1
    lea     r9, [rcx * 2 - 2]
    add     r9, r8                          ; x
    add     r9, 16
    mov     [rsp + 40], r9                  ; dcode
    mov     r10d, 1
    shl     r10, cl
    dec     r10
    and     rdx, r10
    shl     rcx, 32
    or      rdx, rcx                        ; extra value | bits << 32
    mov     [rsp + 48], rdx
.push:
    ; the ring moves one place, the distance first (as the decoder's for a code not 0)
    mov     rdx, [rsp + 56 + 16 + BE_RING + 16]
    mov     [rsp + 56 + 16 + BE_RING + 24], rdx
    mov     rdx, [rsp + 56 + 16 + BE_RING + 8]
    mov     [rsp + 56 + 16 + BE_RING + 16], rdx
    mov     rdx, [rsp + 56 + 16 + BE_RING]
    mov     [rsp + 56 + 16 + BE_RING + 8], rdx
    mov     [rsp + 56 + 16 + BE_RING], rax
.symbol:
    ; the insert-and-copy symbol: the cell (implicit: 0 or 1 by the copy code's top; else - and
    ; for the last command, whose insert code may pass 7 - by the codes' eights), then (insert
    ; code & 7) << 3 | copy code & 7
    mov     rax, [rsp + 24]
    mov     rcx, [rsp + 32]
    cmp     qword [rsp + 40], -1
    jne     .cell_explicit
    mov     edx, ecx
    shr     edx, 3                          ; cell 0 or 1
    jmp     .cell_found
.cell_explicit:
    mov     edx, eax
    shr     edx, 3
    lea     edx, [rdx + rdx * 2]
    mov     esi, ecx
    shr     esi, 3
    add     edx, esi
    lea     rsi, [rel be_cell]
    movzx   edx, byte [rsi + rdx]
.cell_found:
    shl     edx, 6
    and     eax, 7
    shl     eax, 3
    or      edx, eax
    and     ecx, 7
    or      edx, ecx                        ; the symbol
    test    r15d, r15d
    jnz     .command_send
    ; ---- counted
    inc     dword [rsp + 56 + 16 + BE_FREQ_I + rdx * 4]
    mov     rsi, [rsp + 56 + 16 + BE_IN]
    add     rsi, [rsp + 56 + 16 + BE_INSERT_FROM]
    mov     rcx, [rsp]
.count_literal:
    test    rcx, rcx
    jz      .count_distance
    movzx   eax, byte [rsi]
    inc     dword [rsp + 56 + 16 + BE_FREQ_L + rax * 4]
    inc     rsi
    dec     rcx
    jmp     .count_literal
.count_distance:
    mov     rax, [rsp + 40]
    test    rax, rax
    js      .command_done                   ; implicit, or none
    inc     dword [rsp + 56 + 16 + BE_FREQ_D + rax * 4]
    jmp     .command_done
.command_send:
    ; ---- sent: the symbol, the insert's extra bits, the copy's, the literals, the distance
    movzx   eax, word [rsp + 56 + 16 + BE_CODES_I + rdx * 2]
    movzx   ecx, byte [rsp + 56 + 16 + BE_LENS_I + rdx]
    call    .put
    jc      .command_full
    mov     rcx, [rsp + 24]
    lea     rsi, [rel be_insert_base]
    mov     eax, [rsp]
    sub     eax, [rsi + rcx * 4]
    lea     rsi, [rel be_insert_extra]
    movzx   ecx, byte [rsi + rcx]
    call    .put
    jc      .command_full
    mov     rcx, [rsp + 32]
    lea     rsi, [rel be_copy_base]
    mov     eax, [rsp + 8]
    test    eax, eax
    jz      .copy_extra_none
    sub     eax, [rsi + rcx * 4]
.copy_extra_none:
    lea     rsi, [rel be_copy_extra]
    movzx   ecx, byte [rsi + rcx]
    call    .put                            ; (code 0 has none)
    jc      .command_full
    mov     r8, [rsp + 56 + 16 + BE_IN]
    add     r8, [rsp + 56 + 16 + BE_INSERT_FROM]
    mov     r9, [rsp]
.send_literal:
    test    r9, r9
    jz      .send_distance
    movzx   edx, byte [r8]
    movzx   eax, word [rsp + 56 + 16 + BE_CODES_L + rdx * 2]
    movzx   ecx, byte [rsp + 56 + 16 + BE_LENS_L + rdx]
    call    .put
    jc      .command_full
    inc     r8
    dec     r9
    jmp     .send_literal
.send_distance:
    mov     rdx, [rsp + 40]
    test    rdx, rdx
    js      .command_done                   ; implicit, or none
    movzx   eax, word [rsp + 56 + 16 + BE_CODES_D + rdx * 2]
    movzx   ecx, byte [rsp + 56 + 16 + BE_LENS_D + rdx]
    call    .put
    jc      .command_full
    mov     rax, [rsp + 48]
    mov     rcx, rax
    shr     rcx, 32
    call    .put
    jc      .command_full
.command_done:
    add     rsp, 56
    clc
    ret
.command_full:
    add     rsp, 56
    stc
    ret

; .hash: rsi = the input, rdi = a position with two octets after it -> eax = its 3 octets'
; hash (12 bits). A leaf: clobbers rax, rcx.
.hash:
    movzx   eax, word [rsi + rdi]
    movzx   ecx, byte [rsi + rdi + 2]
    shl     ecx, 16
    or      eax, ecx
    imul    eax, eax, 0x9E3779B1
    shr     eax, 32 - BE_HASH_BITS
    ret

; .insert: rdi = a position, linked into its hash's chain (none without two octets after it).
; Called two deep (the frame 16 up). Clobbers rax, rcx, rdx, rsi.
.insert:
    lea     rax, [rdi + 2]
    cmp     rax, [rsp + 16 + BE_LENGTH]
    jae     .insert_none
    mov     rsi, [rsp + 16 + BE_IN]
    call    .hash
    movzx   ecx, word [rsp + 16 + BE_HEAD + rax * 2]
    mov     edx, edi
    and     edx, BE_WINDOW - 1
    mov     [rsp + 16 + BE_PREV + rdx * 2], cx
    lea     ecx, [rdi + 1]
    mov     [rsp + 16 + BE_HEAD + rax * 2], cx
.insert_none:
    ret

; .find: rdi = a position -> eax = the longest match's length there (0: none of 3 or more),
; edx = its distance (compress/deflate.asm's .find: the chain from the newest link, positions
; from their low 16 bits, stopped past the window or where it stops going back, 128 links, 8
; octets compared a step within the input). Called two deep (the frame 16 up). Clobbers rax,
; rcx, rdx, rsi, r8-r11.
.find:
    xor     eax, eax
    mov     r8, [rsp + 16 + BE_LENGTH]
    sub     r8, rdi
    cmp     r8, 3
    jb      .find_none
    mov     eax, BE_MAX_MATCH
    cmp     r8, rax
    cmova   r8, rax
    push    rbx
    push    rbp                             ; (the frame 32 up)
    mov     rsi, [rsp + 32 + BE_IN]
    call    .hash
    movzx   ecx, word [rsp + 32 + BE_HEAD + rax * 2]
    xor     r9d, r9d
    xor     r10d, r10d
    xor     r11d, r11d
    mov     ebx, BE_CHAIN
.find_link:
    test    ecx, ecx
    jz      .find_end
    lea     eax, [rdi + 1]
    sub     eax, ecx
    and     eax, 0xFFFF
    jz      .find_end
    cmp     eax, r11d
    jbe     .find_end
    cmp     eax, BE_WINDOW
    ja      .find_end
    cmp     rax, rdi
    ja      .find_end
    mov     r11d, eax
    mov     rdx, rdi
    sub     rdx, rax
    xor     ebp, ebp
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
    jae     .find_end
.find_follow:
    dec     ebx
    jz      .find_end
    mov     eax, edx
    and     eax, BE_WINDOW - 1
    movzx   ecx, word [rsp + 32 + BE_PREV + rax * 2]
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

; .canonical: rsi = lengths (octets), rdi = codes (u16), edx = the symbols -> each code (RFC
; 7932 3.2: canonical, the codes of a length in symbol order), bit-reversed. A leaf: clobbers
; rax, rcx, r8-r11 (its counts in the red zone).
.canonical:
    lea     r8, [rsp - 64]
    lea     r9, [rsp - 32]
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
    xor     eax, eax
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

; .write_code: rsi = a code's lengths, edx = its alphabet's size -> the code sent (3.4, 3.5):
; 0 symbols (never used: a zero-bit code of symbol 0) or 1 to 4 simple, NSYM - 1, the symbols
; (ALPHABET_BITS each) in the order their lengths follow 3.4's shapes (1, 1; 1, 2, 2; 2, 2, 2, 2
; or 1, 2, 3, 3 with the tree-select bit), the shortest first; more complex. Called from the
; body (the frame 8 up). -> CF when the output is full. Clobbers rax, rcx, rdx, rsi, rdi, r8-r11.
.write_code:
    push    r14
    push    r15                             ; (the frame 24 up)
    mov     r14, rsi                        ; the lengths
    mov     r15d, edx                       ; the alphabet
    ; the symbols used, up to 5 (more: complex)
    xor     ecx, ecx
    xor     r8d, r8d                        ; how many
.used:
    cmp     ecx, r15d
    jae     .used_counted
    cmp     byte [r14 + rcx], 0
    je      .used_next
    cmp     r8d, 5
    jae     .used_next
    mov     [rsp + 24 + BE_RLE + r8 * 2], cx   ; (the first five, in BE_RLE for now)
    inc     r8d
.used_next:
    inc     ecx
    jmp     .used
.used_counted:
    cmp     r8d, 4
    ja      .complex
    ; ---- simple: HSKIP 1, NSYM - 1
    test    r8d, r8d
    jnz     .simple_some
    mov     word [rsp + 24 + BE_RLE], 0     ; none used: symbol 0, a zero-bit code
    mov     r8d, 1
.simple_some:
    ; order the symbols by length (shortest first: a selection sort over four)
    xor     r9d, r9d
.order_outer:
    lea     eax, [r9 + 1]
    cmp     eax, r8d
    jae     .ordered
    mov     r10d, eax
.order_inner:
    cmp     r10d, r8d
    jae     .order_next
    movzx   eax, word [rsp + 24 + BE_RLE + r9 * 2]
    movzx   ecx, word [rsp + 24 + BE_RLE + r10 * 2]
    movzx   eax, byte [r14 + rax]
    movzx   r11d, byte [r14 + rcx]
    cmp     r11d, eax
    jae     .order_keep
    movzx   eax, word [rsp + 24 + BE_RLE + r9 * 2]
    mov     [rsp + 24 + BE_RLE + r9 * 2], cx
    mov     [rsp + 24 + BE_RLE + r10 * 2], ax
.order_keep:
    inc     r10d
    jmp     .order_inner
.order_next:
    inc     r9d
    jmp     .order_outer
.ordered:
    lea     eax, [r8 - 1]
    shl     eax, 2
    or      eax, 1                          ; HSKIP 1 (2 bits), NSYM - 1 (2 bits)
    mov     ecx, 4
    call    .put
    jc      .write_full
    lea     eax, [r15 - 1]
    bsr     r9d, eax
    inc     r9d                             ; ALPHABET_BITS
    xor     r10d, r10d
.simple_symbol:
    cmp     r10d, r8d
    jae     .simple_select
    movzx   eax, word [rsp + 24 + BE_RLE + r10 * 2]
    mov     ecx, r9d
    call    .put
    jc      .write_full
    inc     r10d
    jmp     .simple_symbol
.simple_select:
    cmp     r8d, 1
    jne     .simple_four
    ; one symbol: a code of zero bits - its length zeroed, so its canonical code sends nothing
    movzx   eax, word [rsp + 24 + BE_RLE]
    mov     byte [r14 + rax], 0
    jmp     .write_done
.simple_four:
    cmp     r8d, 4
    jne     .write_done
    ; four: tree-select 1 when the shortest is of one bit (1, 2, 3, 3), else 0 (2, 2, 2, 2)
    movzx   eax, word [rsp + 24 + BE_RLE]
    movzx   eax, byte [r14 + rax]
    cmp     eax, 1
    sete    al
    movzx   eax, al
    mov     ecx, 1
    call    .put
    jc      .write_full
    jmp     .write_done
.complex:
    ; ---- complex: the lengths as code length symbols (.runs), their code (5 bits at most),
    ; HSKIP and the code length code's lengths, then the symbols
    call    .runs
    lea     rdi, [rsp + 24 + BE_FREQ_C]
    mov     esi, 18
    mov     edx, 5
    lea     rcx, [rsp + 24 + BE_LENS_C]
    call    .huffman_inner
    lea     rsi, [rsp + 24 + BE_LENS_C]
    lea     rdi, [rsp + 24 + BE_CODES_C]
    mov     edx, 18
    call    .canonical
    ; HSKIP: 2 or 3 when the order's first lengths (symbols 1, 2, then 3) are zero
    xor     r9d, r9d
    cmp     byte [rsp + 24 + BE_LENS_C + 1], 0
    jne     .hskip
    cmp     byte [rsp + 24 + BE_LENS_C + 2], 0
    jne     .hskip
    mov     r9d, 2
    cmp     byte [rsp + 24 + BE_LENS_C + 3], 0
    jne     .hskip
    mov     r9d, 3
.hskip:
    mov     eax, r9d
    mov     ecx, 2
    call    .put
    jc      .write_full
    ; the lengths in the order, from HSKIP to the last not zero (the decoder stops there: the
    ; space spent, or the order's end)
    mov     r10d, 17
.last_order:
    lea     rax, [rel be_clen_order]
    movzx   eax, byte [rax + r10]
    cmp     byte [rsp + 24 + BE_LENS_C + rax], 0
    jne     .clen_lengths
    dec     r10d
    jmp     .last_order
.clen_lengths:
    cmp     r9d, r10d
    ja      .clen_sent
    lea     rax, [rel be_clen_order]
    movzx   eax, byte [rax + r9]
    movzx   eax, byte [rsp + 24 + BE_LENS_C + rax]
    lea     rcx, [rel be_clen_write]
    movzx   eax, word [rcx + rax * 2]
    movzx   ecx, ah
    movzx   eax, al
    call    .put
    jc      .write_full
    inc     r9d
    jmp     .clen_lengths
.clen_sent:
    ; the symbols with their extra bits (16: 2, 17: 3)
    xor     r10d, r10d
.rle_symbol:
    cmp     r10, [rsp + 24 + BE_RLE_COUNT]
    jae     .write_done
    movzx   edx, byte [rsp + 24 + BE_RLE + r10 * 2]
    movzx   eax, word [rsp + 24 + BE_CODES_C + rdx * 2]
    movzx   ecx, byte [rsp + 24 + BE_LENS_C + rdx]
    call    .put
    jc      .write_full
    movzx   edx, byte [rsp + 24 + BE_RLE + r10 * 2]
    movzx   eax, byte [rsp + 24 + BE_RLE + r10 * 2 + 1]
    xor     ecx, ecx
    cmp     edx, 16
    jb      .rle_extra
    mov     ecx, 2
    je      .rle_extra
    mov     ecx, 3
.rle_extra:
    call    .put
    jc      .write_full
    inc     r10d
    jmp     .rle_symbol
.write_done:
    pop     r15
    pop     r14
    clc
    ret
.write_full:
    pop     r15
    pop     r14
    stc
    ret

; .runs: the lengths at r14 (r15d of them) as code length symbols in BE_RLE, to the last length
; not zero (the decoder stops when the code is complete: nothing may follow), their counts in
; BE_FREQ_C (the reference encoder's grouping, 3.5: a run of a length repeated three times or
; more after its first as 16s - none past the first when the previous length not zero was the
; same - a run of 3 or more zeros as 17s; a repeat that follows itself scales the count, so each
; run's digits go most significant first, base 4 for 16, 8 for 17; a run of 7 or 11 split first,
; as the reference does). Called from .write_code (the frame 32 up). Clobbers rax, rcx, rdx, rsi,
; rdi, r8-r11.
.runs:
    lea     rdi, [rsp + 32 + BE_FREQ_C]
    xor     eax, eax
    mov     ecx, 18
    rep     stosd
    ; the last length not zero
    mov     r11d, r15d
.runs_last:
    dec     r11d
    cmp     byte [r14 + r11], 0
    je      .runs_last
    inc     r11d                            ; the lengths to send
    xor     ecx, ecx                        ; the index
    xor     edi, edi                        ; the pairs
    mov     r10d, 8                         ; the previous length not zero (the decoder's 8)
.runs_next:
    cmp     ecx, r11d
    jae     .runs_done
    movzx   esi, byte [r14 + rcx]           ; the value
    mov     r8d, ecx
.runs_extend:
    inc     r8d
    cmp     r8d, r11d
    jae     .runs_measured
    cmp     [r14 + r8], sil
    je      .runs_extend
.runs_measured:
    mov     r9d, r8d
    sub     r9d, ecx                        ; the repetitions
    mov     ecx, r8d
    test    esi, esi
    jz      .runs_zeros
    ; a length: written once unless it equals the previous, then 16s (7 written once more first)
    cmp     esi, r10d
    je      .runs_same
    mov     eax, esi
    xor     edx, edx
    call    .rle_pair
    dec     r9d
.runs_same:
    mov     r10d, esi
    cmp     r9d, 7
    jne     .runs_sixteen
    mov     eax, esi
    xor     edx, edx
    call    .rle_pair
    dec     r9d
.runs_sixteen:
    cmp     r9d, 3
    jae     .runs_repeat16
.runs_singles:
    test    r9d, r9d
    jz      .runs_next
    mov     eax, esi
    xor     edx, edx
    call    .rle_pair
    dec     r9d
    jmp     .runs_singles
.runs_repeat16:
    ; repetitions - 3 in base 4, the digits (each - 1 after the first) most significant first
    sub     r9d, 3
    mov     r8d, edi                        ; the run's first pair
.runs_digit16:
    mov     edx, r9d
    and     edx, 3
    mov     eax, 16
    call    .rle_pair
    shr     r9d, 2
    jz      .runs_reverse
    dec     r9d
    jmp     .runs_digit16
.runs_zeros:
    cmp     r9d, 11
    jne     .runs_zeros_split
    xor     eax, eax
    xor     edx, edx
    call    .rle_pair
    dec     r9d
.runs_zeros_split:
    cmp     r9d, 3
    jae     .runs_repeat17
    jmp     .runs_singles                   ; (esi 0: zeros one by one)
.runs_repeat17:
    sub     r9d, 3
    mov     r8d, edi
.runs_digit17:
    mov     edx, r9d
    and     edx, 7
    mov     eax, 17
    call    .rle_pair
    shr     r9d, 3
    jz      .runs_reverse
    dec     r9d
    jmp     .runs_digit17
.runs_reverse:
    ; the run's pairs r8 .. edi - 1 reversed (most significant digit first)
    lea     eax, [rdi - 1]
.runs_swap:
    cmp     r8d, eax
    jae     .runs_next
    movzx   edx, word [rsp + 32 + BE_RLE + r8 * 2]
    movzx   esi, word [rsp + 32 + BE_RLE + rax * 2]
    mov     [rsp + 32 + BE_RLE + r8 * 2], si
    mov     [rsp + 32 + BE_RLE + rax * 2], dx
    inc     r8d
    dec     eax
    jmp     .runs_swap
.runs_done:
    mov     [rsp + 32 + BE_RLE_COUNT], rdi
    ret

; .rle_pair: eax = a code length symbol, edx = its extra value -> appended to BE_RLE (edi the
; pairs so far, moved on) and counted. Called from .runs (the frame 40 up). Clobbers nothing
; else.
.rle_pair:
    mov     [rsp + 40 + BE_RLE + rdi * 2], al
    mov     [rsp + 40 + BE_RLE + rdi * 2 + 1], dl
    inc     dword [rsp + 40 + BE_FREQ_C + rax * 4]
    inc     edi
    ret

; .huffman: rdi = u32 counts, esi = the symbols, edx = the longest code allowed, rcx = where the
; lengths go -> a length-limited minimum-redundancy code (compress/deflate.asm's: Moffat and
; Katajainen's lengths, limited by Kraft's sum, given by count); a code of one symbol gets
; length 1 for it alone (sent simple, a zero-bit code; .write_code sees one symbol), of none all
; zeros. Called from the body (the frame 8 up); .huffman_inner from one deeper (16 up: its
; caller's own frame 24 up minus... see .write_code: the frame 32 up there). Clobbers rax, rcx,
; rdx, rsi, rdi, r8-r11.
.huffman:
    mov     r11d, 8
    xor     eax, eax                        ; (one symbol stays one: a zero-bit simple code)
    jmp     .huffman_body
.huffman_inner:
    mov     r11d, 32
    mov     eax, 1                          ; (the code length code: two symbols at least)
.huffman_body:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15                             ; (the frame r11 + 48 up)
    lea     r15, [rsp + 48 + r11]           ; the frame
    mov     [r15 + BE_HUFF_TWO], rax
    mov     r12, rdi
    mov     r13d, esi
    mov     r14d, edx
    mov     rbp, rcx
    mov     rdi, rcx
    xor     eax, eax
    mov     ecx, esi
    rep     stosb
    xor     ecx, ecx
    xor     ebx, ebx
.gather:
    cmp     ecx, r13d
    jae     .gathered
    mov     eax, [r12 + rcx * 4]
    test    eax, eax
    jz      .gather_next
    mov     [r15 + BE_SORT + rbx * 8], eax
    mov     [r15 + BE_SORT + rbx * 8 + 4], ecx
    inc     ebx
.gather_next:
    inc     ecx
    jmp     .gather
.gathered:
    cmp     ebx, 1
    ja      .sort
    cmp     qword [r15 + BE_HUFF_TWO], 0
    jne     .complete
    test    ebx, ebx
    jz      .huffman_done                   ; none: all zeros
    mov     eax, [r15 + BE_SORT + 4]        ; one: length 1 (a zero-bit simple code)
    mov     byte [rbp + rax], 1
    jmp     .huffman_done
.complete:
    ; under two symbols: symbols 0 and 1 not counted added with a count of 1 (a complete code
    ; of two, so a complex code's code length code ends where the decoder's space is spent)
    xor     ecx, ecx
.complete_next:
    cmp     ebx, 2
    jae     .sort
    cmp     dword [r12 + rcx * 4], 0
    jne     .complete_skip
    mov     dword [r15 + BE_SORT + rbx * 8], 1
    mov     [r15 + BE_SORT + rbx * 8 + 4], ecx
    inc     ebx
.complete_skip:
    inc     ecx
    jmp     .complete_next
.sort:
    mov     ecx, 1
.sort_outer:
    cmp     ecx, ebx
    jae     .sorted
    mov     rax, [r15 + BE_SORT + rcx * 8]
    mov     edx, ecx
.sort_inner:
    test    edx, edx
    jz      .sort_place
    mov     r8, [r15 + BE_SORT + rdx * 8 - 8]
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
    mov     [r15 + BE_SORT + rdx * 8], r8
    dec     edx
    jmp     .sort_inner
.sort_place:
    mov     [r15 + BE_SORT + rdx * 8], rax
    inc     ecx
    jmp     .sort_outer
.sorted:
    lea     rdi, [r15 + BE_SORT]
    mov     esi, ebx
    call    .minimum_redundancy
    lea     rdi, [r15 + BE_COUNTS]
    xor     eax, eax
    mov     ecx, 36
    rep     stosd
    xor     ecx, ecx
.count_lengths:
    cmp     ecx, ebx
    jae     .limit
    mov     eax, [r15 + BE_SORT + rcx * 8]
    mov     edx, 32
    cmp     eax, edx
    cmova   eax, edx
    inc     dword [r15 + BE_COUNTS + rax * 4]
    inc     ecx
    jmp     .count_lengths
.limit:
    mov     ecx, r14d
    inc     ecx
.fold:
    cmp     ecx, 32
    ja      .folded
    mov     eax, [r15 + BE_COUNTS + rcx * 4]
    add     [r15 + BE_COUNTS + r14 * 4], eax
    mov     dword [r15 + BE_COUNTS + rcx * 4], 0
    inc     ecx
    jmp     .fold
.folded:
    xor     r8d, r8d
    mov     ecx, r14d
.kraft:
    mov     eax, [r15 + BE_COUNTS + rcx * 4]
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
    shl     r9, cl
.over:
    cmp     r8, r9
    jbe     .assign
    dec     dword [r15 + BE_COUNTS + r14 * 4]
    lea     ecx, [r14 - 1]
.over_split:
    cmp     dword [r15 + BE_COUNTS + rcx * 4], 0
    jne     .over_found
    dec     ecx
    jnz     .over_split
    jmp     .over_next
.over_found:
    dec     dword [r15 + BE_COUNTS + rcx * 4]
    add     dword [r15 + BE_COUNTS + rcx * 4 + 4], 2
.over_next:
    dec     r8
    jmp     .over
.assign:
    xor     ecx, ecx
    mov     edx, r14d
.assign_length:
    test    edx, edx
    jz      .huffman_done
    mov     eax, [r15 + BE_COUNTS + rdx * 4]
.assign_one:
    test    eax, eax
    jz      .assign_shorter
    mov     esi, [r15 + BE_SORT + rcx * 8 + 4]
    mov     [rbp + rsi], dl
    inc     ecx
    dec     eax
    jmp     .assign_one
.assign_shorter:
    dec     edx
    jmp     .assign_length
.huffman_done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; .minimum_redundancy: rdi = n (count, symbol) pairs sorted ascending by count, esi = n (2 at
; least) -> each pair's low dword its code's length (Moffat and Katajainen, 1995; as in
; compress/deflate.asm). A leaf: clobbers rax, rcx, rdx, r8-r10.
.minimum_redundancy:
    mov     eax, [rdi + 8]
    add     [rdi], eax
    xor     r8d, r8d
    mov     r9d, 2
    mov     r10d, 1
.mr_next:
    lea     eax, [rsi - 1]
    cmp     r10d, eax
    jae     .mr_depths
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
    jae     .mr_root2
    cmp     r8d, r10d
    jae     .mr_leaf2
    mov     eax, [rdi + r8 * 8]
    cmp     eax, [rdi + r9 * 8]
    jae     .mr_leaf2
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
    lea     ecx, [rsi - 2]
    mov     dword [rdi + rcx * 8], 0
    dec     ecx
.mr_depth:
    test    ecx, ecx
    js      .mr_leaves
    mov     eax, [rdi + rcx * 8]
    mov     eax, [rdi + rax * 8]
    inc     eax
    mov     [rdi + rcx * 8], eax
    dec     ecx
    jmp     .mr_depth
.mr_leaves:
    mov     r8d, 1
    xor     r9d, r9d
    xor     r10d, r10d
    lea     ecx, [rsi - 2]
    lea     edx, [rsi - 1]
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
; int64_t httpasm_brotli_compress(uint8_t *out, size_t capacity, const uint8_t *in, size_t length)
;   A Brotli stream (RFC 7932) of in[0..length) into out[0..capacity) (compress/brotli_encode.asm's
;   header has its form). Returns its octets, or -2 when capacity cannot hold it (out's octets
;   then unspecified); httpasm_brotli_compress_bound's octets always suffice. Deterministic.
;   About 39 KiB of stack. in may be NULL with a length of 0. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
global httpasm_brotli_compress:function (httpasm_brotli_compress.end - httpasm_brotli_compress)
align 16
httpasm_brotli_compress:
    jmp     ha_brotli_compress
.end:

; -----------------------------------------------------------------------------
; size_t httpasm_brotli_compress_bound(size_t length)
;   The most octets httpasm_brotli_compress writes for length octets of input: the uncompressed
;   form's - 4 octets ahead of each meta-block of 2^24 octets at most (the stream header's 1 to
;   7 bits and the first meta-block's 20 to 28 fill 4 octets, as a later one's 28 bits do; one
;   meta-block at least), the octets, and the last one's ISLAST, ISLASTEMPTY octet. The
;   compressed form is sent only when it is under the octets + 4; an empty input takes 2 at most.
;   A capacity of this many never answers -2. SIZE_MAX when the sum would pass it. A leaf:
;   clobbers rax, rcx.
; -----------------------------------------------------------------------------
global httpasm_brotli_compress_bound:function (httpasm_brotli_compress_bound.end - httpasm_brotli_compress_bound)
align 16
httpasm_brotli_compress_bound:
    mov     rax, rdi
    shr     rax, 24                         ; the whole meta-blocks
    mov     ecx, edi
    and     ecx, BE_META_MAX - 1            ; the rest
    cmp     ecx, 1
    sbb     rax, -1                         ; + 1 for a partial one (CF set: none)
    cmp     rax, 1
    adc     rax, 0                          ; one at least
    lea     rax, [rax * 4 + 1]              ; their headers, and the last octet (no overflow: 2^42)
    add     rax, rdi
    jnc     .done
    mov     rax, -1                         ; past SIZE_MAX: saturated
.done:
    ret
.end:
