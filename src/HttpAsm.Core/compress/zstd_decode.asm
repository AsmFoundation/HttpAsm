; =============================================================================
; compress/zstd_decode.asm - Zstandard decompression (RFC 8878), M2 step 4g: TLS certificate
; compression's "zstd" (RFC 8879 4). One shot into the caller's buffer, its capacity the bound
; (RFC 8879 5): the output is the window, no buffer apart from it.
;
; What is taken: the RFC's frames, refused wherever the RFC or the reference library refuses
; (zstd 1.5.7's ZSTD_decompress, built without legacy formats). The differential fuzzer holds
; the two to that: whatever this decoder takes, the reference takes with the same output, and
; every stream the reference's encoder writes is taken here. Where the reference is laxer than
; the RFC (one-shot mode leaves raw and RLE blocks unbounded and lets a compressed block's output
; pass Block_Maximum_Size; an FSE description's reader can wrap at its buffer's end; a 64-bit
; Frame_Content_Size of all ones reads as "unknown"; an empty input is 0 octets), the RFC's rule
; holds here.
;
; The rules, in the order the input meets them:
;   - Frames back to back (at least one: RFC 8878 3), each a Zstandard frame (magic 0xFD2FB528)
;     or a skippable frame (0x184D2A50-5F, its content skipped); octets after the last frame, or
;     a frame cut short, refused.
;   - The frame header: the descriptor's reserved bit clear; a Window_Descriptor's windowLog of
;     31 at most (the reference's limit; nothing else bounds the window: the output buffer is
;     it); a Dictionary_ID other than 0 refused (no dictionary: RFC 8879 names none); the
;     Frame_Content_Size, when given, equal to the frame's output.
;   - Blocks: Reserved refused; Block_Size at most Block_Maximum_Size = min(Window_Size, 128
;     KiB) for every type (for RLE, its count), and a compressed block's output too.
;   - A compressed block's literals: raw, RLE, Huffman-coded in one stream or four (four need 6
;     literals and a 6-octet jump table, each stream an octet at least), with the tree described
;     (weights direct or FSE-coded: accuracy 6 at most, 255 weights at most, the reference's
;     two-state decoding and end) or treeless (the frame's last tree); every stream read to its
;     first bit exactly. Weights 12 at most, the implied last one a power of two, rank 1 even and
;     2 at least, a table of 12 bits at most. Regenerated_Size at most Block_Maximum_Size.
;   - Its sequences: their count; with none, nothing after it; the modes' reserved bits clear;
;     each table predefined, RLE (its symbol within the alphabet), FSE-described (literal and
;     match lengths' accuracy 9 at most, offsets' 8; symbols within 35, 52 and 31) or repeated
;     (only after a block of this frame with sequences); the bitstream read to its first bit
;     exactly, the last sequence's state update not read (RFC 8878 3.1.1.3.2.1.2; zstd 1.5.7).
;   - Executing them: a sequence's literals within those decoded; its offset within the frame's
;     output (repeat offsets 1, 4, 8 at a frame's start, shifted by a literal length of 0; one
;     resolving to 0 refused, as 1.5.7 refuses it); its match length 3 at least by construction.
;   - The frame's end: its content size when given, then its checksum (XXH64's low 32 bits,
;     seed 0) when flagged.
;
; Memory: the tables live in the frame (about 20 KiB, probed on the way down). A block's
; literals are decoded into the output's own tail (out + capacity - their count) and read from
; there as the sequences copy them forward: the output's cursor never passes the literals' (a
; match that would means the block's output passes capacity: -2). Bitstreams are read backwards
; from the marker bit of their last octet, 64 bits at a time (the reference's BIT_DStream: r8 the
; container, r9 the bits consumed from its top, r10 the load position, r11 the stream's start).
; Every routine addresses the frame through rbp, whatever its call depth. Nothing here is secret
; (a certificate is public): no constant-time marks.
; =============================================================================
default rel
%include "httpasm_core.inc"

extern ha_xxh64

section .rodata
align 16
; the literal length codes 0-35: their baselines and extra bits (RFC 8878 3.1.1.3.2.1.1)
zd_ll_base:     dd 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
                dd 16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096
                dd 8192, 16384, 32768, 65536
; the match length codes 0-52
zd_ml_base:     dd 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18
                dd 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34
                dd 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051
                dd 4099, 8195, 16387, 32771, 65539
; the offset codes 0-31: code c reads c bits; from 2 up its baseline is 2^c - 3 (the offset is
; Offset_Value - 3); codes 0 and 1 name the repeat offsets (their baselines 0 and 1 are what the
; sequence decoder uses)
zd_of_base:     dd 0, 1
%assign zd_c 2
%rep 30
                dd (1 << zd_c) - 3
%assign zd_c zd_c + 1
%endrep
zd_ll_bits:     db 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
                db 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
zd_ml_bits:     db 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
                db 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
                db 1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
zd_of_bits:
%assign zd_c 0
%rep 32
                db zd_c
%assign zd_c zd_c + 1
%endrep
align 2
; the predefined distributions (3.1.1.3.2.2): literal lengths (36 symbols, accuracy 6), match
; lengths (53, accuracy 6), offsets (29, accuracy 5); -1 is "less than 1"
zd_ll_default:  dw 4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1
                dw 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1
                dw -1, -1, -1, -1
zd_ml_default:  dw 1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1
                dw 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1
                dw 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1
                dw -1, -1, -1, -1, -1
zd_of_default:  dw 1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1
                dw 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1

section .text

ZD_MAGIC        equ 0xFD2FB528
ZD_BLOCK_LIMIT  equ 1 << 17                             ; 128 KiB: Block_Maximum_Size's own cap
ZD_HUF_LOG_MAX  equ 12

; The frame. A decoding table's cell is 8 octets: the symbol's value (its baseline, or the
; symbol itself for the Huffman weights' table) in bits 0-31, its extra bits in 32-39, the bits
; of the next state in 40-47 and the next state's base in 48-63.
ZD_HUF          equ 0                                   ; 4,096 u16: symbol | its bits << 8
ZD_LL_T         equ ZD_HUF + 2 * (1 << ZD_HUF_LOG_MAX)  ; 512 cells (accuracy 9)
ZD_OF_T         equ ZD_LL_T + 8 * 512                   ; 256 cells (accuracy 8)
ZD_ML_T         equ ZD_OF_T + 8 * 256                   ; 512 cells (accuracy 9)
ZD_WT_T         equ ZD_ML_T + 8 * 512                   ; 64 cells: the Huffman weights' table
ZD_NORM         equ ZD_WT_T + 8 * 64                    ; 256 i16: an FSE description's counts
ZD_NEXT         equ ZD_NORM + 2 * 256                   ; 256 u16: .fse_build's next states
ZD_WEIGHTS      equ ZD_NEXT + 2 * 256                   ; 256 octets: a tree's weights
ZD_RANKS        equ ZD_WEIGHTS + 256                    ; 16 u32: weights' counts, then starts
ZD_STREAMS      equ ZD_RANKS + 4 * 16                   ; 4 x (start, end): the literal streams
ZD_OUT_START    equ ZD_STREAMS + 64                     ; the whole output's start
ZD_FRAME_START  equ ZD_OUT_START + 8                    ; this frame's output's start
ZD_WINDOW       equ ZD_FRAME_START + 8                  ; Window_Size
ZD_FCS          equ ZD_WINDOW + 8                       ; Frame_Content_Size
ZD_FCS_KNOWN    equ ZD_FCS + 8                          ; 1 when the header gives it
ZD_CHECKSUM     equ ZD_FCS_KNOWN + 8                    ; Content_Checksum_Flag
ZD_BLOCK_MAX    equ ZD_CHECKSUM + 8                     ; Block_Maximum_Size
ZD_LAST         equ ZD_BLOCK_MAX + 8                    ; Last_Block
ZD_BLOCK_START  equ ZD_LAST + 8                         ; the block's output's start
ZD_BLOCK_END    equ ZD_BLOCK_START + 8                  ; the block's input end
ZD_REP          equ ZD_BLOCK_END + 8                    ; 3 u64: Repeated_Offset1-3
ZD_HUF_LOG      equ ZD_REP + 24                         ; the Huffman table's log (0: none yet)
ZD_FSE_READY    equ ZD_HUF_LOG + 8                      ; 1 once a block had sequences
ZD_LL_LOG       equ ZD_FSE_READY + 8                    ; each sequence table's log (RLE: 0)
ZD_OF_LOG       equ ZD_LL_LOG + 8
ZD_ML_LOG       equ ZD_OF_LOG + 8
ZD_LIT          equ ZD_ML_LOG + 8                       ; the literals' place (the output's tail)
ZD_LIT_COUNT    equ ZD_LIT + 8                          ; Regenerated_Size
ZD_NSTREAMS     equ ZD_LIT_COUNT + 8                    ; 1 or 4
ZD_MODES        equ ZD_NSTREAMS + 8                     ; Symbol_Compression_Modes
ZD_STATE_LL     equ ZD_MODES + 8                        ; the three states
ZD_STATE_OF     equ ZD_STATE_LL + 8
ZD_STATE_ML     equ ZD_STATE_OF + 8
ZD_SEQ_LL       equ ZD_STATE_ML + 8                     ; the sequence decoded
ZD_SEQ_ML       equ ZD_SEQ_LL + 8
ZD_SEQ_OF       equ ZD_SEQ_ML + 8
ZD_HT_DESC      equ ZD_SEQ_OF + 8                       ; .huffman_table: the description
ZD_HT_TAKEN     equ ZD_HT_DESC + 8                      ;  its octets
ZD_HT_END       equ ZD_HT_TAKEN + 8                     ;  the FSE-coded weights' end
ZD_HT_STREAM    equ ZD_HT_END + 8                       ;  their bitstream's start
ZD_HT_LOG       equ ZD_HT_STREAM + 8                    ;  their table's log
ZD_FRAME        equ (ZD_HT_LOG + 8 + 15) / 16 * 16 + 8  ; (six pushes + this: rsp 16-aligned)

; ZD_READ dst, n: dst = the next n bits of the backward bitstream (the top unconsumed bits of the
; container), consumed. n is a 32-bit register or an immediate, 0 to 31 (0 gives 0: the double
; shift); dst a 64-bit register; neither may be rcx, and n is read after dst is written, so the
; two must differ. Past the stream's first bit the bits are garbage (the consumed count passes
; 64, which a reload finds before anything uses what was read). Clobbers rcx.
%macro ZD_READ 2
    mov     rcx, r9
    mov     %1, r8
    shl     %1, cl
    shr     %1, 1
    mov     ecx, %2
    add     r9, rcx
    xor     ecx, 63                         ; 63 - n
    shr     %1, cl
%endmacro

; HS_SYMBOL: one literal from a Huffman stream (.huffman_stream's registers: esi the table's
; log, rdi the destination): peek log bits, look up the symbol and its code's length, store,
; consume. Clobbers rax, rcx.
%macro HS_SYMBOL 0
    mov     rcx, r9
    mov     rax, r8
    shl     rax, cl
    shr     rax, 1
    mov     ecx, esi
    xor     ecx, 63
    shr     rax, cl
    movzx   eax, word [rbp + ZD_HUF + rax * 2]
    mov     [rdi], al
    inc     rdi
    movzx   ecx, ah
    add     r9, rcx
%endmacro

; -----------------------------------------------------------------------------
; ha_zstd_decompress: rdi = out, rsi = its capacity, rdx = Zstandard frames, rcx = their octets
;   (all of them frames; the two buffers must not overlap) -> rax = the octets written; -1 when
;   the input does not read (the file's header has every rule), ends early or has octets after
;   its last frame; -2 when its output would pass capacity (nothing is written past out +
;   capacity, and out[returned..capacity) may hold scratch). Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
global ha_zstd_decompress:function hidden (ha_zstd_decompress.end - ha_zstd_decompress)
align 16
ha_zstd_decompress:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    HA_STACK_DOWN ZD_FRAME, rax             ; (past several pages: probed on the way down)
    mov     rbp, rsp                        ; the frame, for every routine below
    mov     [rbp + ZD_OUT_START], rdi
    mov     r12, rdi                        ; the output's cursor
    lea     r13, [rdi + rsi]                ; its end
    mov     r14, rdx                        ; the input's cursor
    lea     r15, [rdx + rcx]                ; its end
    cmp     r14, r15
    je      .malformed                      ; no frame at all (RFC 8878 3: one or more)
.frame:
    cmp     r14, r15
    je      .finished
    lea     rax, [r14 + 4]
    cmp     rax, r15
    ja      .malformed                      ; 1 to 3 octets after the last frame
    mov     eax, [r14]
    mov     ecx, eax
    and     ecx, 0xFFFFFFF0
    cmp     ecx, 0x184D2A50
    je      .skippable
    cmp     eax, ZD_MAGIC
    jne     .malformed
    add     r14, 4
    ; ---- the frame header (3.1.1.1)
    cmp     r14, r15
    jae     .malformed
    movzx   ebx, byte [r14]                 ; Frame_Header_Descriptor
    inc     r14
    test    ebx, 0x08
    jnz     .malformed                      ; its reserved bit
    mov     [rbp + ZD_FRAME_START], r12
    mov     eax, ebx
    shr     eax, 2
    and     eax, 1
    mov     [rbp + ZD_CHECKSUM], rax
    mov     qword [rbp + ZD_WINDOW], 0
    test    ebx, 0x20
    jnz     .single_segment
    ; Window_Descriptor: 2^(10 + Exponent), plus Mantissa eighths of it
    cmp     r14, r15
    jae     .malformed
    movzx   eax, byte [r14]
    inc     r14
    mov     ecx, eax
    shr     ecx, 3
    add     ecx, 10                         ; windowLog
    cmp     ecx, 31
    ja      .malformed                      ; past the reference's limit
    mov     edx, 1
    shl     rdx, cl                         ; windowBase
    mov     r8, rdx
    shr     r8, 3
    and     eax, 7
    imul    r8, rax
    add     rdx, r8
    mov     [rbp + ZD_WINDOW], rdx
.single_segment:
    ; Dictionary_ID: 0, 1, 2 or 4 octets, and 0 when present
    mov     ecx, ebx
    and     ecx, 3
    jz      .dictionary_read
    cmp     ecx, 3
    jne     .dictionary_sized
    mov     ecx, 4
.dictionary_sized:
    lea     rax, [r14 + rcx]
    cmp     rax, r15
    ja      .malformed
    xor     edx, edx
.dictionary_octet:
    or      dl, [r14]
    inc     r14
    dec     ecx
    jnz     .dictionary_octet
    test    edx, edx
    jnz     .malformed                      ; a dictionary: none is defined here
.dictionary_read:
    ; Frame_Content_Size: by its flag 1, 2, 4 or 8 octets (the 2-octet form plus 256); flag 0
    ; means 1 octet with a single segment, else none
    mov     qword [rbp + ZD_FCS_KNOWN], 0
    mov     ecx, ebx
    shr     ecx, 6                          ; Frame_Content_Size_Flag
    jnz     .fcs_sized
    test    ebx, 0x20
    jz      .fcs_read
    mov     ecx, 1
    jmp     .fcs_octets
.fcs_sized:
    mov     eax, 1
    shl     eax, cl
    mov     ecx, eax
.fcs_octets:
    lea     rax, [r14 + rcx]
    cmp     rax, r15
    ja      .malformed
    mov     r8, rcx
    xor     edx, edx
.fcs_octet:
    shl     rdx, 8                          ; little-endian: the last octet read first
    movzx   eax, byte [r14 + rcx - 1]
    or      rdx, rax
    dec     ecx
    jnz     .fcs_octet
    add     r14, r8
    cmp     r8d, 2
    jne     .fcs_set
    add     rdx, 256
.fcs_set:
    mov     [rbp + ZD_FCS], rdx
    mov     qword [rbp + ZD_FCS_KNOWN], 1
.fcs_read:
    ; a single segment's window is its content (the flag makes the size present)
    test    ebx, 0x20
    jz      .window_known
    mov     rax, [rbp + ZD_FCS]
    mov     [rbp + ZD_WINDOW], rax
.window_known:
    mov     rax, [rbp + ZD_WINDOW]
    mov     ecx, ZD_BLOCK_LIMIT
    cmp     rax, rcx
    cmova   rax, rcx
    mov     [rbp + ZD_BLOCK_MAX], rax       ; Block_Maximum_Size
    ; the frame's state: the repeat offsets, no Huffman tree, no sequence tables
    mov     qword [rbp + ZD_REP], 1
    mov     qword [rbp + ZD_REP + 8], 4
    mov     qword [rbp + ZD_REP + 16], 8
    xor     eax, eax
    mov     [rbp + ZD_HUF_LOG], rax
    mov     [rbp + ZD_FSE_READY], rax

.block:
    ; ---- a block header (3.1.1.2): Last_Block, Block_Type, Block_Size
    lea     rax, [r14 + 3]
    cmp     rax, r15
    ja      .malformed
    movzx   eax, word [r14]
    movzx   ecx, byte [r14 + 2]
    shl     ecx, 16
    or      eax, ecx
    add     r14, 3
    mov     ecx, eax
    and     ecx, 1
    mov     [rbp + ZD_LAST], rcx
    mov     ecx, eax
    shr     ecx, 1
    and     ecx, 3                          ; Block_Type
    shr     eax, 3                          ; Block_Size
    cmp     ecx, 3
    je      .malformed                      ; Reserved
    cmp     ecx, 1
    je      .rle_block
    cmp     rax, [rbp + ZD_BLOCK_MAX]
    ja      .malformed                      ; past Block_Maximum_Size
    lea     rdx, [r14 + rax]
    cmp     rdx, r15
    ja      .malformed                      ; the block's content past the input
    test    ecx, ecx
    jnz     .compressed_block
    ; Raw_Block: Block_Size octets as they are
    mov     rdx, r13
    sub     rdx, r12
    cmp     rax, rdx
    ja      .full
    mov     rcx, rax
    mov     rsi, r14
    mov     rdi, r12
    rep     movsb
    mov     r14, rsi
    mov     r12, rdi
    jmp     .block_done
.rle_block:
    ; RLE_Block: one octet, Block_Size times - its octet, then Block_Maximum_Size, then the room
    ; (a count past both is malformed: no room would help)
    cmp     r14, r15
    jae     .malformed
    cmp     rax, [rbp + ZD_BLOCK_MAX]
    ja      .malformed                      ; its count past Block_Maximum_Size
    mov     rdx, r13
    sub     rdx, r12
    cmp     rax, rdx
    ja      .full
    mov     rcx, rax
    movzx   eax, byte [r14]
    inc     r14
    mov     rdi, r12
    rep     stosb
    mov     r12, rdi
    jmp     .block_done
.compressed_block:
    ; Compressed_Block: a literals section, then a sequences section (2 octets at least: a
    ; literals header and Number_of_Sequences)
    cmp     rax, 2
    jb      .malformed
    mov     [rbp + ZD_BLOCK_END], rdx
    mov     [rbp + ZD_BLOCK_START], r12
    call    .literals
    jc      .failed
    call    .sequences
    jc      .failed
    mov     rax, r12
    sub     rax, [rbp + ZD_BLOCK_START]
    cmp     rax, [rbp + ZD_BLOCK_MAX]
    ja      .malformed                      ; its output past Block_Maximum_Size
    mov     r14, [rbp + ZD_BLOCK_END]
.block_done:
    cmp     qword [rbp + ZD_LAST], 0
    je      .block
    ; ---- the frame's end: its content size when given, then its checksum when flagged
    mov     rsi, r12
    sub     rsi, [rbp + ZD_FRAME_START]     ; the frame's output
    cmp     qword [rbp + ZD_FCS_KNOWN], 0
    je      .size_checked
    cmp     rsi, [rbp + ZD_FCS]
    jne     .malformed
.size_checked:
    cmp     qword [rbp + ZD_CHECKSUM], 0
    je      .frame
    lea     rax, [r14 + 4]
    cmp     rax, r15
    ja      .malformed
    mov     rdi, [rbp + ZD_FRAME_START]
    xor     edx, edx                        ; seed 0
    call    ha_xxh64                        ; (keeps rbx, rbp, r12-r15)
    cmp     eax, [r14]                      ; its low 32 bits, little-endian
    jne     .malformed
    add     r14, 4
    jmp     .frame
.skippable:
    ; a skippable frame: its magic, a 4-octet size, that many octets
    lea     rax, [r14 + 8]
    cmp     rax, r15
    ja      .malformed
    mov     ecx, [r14 + 4]
    add     rax, rcx
    cmp     rax, r15
    ja      .malformed
    mov     r14, rax
    jmp     .frame
.finished:
    mov     rax, r12
    sub     rax, [rbp + ZD_OUT_START]
    jmp     .done
.failed:
    ; a section's failure: eax = -2 for the output, else -1
    cmp     eax, -2
    je      .full
.malformed:
    mov     rax, -1
    jmp     .done
.full:
    mov     rax, -2
.done:
    lea     rsp, [rbp + ZD_FRAME]
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; .literals: the compressed block's Literals_Section (3.1.1.3.1) at r14, the block ending at
;   ZD_BLOCK_END -> the literals in the output's tail [ZD_LIT, r13), ZD_LIT_COUNT of them, r14
;   past the section, CF clear; CF set with eax = -2 when they pass the output's room, -1 when
;   the section does not read. The checks come in the reference's order: the header's sizes
;   (Regenerated_Size at most Block_Maximum_Size, four streams 6 literals at least, the
;   compressed size within the block), then the room, then the content.
;   Clobbers rax, rbx, rcx, rdx, rsi, rdi, r8-r11.
; -----------------------------------------------------------------------------
.literals:
    mov     rbx, [rbp + ZD_BLOCK_END]
    mov     rdx, rbx
    sub     rdx, r14                        ; the block's octets (2 at least)
    movzx   eax, byte [r14]
    mov     ecx, eax
    and     ecx, 3                          ; Literals_Block_Type
    mov     esi, eax
    shr     esi, 2
    and     esi, 3                          ; Size_Format
    cmp     ecx, 2
    jae     .lit_huffman
    ; Raw_Literals_Block or RLE_Literals_Block: Regenerated_Size in 5 bits (Size_Format 0 or 2:
    ; a 1-octet header), 12 bits (1: 2 octets) or 20 bits (3: 3 octets)
    test    esi, 1
    jz      .lit_size1
    cmp     esi, 1
    je      .lit_size2
    cmp     rdx, 3
    jb      .lit_bad
    movzx   eax, word [r14]
    movzx   edi, byte [r14 + 2]
    shl     edi, 16
    or      eax, edi
    shr     eax, 4
    mov     edi, 3
    jmp     .lit_sized
.lit_size2:
    movzx   eax, word [r14]                 ; (the block's 2 octets)
    shr     eax, 4
    mov     edi, 2
    jmp     .lit_sized
.lit_size1:
    shr     eax, 3
    mov     edi, 1
.lit_sized:
    ; eax = Regenerated_Size, edi = the header's octets
    cmp     rax, [rbp + ZD_BLOCK_MAX]
    ja      .lit_bad
    mov     r8, r13
    sub     r8, r12
    cmp     rax, r8
    ja      .lit_full                       ; (every literal is written: past capacity)
    mov     [rbp + ZD_LIT_COUNT], rax
    lea     rsi, [r14 + rdi]                ; past the header
    mov     rdi, r13
    sub     rdi, rax
    mov     [rbp + ZD_LIT], rdi             ; their place: the output's tail
    test    ecx, ecx
    jnz     .lit_rle
    lea     rdx, [rsi + rax]
    cmp     rdx, rbx
    ja      .lit_bad                        ; past the block
    mov     rcx, rax
    rep     movsb                           ; (into the tail too: one way of reading them)
    mov     r14, rsi
    clc
    ret
.lit_rle:
    cmp     rsi, rbx
    jae     .lit_bad                        ; no octet to repeat
    movzx   edx, byte [rsi]
    lea     r14, [rsi + 1]
    mov     rcx, rax
    mov     eax, edx
    rep     stosb
    clc
    ret
.lit_huffman:
    ; Compressed_Literals_Block (2) or Treeless_Literals_Block (3, the frame's last tree)
    cmp     ecx, 3
    jne     .lit_described
    cmp     qword [rbp + ZD_HUF_LOG], 0
    je      .lit_bad                        ; no tree earlier in the frame
.lit_described:
    cmp     rdx, 5
    jb      .lit_bad                        ; (the reference reads a 5-octet header's room)
    ; Size_Format 0 (one stream) or 1 (four): 10-bit sizes, 3 octets; 2: 14-bit, 4 octets; 3:
    ; 18-bit, 5 octets. Regenerated_Size, then Compressed_Size
    mov     r8d, 4                          ; the streams
    mov     eax, [r14]                      ; (4 of the 5 octets)
    mov     r10d, eax
    cmp     esi, 1
    ja      .lit_wide
    shr     eax, 4
    and     eax, 0x3FF
    shr     r10d, 14
    and     r10d, 0x3FF
    mov     r9d, 3
    test    esi, esi
    jnz     .lit_huffman_sized
    mov     r8d, 1
    jmp     .lit_huffman_sized
.lit_wide:
    cmp     esi, 2
    jne     .lit_widest
    shr     eax, 4
    and     eax, 0x3FFF
    shr     r10d, 18
    mov     r9d, 4
    jmp     .lit_huffman_sized
.lit_widest:
    shr     eax, 4
    and     eax, 0x3FFFF
    shr     r10d, 22
    movzx   edi, byte [r14 + 4]
    shl     edi, 10
    add     r10d, edi
    mov     r9d, 5
.lit_huffman_sized:
    ; eax = Regenerated_Size, r10 = Compressed_Size, r9 = the header's octets, r8 = streams
    cmp     rax, [rbp + ZD_BLOCK_MAX]
    ja      .lit_bad
    cmp     r8d, 4
    jne     .lit_one_stream
    cmp     eax, 6
    jb      .lit_bad                        ; four streams need 6 literals
.lit_one_stream:
    lea     rdi, [r9 + r10]
    cmp     rdi, rdx
    ja      .lit_bad                        ; Compressed_Size past the block
    mov     rdi, r13
    sub     rdi, r12
    cmp     rax, rdi
    ja      .lit_full
    mov     [rbp + ZD_LIT_COUNT], rax
    mov     [rbp + ZD_NSTREAMS], r8
    mov     rdi, r13
    sub     rdi, rax
    mov     [rbp + ZD_LIT], rdi
    lea     rsi, [r14 + r9]                 ; the tree's description, or the streams
    lea     r14, [rsi + r10]                ; past the section
    cmp     ecx, 3
    je      .lit_streams
    ; Huffman_Tree_Description: it must leave the streams an octet at least
    mov     [rbp + ZD_HT_DESC], rsi
    mov     rdi, rsi
    mov     rsi, r14
    call    .huffman_table                  ; -> rax = its octets, CF
    jc      .lit_bad
    mov     rsi, [rbp + ZD_HT_DESC]
    add     rsi, rax
    cmp     rsi, r14
    jae     .lit_bad
.lit_streams:
    ; rsi = the streams, r14 = their end: one, or four after a jump table of three 2-octet sizes
    ; (the fourth the rest) - 10 octets at least, each stream one at least
    lea     rdi, [rbp + ZD_STREAMS]
    cmp     qword [rbp + ZD_NSTREAMS], 1
    jne     .lit_four
    mov     [rdi], rsi
    mov     [rdi + 8], r14
    jmp     .lit_decode
.lit_four:
    mov     rax, r14
    sub     rax, rsi
    cmp     rax, 10
    jb      .lit_bad
    movzx   ecx, word [rsi]
    movzx   edx, word [rsi + 2]
    movzx   r8d, word [rsi + 4]
    lea     r9, [rcx + rdx + 6]
    add     r9, r8
    cmp     r9, rax
    ja      .lit_bad                        ; the three sizes past the streams
    add     rsi, 6
    mov     [rdi], rsi
    add     rsi, rcx
    mov     [rdi + 8], rsi
    mov     [rdi + 16], rsi
    add     rsi, rdx
    mov     [rdi + 24], rsi
    mov     [rdi + 32], rsi
    add     rsi, r8
    mov     [rdi + 40], rsi
    mov     [rdi + 48], rsi
    mov     [rdi + 56], r14
.lit_decode:
    ; each stream its share: four streams (n + 3) / 4 each, the last the rest; one all
    xor     ebx, ebx                        ; the stream
    mov     rdi, [rbp + ZD_LIT]             ; where its literals go
.lit_stream:
    mov     rax, [rbp + ZD_LIT_COUNT]
    mov     rdx, rax
    cmp     qword [rbp + ZD_NSTREAMS], 1
    je      .lit_share
    add     rdx, 3
    shr     rdx, 2
    cmp     ebx, 3
    jne     .lit_share
    lea     rcx, [rdx + rdx * 2]
    mov     rdx, rax
    sub     rdx, rcx
.lit_share:
    mov     rsi, rbx
    shl     rsi, 4
    mov     rcx, [rbp + ZD_STREAMS + rsi + 8]
    mov     rsi, [rbp + ZD_STREAMS + rsi]
    call    .huffman_stream                 ; -> rdi past its literals, CF
    jc      .lit_bad
    inc     ebx
    cmp     rbx, [rbp + ZD_NSTREAMS]
    jb      .lit_stream
    clc
    ret
.lit_full:
    mov     eax, -2
    stc
    ret
.lit_bad:
    mov     eax, -1
    stc
    ret

; -----------------------------------------------------------------------------
; .huffman_stream: rsi = a Huffman stream's start, rcx = its end, rdx = the literals it holds,
;   rdi = where they go -> rdi past them, CF clear; CF set when the stream is empty, has no end
;   mark, or is not read to its first bit exactly (the reference's BIT_endOfDStream). Four
;   symbols a reload while the load position can move 8 octets down (57 bits in hand, 12 a
;   symbol at most); one a reload near the start. A peek past the stream's first bit reads zeros
;   (the container shifted), and a symbol consuming past it is caught at the next reload.
;   Clobbers rax, rcx, rdx, rsi, r8-r11.
; -----------------------------------------------------------------------------
.huffman_stream:
    push    rdx
    push    rdi
    mov     rdi, rcx
    call    .br_init                        ; rsi = start, rdi = end -> the reader
    pop     rdi
    pop     rdx
    jc      .hs_bad
    mov     rsi, [rbp + ZD_HUF_LOG]
.hs_fast:
    cmp     rdx, 4
    jb      .hs_careful
    lea     rax, [r11 + 8]
    cmp     r10, rax
    jb      .hs_careful
    mov     rax, r9                         ; a full reload: the octets consumed given back
    shr     rax, 3
    sub     r10, rax
    and     r9d, 7
    mov     r8, [r10]
    HS_SYMBOL
    HS_SYMBOL
    HS_SYMBOL
    HS_SYMBOL
    sub     rdx, 4
    jmp     .hs_fast
.hs_careful:
    test    rdx, rdx
    jz      .hs_end
    call    .br_reload
    jc      .hs_bad
    HS_SYMBOL
    dec     rdx
    jmp     .hs_careful
.hs_end:
    call    .br_reload
    jc      .hs_bad
    cmp     r10, r11
    jne     .hs_bad                         ; octets left unread
    cmp     r9, 64
    jne     .hs_bad                         ; bits left unread
    clc
    ret
.hs_bad:
    stc
    ret

; -----------------------------------------------------------------------------
; .br_init: rsi = a backward bitstream's start, rdi = its end -> r8 = the container (its last 8
;   octets little-endian; a stream of fewer octets in the container's low octets, the missing
;   ones counted consumed), r9 = the bits consumed (the padding above the last octet's highest
;   set bit, and that marker bit), r10 = the load position, r11 = the start; CF set when the
;   stream is empty or its last octet is zero (no marker). Clobbers rax, rcx.
; -----------------------------------------------------------------------------
.br_init:
    mov     r11, rsi
    mov     rcx, rdi
    sub     rcx, rsi
    jz      .br_init_bad
    movzx   eax, byte [rdi - 1]
    test    eax, eax
    jz      .br_init_bad
    bsr     eax, eax
    neg     eax
    add     eax, 8
    mov     r9, rax                         ; 8 - the marker's bit
    cmp     rcx, 8
    jb      .br_init_small
    lea     r10, [rdi - 8]
    mov     r8, [r10]
    clc
    ret
.br_init_small:
    mov     r10, rsi
    xor     r8d, r8d
    push    rcx
.br_init_octet:
    shl     r8, 8
    movzx   eax, byte [rsi + rcx - 1]
    or      r8, rax
    dec     rcx
    jnz     .br_init_octet
    pop     rcx
    mov     eax, 8
    sub     eax, ecx
    shl     eax, 3
    add     r9, rax
    clc
    ret
.br_init_bad:
    stc
    ret

; -----------------------------------------------------------------------------
; .br_reload: the container refilled from below (the reference's BIT_reloadDStream) -> CF set
;   when more than 64 bits were consumed (the stream read past its first bit). With 8 octets or
;   more above the start the load position moves down by the whole octets consumed; nearer, it
;   stops at the start (the bits consumed past it stay counted); at the start nothing moves.
;   Clobbers rax, rcx.
; -----------------------------------------------------------------------------
.br_reload:
    cmp     r9, 64
    ja      .br_overflow
    lea     rax, [r11 + 8]
    cmp     r10, rax
    jb      .br_near
    mov     rax, r9
    shr     rax, 3
    sub     r10, rax
    and     r9d, 7
    mov     r8, [r10]
    clc
    ret
.br_near:
    cmp     r10, r11
    je      .br_done
    mov     rax, r9
    shr     rax, 3                          ; the octets consumed
    mov     rcx, r10
    sub     rcx, r11
    cmp     rax, rcx
    cmova   rax, rcx                        ; no further than the start
    sub     r10, rax
    shl     rax, 3
    sub     r9, rax
    mov     r8, [r10]                       ; (a stream of 8 octets or more: they are there)
.br_done:
    clc
    ret
.br_overflow:
    stc
    ret

; -----------------------------------------------------------------------------
; .huffman_table: rdi = a Huffman_Tree_Description (4.2.1), rsi = the bound it must fit (the
;   literals section's end) -> the decoding table in ZD_HUF (2^log entries: the symbol and its
;   code's length; ZD_HUF_LOG the log), rax = the octets taken, CF clear; CF set when it does
;   not read. The weights come direct (a header octet of 128 or more: that less 127 weights, 4
;   bits each, the first in an octet's high nibble) or FSE-coded (a header octet below 128: that
;   many octets of an FSE description, accuracy 6 at most, and a bitstream read by two
;   interleaved states as the reference reads it - symbols until a reload finds the stream
;   overrun, then one from the other state; 255 weights at most). Each weight 12 at most; their
;   total (2^(w-1) each) gives the table's log (12 at most) and the implied last weight, which
;   must make it a power of two; rank 1 needs 2 symbols at least and an even count. The table
;   (the reference's X1): ranks from weight 1 up take consecutive ranges, each symbol in order
;   2^(w-1) entries of (symbol, log + 1 - w). Clobbers rax, rbx, rcx, rdx, rsi, rdi, r8-r11.
; -----------------------------------------------------------------------------
.huffman_table:
    push    r12
    mov     [rbp + ZD_HT_DESC], rdi
    cmp     rdi, rsi
    jae     .ht_bad
    movzx   eax, byte [rdi]
    cmp     eax, 128
    jb      .ht_fse
    ; direct: headerByte - 127 weights (1 to 128)
    sub     eax, 127
    mov     r12d, eax
    lea     ecx, [rax + 1]
    shr     ecx, 1                          ; their octets
    lea     rdx, [rdi + 1 + rcx]
    cmp     rdx, rsi
    ja      .ht_bad
    inc     ecx
    mov     [rbp + ZD_HT_TAKEN], rcx
    xor     ecx, ecx
.ht_direct:
    mov     edx, ecx
    shr     edx, 1
    movzx   eax, byte [rdi + 1 + rdx]
    test    ecx, 1
    jnz     .ht_low
    shr     eax, 4
.ht_low:
    and     eax, 15
    mov     [rbp + ZD_WEIGHTS + rcx], al
    inc     ecx
    cmp     ecx, r12d
    jb      .ht_direct
    jmp     .ht_weights
.ht_fse:
    ; FSE-coded: headerByte octets (none refused: an empty description does not read)
    test    eax, eax
    jz      .ht_bad
    lea     rdx, [rdi + 1 + rax]
    cmp     rdx, rsi
    ja      .ht_bad
    inc     eax
    mov     [rbp + ZD_HT_TAKEN], rax
    mov     [rbp + ZD_HT_END], rdx
    lea     rsi, [rdi + 1]
    mov     rdi, rdx                        ; the description's bound: the coded weights' end
    mov     edx, 6                          ; accuracy 6 at most
    mov     ecx, 255                        ; symbols (weights) 0-255
    call    .read_ncount                    ; -> rax = its octets, edx = its log, ecx = symbols
    jc      .ht_bad
    mov     rsi, [rbp + ZD_HT_DESC]
    lea     rsi, [rsi + 1 + rax]
    mov     [rbp + ZD_HT_STREAM], rsi
    mov     [rbp + ZD_HT_LOG], rdx
    lea     rdi, [rbp + ZD_WT_T]
    mov     esi, ecx
    xor     r8d, r8d                        ; the cells' values: the symbols themselves
    xor     r9d, r9d
    call    .fse_build
    mov     rsi, [rbp + ZD_HT_STREAM]
    mov     rdi, [rbp + ZD_HT_END]
    call    .br_init
    jc      .ht_bad
    mov     edx, [rbp + ZD_HT_LOG]
    ZD_READ rbx, edx                        ; the first state
    ZD_READ r12, edx                        ; the second
    call    .br_reload
    jc      .ht_bad                         ; (the reference: overrun before any weight)
    xor     edi, edi                        ; the weights so far
.ht_decode:
    cmp     edi, 253
    ja      .ht_bad                         ; (a weight past the 254th with no end: refused)
    mov     rsi, rbx
    call    .wt_symbol
    mov     rbx, rsi
    mov     [rbp + ZD_WEIGHTS + rdi], al
    inc     edi
    call    .br_reload
    jc      .ht_last_second
    cmp     edi, 253
    ja      .ht_bad
    mov     rsi, r12
    call    .wt_symbol
    mov     r12, rsi
    mov     [rbp + ZD_WEIGHTS + rdi], al
    inc     edi
    call    .br_reload
    jc      .ht_last_first
    jmp     .ht_decode
.ht_last_second:
    mov     rsi, r12                        ; overrun: the other state's symbol ends it
    call    .wt_symbol
    mov     [rbp + ZD_WEIGHTS + rdi], al
    inc     edi
    jmp     .ht_fse_done
.ht_last_first:
    mov     rsi, rbx
    call    .wt_symbol
    mov     [rbp + ZD_WEIGHTS + rdi], al
    inc     edi
.ht_fse_done:
    mov     r12d, edi
.ht_weights:
    ; r12 = the weights read: count them by rank, total 2^(w-1) each
    xor     eax, eax
    lea     rdi, [rbp + ZD_RANKS]
    mov     ecx, 16
    rep     stosd
    xor     ecx, ecx
    xor     edx, edx                        ; the total
.ht_total:
    movzx   eax, byte [rbp + ZD_WEIGHTS + rcx]
    cmp     eax, ZD_HUF_LOG_MAX
    ja      .ht_bad
    inc     dword [rbp + ZD_RANKS + rax * 4]
    test    eax, eax
    jz      .ht_total_next
    mov     r8d, ecx
    lea     ecx, [rax - 1]
    mov     eax, 1
    shl     eax, cl
    add     edx, eax
    mov     ecx, r8d
.ht_total_next:
    inc     ecx
    cmp     ecx, r12d
    jb      .ht_total
    test    edx, edx
    jz      .ht_bad                         ; no weight at all
    bsr     ecx, edx
    inc     ecx                             ; the table's log
    cmp     ecx, ZD_HUF_LOG_MAX
    ja      .ht_bad
    mov     r8d, ecx
    mov     eax, 1
    shl     eax, cl
    sub     eax, edx                        ; the rest: the last weight's share
    bsr     ecx, eax
    mov     r9d, 1
    shl     r9d, cl
    cmp     r9d, eax
    jne     .ht_bad                         ; not a power of two
    inc     ecx                             ; the last weight
    mov     [rbp + ZD_WEIGHTS + r12], cl
    inc     dword [rbp + ZD_RANKS + rcx * 4]
    inc     r12d                            ; the symbols
    mov     eax, [rbp + ZD_RANKS + 4]
    cmp     eax, 2
    jb      .ht_bad
    test    eax, 1
    jnz     .ht_bad                         ; rank 1: two at least, an even count
    ; each rank's first entry: from weight 1 up, count << (weight - 1) entries a rank
    xor     edx, edx
    mov     ecx, 1
.ht_ranks:
    mov     eax, [rbp + ZD_RANKS + rcx * 4]
    mov     [rbp + ZD_RANKS + rcx * 4], edx
    dec     ecx
    shl     eax, cl
    inc     ecx
    add     edx, eax
    inc     ecx
    cmp     ecx, r8d
    jbe     .ht_ranks
    ; each symbol of weight w: 2^(w-1) entries of (symbol, log + 1 - w)
    xor     esi, esi
.ht_symbol:
    movzx   ecx, byte [rbp + ZD_WEIGHTS + rsi]
    test    ecx, ecx
    jz      .ht_next
    lea     eax, [r8 + 1]
    sub     eax, ecx
    shl     eax, 8
    or      eax, esi                        ; the entry
    mov     edx, [rbp + ZD_RANKS + rcx * 4]
    dec     ecx
    mov     edi, 1
    shl     edi, cl                         ; its entries
    inc     ecx
    add     [rbp + ZD_RANKS + rcx * 4], edi
.ht_entry:
    mov     [rbp + ZD_HUF + rdx * 2], ax
    inc     edx
    dec     edi
    jnz     .ht_entry
.ht_next:
    inc     esi
    cmp     esi, r12d
    jb      .ht_symbol
    mov     [rbp + ZD_HUF_LOG], r8
    mov     rax, [rbp + ZD_HT_TAKEN]
    pop     r12
    clc
    ret
.ht_bad:
    pop     r12
    stc
    ret

; .wt_symbol: rsi = a state of the weights' table -> al = its weight, rsi = the next state (its
; bits read; past the stream's first bit they are garbage, and the caller's reload finds the
; overrun before the state is used). Clobbers rax, rcx, rdx.
.wt_symbol:
    mov     rdx, [rbp + ZD_WT_T + rsi * 8]
    mov     rax, rdx
    shr     rax, 40
    movzx   eax, al                         ; the bits of the next state
    ZD_READ rsi, eax
    mov     rax, rdx
    shr     rax, 48
    add     rsi, rax                        ; base + the bits
    mov     eax, edx                        ; al: the symbol
    ret

; -----------------------------------------------------------------------------
; .read_ncount: rsi = an FSE table description (4.1.1), rdi = its bound, edx = the largest
;   accuracy log allowed, ecx = the last symbol allowed -> ZD_NORM[0..symbols) the normalized
;   counts (-1 for "less than 1"; zeros for symbols skipped), rax = the octets it takes, edx = its
;   accuracy log, ecx = the symbols (the last counted + 1), CF clear; CF set when the log passes
;   the largest, a symbol passes the last, the counts do not sum to 2^log exactly, or the bits
;   it consumes pass the bound. The reference's FSE_readNCount arithmetic (threshold, max, the
;   2-bit repeat flags after a zero count), read forward with zeros past the bound: only the
;   bits consumed must lie within it (the reference, wrapping its reader at the buffer's end,
;   may take a description that does not; this one does not). Clobbers rax, rcx, rdx, rsi, rdi,
;   r8-r11.
; -----------------------------------------------------------------------------
.read_ncount:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rsi                        ; the description
    mov     r13, rdi                        ; its bound
    mov     r14d, ecx                       ; the last symbol allowed
    mov     r15d, edx                       ; the largest log allowed
    ; the counts of the symbols not reached are 0
    lea     rdi, [rbp + ZD_NORM]
    lea     ecx, [r14 + 1]
    xor     eax, eax
    rep     stosw
    xor     r9d, r9d                        ; the bit position
    mov     ecx, 4
    call    .nc_peek
    add     r9, 4
    add     eax, 5                          ; Accuracy_Log
    cmp     eax, r15d
    ja      .nc_bad
    mov     r15d, eax                       ; (now: the log)
    mov     ecx, eax
    mov     ebx, 1
    shl     ebx, cl                         ; threshold
    lea     r11d, [rbx + 1]                 ; remaining (+1: the reference's convention)
    lea     r10d, [rcx + 1]                 ; nbBits
    xor     edi, edi                        ; the symbol
    xor     esi, esi                        ; the last count was 0
.nc_symbol:
    test    esi, esi
    jz      .nc_count
.nc_repeat:
    ; after a zero: 2-bit flags of more zeros, 3 meaning three and another flag
    mov     ecx, 2
    call    .nc_peek
    add     r9, 2
    add     edi, eax
    cmp     eax, 3
    je      .nc_repeat
    cmp     edi, r14d
    ja      .nc_bad                         ; zeros past the last symbol
.nc_count:
    ; max = 2 threshold - 1 - remaining: a value of the low nbBits - 1 bits below it is the
    ; count; else nbBits bits, less max when threshold or more
    lea     edx, [rbx * 2 - 1]
    sub     edx, r11d
    mov     ecx, r10d
    call    .nc_peek
    lea     ecx, [rbx - 1]
    mov     r8d, eax
    and     r8d, ecx
    cmp     r8d, edx
    jae     .nc_long
    mov     eax, r8d
    lea     ecx, [r10 - 1]
    add     r9, rcx
    jmp     .nc_counted
.nc_long:
    lea     ecx, [rbx * 2 - 1]
    and     eax, ecx
    cmp     eax, ebx
    jb      .nc_long_low
    sub     eax, edx
.nc_long_low:
    add     r9, r10
.nc_counted:
    dec     eax                             ; the probability (-1: "less than 1")
    mov     [rbp + ZD_NORM + rdi * 2], ax
    inc     edi
    mov     ecx, eax
    test    eax, eax
    jns     .nc_spend
    mov     ecx, 1                          ; (-1 takes one state)
.nc_spend:
    sub     r11d, ecx
    xor     esi, esi
    test    eax, eax
    sete    sil
    cmp     r11d, ebx
    jge     .nc_next
    cmp     r11d, 1
    jle     .nc_end                         ; spent (or overspent: refused below)
    bsr     ecx, r11d
    lea     r10d, [rcx + 1]
    mov     ebx, 1
    shl     ebx, cl
.nc_next:
    cmp     edi, r14d
    jbe     .nc_symbol
.nc_end:
    cmp     r11d, 1
    jne     .nc_bad                         ; the counts are not 2^log exactly
    mov     rax, r9
    add     rax, 7
    shr     rax, 3                          ; the octets taken
    mov     rcx, r13
    sub     rcx, r12
    cmp     rax, rcx
    ja      .nc_bad                         ; its bits past the bound
    mov     edx, r15d
    mov     ecx, edi
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    clc
    ret
.nc_bad:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    stc
    ret
; .nc_peek: ecx bits (1 to 16) at bit r9 of the description (r12, bound r13) -> eax, not
; consumed; octets past the bound read as zeros. Clobbers rax, rcx, r8.
.nc_peek:
    push    rdx
    push    rcx
    mov     rax, r9
    shr     rax, 3
    lea     rdx, [r12 + rax]                ; the octet holding bit r9
    lea     rcx, [rdx + 8]
    cmp     rcx, r13
    ja      .nc_peek_edge
    mov     r8, [rdx]
    jmp     .nc_peek_have
.nc_peek_edge:
    xor     r8d, r8d                        ; those there are, from the bound down
    mov     rcx, r13
.nc_peek_octet:
    cmp     rcx, rdx
    jbe     .nc_peek_have
    dec     rcx
    shl     r8, 8
    movzx   eax, byte [rcx]
    or      r8, rax
    jmp     .nc_peek_octet
.nc_peek_have:
    mov     ecx, r9d
    and     ecx, 7
    shr     r8, cl
    pop     rcx
    mov     eax, 1
    shl     eax, cl
    dec     eax
    and     eax, r8d
    pop     rdx
    ret

; -----------------------------------------------------------------------------
; .fse_build: rdi = a decoding table's cells, esi = the symbols, edx = the accuracy log (0 to
;   9), ZD_NORM their counts, r8 = the symbols' values (u32 each; 0: the symbol itself), r9 =
;   their extra bits (u8 each; 0: none) -> the table (4.1.1): a "less than 1" symbol one cell
;   each from the top down; the others spread from cell 0 by (size >> 1) + (size >> 3) + 3,
;   modulo the size, skipping those top cells; then each cell's next state ns (its symbol's
;   count, counted up as its cells come) gives the bits to read (log - highbit(ns)) and the next
;   state's base ((ns << bits) - size). Assumes counts that .read_ncount took or a predefined
;   distribution (they fill the table exactly). Clobbers rax, rcx, rdx, r10, r11.
; -----------------------------------------------------------------------------
.fse_build:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r10d, edx                       ; the log
    mov     ecx, edx
    mov     r11d, 1
    shl     r11d, cl                        ; the size
    lea     r12d, [r11 - 1]                 ; the highest cell the spread may use
    xor     ecx, ecx
.fb_low:
    movsx   eax, word [rbp + ZD_NORM + rcx * 2]
    cmp     eax, -1
    jne     .fb_next_state
    mov     [rdi + r12 * 8], ecx
    dec     r12d
    mov     eax, 1
.fb_next_state:
    mov     [rbp + ZD_NEXT + rcx * 2], ax
    inc     ecx
    cmp     ecx, esi
    jb      .fb_low
    mov     r13d, r11d
    shr     r13d, 1
    mov     eax, r11d
    shr     eax, 3
    lea     r13d, [r13 + rax + 3]           ; the step
    lea     r14d, [r11 - 1]                 ; the mask
    xor     edx, edx                        ; the position
    xor     ecx, ecx                        ; the symbol
.fb_symbol:
    movsx   ebx, word [rbp + ZD_NORM + rcx * 2]
.fb_place:
    test    ebx, ebx
    jle     .fb_symbol_next
    mov     [rdi + rdx * 8], ecx
.fb_step:
    add     edx, r13d
    and     edx, r14d
    cmp     edx, r12d
    ja      .fb_step
    dec     ebx
    jmp     .fb_place
.fb_symbol_next:
    inc     ecx
    cmp     ecx, esi
    jb      .fb_symbol
    xor     r13d, r13d
.fb_cell:
    mov     eax, [rdi + r13 * 8]            ; the cell's symbol
    movzx   ebx, word [rbp + ZD_NEXT + rax * 2]
    lea     edx, [rbx + 1]
    mov     [rbp + ZD_NEXT + rax * 2], dx
    bsr     ecx, ebx
    neg     ecx
    add     ecx, r10d                       ; the bits: log - highbit(ns)
    mov     edx, ebx
    shl     edx, cl
    sub     edx, r11d                       ; the next state's base
    shl     rdx, 48
    mov     r15, rcx
    shl     r15, 40
    or      rdx, r15
    test    r8, r8
    jz      .fb_identity
    mov     r15d, [r8 + rax * 4]
    or      rdx, r15
    movzx   r15d, byte [r9 + rax]
    shl     r15, 32
    or      rdx, r15
    jmp     .fb_store
.fb_identity:
    or      rdx, rax
.fb_store:
    mov     [rdi + r13 * 8], rdx
    inc     r13d
    cmp     r13d, r11d
    jb      .fb_cell
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; .seq_table: ecx = a table's mode (0 Predefined, 1 RLE, 2 FSE-compressed, 3 Repeat), rdi = its
;   cells, rax = its log's slot, esi = the alphabet's last symbol, edx = the largest accuracy
;   log, r8/r9 = the symbols' baselines (u32) and extra bits (u8), r10 = the predefined
;   distribution, r11 = its symbols | its log << 8; r14 = the description's cursor, rbx = the
;   block's end -> the table built (or kept), its log in the slot, r14 past its description, CF
;   clear; CF set when it does not read: an RLE symbol missing or past the alphabet, an FSE
;   description .read_ncount refuses, Repeat with no table (no block with sequences yet in this
;   frame). An RLE table is one cell of log 0: its state reads no bits and stays 0.
;   Clobbers rax, rcx, rdx, rsi, r10, r11.
; -----------------------------------------------------------------------------
.seq_table:
    cmp     ecx, 1
    jb      .st_predefined
    je      .st_rle
    cmp     ecx, 2
    je      .st_fse
    cmp     qword [rbp + ZD_FSE_READY], 0
    je      .st_bad                         ; Repeat_Mode with no table to repeat
    clc
    ret
.st_predefined:
    push    rax
    mov     ecx, r11d
    and     ecx, 0xFF
    xor     edx, edx
.st_copy:
    movzx   eax, word [r10 + rdx * 2]
    mov     [rbp + ZD_NORM + rdx * 2], ax
    inc     edx
    cmp     edx, ecx
    jb      .st_copy
    mov     esi, ecx
    mov     edx, r11d
    shr     edx, 8
    push    rdx
    call    .fse_build
    pop     rdx
    pop     rax
    mov     [rax], rdx
    clc
    ret
.st_rle:
    cmp     r14, rbx
    jae     .st_bad
    movzx   ecx, byte [r14]
    inc     r14
    cmp     ecx, esi
    ja      .st_bad
    mov     edx, [r8 + rcx * 4]
    movzx   ecx, byte [r9 + rcx]
    shl     rcx, 32
    or      rdx, rcx                        ; no bits to read, next state 0
    mov     [rdi], rdx
    mov     qword [rax], 0
    clc
    ret
.st_fse:
    push    rax
    push    rdi
    push    r8
    push    r9
    mov     ecx, esi
    mov     rsi, r14
    mov     rdi, rbx
    call    .read_ncount                    ; (edx: the largest log) -> rax, edx, ecx
    pop     r9
    pop     r8
    pop     rdi
    jc      .st_bad_slot
    add     r14, rax
    mov     esi, ecx
    push    rdx
    call    .fse_build
    pop     rdx
    pop     rax
    mov     [rax], rdx
    clc
    ret
.st_bad_slot:
    pop     rax
.st_bad:
    stc
    ret

; -----------------------------------------------------------------------------
; .sequences: the compressed block's Sequences_Section (3.1.1.3.2) at r14 (the block ending at
;   ZD_BLOCK_END, its literals in [ZD_LIT, r13)) -> the block's output written at r12 (r12 past
;   it), CF clear; CF set with eax = -2 when the output passes capacity (and not, as far as it is
;   known by then, Block_Maximum_Size), -1 when the section
;   does not read. Clobbers rax, rbx, rcx, rdx, rsi, rdi, r8-r11, r14 (the body restores it).
;   r15 (the input's end) is kept: the literals' cursor borrows it.
; -----------------------------------------------------------------------------
.sequences:
    push    r15
    mov     r15, [rbp + ZD_LIT]             ; the literals' cursor
    mov     rbx, [rbp + ZD_BLOCK_END]
    ; Number_of_Sequences: 1 octet below 128; 2 octets ((b0 - 128) << 8) + b1 below 255; else
    ; 0x7F00 + the next 2 octets
    cmp     r14, rbx
    jae     .sq_bad
    movzx   eax, byte [r14]
    inc     r14
    cmp     eax, 128
    jb      .sq_counted
    cmp     eax, 255
    je      .sq_long_count
    cmp     r14, rbx
    jae     .sq_bad
    sub     eax, 128
    shl     eax, 8
    movzx   ecx, byte [r14]
    add     eax, ecx
    inc     r14
    jmp     .sq_counted
.sq_long_count:
    lea     rcx, [r14 + 2]
    cmp     rcx, rbx
    ja      .sq_bad
    movzx   eax, word [r14]
    add     eax, 0x7F00
    add     r14, 2
.sq_counted:
    test    eax, eax
    jnz     .sq_modes
    cmp     r14, rbx
    jne     .sq_bad                         ; nothing may follow a count of 0
    jmp     .sq_last_literals
.sq_modes:
    push    rax                             ; (the count)
    cmp     r14, rbx
    jae     .sq_bad_count
    movzx   eax, byte [r14]
    inc     r14
    test    eax, 3
    jnz     .sq_bad_count                   ; Reserved
    mov     [rbp + ZD_MODES], rax
    ; the tables: literal lengths, offsets, match lengths (in that order)
    mov     ecx, eax
    shr     ecx, 6
    lea     rdi, [rbp + ZD_LL_T]
    lea     rax, [rbp + ZD_LL_LOG]
    lea     r8, [rel zd_ll_base]
    lea     r9, [rel zd_ll_bits]
    mov     esi, 35
    mov     edx, 9
    lea     r10, [rel zd_ll_default]
    mov     r11d, 36 | 6 << 8
    call    .seq_table
    jc      .sq_bad_count
    mov     ecx, [rbp + ZD_MODES]
    shr     ecx, 4
    and     ecx, 3
    lea     rdi, [rbp + ZD_OF_T]
    lea     rax, [rbp + ZD_OF_LOG]
    lea     r8, [rel zd_of_base]
    lea     r9, [rel zd_of_bits]
    mov     esi, 31
    mov     edx, 8
    lea     r10, [rel zd_of_default]
    mov     r11d, 29 | 5 << 8
    call    .seq_table
    jc      .sq_bad_count
    mov     ecx, [rbp + ZD_MODES]
    shr     ecx, 2
    and     ecx, 3
    lea     rdi, [rbp + ZD_ML_T]
    lea     rax, [rbp + ZD_ML_LOG]
    lea     r8, [rel zd_ml_base]
    lea     r9, [rel zd_ml_bits]
    mov     esi, 52
    mov     edx, 9
    lea     r10, [rel zd_ml_default]
    mov     r11d, 53 | 6 << 8
    call    .seq_table
    jc      .sq_bad_count
    mov     qword [rbp + ZD_FSE_READY], 1   ; (a later block may repeat these tables)
    ; the bitstream: the rest of the block; the initial states LL, OF, ML
    mov     rsi, r14
    mov     rdi, rbx
    call    .br_init
    jc      .sq_bad_count
    mov     edx, [rbp + ZD_LL_LOG]
    ZD_READ rax, edx
    mov     [rbp + ZD_STATE_LL], rax
    mov     edx, [rbp + ZD_OF_LOG]
    ZD_READ rax, edx
    mov     [rbp + ZD_STATE_OF], rax
    mov     edx, [rbp + ZD_ML_LOG]
    ZD_READ rax, edx
    mov     [rbp + ZD_STATE_ML], rax
    call    .br_reload
    jc      .sq_bad_count
    pop     r14                             ; the sequences left
.sq_loop:
    ; ---- one sequence: the offset's extra bits, the match length's, (reload) the literal
    ; length's, then (but for the last) the states LL, ML, OF; a reload finds any overrun before
    ; the sequence runs (47 bits, then 42, at most between reloads)
    mov     rax, [rbp + ZD_STATE_OF]
    mov     rbx, [rbp + ZD_OF_T + rax * 8]
    mov     rax, rbx
    shr     rax, 32
    movzx   edx, al                         ; the offset code's bits (= the code)
    cmp     edx, 1
    jbe     .sq_repeat
    ZD_READ rax, edx
    mov     edx, ebx
    add     rax, rdx                        ; Offset_Value - 3
    mov     rdx, [rbp + ZD_REP + 8]         ; a new offset: the history shifts
    mov     [rbp + ZD_REP + 16], rdx
    mov     rdx, [rbp + ZD_REP]
    mov     [rbp + ZD_REP + 8], rdx
    mov     [rbp + ZD_REP], rax
    jmp     .sq_offset_set
.sq_repeat:
    ; Offset_Value 1 to 3: a repeat offset, shifted by one when the literal length is 0 (only
    ; code 0 has the baseline 0)
    mov     rax, [rbp + ZD_STATE_LL]
    mov     rax, [rbp + ZD_LL_T + rax * 8]
    xor     esi, esi
    test    eax, eax
    sete    sil                             ; ll0
    test    edx, edx
    jnz     .sq_repeat_bit
    ; Offset_Value 1: Repeated_Offset1, or with ll0 Repeated_Offset2 (the two swap)
    mov     rax, [rbp + ZD_REP + rsi * 8]
    xor     esi, 1
    mov     rdx, [rbp + ZD_REP + rsi * 8]
    mov     [rbp + ZD_REP + 8], rdx
    mov     [rbp + ZD_REP], rax
    jmp     .sq_offset_set
.sq_repeat_bit:
    ; Offset_Value 2 or 3: the index 1 + ll0 + the bit; 3 is Repeated_Offset1 - 1
    ZD_READ rax, 1
    lea     rsi, [rsi + rax + 1]
    cmp     esi, 3
    je      .sq_rep_minus
    mov     rax, [rbp + ZD_REP + rsi * 8]
    jmp     .sq_rep_got
.sq_rep_minus:
    mov     rax, [rbp + ZD_REP]
    dec     rax
.sq_rep_got:
    test    rax, rax
    jnz     .sq_rep_used
    mov     rax, -1                         ; 0 is no offset: past any output, refused when run
.sq_rep_used:
    cmp     esi, 1
    je      .sq_rep_keep
    mov     rdx, [rbp + ZD_REP + 8]
    mov     [rbp + ZD_REP + 16], rdx
.sq_rep_keep:
    mov     rdx, [rbp + ZD_REP]
    mov     [rbp + ZD_REP + 8], rdx
    mov     [rbp + ZD_REP], rax
.sq_offset_set:
    mov     [rbp + ZD_SEQ_OF], rax
    mov     rax, [rbp + ZD_STATE_ML]
    mov     rbx, [rbp + ZD_ML_T + rax * 8]
    mov     rax, rbx
    shr     rax, 32
    movzx   edx, al
    ZD_READ rax, edx
    mov     edx, ebx
    add     rax, rdx
    mov     [rbp + ZD_SEQ_ML], rax
    call    .br_reload
    jc      .sq_bad
    mov     rax, [rbp + ZD_STATE_LL]
    mov     rbx, [rbp + ZD_LL_T + rax * 8]
    mov     rax, rbx
    shr     rax, 32
    movzx   edx, al
    ZD_READ rax, edx
    mov     edx, ebx
    add     rax, rdx
    mov     [rbp + ZD_SEQ_LL], rax
    cmp     r14, 1
    je      .sq_updated                     ; the last sequence: no state update read
    mov     rax, rbx                        ; LL (rbx: its cell)
    shr     rax, 40
    movzx   edx, al
    ZD_READ rax, edx
    shr     rbx, 48
    add     rax, rbx
    mov     [rbp + ZD_STATE_LL], rax
    mov     rax, [rbp + ZD_STATE_ML]        ; ML
    mov     rbx, [rbp + ZD_ML_T + rax * 8]
    mov     rax, rbx
    shr     rax, 40
    movzx   edx, al
    ZD_READ rax, edx
    shr     rbx, 48
    add     rax, rbx
    mov     [rbp + ZD_STATE_ML], rax
    mov     rax, [rbp + ZD_STATE_OF]        ; OF
    mov     rbx, [rbp + ZD_OF_T + rax * 8]
    mov     rax, rbx
    shr     rax, 40
    movzx   edx, al
    ZD_READ rax, edx
    shr     rbx, 48
    add     rax, rbx
    mov     [rbp + ZD_STATE_OF], rax
.sq_updated:
    call    .br_reload
    jc      .sq_bad
    ; ---- run it: its literals within those decoded, the whole sequence within the output, then
    ; (copied) its match within the room before the literals not yet read, and its offset within
    ; the frame's output. The literals first: .sq_full counts on them.
    mov     rax, [rbp + ZD_SEQ_LL]
    mov     rdx, [rbp + ZD_SEQ_ML]
    mov     rsi, r13
    sub     rsi, r15
    cmp     rax, rsi
    ja      .sq_bad                         ; past the literals
    lea     rcx, [rax + rdx]
    mov     rsi, r13
    sub     rsi, r12
    cmp     rcx, rsi
    ja      .sq_full
    mov     rsi, r15
    mov     rdi, r12
    mov     rcx, rax
    rep     movsb                           ; (forward: the output never passes the literals)
    mov     r15, rsi
    mov     r12, rdi
    mov     rax, r15
    sub     rax, r12
    cmp     rdx, rax
    ja      .sq_full                        ; the block's output passes capacity
    mov     rcx, [rbp + ZD_SEQ_OF]
    mov     rax, r12
    sub     rax, [rbp + ZD_FRAME_START]
    cmp     rcx, rax
    ja      .sq_bad                         ; before the frame's output
    mov     rsi, r12
    sub     rsi, rcx                        ; the match's source
    mov     rax, r15
    sub     rax, r12
    sub     rax, rdx                        ; the room after the match, before the literals
    cmp     rax, 16
    jb      .sq_copy_exact                  ; under 16 octets of slack: exact
    cmp     rcx, 16
    jae     .sq_copy_far
    cmp     rcx, 1
    jne     .sq_copy_exact
    ; a run of one octet: 16 copies a step (into the slack)
    movzx   eax, byte [rsi]
    imul    eax, eax, 0x01010101
    movd    xmm0, eax
    pshufd  xmm0, xmm0, 0
.sq_copy_run:
    movdqu  [r12], xmm0
    add     r12, 16
    sub     rdx, 16
    jg      .sq_copy_run
    add     r12, rdx                        ; back to the match's end
    jmp     .sq_next
.sq_copy_far:
    ; 16 octets a step: each reads octets written before it (an offset of 16 or more)
    movdqu  xmm0, [rsi]
    movdqu  [r12], xmm0
    add     rsi, 16
    add     r12, 16
    sub     rdx, 16
    jg      .sq_copy_far
    add     r12, rdx
    jmp     .sq_next
.sq_copy_exact:
    ; rep movsb: byte by byte, as an overlapping match means (fast strings where they do not)
    mov     rdi, r12
    mov     rcx, rdx
    rep     movsb
    mov     r12, rdi
.sq_next:
    dec     r14
    jnz     .sq_loop
    ; the bitstream read to its first bit exactly
    cmp     r10, r11
    jne     .sq_bad
    cmp     r9, 64
    jne     .sq_bad
.sq_last_literals:
    ; the literals no sequence took (the output cursor is at or before them: they fit)
    mov     rsi, r15
    mov     rcx, r13
    sub     rcx, r15
    mov     rdi, r12
    rep     movsb
    mov     r12, rdi
    pop     r15
    clc
    ret
.sq_full:
    ; No room for the rest of the block. What it gives at the least is known: what it wrote, this
    ; sequence's match, and each of its literals not written yet (every one is). Where that alone
    ; passes Block_Maximum_Size, the block is malformed, and a caller that came back with more room
    ; would come for nothing.
    mov     rax, r12
    sub     rax, [rbp + ZD_BLOCK_START]
    add     rax, [rbp + ZD_SEQ_ML]
    add     rax, r13
    sub     rax, r15
    cmp     rax, [rbp + ZD_BLOCK_MAX]
    ja      .sq_bad
    pop     r15
    mov     eax, -2
    stc
    ret
.sq_bad_count:
    pop     rax                             ; (the count pushed)
.sq_bad:
    pop     r15
    mov     eax, -1
    stc
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_zstd_decompress(uint8_t *out, size_t capacity, const uint8_t *in, size_t length)
;   Decompresses Zstandard frames (RFC 8878) in[0..length) into out[0..capacity): the octets
;   written, -1 when the input is not Zstandard frames this decoder takes (see the file's
;   header: dictionaries and windowLogs past 31 are refused), -2 when the output would pass
;   capacity and more of it might help. Nothing is written past out + capacity; out[returned..capacity) may hold scratch
;   (a block's literals are decoded into the buffer's tail). The buffers must not overlap. Uses
;   about 20 KiB of stack. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_zstd_decompress:function (httpasm_zstd_decompress.end - httpasm_zstd_decompress)
align 16
httpasm_zstd_decompress:
    jmp     ha_zstd_decompress
.end:
