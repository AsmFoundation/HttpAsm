; =============================================================================
; compress/brotli_decode.asm - Brotli decompression (RFC 7932), M2 step 4g: TLS certificate
; compression's "brotli" (RFC 8879 4). The whole output is the caller's buffer, one shot: no ring
; buffer apart from it (a backward distance reaches into what was written, up to the window the
; stream names), its capacity the bound (RFC 8879 5).
;
; What is taken is what the format allows (the differential fuzzer holds the decoder to the
; reference library's verdicts): WBITS 10 to 24 (0010001 refused); meta-blocks empty, metadata
; (skipped; its fill bits zero), uncompressed (its fill bits zero) and compressed: three block
; categories with their block-switch codes, NPOSTFIX and NDIRECT, the literal context modes, the
; two context maps (run-length zeros, the inverse move-to-front), the literal, insert-and-copy and
; distance prefix codes - simple (1 to 4 distinct symbols within the alphabet) or complex (the
; code length code read until its space is spent, complete or a single symbol; the lengths with
; 16's and 17's repeats, extended when one follows itself, never past the alphabet, the code
; complete); commands to MLEN exactly (an insert, a copy or a dictionary word past it refused;
; the copy after inserts that end the meta-block not read); distances from the ring of the last
; four (short codes resolving to 0 or less refused), direct and with postfix bits; a distance past
; min(window, output so far) a static dictionary word (Appendix A) of 4 to 24 octets under one of
; the 121 transforms (Appendix B), FermentFirst and FermentAll as section 8 defines them; the last
; meta-block's unused bits zero, and no octet after the stream (RFC 8879's message is it whole).
;
; Working memory: the prefix codes and context maps of a meta-block live in an arena of
; BR_ARENA_SIZE octets in the frame; a meta-block whose codes need more (they can need ~800 KiB:
; 256 trees of each kind) is refused with -3 - RFC 8879 7 asks that decompression bound its
; memory, and an encoder compressing a certificate uses a handful of codes. Each code keeps a
; 64-entry table of its codes of 6 bits or fewer (symbol << 4 | length), the longer ones read
; canonically bit by bit (RFC 7932 3.2's counts and sorted symbols). Calls nest at fixed depths
; (each routine's comment gives the frame's offset from its rsp). Nothing here is secret (a
; certificate is public): no constant-time marks.
; =============================================================================
default rel
%include "httpasm_core.inc"

; The tables compress/coding_brotli.asm reads too. (It copies a word 24 octets at a time from its first octet,
; or up to nine after it: what lies behind br_dictionary here is as many octets long.)
global br_ndbits:data hidden (25)
global br_doffset:data hidden (25 * 4)
global br_transforms:data hidden (BR_TRANSFORMS * 32)
global br_dictionary:data hidden (BR_DICTIONARY_SIZE)

section .rodata
%include "generated/brotli_tables.inc"
align 16
br_insert_base:     dw 0, 1, 2, 3, 4, 5, 6, 8, 10, 14, 18, 26, 34, 50, 66, 98, 130, 194, 322, 578, 1090, 2114, 6210, 22594
br_copy_base:       dw 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 18, 22, 30, 38, 54, 70, 102, 134, 198, 326, 582, 1094, 2118
br_count_base:      dw 1, 5, 9, 13, 17, 25, 33, 41, 49, 65, 81, 97, 113, 145, 177, 209, 241, 305, 369, 497, 753, 1265, 2289, 4337, 8433, 16625
br_insert_extra:    db 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 12, 14, 24
br_copy_extra:      db 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 24
br_count_extra:     db 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 7, 8, 9, 10, 11, 12, 13, 24
; the insert-and-copy code's cells (symbol >> 6): the insert and copy codes' bases (RFC 7932 5)
br_cell_insert:     db 0, 0, 0, 0, 8, 8, 0, 16, 8, 16, 16
br_cell_copy:       db 0, 8, 0, 8, 0, 8, 16, 0, 16, 8, 16
br_clen_order:      db 1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15
; the code length code's lengths' own code (3.5), by the next 4 bits: length << 4 | bits taken
br_clen_code:       db (0 << 4) | 2, (4 << 4) | 2, (3 << 4) | 2, (2 << 4) | 3
                    db (0 << 4) | 2, (4 << 4) | 2, (3 << 4) | 2, (1 << 4) | 4
                    db (0 << 4) | 2, (4 << 4) | 2, (3 << 4) | 2, (2 << 4) | 3
                    db (0 << 4) | 2, (4 << 4) | 2, (3 << 4) | 2, (5 << 4) | 4
; short distance codes 4-15 (4): the ring's entry (0 the last) and the delta
br_short_index:     db 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1
br_short_delta:     db -1, 1, -2, 2, -3, 3, -1, 1, -2, 2, -3, 3

section .text

BR_ARENA_SIZE   equ 57344                   ; the meta-block's codes and context maps
BR_ROOT         equ 6                       ; a code's table: its codes of 6 bits or fewer

; a prefix code (tree) in the arena
TREE_SINGLE     equ 0                       ; u16: the one symbol of a zero-bit code, else 0xFFFF
TREE_COUNT      equ 4                       ; 16 u16: the codes of each length
TREE_TABLE      equ TREE_COUNT + 32         ; 64 u16: symbol << 4 | length, 0 for the walk
TREE_SYMBOLS    equ TREE_TABLE + 2 * (1 << BR_ROOT)     ; u16 symbols sorted by length, then value
%define TREE_SIZE(a) ((TREE_SYMBOLS + 2 * (a) + 3) & ~3)

; a block category's state (L, I, D: 0, 1, 2)
CAT_NBLTYPES    equ 0
CAT_TYPE        equ 8                       ; the current block type
CAT_PREV        equ 16                      ; the one before it
CAT_COUNT       equ 24                      ; the block count left
CAT_TREE_TYPE   equ 32                      ; the block type code (NBLTYPES + 2 symbols)
CAT_TREE_COUNT  equ 40                      ; the block count code (26 symbols)
CAT_SIZE        equ 48

BR_ARENA        equ 0
BR_LENS         equ BR_ARENA + BR_ARENA_SIZE            ; 704 code lengths being read (720 kept)
BR_CLEN_TREE    equ BR_LENS + 720                       ; the code length code (18 symbols)
BR_MTF          equ BR_CLEN_TREE + TREE_SIZE(18)        ; 256 octets: the inverse move-to-front
BR_CMODE        equ BR_MTF + 256                        ; 256 octets: the literal context modes
BR_CATS         equ BR_CMODE + 256                      ; 3 categories
BR_OUT_START    equ BR_CATS + 3 * CAT_SIZE
BR_IN_START     equ BR_OUT_START + 8
BR_WINDOW       equ BR_IN_START + 8                     ; (1 << WBITS) - 16
BR_DIST         equ BR_WINDOW + 8                       ; 4 u32: the last distance, then older
BR_META_END     equ BR_DIST + 16                        ; the meta-block's end in the output
BR_ISLAST       equ BR_META_END + 8
BR_NPOSTFIX     equ BR_ISLAST + 8
BR_NDIRECT      equ BR_NPOSTFIX + 8
BR_DIST_ALPHA   equ BR_NDIRECT + 8                      ; 16 + NDIRECT + (48 << NPOSTFIX)
BR_NTREESL      equ BR_DIST_ALPHA + 8
BR_NTREESD      equ BR_NTREESL + 8
BR_CMAPL        equ BR_NTREESD + 8                      ; the context maps (in the arena)
BR_CMAPD        equ BR_CMAPL + 8
BR_TREES_L      equ BR_CMAPD + 8                        ; the trees (in the arena)
BR_TREES_I      equ BR_TREES_L + 8
BR_TREES_D      equ BR_TREES_I + 8
BR_STRIDE_D     equ BR_TREES_D + 8                      ; a distance tree's octets
BR_ALLOC        equ BR_STRIDE_D + 8                     ; the arena's next free octet
BR_COUNTER      equ BR_ALLOC + 8                        ; the header's loops' counter
BR_INSERT       equ BR_COUNTER + 8                      ; the command's literals left
BR_COPY         equ BR_INSERT + 8                       ; the command's copy length
BR_DZERO        equ BR_COPY + 8                         ; the command's distance: implicit 0
BR_ALPHA        equ BR_DZERO + 8                        ; (.read_code: the alphabet's size)
BR_TREE         equ BR_ALPHA + 8                        ; (.read_code: the tree being made)
BR_RLEMAX       equ BR_TREE + 8                         ; (.context_map: RLEMAX)
BR_WORD         equ BR_RLEMAX + 8                       ; 64 octets: a dictionary word transformed
BR_FRAME        equ (BR_WORD + 64 + 15) / 16 * 16 + 8   ; (six pushes + this: rsp 16-aligned)

; -----------------------------------------------------------------------------
; ha_brotli_decompress: rdi = out, rsi = its capacity, rdx = a Brotli stream, rcx = its octets
;   (all of them the stream) -> rax = the octets written; -1 when the stream does not read (the
;   file's header has every rule), ends early or has octets after its end; -2 when a write - an
;   uncompressed meta-block, a literal once decoded, a copy, a dictionary word, each after its
;   MLEN check - would pass capacity before any fault was met (a meta-block's MLEN alone past
;   the room is not refused: the reference reads its codes and commands first; nothing is ever
;   written past out + capacity); -3 when a meta-block's codes need more than BR_ARENA_SIZE octets
;   of working memory. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_brotli_decompress:function hidden (ha_brotli_decompress.end - ha_brotli_decompress)
align 16
ha_brotli_decompress:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    HA_STACK_DOWN BR_FRAME, rax             ; (past many pages: probed on the way down)
    mov     [rsp + BR_OUT_START], rdi
    mov     [rsp + BR_IN_START], rdx
    mov     r12, rdi                        ; the output's cursor
    lea     r13, [rdi + rsi]                ; its end
    mov     r14, rdx                        ; the input's cursor (the buffer's bit 0 lies ebp
    lea     r15, [rdx + rcx]                ;  bits before it)
    xor     ebx, ebx
    xor     ebp, ebp
    mov     dword [rsp + BR_DIST], 4        ; the ring: 4, 11, 15, 16 (the last first: 4)
    mov     dword [rsp + BR_DIST + 4], 11
    mov     dword [rsp + BR_DIST + 8], 15
    mov     dword [rsp + BR_DIST + 12], 16
    ; ---- WBITS (9.1)
    mov     ecx, 1
    call    .bits
    jc      .malformed
    mov     edx, 16
    test    eax, eax
    jz      .window
    mov     ecx, 3
    call    .bits
    jc      .malformed
    lea     edx, [rax + 17]
    test    eax, eax
    jnz     .window
    mov     ecx, 3
    call    .bits
    jc      .malformed
    cmp     eax, 1
    je      .malformed                      ; 0010001: no window size
    lea     edx, [rax + 8]
    test    eax, eax
    jnz     .window
    mov     edx, 17
.window:
    mov     eax, 1
    mov     ecx, edx
    shl     eax, cl
    sub     eax, 16
    mov     [rsp + BR_WINDOW], rax

.meta_block:
    ; ---- a meta-block's header (9.2)
    mov     ecx, 1
    call    .bits
    jc      .malformed
    mov     [rsp + BR_ISLAST], rax
    test    eax, eax
    jz      .nibbles
    mov     ecx, 1
    call    .bits                           ; ISLASTEMPTY
    jc      .malformed
    test    eax, eax
    jnz     .stream_end
.nibbles:
    mov     ecx, 2
    call    .bits
    jc      .malformed
    cmp     eax, 3
    je      .metadata
    lea     r8d, [rax + 4]                  ; MNIBBLES: 4, 5, 6
    lea     ecx, [r8 * 4]
    call    .bits                           ; MLEN - 1
    jc      .malformed
    cmp     r8d, 4
    jbe     .mlen_read
    lea     ecx, [r8 * 4 - 4]
    mov     edx, eax
    shr     edx, cl
    test    edx, edx
    jz      .malformed                      ; the last nibble zero past four nibbles
.mlen_read:
    inc     eax                             ; MLEN (past the room: each write finds it, in order
    lea     rcx, [r12 + rax]                ;  with the faults before it - not the header)
    mov     [rsp + BR_META_END], rcx
    cmp     qword [rsp + BR_ISLAST], 0
    jne     .compressed
    mov     ecx, 1
    call    .bits                           ; ISUNCOMPRESSED
    jc      .malformed
    test    eax, eax
    jz      .compressed
    ; ---- an uncompressed meta-block: the fill bits zero, then MLEN octets as they are (the
    ; input checked before the room: cut short, it is malformed whatever the room)
    call    .align
    jc      .malformed
    mov     rcx, [rsp + BR_META_END]
    sub     rcx, r12
    mov     rax, r15
    sub     rax, r14
    cmp     rcx, rax
    ja      .malformed
    mov     rax, r13
    sub     rax, r12
    cmp     rcx, rax
    ja      .full
    mov     rsi, r14
    mov     rdi, r12
    add     r14, rcx
    add     r12, rcx
    rep     movsb
    jmp     .meta_block

.metadata:
    ; reserved 0, MSKIPBYTES, MSKIPLEN - 1, the fill bits zero, MSKIPLEN octets skipped
    mov     ecx, 1
    call    .bits
    jc      .malformed
    test    eax, eax
    jnz     .malformed
    mov     ecx, 2
    call    .bits
    jc      .malformed
    mov     r8d, eax                        ; MSKIPBYTES
    xor     r9d, r9d                        ; MSKIPLEN
    test    r8d, r8d
    jz      .metadata_skip
    lea     ecx, [r8 * 8]
    call    .bits
    jc      .malformed
    cmp     r8d, 1
    jbe     .metadata_length
    lea     ecx, [r8 * 8 - 8]
    mov     edx, eax
    shr     edx, cl
    test    edx, edx
    jz      .malformed                      ; the last octet zero past one octet
.metadata_length:
    lea     r9d, [rax + 1]
.metadata_skip:
    call    .align
    jc      .malformed
    mov     rax, r15
    sub     rax, r14
    cmp     r9, rax
    ja      .malformed
    add     r14, r9
    cmp     qword [rsp + BR_ISLAST], 0      ; (a last meta-block of metadata: the stream's end)
    je      .meta_block
    jmp     .stream_end

.compressed:
    ; ---- the compressed meta-block's header: the arena reset, each category's block codes
    mov     qword [rsp + BR_ALLOC], 0
    mov     qword [rsp + BR_COUNTER], 0
.category:
    call    .nbltypes
    jc      .malformed
    mov     r9, [rsp + BR_COUNTER]
    imul    r9, r9, CAT_SIZE
    lea     r9, [rsp + BR_CATS + r9]
    mov     [r9 + CAT_NBLTYPES], rax
    mov     qword [r9 + CAT_TYPE], 0
    mov     qword [r9 + CAT_PREV], 1
    mov     qword [r9 + CAT_COUNT], 0       ; (one type: never switched, never counted)
    cmp     eax, 2
    jb      .category_next
    ; the block type code (NBLTYPES + 2) and the block count code (26), then the first count
    lea     edx, [rax + 2]
    call    .alloc_read                     ; -> rax = the tree
    jc      .code_failed
    mov     r9, [rsp + BR_COUNTER]
    imul    r9, r9, CAT_SIZE
    mov     [rsp + BR_CATS + r9 + CAT_TREE_TYPE], rax
    mov     edx, 26
    call    .alloc_read
    jc      .code_failed
    mov     r9, [rsp + BR_COUNTER]
    imul    r9, r9, CAT_SIZE
    mov     [rsp + BR_CATS + r9 + CAT_TREE_COUNT], rax
    mov     rsi, rax
    call    .block_count
    jc      .malformed
    mov     r9, [rsp + BR_COUNTER]
    imul    r9, r9, CAT_SIZE
    mov     [rsp + BR_CATS + r9 + CAT_COUNT], rax
.category_next:
    inc     qword [rsp + BR_COUNTER]
    cmp     qword [rsp + BR_COUNTER], 3
    jb      .category
    ; NPOSTFIX, NDIRECT (its four high bits, shifted by NPOSTFIX)
    mov     ecx, 6
    call    .bits
    jc      .malformed
    mov     ecx, eax
    and     ecx, 3
    mov     [rsp + BR_NPOSTFIX], rcx
    shr     eax, 2
    shl     eax, cl
    mov     [rsp + BR_NDIRECT], rax
    mov     edx, 48
    shl     edx, cl
    lea     eax, [rax + rdx + 16]
    mov     [rsp + BR_DIST_ALPHA], rax
    ; the literal context modes, 2 bits per literal block type
    mov     qword [rsp + BR_COUNTER], 0
.cmode:
    mov     r8, [rsp + BR_COUNTER]
    cmp     r8, [rsp + BR_CATS + CAT_NBLTYPES]
    jae     .cmode_read
    mov     ecx, 2
    call    .bits
    jc      .malformed
    mov     r8, [rsp + BR_COUNTER]
    mov     [rsp + BR_CMODE + r8], al
    inc     qword [rsp + BR_COUNTER]
    jmp     .cmode
.cmode_read:
    ; NTREESL and the literal context map (64 per literal block type), NTREESD and the
    ; distance context map (4 per distance block type), both in the arena
    call    .nbltypes
    jc      .malformed
    mov     [rsp + BR_NTREESL], rax
    mov     rcx, [rsp + BR_CATS + CAT_NBLTYPES]
    shl     rcx, 6
    call    .alloc                          ; -> rax = the map
    jc      .refused
    mov     [rsp + BR_CMAPL], rax
    mov     rdi, rax
    mov     rcx, [rsp + BR_CATS + CAT_NBLTYPES]
    shl     rcx, 6
    mov     rdx, [rsp + BR_NTREESL]
    call    .context_map
    jc      .code_failed
    call    .nbltypes
    jc      .malformed
    mov     [rsp + BR_NTREESD], rax
    mov     rcx, [rsp + BR_CATS + 2 * CAT_SIZE + CAT_NBLTYPES]
    shl     rcx, 2
    call    .alloc
    jc      .refused
    mov     [rsp + BR_CMAPD], rax
    mov     rdi, rax
    mov     rcx, [rsp + BR_CATS + 2 * CAT_SIZE + CAT_NBLTYPES]
    shl     rcx, 2
    mov     rdx, [rsp + BR_NTREESD]
    call    .context_map
    jc      .code_failed
    ; the prefix codes: NTREESL literal (256), NBLTYPESI insert-and-copy (704), NTREESD
    ; distance (the alphabet above); the arena's room for them all checked first
    mov     rax, [rsp + BR_NTREESL]
    imul    rax, rax, TREE_SIZE(256)
    mov     rcx, [rsp + BR_CATS + CAT_SIZE + CAT_NBLTYPES]
    imul    rcx, rcx, TREE_SIZE(704)
    add     rax, rcx
    mov     rcx, [rsp + BR_DIST_ALPHA]
    lea     rcx, [TREE_SYMBOLS + rcx * 2 + 3]
    and     rcx, -4
    mov     [rsp + BR_STRIDE_D], rcx
    imul    rcx, [rsp + BR_NTREESD]
    add     rax, rcx
    add     rax, [rsp + BR_ALLOC]
    cmp     rax, BR_ARENA_SIZE
    ja      .refused
    mov     rax, [rsp + BR_ALLOC]
    lea     rax, [rsp + BR_ARENA + rax]
    mov     [rsp + BR_TREES_L], rax
    mov     qword [rsp + BR_COUNTER], 0
.trees_l:
    mov     rax, [rsp + BR_COUNTER]
    cmp     rax, [rsp + BR_NTREESL]
    jae     .trees_i
    mov     edx, 256
    call    .alloc_read
    jc      .code_failed
    inc     qword [rsp + BR_COUNTER]
    jmp     .trees_l
.trees_i:
    mov     rax, [rsp + BR_ALLOC]
    lea     rax, [rsp + BR_ARENA + rax]
    mov     [rsp + BR_TREES_I], rax
    mov     qword [rsp + BR_COUNTER], 0
.trees_i_next:
    mov     rax, [rsp + BR_COUNTER]
    cmp     rax, [rsp + BR_CATS + CAT_SIZE + CAT_NBLTYPES]
    jae     .trees_d
    mov     edx, 704
    call    .alloc_read
    jc      .code_failed
    inc     qword [rsp + BR_COUNTER]
    jmp     .trees_i_next
.trees_d:
    mov     rax, [rsp + BR_ALLOC]
    lea     rax, [rsp + BR_ARENA + rax]
    mov     [rsp + BR_TREES_D], rax
    mov     qword [rsp + BR_COUNTER], 0
.trees_d_next:
    mov     rax, [rsp + BR_COUNTER]
    cmp     rax, [rsp + BR_NTREESD]
    jae     .commands
    mov     rdx, [rsp + BR_DIST_ALPHA]
    call    .alloc_read
    jc      .code_failed
    inc     qword [rsp + BR_COUNTER]
    jmp     .trees_d_next

.commands:
    ; ---- the commands (9.3), to the meta-block's end
    cmp     r12, [rsp + BR_META_END]
    jae     .meta_done
    mov     ecx, 1                          ; (category I)
    call    .block_tick
    jc      .malformed
    mov     rsi, [rsp + BR_CATS + CAT_SIZE + CAT_TYPE]
    imul    rsi, rsi, TREE_SIZE(704)
    add     rsi, [rsp + BR_TREES_I]
    call    .decode
    jc      .malformed
    ; the insert and copy codes from the cell (symbol >> 6); 0-127: the distance implicit 0
    mov     edx, eax
    shr     edx, 6
    lea     rcx, [rel br_cell_insert]
    movzx   r8d, byte [rcx + rdx]
    mov     ecx, eax
    shr     ecx, 3
    and     ecx, 7
    add     r8d, ecx                        ; the insert code
    lea     rcx, [rel br_cell_copy]
    movzx   r9d, byte [rcx + rdx]
    mov     ecx, eax
    and     ecx, 7
    add     r9d, ecx                        ; the copy code
    xor     ecx, ecx
    cmp     eax, 128
    setb    cl
    mov     [rsp + BR_DZERO], rcx
    mov     [rsp + BR_COPY], r9             ; (the copy code, its length below)
    ; the insert length's extra bits, then the copy length's (5: in that order)
    lea     rcx, [rel br_insert_extra]
    movzx   ecx, byte [rcx + r8]
    call    .bits
    jc      .malformed
    lea     rcx, [rel br_insert_base]
    movzx   ecx, word [rcx + r8 * 2]
    add     eax, ecx
    mov     [rsp + BR_INSERT], rax
    mov     r9, [rsp + BR_COPY]
    lea     rcx, [rel br_copy_extra]
    movzx   ecx, byte [rcx + r9]
    call    .bits
    jc      .malformed
    mov     r9, [rsp + BR_COPY]
    lea     rcx, [rel br_copy_base]
    movzx   ecx, word [rcx + r9 * 2]
    add     eax, ecx
    mov     [rsp + BR_COPY], rax
.literal:
    ; ---- the inserts: each literal by its context (7.1) through the context map
    cmp     qword [rsp + BR_INSERT], 0
    je      .inserted
    cmp     r12, [rsp + BR_META_END]
    jae     .malformed                      ; inserts past MLEN
    xor     ecx, ecx                        ; (category L)
    call    .block_tick
    jc      .malformed
    ; p1, p2: the last two octets of the output (zeros before the stream's start)
    xor     eax, eax                        ; p1
    xor     edx, edx                        ; p2
    mov     rcx, r12
    sub     rcx, [rsp + BR_OUT_START]
    jz      .context
    movzx   eax, byte [r12 - 1]
    cmp     rcx, 1
    je      .context
    movzx   edx, byte [r12 - 2]
.context:
    mov     r8, [rsp + BR_CATS + CAT_TYPE]
    movzx   ecx, byte [rsp + BR_CMODE + r8]
    cmp     ecx, 1
    jb      .lsb6
    je      .msb6
    cmp     ecx, 2
    je      .utf8
    lea     rcx, [rel br_lut2]              ; Signed: Lut2[p1] << 3 | Lut2[p2]
    movzx   eax, byte [rcx + rax]
    movzx   edx, byte [rcx + rdx]
    shl     eax, 3
    or      eax, edx
    jmp     .context_id
.lsb6:
    and     eax, 63
    jmp     .context_id
.msb6:
    shr     eax, 2
    jmp     .context_id
.utf8:
    lea     rcx, [rel br_lut0]              ; Lut0[p1] | Lut1[p2]
    movzx   eax, byte [rcx + rax]
    lea     rcx, [rel br_lut1]
    movzx   edx, byte [rcx + rdx]
    or      eax, edx
.context_id:
    shl     r8, 6
    add     r8, rax
    mov     rcx, [rsp + BR_CMAPL]
    movzx   esi, byte [rcx + r8]            ; the literal tree
    imul    rsi, rsi, TREE_SIZE(256)
    add     rsi, [rsp + BR_TREES_L]
    call    .decode
    jc      .malformed
    cmp     r12, r13
    jae     .full                           ; (decoded first: a fault in its code is -1)
    mov     [r12], al
    inc     r12
    dec     qword [rsp + BR_INSERT]
    jmp     .literal
.inserted:
    cmp     r12, [rsp + BR_META_END]
    jae     .meta_done                      ; the meta-block ended with the inserts: no copy
    ; ---- the distance (4): implicit 0, or its code through the distance context map
    mov     eax, [rsp + BR_DIST]            ; (implicit 0: the last distance, not pushed)
    xor     r10d, r10d                      ; the distance code
    cmp     qword [rsp + BR_DZERO], 0
    jne     .distance_read
    mov     ecx, 2                          ; (category D)
    call    .block_tick
    jc      .malformed
    mov     rax, [rsp + BR_COPY]
    lea     eax, [rax - 2]
    mov     ecx, 3
    cmp     eax, ecx
    cmova   eax, ecx                        ; the context: 0, 1, 2 for lengths 2-4, 3 beyond
    mov     r8, [rsp + BR_CATS + 2 * CAT_SIZE + CAT_TYPE]
    lea     r8, [r8 * 4 + rax]
    mov     rcx, [rsp + BR_CMAPD]
    movzx   esi, byte [rcx + r8]
    imul    rsi, [rsp + BR_STRIDE_D]
    add     rsi, [rsp + BR_TREES_D]
    call    .decode
    jc      .malformed
    mov     r10d, eax
    cmp     eax, 16
    jae     .distance_long
    ; a short code: 0-3 the ring's entries, 4-15 the last or second-to-last plus a delta
    cmp     eax, 4
    jae     .distance_delta
    mov     eax, [rsp + BR_DIST + rax * 4]
    jmp     .distance_read
.distance_delta:
    lea     rcx, [rel br_short_index]
    movzx   edx, byte [rcx + rax - 4]
    lea     rcx, [rel br_short_delta]
    movsx   ecx, byte [rcx + rax - 4]
    mov     eax, [rsp + BR_DIST + rdx * 4]
    add     eax, ecx
    test    eax, eax
    jle     .malformed                      ; a short code resolving to 0 or less
    jmp     .distance_read
.distance_long:
    mov     rcx, [rsp + BR_NDIRECT]
    lea     edx, [rcx + 16]
    cmp     eax, edx
    jae     .distance_coded
    sub     eax, 15                         ; a direct distance: 1 to NDIRECT
    jmp     .distance_read
.distance_coded:
    ; dcode - NDIRECT - 16 = x: ndistbits = 1 + (x >> (NPOSTFIX + 1)), hcode = x >> NPOSTFIX,
    ; lcode = x & POSTFIX_MASK, offset = ((2 + (hcode & 1)) << ndistbits) - 4,
    ; distance = ((offset + dextra) << NPOSTFIX) + lcode + NDIRECT + 1
    sub     eax, edx
    mov     r8d, eax                        ; x
    mov     rcx, [rsp + BR_NPOSTFIX]
    mov     r9d, r8d
    shr     r9d, cl                         ; hcode
    mov     r11d, 1
    shl     r11d, cl
    dec     r11d
    and     r11d, r8d                       ; lcode
    inc     ecx
    shr     r8d, cl
    inc     r8d                             ; ndistbits
    mov     ecx, r8d
    call    .bits                           ; dextra
    jc      .malformed
    and     r9d, 1
    add     r9d, 2
    mov     ecx, r8d
    shl     r9d, cl
    sub     r9d, 4                          ; offset
    add     eax, r9d
    mov     rcx, [rsp + BR_NPOSTFIX]
    shl     eax, cl
    add     eax, r11d
    add     rax, [rsp + BR_NDIRECT]
    inc     eax
.distance_read:
    ; eax = the distance, r10d its code (0: not pushed). Past min(window, output so far): a
    ; static dictionary word
    mov     r8, r12
    sub     r8, [rsp + BR_OUT_START]
    mov     rcx, [rsp + BR_WINDOW]
    cmp     r8, rcx
    cmova   r8, rcx                         ; the max distance
    cmp     rax, r8
    ja      .dictionary
    test    r10d, r10d
    jz      .copy
    mov     ecx, [rsp + BR_DIST + 8]        ; pushed: the ring moves one place
    mov     [rsp + BR_DIST + 12], ecx
    mov     ecx, [rsp + BR_DIST + 4]
    mov     [rsp + BR_DIST + 8], ecx
    mov     ecx, [rsp + BR_DIST]
    mov     [rsp + BR_DIST + 4], ecx
    mov     [rsp + BR_DIST], eax
.copy:
    mov     rcx, [rsp + BR_COPY]
    lea     rdx, [r12 + rcx]
    cmp     rdx, [rsp + BR_META_END]
    ja      .malformed                      ; a copy past MLEN
    cmp     rdx, r13
    ja      .full                           ; a copy past the room
    mov     rsi, r12
    sub     rsi, rax
    mov     rdi, r12
    mov     r12, rdx
    rep     movsb                           ; (byte by byte when overlapping: LZ77's meaning)
    jmp     .commands
.dictionary:
    ; word_id = distance - (max distance + 1); the copy length the word's (4 to 24); its index
    ; and transform from NDBITS[length] (8)
    mov     rcx, [rsp + BR_COPY]
    cmp     rcx, 4
    jb      .malformed
    cmp     rcx, 24
    ja      .malformed
    sub     rax, r8
    dec     rax                             ; word_id
    lea     rdx, [rel br_ndbits]
    movzx   edx, byte [rdx + rcx]
    mov     r9, rax
    xchg    ecx, edx
    shr     r9, cl                          ; the transform
    mov     r10d, 1
    shl     r10d, cl
    dec     r10d
    and     eax, r10d                       ; the index
    xchg    ecx, edx                        ; (ecx: the length again)
    cmp     r9, BR_TRANSFORMS
    jae     .malformed
    lea     rdx, [rel br_doffset]
    mov     edx, [rdx + rcx * 4]
    imul    eax, ecx
    add     eax, edx
    lea     rsi, [rel br_dictionary]
    add     rsi, rax                        ; the base word: ecx octets
    shl     r9, 5
    lea     r11, [rel br_transforms]
    add     r11, r9                         ; the transform's 32 octets
    ; prefix, the word through its elementary transform, suffix: into BR_WORD
    lea     rdi, [rsp + BR_WORD]
    movzx   eax, byte [r11]                 ; the prefix
    lea     rdx, [r11 + 1]
.prefix:
    test    eax, eax
    jz      .prefixed
    mov     r8b, [rdx]
    mov     [rdi], r8b
    inc     rdx
    inc     rdi
    dec     eax
    jmp     .prefix
.prefixed:
    movzx   eax, byte [r11 + 16]            ; the elementary transform
    mov     r8, rdi                         ; the word's start in BR_WORD
    cmp     eax, 3
    jb      .word_whole
    cmp     eax, 12
    jb      .omit_first
    sub     eax, 11                         ; OmitLast k: the first length - k octets
    sub     ecx, eax
    jge     .word_copy
    xor     ecx, ecx                        ; (k past the length: nothing)
    jmp     .word_copy
.omit_first:
    sub     eax, 2                          ; OmitFirst k: the last length - k octets
    sub     ecx, eax
    jl      .word_empty
    add     rsi, rax
    jmp     .word_copy
.word_empty:
    xor     ecx, ecx
    jmp     .word_copy
.word_whole:
.word_copy:
    rep     movsb
    movzx   eax, byte [r11 + 16]
    cmp     eax, 1
    je      .ferment_first
    cmp     eax, 2
    jne     .suffix
    ; FermentAll: from the word's start, Ferment repeatedly
    mov     rdx, r8
.ferment_all:
    cmp     rdx, rdi
    jae     .suffix
    call    .ferment                        ; rdx = the position, r8..rdi the word -> rdx past
    jmp     .ferment_all
.ferment_first:
    cmp     r8, rdi
    jae     .suffix                         ; (an empty word: nothing)
    mov     rdx, r8
    call    .ferment
.suffix:
    movzx   eax, byte [r11 + 17]
    lea     rdx, [r11 + 18]
.suffix_copy:
    test    eax, eax
    jz      .word_made
    mov     r8b, [rdx]
    mov     [rdi], r8b
    inc     rdx
    inc     rdi
    dec     eax
    jmp     .suffix_copy
.word_made:
    lea     rsi, [rsp + BR_WORD]
    mov     rcx, rdi
    sub     rcx, rsi                        ; the transformed word's octets
    lea     rdx, [r12 + rcx]
    cmp     rdx, [rsp + BR_META_END]
    ja      .malformed                      ; a word past MLEN
    cmp     rdx, r13
    ja      .full                           ; a word past the room
    mov     rdi, r12
    mov     r12, rdx
    rep     movsb
    jmp     .commands

.meta_done:
    cmp     qword [rsp + BR_ISLAST], 0
    je      .meta_block
.stream_end:
    ; the unused bits of the last octet zero, no octet after the stream
    call    .align
    jc      .malformed
    cmp     r14, r15
    jne     .malformed
    mov     rax, r12
    sub     rax, [rsp + BR_OUT_START]
    jmp     .done
.code_failed:
    ; a code's reader failed: eax = -3 for the arena, else the stream
    cmp     eax, -3
    je      .refused
    jmp     .malformed
.refused:
    mov     rax, -3
    jmp     .done
.full:
    mov     rax, -2
    jmp     .done
.malformed:
    mov     rax, -1
.done:
    add     rsp, BR_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; .ferment: rdx = a position in a word whose end is rdi (8, Ferment): an octet under 192, a
; lower-case ASCII letter made upper case, one octet taken; under 224, the next octet (if any)
; xor 32, two taken; else the one two on (if any) xor 5, three taken -> rdx past them. A leaf:
; clobbers rax, rcx.
.ferment:
    movzx   eax, byte [rdx]
    cmp     eax, 192
    jae     .ferment_two
    lea     ecx, [rax - 97]
    cmp     ecx, 122 - 97
    ja      .ferment_one
    xor     byte [rdx], 32
.ferment_one:
    inc     rdx
    ret
.ferment_two:
    cmp     eax, 224
    jae     .ferment_three
    lea     rcx, [rdx + 1]
    cmp     rcx, rdi
    jae     .ferment_two_done
    xor     byte [rdx + 1], 32
.ferment_two_done:
    add     rdx, 2
    ret
.ferment_three:
    lea     rcx, [rdx + 2]
    cmp     rcx, rdi
    jae     .ferment_three_done
    xor     byte [rdx + 2], 5
.ferment_three_done:
    add     rdx, 3
    ret

; .need: ecx = bits wanted (32 at most) -> CF clear with that many in the buffer, or CF set when
; the input ends first. Eight octets at a time while eight remain (56 bits or more after), else
; one at a time. A leaf of the body: clobbers rax, rdx; keeps ecx.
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

; .bits: ecx = a count of bits (0 to 32) -> eax = their value (the first in bit 0), CF clear;
; CF set when the input ends first. Clobbers rax, rcx, rdx.
.bits:
    call    .need
    jc      .bits_short
    mov     eax, 1
    shl     rax, cl
    dec     rax
    and     rax, rbx
    shr     rbx, cl
    sub     ebp, ecx
    clc
.bits_short:
    ret

; .align: the bits to the next octet boundary, which must be zero, dropped; the whole octets in
; the buffer given back to the input (RFC 7932's fill bits) -> CF set when a fill bit is one.
; Clobbers rax, rcx.
.align:
    mov     ecx, ebp
    and     ecx, 7
    mov     eax, 1
    shl     eax, cl
    dec     eax
    test    eax, ebx
    jnz     .align_bad
    shr     rbx, cl
    sub     ebp, ecx
    mov     eax, ebp
    shr     eax, 3
    sub     r14, rax
    xor     ebx, ebx
    xor     ebp, ebp
    clc
    ret
.align_bad:
    stc
    ret

; .nbltypes: -> eax = NBLTYPES / NTREES (9.2's variable-length code: 1 to 256), CF on the input's
; end. Clobbers rax, rcx, rdx, r8.
.nbltypes:
    mov     ecx, 1
    call    .bits
    jc      .nbl_done
    test    eax, eax
    jz      .nbl_one
    mov     ecx, 3
    call    .bits
    jc      .nbl_done
    test    eax, eax
    jz      .nbl_two
    mov     r8d, eax
    mov     ecx, eax
    call    .bits
    jc      .nbl_done
    mov     ecx, r8d
    mov     edx, 1
    shl     edx, cl
    lea     eax, [rax + rdx + 1]
    clc
.nbl_done:
    ret
.nbl_one:
    mov     eax, 1
    ret
.nbl_two:
    mov     eax, 2
    ret

; .block_count: rsi = a block count code -> eax = a block count (6: the symbol's base and extra
; bits), CF on a failure. Clobbers rax, rcx, rdx, r8-r10.
.block_count:
    call    .decode
    jc      .count_done
    mov     r8d, eax
    lea     rcx, [rel br_count_extra]
    movzx   ecx, byte [rcx + r8]
    call    .bits
    jc      .count_done
    lea     rcx, [rel br_count_base]
    movzx   ecx, word [rcx + r8 * 2]
    add     eax, ecx
    clc
.count_done:
    ret

; .block_tick: ecx = a category (0 L, 1 I, 2 D): with two block types or more, a block switch
; when its count ran out (6: the type's symbol - 0 the previous type, 1 the next one, wrapping,
; else the symbol less 2 - then a new count), the count less one. Called from the body (the
; frame 8 up). -> CF on a failure. Clobbers rax, rcx, rdx, rsi, r8-r10.
.block_tick:
    imul    r9, rcx, CAT_SIZE
    lea     r9, [rsp + 8 + BR_CATS + r9]
    cmp     qword [r9 + CAT_NBLTYPES], 2
    jb      .tick_done
    cmp     qword [r9 + CAT_COUNT], 0
    jne     .tick_count
    push    r9
    mov     rsi, [r9 + CAT_TREE_TYPE]
    call    .decode
    pop     r9
    jc      .tick_failed
    mov     rcx, [r9 + CAT_TYPE]
    cmp     eax, 1
    jb      .tick_previous
    je      .tick_next
    lea     edx, [rax - 2]                  ; 2 and up: the type the symbol less 2 names
    jmp     .tick_set
.tick_previous:
    mov     rdx, [r9 + CAT_PREV]            ; 0: the type before the current one
    jmp     .tick_set
.tick_next:
    lea     rdx, [rcx + 1]                  ; 1: the next type, wrapping to 0
    cmp     rdx, [r9 + CAT_NBLTYPES]
    jb      .tick_set
    xor     edx, edx
.tick_set:
    mov     [r9 + CAT_PREV], rcx
    mov     [r9 + CAT_TYPE], rdx
    push    r9
    mov     rsi, [r9 + CAT_TREE_COUNT]
    call    .block_count
    pop     r9
    jc      .tick_failed
    mov     [r9 + CAT_COUNT], rax
.tick_count:
    dec     qword [r9 + CAT_COUNT]
.tick_done:
    clc
    ret
.tick_failed:
    stc
    ret

; .alloc: rcx = octets -> rax = their place in the arena (4-aligned), CF when the arena has not
; that many left. Called from the body (the frame 8 up). Clobbers rax, rcx.
.alloc:
    add     rcx, 3
    and     rcx, -4
    mov     rax, [rsp + 8 + BR_ALLOC]
    add     rcx, rax
    cmp     rcx, BR_ARENA_SIZE
    ja      .alloc_full
    mov     [rsp + 8 + BR_ALLOC], rcx
    lea     rax, [rsp + 8 + BR_ARENA + rax]
    clc
    ret
.alloc_full:
    stc
    ret

; .alloc_read: edx = an alphabet's size -> rax = a prefix code read into the arena, CF clear;
; CF set with eax = -3 (the arena is full) or -1 (the stream). Called from the body (the frame
; 8 up). Clobbers rax, rcx, rdx, rsi, rdi, r8-r11.
.alloc_read:
    mov     [rsp + 8 + BR_ALPHA], rdx
    lea     rcx, [TREE_SYMBOLS + rdx * 2]
    call    .alloc_inner
    jc      .alloc_read_full
    mov     [rsp + 8 + BR_TREE], rax
    mov     rdi, rax
    mov     rdx, [rsp + 8 + BR_ALPHA]
    call    .read_code
    jc      .alloc_read_bad
    mov     rax, [rsp + 8 + BR_TREE]
    clc
    ret
.alloc_read_full:
    mov     eax, -3
    stc
    ret
.alloc_read_bad:
    mov     eax, -1
    stc
    ret
; (.alloc for a caller one deeper: the frame 16 up)
.alloc_inner:
    add     rcx, 3
    and     rcx, -4
    mov     rax, [rsp + 16 + BR_ALLOC]
    add     rcx, rax
    cmp     rcx, BR_ARENA_SIZE
    ja      .alloc_full
    mov     [rsp + 16 + BR_ALLOC], rcx
    lea     rax, [rsp + 16 + BR_ARENA + rax]
    clc
    ret

; .context_map: rdi = the map, rcx = its size, rdx = NTREES -> the map (7.3): zeros when NTREES
; is 1; else RLEMAX, a prefix code of NTREES + RLEMAX symbols (read into the arena past the
; maps, given back after), the values with their zero runs, then the inverse move-to-front when
; IMTF is set. Called from the body (the frame 8 up). -> CF with eax = -3 (the arena) or -1.
; Clobbers rax, rcx, rdx, rsi, rdi, r8-r11.
.context_map:
    cmp     rdx, 2
    jae     .map_coded
    xor     eax, eax
    rep     stosb
    clc
    ret
.map_coded:
    push    rdi
    push    rcx
    push    rdx                             ; (the frame 32 up)
    mov     ecx, 1
    call    .bits                           ; RLEMAX: 0, or 4 more bits + 1
    jc      .map_bad
    test    eax, eax
    jz      .rlemax
    mov     ecx, 4
    call    .bits
    jc      .map_bad
    inc     eax
.rlemax:
    mov     [rsp + 32 + BR_RLEMAX], rax     ; RLEMAX
    ; the code: NTREES + RLEMAX symbols, in the arena's free room (not kept: BR_ALLOC unmoved)
    mov     rdx, [rsp]
    add     rdx, rax
    mov     [rsp + 32 + BR_ALPHA], rdx
    lea     rcx, [TREE_SYMBOLS + rdx * 2 + 3]
    and     rcx, -4
    add     rcx, [rsp + 32 + BR_ALLOC]
    cmp     rcx, BR_ARENA_SIZE
    ja      .map_full
    mov     rdi, [rsp + 32 + BR_ALLOC]
    lea     rdi, [rsp + 32 + BR_ARENA + rdi]
    mov     [rsp + 32 + BR_TREE], rdi
    mov     r11d, 32 - 8                    ; (.read_code_at: its frame 16 + 24 up, three
    call    .read_code_at                   ;  pushes and this call deeper than the body's)
    jc      .map_bad
    ; the values: r8 = the index, r11 = RLEMAX
    mov     r11, [rsp + 32 + BR_RLEMAX]
    xor     r8d, r8d
.map_value:
    cmp     r8, [rsp + 8]
    jae     .map_values_read
    mov     rsi, [rsp + 32 + BR_TREE]
    push    r8
    push    r11                             ; (.decode reads no frame)
    call    .decode
    pop     r11
    pop     r8
    jc      .map_bad
    test    eax, eax
    jz      .map_zero
    cmp     eax, r11d
    jbe     .map_run
    sub     eax, r11d                       ; a value: symbol - RLEMAX
    mov     rdi, [rsp + 16]
    mov     [rdi + r8], al
    inc     r8
    jmp     .map_value
.map_zero:
    mov     rdi, [rsp + 16]
    mov     byte [rdi + r8], 0
    inc     r8
    jmp     .map_value
.map_run:
    ; (1 << symbol) + symbol extra bits of zeros
    mov     r9d, eax
    mov     ecx, eax
    push    r8
    push    r9
    push    r11
    call    .bits
    pop     r11
    pop     r9
    pop     r8
    jc      .map_bad
    mov     ecx, r9d
    mov     edx, 1
    shl     edx, cl
    add     eax, edx                        ; the run
    lea     rdx, [r8 + rax]
    cmp     rdx, [rsp + 8]
    ja      .map_bad                        ; past the map
    mov     rdi, [rsp + 16]
    add     rdi, r8
    mov     ecx, eax
    xor     eax, eax
    rep     stosb
    mov     r8, rdx
    jmp     .map_value
.map_values_read:
    mov     ecx, 1
    call    .bits                           ; IMTF
    jc      .map_bad
    test    eax, eax
    jz      .map_done
    ; the inverse move-to-front (7.3)
    lea     rdi, [rsp + 32 + BR_MTF]
    xor     eax, eax
.mtf_init:
    mov     [rdi + rax], al
    inc     eax
    cmp     eax, 256
    jb      .mtf_init
    mov     rsi, [rsp + 16]                 ; the map
    xor     r8d, r8d
.mtf_value:
    cmp     r8, [rsp + 8]
    jae     .map_done
    movzx   ecx, byte [rsi + r8]            ; the index
    movzx   eax, byte [rdi + rcx]           ; its value
    mov     [rsi + r8], al
.mtf_shift:
    test    ecx, ecx
    jz      .mtf_front
    mov     dl, [rdi + rcx - 1]
    mov     [rdi + rcx], dl
    dec     ecx
    jmp     .mtf_shift
.mtf_front:
    mov     [rdi], al
    inc     r8
    jmp     .mtf_value
.map_done:
    add     rsp, 24
    clc
    ret
.map_full:
    add     rsp, 24
    mov     eax, -3
    stc
    ret
.map_bad:
    add     rsp, 24
    mov     eax, -1
    stc
    ret

; .read_code: rdi = a tree's room, the alphabet's size at the frame's BR_ALPHA -> the prefix code
; read (3.4, 3.5) and the tree made (.build), CF set when it does not read. Called two deep (the
; frame 16 up); .read_code_at: the same with r11 = how much deeper its caller is (the frame
; 16 + r11 up). Clobbers rax, rcx, rdx, rsi, rdi, r8-r11.
.read_code:
    xor     r11d, r11d
.read_code_at:
    lea     r10, [rsp + 16 + r11]           ; the frame (r10 kept across the calls below)
    mov     [r10 + BR_TREE], rdi
    mov     ecx, 2
    call    .bits                           ; HSKIP
    jc      .code_bad
    cmp     eax, 1
    je      .simple
    ; ---- complex (3.5): the code length code's lengths, in br_clen_order from HSKIP on, until
    ; their space (32) is spent; then complete, or a single length
    mov     r8d, eax                        ; the place in the order
    lea     rdi, [r10 + BR_LENS]
    push    rdi
    xor     eax, eax
    mov     ecx, 18
    rep     stosb
    pop     rdi
    mov     r9d, 32                         ; space
    xor     esi, esi                        ; the lengths not zero
.clen:
    cmp     r8d, 18
    jae     .clen_read
    mov     ecx, 4
    call    .need                           ; (4 bits, or what is left: a short code may fit)
    jnc     .clen_peek
    test    ebp, ebp
    jz      .code_bad
.clen_peek:
    mov     eax, ebx
    and     eax, 15
    lea     rcx, [rel br_clen_code]
    movzx   eax, byte [rcx + rax]
    mov     ecx, eax
    and     ecx, 15                         ; its bits
    cmp     ecx, ebp
    ja      .code_bad                       ; past the input
    shr     rbx, cl
    sub     ebp, ecx
    shr     eax, 4                          ; the length (0 to 5)
    lea     rcx, [rel br_clen_order]
    movzx   ecx, byte [rcx + r8]
    mov     [rdi + rcx], al
    inc     r8d
    test    eax, eax
    jz      .clen
    inc     esi
    mov     ecx, eax
    mov     eax, 32
    shr     eax, cl
    sub     r9d, eax
    jg      .clen
.clen_read:
    cmp     esi, 1
    je      .clen_ok
    test    r9d, r9d
    jnz     .code_bad                       ; neither one length nor a complete code
.clen_ok:
    ; the code length code's tree (18 symbols)
    lea     rdi, [r10 + BR_CLEN_TREE]
    lea     rsi, [r10 + BR_LENS]
    mov     edx, 18
    push    r10
    call    .build
    pop     r10
    ; the symbols' lengths (16 repeats the previous length, 17 zeros; each extends a run of
    ; its own kind before it), until the space (32768) is spent or the alphabet ends
    lea     rdi, [r10 + BR_LENS]
    xor     eax, eax
    mov     rcx, [r10 + BR_ALPHA]
    rep     stosb
    xor     r8d, r8d                        ; the symbol
    mov     r9d, 32768                      ; space
    mov     r11d, 8                         ; the previous length not zero
    ; the run state in the frame's BR_WORD (free while a code is read): +0 repeat, +8 its length
    mov     qword [r10 + BR_WORD], 0
    mov     qword [r10 + BR_WORD + 8], 0
.length:
    cmp     r8, [r10 + BR_ALPHA]
    jae     .lengths_read
    test    r9d, r9d
    jle     .lengths_read
    lea     rsi, [r10 + BR_CLEN_TREE]
    push    r8
    push    r9
    push    r10
    push    r11
    call    .decode
    pop     r11
    pop     r10
    pop     r9
    pop     r8
    jc      .code_bad
    cmp     eax, 16
    jae     .length_repeat
    mov     qword [r10 + BR_WORD], 0        ; a length: the runs start again
    mov     [r10 + BR_LENS + r8], al
    inc     r8
    test    eax, eax
    jz      .length
    mov     r11d, eax
    mov     ecx, eax
    mov     eax, 32768
    shr     eax, cl
    sub     r9d, eax
    jmp     .length
.length_repeat:
    ; 16: the previous length, 2 bits; 17: zeros, 3 bits
    mov     ecx, 2
    mov     edx, r11d
    cmp     eax, 16
    je      .repeat_kind
    mov     ecx, 3
    xor     edx, edx
.repeat_kind:
    cmp     rdx, [r10 + BR_WORD + 8]
    je      .repeat_same
    mov     qword [r10 + BR_WORD], 0
    mov     [r10 + BR_WORD + 8], rdx
.repeat_same:
    mov     rax, [r10 + BR_WORD]            ; the old repeat
    mov     rsi, rax
    test    rax, rax
    jz      .repeat_new
    sub     rax, 2
    shl     rax, cl
.repeat_new:
    push    rax
    push    rsi
    push    r8
    push    r9
    push    r10
    push    r11
    push    rcx
    call    .bits
    pop     rcx
    pop     r11
    pop     r10
    pop     r9
    pop     r8
    pop     rsi
    pop     rdx                             ; (the repeat so far)
    jc      .code_bad
    lea     rax, [rdx + rax + 3]            ; the new repeat
    mov     [r10 + BR_WORD], rax
    sub     rax, rsi                        ; the delta: the lengths this code adds
    lea     rdx, [r8 + rax]
    cmp     rdx, [r10 + BR_ALPHA]
    ja      .code_bad                       ; past the alphabet
    mov     rdx, [r10 + BR_WORD + 8]        ; the run's length
    lea     rdi, [r10 + BR_LENS + r8]
    mov     rcx, rax
    push    rax
    mov     eax, edx
    rep     stosb
    pop     rax
    add     r8, rax
    test    edx, edx
    jz      .length
    mov     ecx, 15
    sub     ecx, edx
    shl     rax, cl
    sub     r9, rax
    jmp     .length
.lengths_read:
    test    r9d, r9d
    jnz     .code_bad                       ; the code not complete
    mov     rdi, [r10 + BR_TREE]
    lea     rsi, [r10 + BR_LENS]
    mov     rdx, [r10 + BR_ALPHA]
    call    .build
    clc
    ret
.simple:
    ; ---- simple (3.4): NSYM - 1, the symbols (ALPHABET_BITS each: distinct, within the
    ; alphabet), the tree-select bit for four
    mov     ecx, 2
    call    .bits
    jc      .code_bad
    lea     r8d, [rax + 1]                  ; NSYM
    mov     rax, [r10 + BR_ALPHA]
    dec     rax
    bsr     r9, rax
    inc     r9d                             ; ALPHABET_BITS
    lea     rdi, [r10 + BR_WORD]            ; the symbols (u16) in BR_WORD
    xor     r11d, r11d
.simple_symbol:
    cmp     r11d, r8d
    jae     .simple_read
    mov     ecx, r9d
    push    r8
    push    r9
    push    r10
    push    r11
    call    .bits
    pop     r11
    pop     r10
    pop     r9
    pop     r8
    jc      .code_bad
    cmp     rax, [r10 + BR_ALPHA]
    jae     .code_bad                       ; past the alphabet
    xor     ecx, ecx
.simple_distinct:
    cmp     ecx, r11d
    jae     .simple_new
    cmp     [r10 + BR_WORD + rcx * 2], ax
    je      .code_bad                       ; named twice
    inc     ecx
    jmp     .simple_distinct
.simple_new:
    mov     [r10 + BR_WORD + r11 * 2], ax
    inc     r11d
    jmp     .simple_symbol
.simple_read:
    mov     rdi, [r10 + BR_TREE]
    cmp     r8d, 1
    jne     .simple_lengths
    movzx   eax, word [r10 + BR_WORD]       ; one symbol: zero bits
    mov     [rdi + TREE_SINGLE], ax
    clc
    ret
.simple_lengths:
    ; the lengths by the order read: 2 - 1, 1; 3 - 1, 2, 2; 4 - 2, 2, 2, 2 or (tree-select)
    ; 1, 2, 3, 3
    lea     rdi, [r10 + BR_LENS]
    xor     eax, eax
    mov     rcx, [r10 + BR_ALPHA]
    rep     stosb
    mov     eax, 0x01010101                 ; (lengths for NSYM 2: 1, 1)
    cmp     r8d, 3
    jb      .simple_set
    mov     eax, 0x02020201                 ; NSYM 3: 1, 2, 2
    je      .simple_set
    mov     ecx, 1
    push    r8
    push    r10
    call    .bits                           ; tree-select
    pop     r10
    pop     r8
    jc      .code_bad
    test    eax, eax
    mov     eax, 0x02020202                 ; 2, 2, 2, 2
    jz      .simple_set
    mov     eax, 0x03030201                 ; 1, 2, 3, 3
.simple_set:
    xor     ecx, ecx
.simple_length:
    cmp     ecx, r8d
    jae     .simple_build
    movzx   edx, word [r10 + BR_WORD + rcx * 2]
    mov     [r10 + BR_LENS + rdx], al
    shr     eax, 8
    inc     ecx
    jmp     .simple_length
.simple_build:
    mov     rdi, [r10 + BR_TREE]
    lea     rsi, [r10 + BR_LENS]
    mov     rdx, [r10 + BR_ALPHA]
    call    .build
    clc
    ret
.code_bad:
    stc
    ret

; .build: rdi = a tree, rsi = its alphabet's lengths (octets; a complete code, or one with a
; single length), edx = the alphabet's size -> the tree: counts, the symbols sorted by length
; then value, the root table (codes of 6 bits or fewer, bit-reversed: the buffer's low bits are
; a code's first); a single length gives a zero-bit code (TREE_SINGLE). A leaf: clobbers rax,
; rcx, rdx, rsi, rdi, r8-r11 (its offsets in the red zone).
.build:
    mov     word [rdi + TREE_SINGLE], 0xFFFF
    lea     r8, [rdi + TREE_COUNT]
    xor     eax, eax
    mov     [r8], rax
    mov     [r8 + 8], rax
    mov     [r8 + 16], rax
    mov     [r8 + 24], rax
    xor     ecx, ecx
    xor     r9d, r9d                        ; the lengths not zero
    xor     r10d, r10d                      ; the last such symbol
.build_count:
    cmp     ecx, edx
    jae     .build_counted
    movzx   eax, byte [rsi + rcx]
    test    eax, eax
    jz      .build_next
    inc     word [r8 + rax * 2]
    inc     r9d
    mov     r10d, ecx
.build_next:
    inc     ecx
    jmp     .build_count
.build_counted:
    cmp     r9d, 1
    jne     .build_codes
    mov     [rdi + TREE_SINGLE], r10w       ; one symbol: zero bits (the code length code's)
    ret
.build_codes:
    ; offsets per length in the red zone: offs[1] = 0, offs[n + 1] = offs[n] + count[n]
    lea     r11, [rsp - 48]
    xor     eax, eax
    mov     [r11 + 2], ax
    mov     ecx, 1
.build_offsets:
    movzx   eax, word [r11 + rcx * 2]
    add     ax, [r8 + rcx * 2]
    mov     [r11 + rcx * 2 + 2], ax
    inc     ecx
    cmp     ecx, 15
    jb      .build_offsets
    xor     ecx, ecx
.build_sort:
    cmp     ecx, edx
    jae     .build_sorted
    movzx   eax, byte [rsi + rcx]
    test    eax, eax
    jz      .build_sort_next
    movzx   r9d, word [r11 + rax * 2]
    inc     word [r11 + rax * 2]
    mov     [rdi + TREE_SYMBOLS + r9 * 2], cx
.build_sort_next:
    inc     ecx
    jmp     .build_sort
.build_sorted:
    ; the root table: zeros, then each code of 6 bits or fewer at every entry its bits begin
    push    rdi
    lea     rdi, [rdi + TREE_TABLE]
    xor     eax, eax
    mov     ecx, 1 << BR_ROOT
    rep     stosw
    pop     rdi
    xor     r9d, r9d                        ; the code
    xor     r10d, r10d                      ; the place in the symbols
    mov     ecx, 1                          ; the length
.fill_length:
    cmp     ecx, BR_ROOT
    ja      .filled
    movzx   esi, word [r8 + rcx * 2]
.fill_code:
    test    esi, esi
    jz      .fill_next
    xor     r11d, r11d                      ; the code reversed
    mov     eax, r9d
    mov     edx, ecx
.fill_reverse:
    shl     r11d, 1
    shr     eax, 1
    adc     r11d, 0
    dec     edx
    jnz     .fill_reverse
    movzx   eax, word [rdi + TREE_SYMBOLS + r10 * 2]
    shl     eax, 4
    or      eax, ecx
    mov     edx, 1
    shl     edx, cl                         ; the step
.fill_entry:
    mov     [rdi + TREE_TABLE + r11 * 2], ax
    add     r11d, edx
    cmp     r11d, 1 << BR_ROOT
    jb      .fill_entry
    inc     r9d
    inc     r10d
    dec     esi
    jmp     .fill_code
.fill_next:
    shl     r9d, 1
    inc     ecx
    jmp     .fill_length
.filled:
    ret

; .decode: rsi = a tree -> eax = the next symbol, CF clear; CF set when the input ends inside
; the code or no code matches. A zero-bit code returns its symbol; else the root table, then
; the canonical walk. Clobbers rax, rcx, rdx, r8-r10.
.decode:
    movzx   eax, word [rsi + TREE_SINGLE]
    cmp     eax, 0xFFFF
    jne     .decode_single
    mov     ecx, 15
    call    .need
    jnc     .decode_table
    test    ebp, ebp
    jz      .decode_fail
.decode_table:
    mov     eax, ebx
    and     eax, (1 << BR_ROOT) - 1
    movzx   eax, word [rsi + TREE_TABLE + rax * 2]
    mov     ecx, eax
    and     ecx, 15
    jz      .walk
    cmp     ecx, ebp
    ja      .decode_fail
    shr     rbx, cl
    sub     ebp, ecx
    shr     eax, 4
.decode_single:
    clc
    ret
.decode_fail:
    stc
    ret
.walk:
    xor     eax, eax                        ; the code
    xor     edx, edx                        ; the first code of this length
    xor     r9d, r9d                        ; the index of its first symbol
    mov     r8d, 1                          ; the length
.walk_bit:
    test    ebp, ebp
    jz      .decode_fail                    ; (15 bits were made sure of, or all there were)
    mov     ecx, ebx
    and     ecx, 1
    or      eax, ecx
    shr     rbx, 1
    dec     ebp
    movzx   ecx, word [rsi + TREE_COUNT + r8 * 2]
    mov     r10d, eax
    sub     r10d, edx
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
    movzx   eax, word [rsi + TREE_SYMBOLS + r9 * 2]
    clc
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_brotli_decompress(uint8_t *out, size_t capacity, const uint8_t *in, size_t length)
;   The Brotli stream (RFC 7932) that is in[0..length) whole, decompressed into out[0..capacity)
;   (compress/brotli_decode.asm's header has the rules). Returns the octets written; -1 for a
;   stream that does not read, ends early or has octets after its end; -2 when its output would
;   pass capacity (nothing is written past out + capacity); -3 when a meta-block's prefix codes
;   need more working memory than the decoder's 56 KiB arena (RFC 8879 7's bound). About 58 KiB
;   of stack. out may be NULL with a capacity of 0, in with a length of 0. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_brotli_decompress:function (httpasm_brotli_decompress.end - httpasm_brotli_decompress)
align 16
httpasm_brotli_decompress:
    jmp     ha_brotli_decompress
.end:
