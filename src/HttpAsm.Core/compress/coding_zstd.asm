; =============================================================================
; compress/coding_zstd.asm - the content coding "zstd" (RFC 8878, its window by RFC 9659) undone as its octets come: a
; part of httpasm_decoder_decode (compress/coding.asm). M5's client, C5. compress/zstd_decode.asm is the one-shot
; decoder of certificate compression; this one keeps its place between calls, holds a window of its own, and is
; built for speed on whole pages.
;
; WHAT IS TAKEN
;   Frames back to back, skippable ones passed over; what the RFC allows and the reference library takes (the
;   differential fuzzer holds both to the same verdicts), compress/zstd_decode.asm's header has the list with its
;   sections. Beyond it:
;   - a window of 8 MiB at the most (RFC9659-3-1#1): a frame that names a larger one, or a single segment whose
;     content is larger, is HTTPASM_ERROR_CODING_WINDOW;
;   - an offset past Window_Size is refused, as RFC 8878 3.1.1.4 has it ("must be smaller than Window_Size"; one as large is
;     taken, since a window of so many octets holds what it reaches, and encoders write it). The reference takes some
;     of them, as far as its buffer happens to hold what they reach;
;   - after a whole frame an octet that begins no other (0x28, or 0x50 to 0x5F) ends the body before it, and is left
;     to the caller.
;
; HOW IT GOES
;   A call goes round .turn: what stands decoded in the window is handed on, then the state says what comes next. Raw
;   blocks go through as they come. A compressed block is decoded as one: from the caller's input where all of it lies
;   there with CDZ_PEEK octets behind it, else from the scratch memory, where it is gathered. So the decoding never
;   stops halfway, and of a broken block nothing is given out.
;
;   The window is a ring that goes on at its start when the next block may not fit behind what there is. It holds what
;   an offset can reach, the block that is being made, and some more; or, for content that is shorter, all of it.
;
; WHAT IT HOLDS
;   It begins with 64 KiB of window and 40 KiB of scratch memory: enough for a page of so many octets. Beyond that it asks
;   for more (HTTPASM_DECODER_ROOM) as the content comes, four times as much each time, up to what the frame's header
;   says: 8 MiB and 384 KiB of window at the most, 256 KiB of scratch memory for blocks of 128 KiB.
;
; WHAT MAKES IT FAST (the figures: docs/DESIGN.md, "C5, content codings")
;   - Four Huffman streams at once, five literals of each between two refills, four operations a literal: the bits of a
;     stream lie at a register's top end with a one behind them, whose place says how many are gone.
;   - One loop over the sequences: two refills a sequence without asking whether they are needed, the cells of the
;     three tables with all they say in 8 octets, the last offsets pushed down a small array.
;   - Copies of 64 octets at once, literals 16.
; Nothing here is secret: a response's octets are the caller's, and the decoder's time says no more of them than their
; length does.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "compress/coding.inc"
%include "compress/xxh64.inc"

extern ha_coding_copy                       ; (compress/coding.asm)
extern ha_xxh64_begin                       ; (compress/xxh64.asm)
extern ha_xxh64_update
extern ha_xxh64_end

CDZ_MAGIC_FRAME equ 0xFD2FB528
CDZ_MAGIC_SKIP  equ 0x184D2A50              ; to 0x184D2A5F
CDZ_WINDOW_MOST equ 8 << 20                 ; RFC 9659 3
CDZ_BLOCK_LIMIT equ 128 << 10               ; Block_Maximum_Size's own bound (3.1.1.2.4)
CDZ_PEEK        equ 32                      ; octets behind a block that may be read: the readers look ahead that far
CDZ_SLACK       equ 64                      ; octets behind the literals that may be read and written
CDZ_BEHIND      equ 512                     ; what the ring has beyond window and block: a copy writes ahead of itself
CDZ_SPARE       equ 256 << 10               ; and how much more at the most, so that it goes round less often
CDZ_WINDOW_FIRST equ (64 << 10) + CDZ_BEHIND
CDZ_SCRATCH_FIRST equ 40 << 10
CDZ_SCRATCH_ROUND equ CDZ_PEEK + 64 + CDZ_SLACK + 63    ; what twice the largest block's octets and this, rounded down to 64, is
                                            ;  always enough: the block gathered, as much more for its literals
CDZ_RING        equ 128                     ; the last offsets' array: so many sequences between two moves back
CDZ_HUFFMAN_MOST equ 12                     ; the longest code taken, as the reference takes it (the RFC writes 11 at most)
CDZ_HUFFMAN_FAST equ 11                     ; and the longest the loops read five of between two refills

; A cell of a sequence table, 8 octets: 0-7 its symbol's extra bits, 8-15 the bits the next state is read by, 16-31
; what is added to them, 32-63 the symbol's least value (for an offset: of Offset_Value).
; An entry of the Huffman table, 2 octets: the code's bits, the literal.

; cd.state: where the body stands
CDZ_MAGIC       equ 0                       ; a frame's magic number, or the body's end
CDZ_HEADER      equ 1                       ; its header
CDZ_SKIP_SIZE   equ 2                       ; a skippable frame's size,
CDZ_SKIP        equ 3                       ;  its octets
CDZ_BLOCK       equ 4                       ; a block's header
CDZ_RAW         equ 5                       ; a raw block's octets
CDZ_RLE         equ 6                       ; the octet an RLE block repeats
CDZ_DATA        equ 7                       ; a compressed block
CDZ_END         equ 8                       ; the frame's last block is made
CDZ_CHECKSUM    equ 9                       ; its checksum

; The three sequence tables, as an index
CDZ_LL          equ 0
CDZ_OF          equ 1
CDZ_ML          equ 2

; The decoder's memory: this, the scratch memory, the window, CD_SLACK octets
struc cdz
    .head:          resb cd_size
    .content:       resq 1      ; Frame_Content_Size,
    .known:         resd 1      ;  1 when the frame's header has it
    .checked:       resd 1      ; Content_Checksum_Flag
    .made:          resq 1      ; the frame's octets so far
    .lap:           resq 1      ; how many octets of the window this frame uses,
    .lap_most:      resq 1      ;  how many it would, were there as much memory
    .lap_end:       resq 1      ; where the window's last lap ended (0: this is the first)
    .reach:         resd 1      ; Window_Size
    .block_most:    resd 1      ; Block_Maximum_Size
    .left:          resd 1      ; the octets still to come of a raw block or a skippable frame; a block's size
    .last:          resd 1      ; Last_Block
    .have:          resd 1      ; the octets of a compressed block that are gathered
    .scratch_size:  resd 1      ; the scratch memory's octets,
    .want_scratch:  resd 1      ;  and when this frame asked for more (0: it did not)
    .huffman_log:   resd 1      ; the Huffman table's longest code; 0: the frame had none yet
    .repeatable:    resd 1      ; 1 once a block of the frame had sequences: Repeat_Mode has something to repeat
    .logs:          resd 3      ; the sequence tables' accuracy logs
    .offsets:       resd 3      ; Repeated_Offset1 to 3
    .pad:           resd 1
    .hash:          resb ha_xxh64_state_size
    alignb 16
    .ring:          resd CDZ_RING + 4   ; the last offsets while a block is decoded
    .masks:         resq 64     ; the lowest n bits, for what has no bzhi
    .cells:                     ; the sequence tables: literal lengths, offsets, match lengths
    .ll:            resq 512
    .of:            resq 256
    .ml:            resq 512
    .weight_cells:  resq 64     ; the Huffman weights'
    .huffman:       resw 1 << CDZ_HUFFMAN_MOST
    .counts:        resw 256    ; (.counts_read) the symbols' normalized counts, -1 for "less than 1"
    .next:          resw 256    ; (.cells_make)
    .weights:       resb 256 + 8        ; the literals' weights, and zeros
    alignb 16
    .quarters:      resw 4 * 16 ; how many there are of each weight in each quarter of the literals, then where they go
    .ranks:         resd 16     ; where each weight's end in .sorted
    .sorted:        resb 256 + 64       ; the literals by weight, those of weight 0 left out: they go behind the others
    alignb 64
    .scratch:
endstruc

; The frame of a call: cf, and what a compressed block's decoding keeps
struc cfz
    .head:          resb cf_size
    .input:         resq 1      ; r14, while it serves as something else
    .block:         resq 1      ; the block's octets,
    .block_end:     resq 1      ;  and their end
    .literals:      resq 1      ; its literals,
    .literals_end:  resq 1      ;  and their end
    .window:        resq 1      ; the window's address
    .start:         resq 1      ; where the block's content begins
    .origin:        resq 1      ; r12 less this: the frame's octets so far
    .limit:         resq 1      ; the farthest its content may go
    .floor:         resq 1      ; (.sequences) the lowest r14 a loop goes on from
    .scratch_used:  resd 1      ; the scratch memory's octets in use, from its start
    .most:          resd 1      ; the octets the block may make
    .tight:         resd 1      ; 1: the window has fewer free than that
    .sequences:     resd 1      ; the sequences still to do,
    .budget:        resd 1      ;  how many of them a loop may still take,
    .budgeted:      resd 1      ;  and how many it was given
    .modes:         resd 1      ; Symbol_Compression_Modes
    .spare:         resd 1
    .spare_long:    resq 1
    .streams:       resd 1      ; 1 or 4
    .regenerated:   resd 1      ; the literals' count
    ; the Huffman streams: where each begins, how many of its bits are unread, where its literals go and how many are left
    .stream_start:  resq 4
    .stream_unread: resq 4
    .stream_out:    resq 4
    .stream_left:   resq 4
    .stream_at:     resq 4      ; (what the loops read by: the place, and the bits)
    .stream_bits:   resq 4
    .turns:         resd 1
    .pad2:          resd 1
endstruc
CDZ_FRAME       equ ((cfz_size + 15) & ~15) + 8

section .rodata
; CDZ_SYMBOLS name, first, extra bits...: the symbols of a length's alphabet, each a range of values right behind the one
; before it: cdz_NAME_cell_i = its cell without the state's part
%macro CDZ_SYMBOLS 3-*
  %define cdz_name %1
  %assign cdz_base %2
  %assign cdz_i 0
  %rep %0 - 2
    %assign cdz_%[cdz_name]_cell_%[cdz_i] (cdz_base << 32) | %3
    %assign cdz_base cdz_base + (1 << %3)
    %assign cdz_i cdz_i + 1
    %rotate 1
  %endrep
  %assign cdz_%[cdz_name]_count cdz_i
%endmacro
; RFC 8878 3.1.1.3.2.1.1: literal lengths from 0, match lengths from 3
CDZ_SYMBOLS ll, 0, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,1,1,1,2,2,3,3,4,6,7,8,9,10,11,12,13,14,15,16
CDZ_SYMBOLS ml, 3, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,1,1,1,2,2,3,3,4,4,5,7,8,9,10,11,12,13,14,15,16
; An offset code n has n extra bits, and its values begin at 2^n. From 24 on they are all past the largest window: they
; read no bits here, and have a value that is past any window, so that a sequence never takes more than a refill has
%assign cdz_i 0
%rep 32
  %if cdz_i < 24
    %assign cdz_of_cell_%[cdz_i] ((1 << cdz_i) << 32) | cdz_i
  %else
    %assign cdz_of_cell_%[cdz_i] (1 << 31) << 32
  %endif
  %assign cdz_i cdz_i + 1
%endrep
%assign cdz_of_count 32

%macro CDZ_SYMBOL_TABLE 1
  %assign cdz_i 0
  %rep cdz_%1_count
    dq cdz_%1_cell_%[cdz_i]
    %assign cdz_i cdz_i + 1
  %endrep
%endmacro
align 64
cdz_ll_symbols:
    CDZ_SYMBOL_TABLE ll
cdz_of_symbols:
    CDZ_SYMBOL_TABLE of
cdz_ml_symbols:
    CDZ_SYMBOL_TABLE ml

; CDZ_PREDEFINED name, accuracy log, counts...: the cells of a predefined distribution (3.1.1.3.2.2), made here as
; .cells_make makes them at run time (4.1.1), for small blocks have them and would take longer to make them than to use
%macro CDZ_PREDEFINED 3-*
  %define cdz_name %1
  %assign cdz_log %2
  %assign cdz_width 1 << %2
  %assign cdz_high cdz_width - 1
  %assign cdz_symbols %0 - 2
  %rotate 2
  %assign cdz_s 0
  %rep cdz_symbols                          ; "less than 1": one cell each, from the last one down
    %assign cdz_count_%[cdz_s] %1
    %if %1 == -1
      %assign cdz_at_%[cdz_high] cdz_s
      %assign cdz_high cdz_high - 1
      %assign cdz_next_%[cdz_s] 1
    %else
      %assign cdz_next_%[cdz_s] %1
    %endif
    %assign cdz_s cdz_s + 1
    %rotate 1
  %endrep
  %assign cdz_step (cdz_width >> 1) + (cdz_width >> 3) + 3
  %assign cdz_p 0
  %assign cdz_s 0
  %rep cdz_symbols                          ; the others spread over what is left
    %assign cdz_n cdz_count_%[cdz_s]
    %if cdz_n > 0
      %rep cdz_n
        %assign cdz_at_%[cdz_p] cdz_s
        %rep cdz_width
          %assign cdz_p (cdz_p + cdz_step) & (cdz_width - 1)
          %if cdz_p <= cdz_high
            %exitrep
          %endif
        %endrep
      %endrep
    %endif
    %assign cdz_s cdz_s + 1
  %endrep
  %assign cdz_u 0
  %rep cdz_width                             ; each cell's next state
    %assign cdz_s cdz_at_%[cdz_u]
    %assign cdz_x cdz_next_%[cdz_s]
    %assign cdz_next_%[cdz_s] cdz_x + 1
    %assign cdz_b 0
    %rep cdz_log + 1
      %if (cdz_x << cdz_b) >= cdz_width
        %exitrep
      %endif
      %assign cdz_b cdz_b + 1
    %endrep
    dq cdz_%[cdz_name]_cell_%[cdz_s] | (cdz_b << 8) | (((cdz_x << cdz_b) - cdz_width) << 16)
    %assign cdz_u cdz_u + 1
  %endrep
%endmacro
cdz_ll_predefined:
    CDZ_PREDEFINED ll, 6, 4,3,2,2,2,2,2,2,2,2,2,2,2,1,1,1,2,2,2,2,2,2,2,2,2,3,2,1,1,1,1,1,-1,-1,-1,-1
cdz_of_predefined:
    CDZ_PREDEFINED of, 5, 1,1,1,1,1,1,2,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,-1,-1,-1,-1,-1
cdz_ml_predefined:
    CDZ_PREDEFINED ml, 6, 1,4,3,2,2,2,2,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,-1,-1,-1,-1,-1,-1,-1
; What makes a state's part of a cell out of a symbol's number x there (.cells_make): x << b, b the bits that are read, has the table's
; highest bit. For each accuracy from 5 on, by x's own highest bit from 0 up: 2^(b + 16), to multiply x by; and what is
; added then, b at 8 and the table's size at 16 less
align 16
cdz_shares:
%assign cdz_log 5
%rep 5
  %assign cdz_b cdz_log
  %rep cdz_log + 1
    dd 1 << (cdz_b + 16), (cdz_b << 8) - (1 << (cdz_log + 16))
    %assign cdz_b cdz_b - 1
  %endrep
  %assign cdz_log cdz_log + 1
%endrep
; The inverse of the step from a cell to the next one, modulo a table's cells, for each accuracy from 5 on
cdz_inverses:
%assign cdz_log 5
%rep 5
  %assign cdz_step (1 << (cdz_log - 1)) + (1 << (cdz_log - 3)) + 3
  %assign cdz_x 1
  %rep 4                                    ; (the lowest bit is right, and each time twice as many are)
    %assign cdz_x (cdz_x * (2 - cdz_step * cdz_x)) & ((1 << cdz_log) - 1)
  %endrep
    dw cdz_x
  %assign cdz_log cdz_log + 1
%endrep
; The lowest n bits
align 16
cdz_masks:
%assign cdz_i 0
%rep 64
    dq (1 << cdz_i) - 1
  %assign cdz_i cdz_i + 1
%endrep
; For an offset d under 16: the 16 octets it stands for, as a shuffle of those from the match's source on, of which only
; the first d are there yet; and how far back the octets after those can be read, a multiple of d that is 16 at the least
align 16
cdz_periods:
%assign cdz_d 0
%rep 16
  %assign cdz_i 0
  %rep 16
    %if cdz_d == 0
    db 0
    %else
    db cdz_i % cdz_d
    %endif
    %assign cdz_i cdz_i + 1
  %endrep
  %assign cdz_d cdz_d + 1
%endrep
cdz_period_back:
    db 0                                    ; (no offset is 0)
%assign cdz_d 1
%rep 15
    db ((15 / cdz_d) + 1) * cdz_d
  %assign cdz_d cdz_d + 1
%endrep
; The octets of Dictionary_ID and of Frame_Content_Size by their flags (3.1.1.1.1)
cdz_id_sizes:   db 0, 1, 2, 4
cdz_content_sizes: db 0, 2, 4, 8
align 4
cdz_56:         dd 56
; The states' places in the code
cdz_states:
    dd  ha_coding_zstd.magic - cdz_states
    dd  ha_coding_zstd.header - cdz_states
    dd  ha_coding_zstd.skip_size - cdz_states
    dd  ha_coding_zstd.skip - cdz_states
    dd  ha_coding_zstd.block - cdz_states
    dd  ha_coding_zstd.raw - cdz_states
    dd  ha_coding_zstd.rle - cdz_states
    dd  ha_coding_zstd.data - cdz_states
    dd  ha_coding_zstd.end_of_frame - cdz_states
    dd  ha_coding_zstd.checksum - cdz_states

section .text align=64

; =============================================================================
; The literals' loops. A stream is read from its last octet to its first (4.2.2): the 8 octets at its place, shifted up by
; the bits of them that are gone, with a one put in their lowest bit, whose place then counts them. That lowest bit is
; read only after the place has moved, as 62 bits at the most are taken before it does.
; =============================================================================

; CDZ_LITERAL bmi2, a stream's bits, where to: one literal. edx = 64 - the table's bits, rbp = the table. Clobbers rax, rcx.
%macro CDZ_LITERAL 3
%if %1
    shrx    rax, %2, rdx
    movzx   eax, word [rbp + rax * 2]
    mov     %3, ah
    shlx    %2, %2, rax
%else
    mov     ecx, edx
    mov     rax, %2
    shr     rax, cl
    movzx   eax, word [rbp + rax * 2]
    mov     %3, ah
    mov     ecx, eax
    shl     %2, cl
%endif
%endmacro

; CDZ_LITERAL_REFILL bmi2, a stream's bits, its place: the place moved down by the whole octets that are gone. Clobbers
; rax, rcx.
%macro CDZ_LITERAL_REFILL 3
    bsf     rcx, %2
    mov     eax, ecx
    shr     eax, 3
    sub     %3, rax
    and     ecx, 7
    mov     %2, [%3]
    or      %2, 1
%if %1
    shlx    %2, %2, rcx
%else
    shl     %2, cl
%endif
%endmacro

; CDZ_FOUR bmi2: the turns' loop over four streams: r8-r11 their bits, r12, r13, r14 and r15 their places, rdi where the
; first one's literals go, rsi how far apart the streams' are, rbx where the fourth one's go; five of each a turn, as
; many turns as cfz.turns says, which they find three places farther up than the body does
%macro CDZ_FOUR 1
align 32
%%turn:
%assign cdz_i 0
%rep 5
    CDZ_LITERAL %1, r8, [rdi + cdz_i]
    CDZ_LITERAL %1, r9, [rdi + rsi + cdz_i]
    CDZ_LITERAL %1, r10, [rdi + rsi * 2 + cdz_i]
    CDZ_LITERAL %1, r11, [rbx + cdz_i]
  %assign cdz_i cdz_i + 1
%endrep
    CDZ_LITERAL_REFILL %1, r8, r12
    CDZ_LITERAL_REFILL %1, r9, r13
    CDZ_LITERAL_REFILL %1, r10, r14
    CDZ_LITERAL_REFILL %1, r11, r15
    add     rdi, 5
    add     rbx, 5
    CD_BRANCH 10
    dec     dword [rsp + 24 + cfz.turns]
    jnz     %%turn
%endmacro

; CDZ_ONE bmi2: the same over one stream: r8, r12, rdi
%macro CDZ_ONE 1
align 32
%%turn:
%assign cdz_i 0
%rep 5
    CDZ_LITERAL %1, r8, [rdi + cdz_i]
  %assign cdz_i cdz_i + 1
%endrep
    CDZ_LITERAL_REFILL %1, r8, r12
    add     rdi, 5
    CD_BRANCH 10
    dec     dword [rsp + 24 + cfz.turns]
    jnz     %%turn
%endmacro

; =============================================================================
; The sequences' loop. Three forms of it: 0 for any processor, 1 with BMI2, and 2, the careful one, which reads the last
; sequences of a block, where the bitstream has no 16 octets left, and every other that a loop cannot take.
;
; The bitstream is read from its end to its beginning, too (4.1.2). In the loops
;   r14   the place of the 8 octets in rbx
;   ebp   how many of rbx's bits, from the lowest up, are unread: its low six bits count
; and in the careful one
;   rbx   the bitstream's first octet
;   rbp   how many of its bits are unread, all in all
; In all of them
;   r8, r9, r10   the cells the states of literal lengths, match lengths and offsets stand at
;   r11   the place of the last offset in cdz.ring
;   r12   where the next octet goes
;   r15   the next literal
; =============================================================================

; CDZ_REFILL bmi2: 56 bits or more unread in rbx. Clobbers rax.
%macro CDZ_REFILL 1
%if %1
    andn    eax, ebp, [rel cdz_56]
%else
    mov     eax, ebp
    not     eax
    and     eax, 56
%endif
    shr     eax, 3
    sub     r14, rax
    or      ebp, 56
    mov     rbx, [r14]
%endmacro

; CDZ_VALUE form, to, to's low half, cell, cell's low half, cell's low octet: a cell's extra bits read, and its least value
; added. Clobbers rax, rcx.
%macro CDZ_VALUE 6
%if %1 == 1
    sub     ebp, %5
    shrx    %2, rbx, rbp
    bzhi    %2, %2, %4                      ; (the count is the cell's lowest octet)
%elif %1 == 0
    movzx   eax, %6
    sub     ebp, %5
    mov     ecx, ebp
    mov     %2, rbx
    shr     %2, cl
    and     %2, [r13 + cdz.masks + rax * 8]
%else
    movzx   eax, %6
    sub     rbp, rax
    js      .data_bad                       ; more bits than there are
    mov     rcx, rbp
    shr     rcx, 3
    mov     %2, [rbx + rcx]
    mov     ecx, ebp
    and     ecx, 7
    shr     %2, cl
    and     %2, [r13 + cdz.masks + rax * 8]
%endif
    mov     rax, %4
    shr     rax, 32
    add     %3, eax
%endmacro

; CDZ_STATE form, cell, cell's low half, cell's low octet, table: a state's next one: its cell. Clobbers rax, rcx.
%macro CDZ_STATE 5
    shr     %3, 8                           ; (its lowest octet is now the bits to read)
%if %1 == 1
    sub     ebp, %3
    shrx    rax, rbx, rbp
    bzhi    rax, rax, %2
%elif %1 == 0
    sub     ebp, %3
    mov     ecx, ebp
    mov     rax, rbx
    shr     rax, cl
    movzx   ecx, %4
    and     rax, [r13 + cdz.masks + rcx * 8]
%else
    movzx   eax, %4
    sub     rbp, rax
    js      .data_bad
    mov     rcx, rbp
    shr     rcx, 3
    mov     rax, [rbx + rcx]
    mov     ecx, ebp
    and     ecx, 7
    shr     rax, cl
    movzx   ecx, %4
    and     rax, [r13 + cdz.masks + rcx * 8]
%endif
    shr     %3, 8
    add     eax, %3
    mov     %2, [r13 + %5 + rax * 8]
%endmacro

; CDZ_COPY64: a match's first 64 octets from rdx to r12, its offset 16 or more: 16 at a time, so that each is there when a
; later one is read from it. Clobbers xmm0.
%macro CDZ_COPY64 0
%assign cdz_i 0
%rep 4
    movdqu  xmm0, [rdx + cdz_i]
    movdqu  [r12 + cdz_i], xmm0
  %assign cdz_i cdz_i + 16
%endrep
%endmacro

; CDZ_CELL lzcnt, row: a table's cell but for its symbol's part: rax. r8 = the cell, r14 = the accuracy's shares, rbx = the symbols' next states. Its
; symbol, which it leaves in r9, lies in the row r10 at rdx, which goes on by r15 modulo r12 + 1; or in the cell itself.
; Clobbers rcx
%macro CDZ_CELL 2
%if %2
    movzx   r9d, byte [r10 + rdx]
    add     edx, r15d
    and     edx, r12d
%else
    mov     r9d, [rdi + r8 * 8]
%endif
    movzx   eax, word [rbx + r9 * 2]        ; its number there,
    lea     ecx, [rax + 1]
    mov     [rbx + r9 * 2], cx              ;  and the next cell's
%if %1
    lzcnt   ecx, eax                        ; (one operation, where bsr is six on AMD's Zen 2 and 3)
    xor     ecx, 31
%else
    bsr     ecx, eax
%endif
    imul    eax, [r14 + rcx * 8]
    add     eax, [r14 + rcx * 8 + 4]
%endmacro
; CDZ_CELLS lzcnt, row: the ebp cells of the table at rdi, from r8 on, and out by .cells_made
%macro CDZ_CELLS 2
    test    rsi, rsi
    jz      %%plain
%%cell:
    CDZ_CELL %1, %2
    or      rax, [rsi + r9 * 8]
    mov     [rdi + r8 * 8], rax
    inc     r8d
    cmp     r8d, ebp
    jb      %%cell
    jmp     .cells_made
%%plain:
    CDZ_CELL %1, %2
    shl     r9, 32
    or      rax, r9
    mov     [rdi + r8 * 8], rax
    inc     r8d
    cmp     r8d, ebp
    jb      %%plain
    jmp     .cells_made
%endmacro

; CDZ_SEQUENCES form: the loop. It leaves by .sequences_left (0, 1) when the bitstream comes near its beginning or as many
; sequences as it was given are done; by .sequences_done (2) after the last one; and by .data_bad or .overflow
%macro CDZ_SEQUENCES 1
align 32
%%next:
%if %1 == 2
    dec     dword [rsp + cfz.sequences]
    js      .sequences_done
    lea     rax, [r13 + cdz.ring]
    cmp     r11, rax
    ja      %%ring_has_room
    call    .ring_anew
%%ring_has_room:
%else
    CD_BRANCH 11
    cmp     r14, [rsp + cfz.floor]
    jb      .sequences_left
    CD_BRANCH 10
    dec     dword [rsp + cfz.budget]
    js      .sequences_spent
    CDZ_REFILL %1
%endif
    CDZ_VALUE %1, rdi, edi, r10, r10d, r10b ; Offset_Value,
    CDZ_VALUE %1, rsi, esi, r9, r9d, r9b    ;  the match's octets,
    CDZ_VALUE %1, rdx, edx, r8, r8d, r8b    ;  the literals before it (3.1.1.3.2.1.2: in this order)
%if %1 != 2
    CDZ_REFILL %1
%endif
    CD_BRANCH 9
    cmp     edi, 3
    jbe     %%repeat
    sub     edi, 3
%%new:
    mov     [r11 - 4], edi                  ; the last offsets move down one place
    sub     r11, 4
%%offset:
%if %1 == 2
    cmp     dword [rsp + cfz.sequences], 0
    je      %%execute                       ; the last sequence has no next state
%endif
    CDZ_STATE %1, r8, r8d, r8b, cdz.ll
    CDZ_STATE %1, r9, r9d, r9b, cdz.ml
    CDZ_STATE %1, r10, r10d, r10b, cdz.of
%%execute:
    ; ---- the literals, then the match (3.1.1.4)
    lea     rax, [r12 + rdx]
    lea     rcx, [rax + rsi]
    CD_BRANCH 11
    cmp     rcx, [rsp + cfz.limit]
    ja      .overflow
    movdqu  xmm0, [r15]
    add     r15, rdx
    CD_BRANCH 11
    cmp     r15, [rsp + cfz.literals_end]
    ja      .data_bad                       ; more literals than there are
    movdqu  [r12], xmm0
    CD_BRANCH 9
    cmp     edx, 16
    ja      %%literals
%%literals_done:
    mov     r12, rax
    CD_BRANCH 12
    cmp     edi, [r13 + cdz.reach]
    ja      .data_bad                       ; farther back than Window_Size
    mov     rdx, r12
    sub     rdx, rdi
    CD_BRANCH 12
    cmp     rdx, [rsp + cfz.window]
    jb      %%far
%%from:                                     ; rdx = where the match is
    CD_BRANCH 9
    cmp     edi, 16
    jb      %%near
    CDZ_COPY64
    CD_BRANCH 9
    cmp     esi, 64
    ja      %%longer
    add     r12, rsi
    CD_BRANCH 5
    jmp     %%next

align 16
%%literals:
    ; the rest of more than 16 literals
    mov     rcx, r15
    sub     rcx, rdx
%%literals_step:
    movdqu  xmm0, [rcx + 16]
    movdqu  xmm1, [rcx + 32]
    movdqu  [r12 + 16], xmm0
    movdqu  [r12 + 32], xmm1
    add     rcx, 32
    add     r12, 32
    lea     rdx, [r12 + 16]
    cmp     rdx, rax
    jb      %%literals_step
    jmp     %%literals_done

align 16
%%longer:
    ; the rest of a match of more than 64 octets
    lea     rdi, [r12 + rsi]                ; its end
%%longer_step:
    movdqu  xmm0, [rdx + 64]
    movdqu  [r12 + 64], xmm0
    movdqu  xmm0, [rdx + 80]
    movdqu  [r12 + 80], xmm0
    add     rdx, 32
    add     r12, 32
    lea     rcx, [r12 + 64]
    cmp     rcx, rdi
    jb      %%longer_step
    mov     r12, rdi
    jmp     %%next

align 16
%%near:
    ; an offset under 16: 16 octets of its period first, the others from a whole number of periods back
    add     rsi, r12                        ; the match's end
    lea     rcx, [rel cdz_period_back]
    movzx   ecx, byte [rcx + rdi]
    neg     rcx
    add     rcx, r12
%if %1 == 1
    shl     edi, 4
    movdqu  xmm0, [rdx]
    lea     rdx, [rel cdz_periods]
    pshufb  xmm0, [rdx + rdi]
    movdqu  [r12], xmm0
    add     r12, 16
%else
    lea     rdi, [r12 + 16]
%%near_octet:
    movzx   eax, byte [rdx]
    mov     [r12], al
    inc     rdx
    inc     r12
    cmp     r12, rdi
    jb      %%near_octet
%endif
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
    jmp     %%next

align 16
%%repeat:
    ; Offset_Value 1 to 3: one of the last three offsets, counted from the second one when there are no literals; then a
    ; fourth is the last one less 1 (3.1.1.5)
    cmp     edx, 1
    adc     edi, -1
    jz      %%repeat_last
    cmp     edi, 2
    jb      %%repeat_second
    je      %%repeat_third
    mov     edi, [r11]
    dec     edi
    jnz     %%new
    jmp     .data_bad                       ; (0 is no offset: the reference refuses it, too)
%%repeat_last:
    mov     edi, [r11]
    jmp     %%offset
%%repeat_second:
    mov     eax, [r11]
    mov     edi, [r11 + 4]
    mov     [r11 + 4], eax
    mov     [r11], edi
    jmp     %%offset
%%repeat_third:
    mov     edi, [r11 + 8]
    jmp     %%new

%%far:
    ; before the window's start: in its last lap, or before the frame's first octet
    mov     rax, r12
    sub     rax, [rsp + cfz.origin]
    cmp     rdi, rax
    ja      .data_bad
    add     rdx, [r13 + cdz.lap_end]
    mov     rax, [rsp + cfz.window]
    add     rax, [r13 + cdz.lap_end]
    sub     rax, rdx                        ; so many octets are there
    cmp     rax, rsi
    jae     %%from
    ; it goes on at the window's start, octet by octet, as it may reach into itself there
    sub     rsi, rax
    mov     [rsp + cfz.spare_long], rsi
    mov     rsi, rdx
    mov     rdi, r12
    mov     rcx, rax
    rep     movsb
    mov     rsi, [rsp + cfz.window]
    mov     rcx, [rsp + cfz.spare_long]
    rep     movsb
    mov     r12, rdi
    jmp     %%next
%endmacro

; -----------------------------------------------------------------------------
; ha_coding_zstd: rdi = a decoder begun for zstd, rsi = httpasm_decoder_io -> eax = HTTPASM_DECODER_INPUT, _OUTPUT,
;   _DONE or _ROOM, or a negated HTTPASM_ERROR_CODING_*; the io moved on. httpasm_decoder_decode's contract
;   (compress/coding.asm). Reads only the input given, writes only the room given. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
global ha_coding_zstd:function hidden (ha_coding_zstd.end - ha_coding_zstd)
align 16
ha_coding_zstd:
    CD_ENTER CDZ_FRAME
    CD_TURN
    mov     eax, [r13 + cd.state]
    cmp     eax, CDZ_CHECKSUM
    ja      .failed_before
    lea     rdx, [rel cdz_states]
    movsxd  rax, dword [rdx + rax * 4]
    add     rax, rdx
    jmp     rax

.magic:
    ; ---- a frame's magic number (3.1.1, 3.1.2). After a whole frame the first octet says whether another begins
    cmp     dword [r13 + cd.gathered], 0
    jne     .magic_more
    cmp     dword [r13 + cd.members], 0
    je      .magic_more
    cmp     r14, [rsp + cf.in_end]
    jae     .done
    movzx   eax, byte [r14]
    cmp     eax, CDZ_MAGIC_FRAME & 0xFF
    je      .magic_more
    and     eax, 0xF0
    cmp     eax, CDZ_MAGIC_SKIP & 0xF0
    je      .magic_more
.done:
    mov     eax, HTTPASM_DECODER_DONE
    jmp     .return
.magic_more:
    mov     ecx, 4
    call    .gather
    jc      .hungry
    mov     dword [r13 + cd.gathered], 0
    mov     eax, [r13 + cd.gather]
    cmp     eax, CDZ_MAGIC_FRAME
    je      .header
    and     eax, ~15
    cmp     eax, CDZ_MAGIC_SKIP
    jne     .header_bad
.skip_size:
    ; ---- a skippable frame: its size, and so many octets passed over
    mov     dword [r13 + cd.state], CDZ_SKIP_SIZE
    mov     ecx, 4
    call    .gather
    jc      .hungry
    mov     dword [r13 + cd.gathered], 0
    mov     eax, [r13 + cd.gather]
    mov     [r13 + cdz.left], eax
    mov     dword [r13 + cd.state], CDZ_SKIP
.skip:
    mov     edx, [r13 + cdz.left]
    mov     rax, [rsp + cf.in_end]
    sub     rax, r14
    cmp     rdx, rax
    cmova   rdx, rax
    add     r14, rdx
    sub     [r13 + cdz.left], edx
    jnz     .hungry
.frame_whole:
    mov     dword [r13 + cd.members], 1
    mov     dword [r13 + cd.state], CDZ_MAGIC
    jmp     .magic

.header:
    ; ---- a frame's header (3.1.1.1): its first octet says which fields follow, 13 octets at the most
    mov     dword [r13 + cd.state], CDZ_HEADER
    mov     ecx, 1
    call    .gather
    jc      .hungry
    movzx   r8d, byte [r13 + cd.gather]     ; Frame_Header_Descriptor
    test    r8d, 0x08
    jnz     .header_bad                     ; Reserved_Bit
    lea     rsi, [rel cdz_id_sizes]
    mov     eax, r8d
    and     eax, 3
    movzx   r9d, byte [rsi + rax]           ; Dictionary_ID's octets
    mov     eax, r8d
    shr     eax, 6
    movzx   r10d, byte [rsi + rax + cdz_content_sizes - cdz_id_sizes]       ; Frame_Content_Size's
    mov     r11d, r8d
    shr     r11d, 5
    and     r11d, 1                         ; Single_Segment_Flag: no Window_Descriptor, and a content size always
    jz      .header_sized
    mov     eax, 1
    test    r10d, r10d
    cmovz   r10d, eax
.header_sized:
    lea     ecx, [r9 + r10 + 2]
    sub     ecx, r11d
    call    .gather
    jc      .hungry
    mov     dword [r13 + cd.gathered], 0
    lea     rsi, [r13 + cd.gather + 1]
    xor     edi, edi                        ; Window_Size
    test    r11d, r11d
    jnz     .header_dictionary
    ; Window_Descriptor: 2^(10 + Exponent), and Mantissa eighths of it more
    movzx   eax, byte [rsi]
    inc     rsi
    mov     ecx, eax
    shr     ecx, 3
    add     ecx, 10
    mov     edi, 1
    shl     rdi, cl
    and     eax, 7
    mov     rdx, rdi
    shr     rdx, 3
    imul    rdx, rax
    add     rdi, rdx
.header_dictionary:
    lea     r8, [rel cdz_masks]
    lea     ecx, [r9 * 8]
    mov     rax, [rsi]
    and     rax, [r8 + rcx * 8]
    jnz     .dictionary_bad                 ; HTTP defines none
    add     rsi, r9
    mov     [r13 + cdz.known], r10d         ; (0: the size is not known)
    mov     rax, [rsi]
    cmp     r10d, 8
    je      .header_content
    lea     ecx, [r10 * 8]
    and     rax, [r8 + rcx * 8]
    cmp     r10d, 2
    jne     .header_content
    add     eax, 256
.header_content:
    mov     [r13 + cdz.content], rax
    test    r11d, r11d
    cmovnz  rdi, rax                        ; a single segment's window is its content
    cmp     rdi, CDZ_WINDOW_MOST
    ja      .window_bad
    mov     [r13 + cdz.reach], edi
    mov     eax, CDZ_BLOCK_LIMIT
    cmp     eax, edi
    cmova   eax, edi
    mov     [r13 + cdz.block_most], eax     ; Block_Maximum_Size
    ; the window's lap: what an offset reaches, a block, what lets it go round less often; or all of the content
    mov     ecx, CDZ_SPARE
    cmp     ecx, edi
    cmova   ecx, edi
    lea     rcx, [rcx + rdi + CDZ_BEHIND]
    add     rcx, rax
    cmp     dword [r13 + cdz.known], 0
    je      .header_lap
    mov     rax, [r13 + cdz.content]
    cmp     rcx, rax
    cmova   rcx, rax
.header_lap:
    mov     [r13 + cdz.lap_most], rcx
    ; nothing in the memory is needed any more, so it is parted anew: what the frame's largest blocks need goes to the scratch
    ; memory, as .more_room would have it, where that leaves the least window, and the rest to the window. A frame like the one that
    ; a kept block grew for then asks for nothing
    mov     eax, [r13 + cdz.block_most]
    lea     eax, [rax * 2 + CDZ_SCRATCH_ROUND]
    and     eax, -64
    mov     edx, CDZ_SCRATCH_FIRST
    cmp     eax, edx
    cmovb   eax, edx
    mov     rdx, [r13 + cd.room]
    sub     rdx, cdz_size + CD_SLACK
    sub     rdx, rax                        ; (less than 0 where there is not as much)
    cmp     rdx, CDZ_WINDOW_FIRST
    jl      .header_parted
    mov     [r13 + cdz.scratch_size], eax
    add     eax, cdz_size
    mov     [r13 + cd.window], rax
    mov     [r13 + cd.window_size], rdx
.header_parted:
    ; what an earlier frame asked for is given, or was not needed after all. A move from here on keeps to this parting: with that
    ; frame's scratch memory, more than this one's, the window would have less than it has here, and what it holds no place
    mov     dword [r13 + cdz.want_scratch], 0
    mov     rax, [r13 + cd.room]
    mov     [r13 + cd.wanted], rax
    mov     rax, [r13 + cd.window_size]
    cmp     rax, rcx
    cmova   rax, rcx
    mov     [r13 + cdz.lap], rax
    ; the frame begins: all before it is handed on, and nothing of it is reached any more
    movzx   eax, byte [r13 + cd.gather]
    shr     eax, 2
    and     eax, 1
    mov     [r13 + cdz.checked], eax
    xor     eax, eax
    mov     [r13 + cd.pos], rax
    mov     [r13 + cd.from], rax
    mov     [r13 + cd.total], rax
    mov     [r13 + cdz.made], rax
    mov     [r13 + cdz.lap_end], rax
    mov     [r13 + cdz.huffman_log], eax
    mov     [r13 + cdz.repeatable], eax
    mov     dword [r13 + cdz.offsets], 1    ; (3.1.1.5)
    mov     dword [r13 + cdz.offsets + 4], 4
    mov     dword [r13 + cdz.offsets + 8], 8
    lea     rdi, [r13 + cdz.hash]
    call    ha_xxh64_begin

.block:
    ; ---- a block's header (3.1.1.2): Last_Block, Block_Type, Block_Size
    mov     dword [r13 + cd.state], CDZ_BLOCK
    mov     ecx, 3
    call    .gather
    jc      .hungry
    mov     dword [r13 + cd.gathered], 0
    mov     eax, [r13 + cd.gather]
    and     eax, 0xFFFFFF
    mov     ecx, eax
    and     ecx, 1
    mov     [r13 + cdz.last], ecx
    mov     ecx, eax
    shr     ecx, 1
    and     ecx, 3
    shr     eax, 3
    cmp     eax, [r13 + cdz.block_most]
    ja      .data_bad_now
    mov     [r13 + cdz.left], eax
    mov     dword [r13 + cdz.have], 0
    cmp     ecx, 1
    je      .rle
    jb      .raw
    cmp     ecx, 3
    je      .data_bad_now                   ; Reserved
    cmp     eax, 2
    jb      .data_bad_now                   ; (its two sections have an octet each at the least)
    jmp     .data

.raw:
    ; ---- a raw block: its octets as they come
    mov     dword [r13 + cd.state], CDZ_RAW
    mov     edx, [r13 + cdz.left]
    test    edx, edx
    jz      .block_made
    call    .fits_content
    jc      .length_bad
    call    .place
    jc      .window_wanted
    mov     rax, [rsp + cf.in_end]
    sub     rax, r14
    jz      .hungry
    cmp     rdx, rax
    cmova   rdx, rax
    sub     [r13 + cdz.left], edx
    mov     r12, rdx
    mov     rdi, [r13 + cd.window]
    add     rdi, [r13 + cd.pos]
    add     rdi, r13
    mov     rsi, r14
    add     r14, rdx
    call    ha_coding_copy
    call    .commit
    cmp     dword [r13 + cdz.left], 0
    jne     .turn
.block_made:
    mov     eax, CDZ_BLOCK
    mov     ecx, CDZ_END
    cmp     dword [r13 + cdz.last], 0
    cmovne  eax, ecx
    mov     [r13 + cd.state], eax
    jmp     .turn
.rle:
    ; ---- an RLE block: one octet, Block_Size times
    mov     dword [r13 + cd.state], CDZ_RLE
    cmp     r14, [rsp + cf.in_end]
    jae     .hungry
    mov     edx, [r13 + cdz.left]
    call    .fits_content
    jc      .length_bad
    call    .place
    jc      .window_wanted
    mov     r12, rdx
    movzx   eax, byte [r14]
    inc     r14
    mov     rdi, [r13 + cd.window]
    add     rdi, [r13 + cd.pos]
    add     rdi, r13
    mov     rcx, rdx
    rep     stosb
    call    .commit
    jmp     .block_made

.end_of_frame:
    ; ---- all of the frame's octets are given out: its size and its checksum (3.1.1)
    cmp     dword [r13 + cdz.known], 0
    je      .size_good
    mov     rax, [r13 + cdz.made]
    cmp     rax, [r13 + cdz.content]
    jne     .length_bad
.size_good:
    cmp     dword [r13 + cdz.checked], 0
    je      .frame_whole
.checksum:
    mov     dword [r13 + cd.state], CDZ_CHECKSUM
    mov     ecx, 4
    call    .gather
    jc      .hungry
    mov     dword [r13 + cd.gathered], 0
    lea     rdi, [r13 + cdz.hash]
    call    ha_xxh64_end
    cmp     eax, [r13 + cd.gather]          ; (its low 32 bits)
    jne     .length_bad
    jmp     .frame_whole

; =============================================================================
; A compressed block (3.1.1.3)
; =============================================================================
.data:
    mov     dword [r13 + cd.state], CDZ_DATA
    mov     edx, [r13 + cdz.left]           ; Block_Size
    mov     eax, [r13 + cdz.have]
    test    eax, eax
    jnz     .data_gather
    mov     rsi, r14
    lea     rcx, [r14 + rdx + CDZ_PEEK]
    xor     r8d, r8d
    cmp     rcx, [rsp + cf.in_end]
    jbe     .data_there                     ; in the input, with as many octets behind it as the readers look ahead
.data_gather:
    lea     r8d, [rdx + CDZ_PEEK + 63]      ; (the readers look so far past its end, and use nothing of what lies there)
    and     r8d, -64
    cmp     r8d, [r13 + cdz.scratch_size]
    ja      .scratch_wanted
    sub     edx, eax                        ; the octets still to come
    mov     rcx, [rsp + cf.in_end]
    sub     rcx, r14
    cmp     rdx, rcx
    cmova   rdx, rcx
    lea     rdi, [r13 + rax + cdz.scratch]
    mov     rsi, r14
    add     r14, rdx
    add     eax, edx
    mov     [r13 + cdz.have], eax
    call    ha_coding_copy                  ; (keeps r8)
    mov     eax, [r13 + cdz.have]
    cmp     eax, [r13 + cdz.left]
    jb      .hungry
    lea     rsi, [r13 + cdz.scratch]
.data_there:
    mov     [rsp + cfz.input], r14
    mov     [rsp + cfz.scratch_used], r8d
    mov     ecx, [r13 + cdz.left]
    mov     r14, rsi                        ; (the block's reader, from here to its end)
    lea     rbx, [rsi + rcx]                ; its end
    mov     [rsp + cfz.block_end], rbx
    ; room for what it may make. Where there is less, a small block is tried all the same, for most make little; it is
    ; done again with more memory if it does not fit
    call    .block_bound
    mov     dword [rsp + cfz.tight], 0
    call    .place
    jnc     .data_placed
    mov     rcx, [r13 + cdz.lap]
    sub     rcx, [r13 + cd.pos]
    mov     edx, [r13 + cdz.left]
    shl     edx, 2
    cmp     rdx, rcx
    ja      .window_wanted_data
    mov     edx, ecx
    mov     dword [rsp + cfz.tight], 1
.data_placed:
    mov     [rsp + cfz.most], edx
    mov     rax, [r13 + cd.window]
    add     rax, r13
    mov     [rsp + cfz.window], rax
    add     rax, [r13 + cd.pos]
    mov     [rsp + cfz.start], rax
    add     rdx, rax
    mov     [rsp + cfz.limit], rdx
    sub     rax, [r13 + cdz.made]
    mov     [rsp + cfz.origin], rax

    ; ---- its literals (3.1.1.3.1): Literals_Block_Type, Size_Format, the sizes
    mov     rdx, rbx
    sub     rdx, r14                        ; the block's octets
    mov     eax, [r14]
    mov     ecx, eax
    and     ecx, 3
    mov     edi, eax
    shr     edi, 2
    and     edi, 3
    cmp     ecx, 2
    jae     .literals_coded
    ; raw, or one octet repeated: their count in 5, 12 or 20 bits
    mov     r8d, 1
    test    edi, 1
    jz      .literals_short
    cmp     edi, 1
    je      .literals_middle
    cmp     edx, 3
    jb      .data_bad
    mov     r8d, 3
    and     eax, 0xFFFFFF
    shr     eax, 4
    jmp     .literals_sized
.literals_middle:
    mov     r8d, 2
    movzx   eax, ax
    shr     eax, 4
    jmp     .literals_sized
.literals_short:
    movzx   eax, al
    shr     eax, 3
.literals_sized:
    cmp     eax, [r13 + cdz.block_most]
    ja      .data_bad
    add     r14, r8
    test    ecx, ecx
    jnz     .literals_repeated
    ; raw: where they lie. (Whether the block goes on behind them, .sequences asks)
    mov     [rsp + cfz.literals], r14
    add     r14, rax
    mov     [rsp + cfz.literals_end], r14
    jmp     .sequences
.literals_repeated:
    cmp     r14, rbx
    jae     .data_bad
    call    .literals_place
    jc      .scratch_wanted_data
    mov     ecx, eax
    movzx   eax, byte [r14]
    inc     r14
    rep     stosb
    jmp     .sequences

.literals_coded:
    ; Huffman-coded, with their table's description or with the last table of the frame: two sizes of 10, 14 or 18 bits
    cmp     edx, 5
    jb      .data_bad                       ; (the reference wants as many octets whatever the format)
    mov     r9, [r14]
    mov     r8d, 4                          ; the streams
    cmp     edi, 1
    ja      .literals_wide
    shr     eax, 4
    and     eax, 0x3FF
    shr     r9d, 14
    and     r9d, 0x3FF
    mov     r10d, 3                         ; the header's octets
    test    edi, edi
    jnz     .literals_coded_sized
    mov     r8d, 1
    jmp     .literals_coded_sized
.literals_wide:
    cmp     edi, 2
    jne     .literals_widest
    shr     eax, 4
    and     eax, 0x3FFF
    shr     r9d, 18
    mov     r10d, 4
    jmp     .literals_coded_sized
.literals_widest:
    shr     eax, 4
    and     eax, 0x3FFFF
    shr     r9, 22
    and     r9d, 0x3FFFF
    mov     r10d, 5
.literals_coded_sized:
    ; eax = Regenerated_Size, r9d = Compressed_Size
    cmp     eax, [r13 + cdz.block_most]
    ja      .data_bad
    mov     [rsp + cfz.streams], r8d
    mov     [rsp + cfz.regenerated], eax
    cmp     r8d, 4
    jne     .literals_one_size
    cmp     eax, 6
    jb      .data_bad                       ; (fewer than four streams have a use for)
.literals_one_size:
    add     r14, r10
    lea     r15, [r14 + r9]                 ; the section's end
    cmp     r15, rbx
    ja      .data_bad
    call    .literals_place
    jc      .scratch_wanted_data
    cmp     ecx, 3
    je      .literals_treeless
    call    .tree                           ; Huffman_Tree_Description
    jc      .data_bad
    jmp     .literals_streams
.literals_treeless:
    cmp     dword [r13 + cdz.huffman_log], 0
    je      .data_bad                       ; no block of the frame had one yet
.literals_streams:
    ; the streams (3.1.1.3.1.6): one, or four behind the sizes of the first three
    mov     rdi, [rsp + cfz.literals]
    mov     eax, [rsp + cfz.regenerated]
    cmp     dword [rsp + cfz.streams], 1
    jne     .literals_four
    xor     r8d, r8d
    mov     rsi, r14
    mov     rcx, r15
    call    .stream_begin
    jc      .data_bad
    jmp     .streams_begun
.literals_four:
    mov     rdx, r15
    sub     rdx, r14
    cmp     rdx, 10
    jb      .data_bad
    lea     edx, [rax + 3]
    shr     edx, 2                          ; each of the first three streams' literals
    mov     [rsp + cfz.spare], eax
    movzx   r9d, word [r14]
    movzx   r10d, word [r14 + 2]
    movzx   r11d, word [r14 + 4]
    lea     rsi, [r14 + 6]
    mov     eax, edx
    xor     r8d, r8d
    lea     rcx, [rsi + r9]
    call    .stream_begin
    jc      .data_bad
    lea     rcx, [rsi + r10]
    call    .stream_begin
    jc      .data_bad
    lea     rcx, [rsi + r11]
    call    .stream_begin
    jc      .data_bad
    lea     edx, [rax + rax * 2]
    mov     eax, [rsp + cfz.spare]
    sub     eax, edx                        ; (6 literals and more: none below 0)
    mov     rcx, r15
    call    .stream_begin
    jc      .data_bad
.streams_begun:
    mov     [rsp + cfz.spare_long], r15     ; (the sequences begin there)
    call    .streams_read
    mov     r14, [rsp + cfz.spare_long]
    mov     rbx, [rsp + cfz.block_end]
    jc      .data_bad

.sequences:
    ; ---- its sequences (3.1.1.3.2): how many, how their three tables are given, the tables, the bitstream
    cmp     r14, rbx
    jae     .data_bad
    movzx   eax, byte [r14]
    inc     r14
    cmp     eax, 128
    jb      .sequences_counted
    cmp     eax, 255
    je      .sequences_many
    cmp     r14, rbx
    jae     .data_bad
    sub     eax, 128
    shl     eax, 8
    movzx   ecx, byte [r14]
    inc     r14
    add     eax, ecx
    jmp     .sequences_counted
.sequences_many:
    movzx   eax, word [r14]
    add     r14, 2
    cmp     r14, rbx
    ja      .data_bad
    add     eax, 0x7F00
.sequences_counted:
    mov     [rsp + cfz.sequences], eax
    test    eax, eax
    jnz     .sequences_tables
    cmp     r14, rbx
    jne     .data_bad                       ; none, and yet something follows
    mov     r12, [rsp + cfz.start]
    mov     r15, [rsp + cfz.literals]
    jmp     .last_literals
.sequences_tables:
    cmp     r14, rbx
    jae     .data_bad
    movzx   eax, byte [r14]
    inc     r14
    test    eax, 3
    jnz     .data_bad                       ; Reserved
    mov     [rsp + cfz.modes], eax
    mov     ecx, eax
    shr     ecx, 6
    lea     rdi, [r13 + cdz.ll]
    lea     rsi, [rel cdz_ll_symbols]
    lea     r9, [rel cdz_ll_predefined]
    mov     edx, 35 | 9 << 8 | 6 << 16      ; the last symbol, the largest accuracy, the predefined one's
    xor     r8d, r8d                        ; (CDZ_LL)
    call    .table
    jc      .data_bad
    mov     ecx, [rsp + cfz.modes]
    shr     ecx, 4
    and     ecx, 3
    lea     rdi, [r13 + cdz.of]
    lea     rsi, [rel cdz_of_symbols]
    lea     r9, [rel cdz_of_predefined]
    mov     edx, 31 | 8 << 8 | 5 << 16
    mov     r8d, CDZ_OF
    call    .table
    jc      .data_bad
    mov     ecx, [rsp + cfz.modes]
    shr     ecx, 2
    and     ecx, 3
    lea     rdi, [r13 + cdz.ml]
    lea     rsi, [rel cdz_ml_symbols]
    lea     r9, [rel cdz_ml_predefined]
    mov     edx, 52 | 9 << 8 | 6 << 16
    mov     r8d, CDZ_ML
    call    .table
    jc      .data_bad
    mov     dword [r13 + cdz.repeatable], 1
    ; the bitstream is the rest of the block; from its end the first states (literal lengths, offsets, match lengths)
    mov     rcx, rbx
    mov     rbx, r14
    call    .bits_begin                     ; -> rbp = its bits
    jc      .data_bad
    mov     ecx, [r13 + cdz.logs + 4 * CDZ_LL]
    call    .bits_read
    jc      .data_bad
    mov     r8, [r13 + cdz.ll + rax * 8]
    mov     ecx, [r13 + cdz.logs + 4 * CDZ_OF]
    call    .bits_read
    jc      .data_bad
    mov     r10, [r13 + cdz.of + rax * 8]
    mov     ecx, [r13 + cdz.logs + 4 * CDZ_ML]
    call    .bits_read
    jc      .data_bad
    mov     r9, [r13 + cdz.ml + rax * 8]
    lea     rax, [rbx + 16]
    mov     [rsp + cfz.floor], rax
    mov     r12, [rsp + cfz.start]
    mov     r15, [rsp + cfz.literals]
    lea     r11, [r13 + cdz.ring + 4 * CDZ_RING]
    mov     rax, [r13 + cdz.offsets]
    mov     [r11], rax
    mov     eax, [r13 + cdz.offsets + 8]
    mov     [r11 + 8], eax
.sequences_go:
    ; rbx, rbp = the bitstream and how much of it is unread: by a loop, unless the last sequence is next, or the bitstream's
    ; last 16 octets are
    mov     ecx, [rsp + cfz.sequences]
    cmp     ecx, 2
    jb      .sequences_careful
    lea     rax, [rbp - 56]
    sar     rax, 3
    lea     r14, [rbx + rax]
    cmp     r14, [rsp + cfz.floor]
    jl      .sequences_careful
    dec     ecx
    mov     eax, CDZ_RING
    cmp     ecx, eax
    cmova   ecx, eax
    mov     [rsp + cfz.budget], ecx
    mov     [rsp + cfz.budgeted], ecx
    call    .ring_anew
    and     ebp, 7
    or      ebp, 56
    mov     rbx, [r14]
    HA_CPU_PICK1 HTTPASM_CPU_BMI2, .sequences_bmi2
    CDZ_SEQUENCES 0
.sequences_bmi2:
    CDZ_SEQUENCES 1
.sequences_careful:
    CDZ_SEQUENCES 2
.sequences_spent:
    inc     dword [rsp + cfz.budget]
.sequences_left:
    mov     ecx, [rsp + cfz.budgeted]
    sub     ecx, [rsp + cfz.budget]
    sub     [rsp + cfz.sequences], ecx
    mov     rbx, [rsp + cfz.floor]
    sub     rbx, 16
    mov     rax, r14
    sub     rax, rbx
    and     ebp, 63
    lea     rbp, [rbp + rax * 8]
    jmp     .sequences_go
.sequences_done:
    test    rbp, rbp
    jnz     .data_bad                       ; not read to its first bit
.last_literals:
    ; the literals that no sequence took
    mov     rdx, [rsp + cfz.literals_end]
    sub     rdx, r15
    lea     rax, [r12 + rdx]
    cmp     rax, [rsp + cfz.limit]
    ja      .overflow
    mov     rdi, r12
    mov     rsi, r15
    mov     r12, rax
    call    ha_coding_copy                  ; (keeps r11)
    ; ---- the block is whole: only now does anything of it count, the last offsets too. (A block that does not fit is done again
    ; from its beginning, once there is more memory, and has to find the offsets that it began with; and the literals behind its
    ; last sequence are the last thing that may not fit)
    cmp     dword [rsp + cfz.sequences], 0
    je      .offsets_kept                   ; it had no sequences. (Else they are done, and one less than none is left)
    mov     rax, [r11]
    mov     [r13 + cdz.offsets], rax
    mov     eax, [r11 + 8]
    mov     [r13 + cdz.offsets + 8], eax
.offsets_kept:
    mov     r14, [rsp + cfz.input]
    cmp     dword [r13 + cdz.have], 0
    jne     .data_gathered
    mov     eax, [r13 + cdz.left]
    add     r14, rax
.data_gathered:
    sub     r12, [rsp + cfz.start]
    call    .commit
    jmp     .block_made

.overflow:
    ; ---- its content goes past where it may: more memory, or a block that is too long
    mov     r14, [rsp + cfz.input]
    cmp     dword [rsp + cfz.tight], 0
    je      .overflow_bad
    call    .block_bound
    call    .place                          ; (it did not fit, and does not)
    jmp     .window_wanted
.overflow_bad:
    mov     eax, [rsp + cfz.most]
    cmp     eax, [r13 + cdz.block_most]
    jb      .length_bad                     ; more than the frame says it has
.data_bad_now:
    mov     eax, -HTTPASM_ERROR_CODING_DATA
    jmp     .failed
.data_bad:
    mov     r14, [rsp + cfz.input]
    jmp     .data_bad_now
.length_bad:
    mov     eax, -HTTPASM_ERROR_CODING_CHECK
    jmp     .failed
.window_bad:
    mov     eax, -HTTPASM_ERROR_CODING_WINDOW
    jmp     .failed
.dictionary_bad:
    mov     eax, -HTTPASM_ERROR_CODING_DICTIONARY
    jmp     .failed
.header_bad:
    mov     eax, -HTTPASM_ERROR_CODING_HEADER
.failed:
    ; (nothing decoded waits here: the answer at once, and at every call after this one)
    mov     [r13 + cd.error], eax
    mov     dword [r13 + cd.state], CD_FAILED
    jmp     .return
.failed_before:
    mov     eax, [r13 + cd.error]
    jmp     .return

.window_wanted_data:
    mov     r14, [rsp + cfz.input]
.window_wanted:
    ; ---- more memory: rax = the window's octets. The scratch memory then becomes what the frame's largest blocks need
    mov     rdx, rax
    jmp     .more_room
.scratch_wanted_data:
    mov     r14, [rsp + cfz.input]
.scratch_wanted:
    mov     rdx, [r13 + cd.window_size]
.more_room:
    ; (nothing of what asks for it is taken, or it is gathered: the state goes on there, now or after httpasm_decoder_move)
    mov     ecx, [r13 + cdz.block_most]
    lea     ecx, [rcx * 2 + CDZ_SCRATCH_ROUND]
    and     ecx, -64
    mov     eax, [r13 + cdz.scratch_size]
    cmp     ecx, eax
    cmovb   ecx, eax
    mov     [r13 + cdz.want_scratch], ecx
    mov     rax, [r13 + cd.window_size]
    cmp     rdx, rax
    cmovb   rdx, rax
    add     rdx, 63
    and     rdx, -64
    lea     rax, [rdx + rcx + cdz_size + CD_SLACK]
    mov     [r13 + cd.wanted], rax
    mov     eax, HTTPASM_DECODER_ROOM
    jmp     .return
.hungry:
    mov     eax, HTTPASM_DECODER_INPUT
    jmp     .return
.full:
    mov     eax, HTTPASM_DECODER_OUTPUT
.return:
    xor     ebx, ebx                        ; (no bits are kept between calls)
    xor     ebp, ebp
    CD_LEAVE CDZ_FRAME

; =============================================================================
; Routines of the body, called from it: its frame is at rsp + 8
; =============================================================================
    CD_GATHER

; .block_bound: -> edx = the octets a compressed block may make: Block_Maximum_Size, or as many as the frame's content is
; short of. Clobbers rax.
.block_bound:
    mov     edx, [r13 + cdz.block_most]
    cmp     dword [r13 + cdz.known], 0
    je      .bound_found
    mov     rax, [r13 + cdz.content]
    sub     rax, [r13 + cdz.made]
    cmp     rdx, rax
    cmova   rdx, rax
.bound_found:
    ret
; .fits_content: edx = octets of a raw or an RLE block -> CF set when the frame's content is not to have as many more.
; Clobbers rax.
.fits_content:
    cmp     dword [r13 + cdz.known], 0
    je      .content_fits                   ; (CF clear)
    mov     rax, [r13 + cdz.content]
    sub     rax, [r13 + cdz.made]
    cmp     rax, rdx
.content_fits:
    ret
; .place: edx = octets -> CF clear with as many free in the window behind cd.pos, which has gone to its start if they did not
; fit: all before it has to be handed on. Or CF set and rax = the octets of window to ask for: four times as many,
; what is needed at the least, what the frame can use at the most. Keeps rdx; clobbers rax, rcx.
.place:
    mov     rax, [r13 + cd.pos]
    add     rax, rdx
    mov     rcx, [r13 + cdz.lap]
    cmp     rax, rcx
    jbe     .placed
    cmp     rcx, [r13 + cdz.lap_most]
    jb      .place_wanted
    mov     rax, [r13 + cd.pos]
    mov     [r13 + cdz.lap_end], rax
    mov     qword [r13 + cd.pos], 0
    mov     qword [r13 + cd.from], 0
.placed:
    clc
    ret
.place_wanted:
    shl     rcx, 2
    cmp     rax, rcx
    cmovb   rax, rcx
    mov     rcx, [r13 + cdz.lap_most]
    cmp     rax, rcx
    cmova   rax, rcx
    stc
    ret
; .commit: r12 = the octets that stand decoded behind cd.pos -> they count: for the hash where the frame has one, for its
; content, and to be handed on. Clobbers what ha_xxh64_update does.
.commit:
    cmp     dword [r13 + cdz.checked], 0
    je      .committed
    lea     rdi, [r13 + cdz.hash]
    mov     rsi, [r13 + cd.window]
    add     rsi, [r13 + cd.pos]
    add     rsi, r13
    mov     rdx, r12
    call    ha_xxh64_update
.committed:
    add     [r13 + cd.pos], r12
    add     [r13 + cdz.made], r12
    ret
; .literals_place: eax = literals -> rdi = a place for them in the scratch memory, cfz.literals and .literals_end; CF set
; when it has not as much room. Keeps the other registers.
.literals_place:
    mov     edi, [rsp + 8 + cfz.scratch_used]
    lea     edx, [rdi + rax + CDZ_SLACK]
    cmp     [r13 + cdz.scratch_size], edx
    jb      .literals_placed
    lea     rdi, [r13 + rdi + cdz.scratch]
    mov     [rsp + 8 + cfz.literals], rdi
    lea     rdx, [rdi + rax]
    mov     [rsp + 8 + cfz.literals_end], rdx
    clc
.literals_placed:
    ret
; .ring_anew: r11 = the last offset's place -> it and the two before it moved to the array's end, r11 there. Clobbers rax,
; xmm0.
.ring_anew:
    movq    xmm0, [r11]
    mov     eax, [r11 + 8]
    lea     r11, [r13 + cdz.ring + 4 * CDZ_RING]
    movq    [r11], xmm0
    mov     [r11 + 8], eax
    ret

; .bits_begin: rbx = the first octet of a bitstream that is read from its end, rcx = its end -> rbp = its bits, those above
; the one that marks its end left out (4.1.2). CF set when it is empty or has no mark. Clobbers rax.
.bits_begin:
    mov     rbp, rcx
    sub     rbp, rbx
    jbe     .bits_none
    movzx   eax, byte [rcx - 1]
    test    eax, eax
    jz      .bits_none
    bsr     eax, eax
    lea     rbp, [rbp * 8 + rax - 8]
    clc
    ret
.bits_none:
    stc
    ret
; .bits_read: the next ecx bits (57 at the most) of such a bitstream, rbx and rbp -> eax/rax = them, rbp less; CF set when it
; has not as many. Reads up to 8 octets past its end. Clobbers rcx, rdx.
.bits_read:
    sub     rbp, rcx
    jb      .bits_short
    mov     edx, ecx
    mov     rax, rbp
    shr     rax, 3
    mov     rax, [rbx + rax]
    mov     ecx, ebp
    and     ecx, 7
    shr     rax, cl
    and     rax, [r13 + cdz.masks + rdx * 8]        ; (CF clear)
.bits_short:
    ret

; .stream_begin: r8d = which Huffman stream, rsi = its first octet, rcx = its end, eax = its literals, rdi = where they go ->
; the stream's places in the frame filled in, r8d the next one, rsi = rcx, rdi behind its literals. CF set when it is
; empty, has no mark or ends behind r15. Clobbers rdx, rbx, rbp; keeps the others.
.stream_begin:
    cmp     rcx, r15
    ja      .stream_bad
    mov     [rsp + 8 + cfz.stream_start + r8 * 8], rsi
    mov     [rsp + 8 + cfz.stream_out + r8 * 8], rdi
    mov     [rsp + 8 + cfz.stream_left + r8 * 8], rax
    add     rdi, rax
    mov     rbx, rsi
    mov     edx, eax
    call    .bits_begin
    mov     eax, edx
    jc      .stream_bad
    mov     [rsp + 8 + cfz.stream_unread + r8 * 8], rbp
    mov     rsi, rcx
    inc     r8d                             ; (CF clear, as .bits_begin left it)
    ret
.stream_bad:
    stc
    ret

; .streams_read: the literals of the streams that .stream_begin took -> all of them written; CF set when a stream has not as
; many, or has more. By the loops as long as every stream has 8 octets below its place and five literals to come, then
; one by one. Clobbers all registers but rsp and r13.
.streams_read:
    mov     eax, [r13 + cdz.huffman_log]
    cmp     eax, CDZ_HUFFMAN_FAST
    ja      .streams_slow                   ; (codes no encoder writes: five would not fit between two refills)
    cmp     dword [rsp + 8 + cfz.streams], 1
    je      .one_stream
    ; ---- four: each one's place and bits
    xor     r8d, r8d
.four_begin:
    call    .stream_loaded
    jc      .streams_slow                   ; one of fewer than 8 octets
    inc     r8d
    cmp     r8d, 4
    jb      .four_begin
.four_turns:
    ; as many turns as the shortest has 8 octets, each taking 7 at the most; and five literals of the last stream, which
    ; has the fewest
    mov     rax, [rsp + 8 + cfz.stream_at]
    sub     rax, [rsp + 8 + cfz.stream_start]
%assign cdz_i 8
%rep 3
    mov     rcx, [rsp + 8 + cfz.stream_at + cdz_i]
    sub     rcx, [rsp + 8 + cfz.stream_start + cdz_i]
    cmp     rax, rcx
    cmova   rax, rcx
  %assign cdz_i cdz_i + 8
%endrep
    shr     rax, 3
    mov     rcx, [rsp + 8 + cfz.stream_left + 24]
    imul    rcx, rcx, 52429                 ; (a fifth, for 2^17 and less)
    shr     rcx, 18
    cmp     rax, rcx
    cmova   rax, rcx
    test    eax, eax
    jz      .streams_slow_loaded
    mov     [rsp + 8 + cfz.turns], eax
    lea     eax, [rax + rax * 4]
%assign cdz_i 0
%rep 4
    sub     [rsp + 8 + cfz.stream_left + cdz_i], rax
  %assign cdz_i cdz_i + 8
%endrep
    mov     r8, [rsp + 8 + cfz.stream_bits]
    mov     r9, [rsp + 8 + cfz.stream_bits + 8]
    mov     r10, [rsp + 8 + cfz.stream_bits + 16]
    mov     r11, [rsp + 8 + cfz.stream_bits + 24]
    mov     r12, [rsp + 8 + cfz.stream_at]
    mov     r14, [rsp + 8 + cfz.stream_at + 16]
    mov     r15, [rsp + 8 + cfz.stream_at + 24]
    mov     rdi, [rsp + 8 + cfz.stream_out]
    mov     rsi, [rsp + 8 + cfz.stream_out + 8]
    sub     rsi, rdi
    mov     rbx, [rsp + 8 + cfz.stream_out + 24]
    mov     edx, 64
    sub     edx, [r13 + cdz.huffman_log]
    lea     rbp, [r13 + cdz.huffman]
    push    r13
    mov     r13, [rsp + 16 + cfz.stream_at + 8]
    sub     rsp, 8
    HA_CPU_PICK1 HTTPASM_CPU_BMI2, .four_bmi2
    CDZ_FOUR 0
    jmp     .four_done
.four_bmi2:
    CDZ_FOUR 1
.four_done:
    add     rsp, 8
    mov     [rsp + 16 + cfz.stream_at + 8], r13
    pop     r13
    mov     [rsp + 8 + cfz.stream_bits], r8
    mov     [rsp + 8 + cfz.stream_bits + 8], r9
    mov     [rsp + 8 + cfz.stream_bits + 16], r10
    mov     [rsp + 8 + cfz.stream_bits + 24], r11
    mov     [rsp + 8 + cfz.stream_at], r12
    mov     [rsp + 8 + cfz.stream_at + 16], r14
    mov     [rsp + 8 + cfz.stream_at + 24], r15
    mov     [rsp + 8 + cfz.stream_out], rdi
    add     rdi, rsi
    mov     [rsp + 8 + cfz.stream_out + 8], rdi
    add     rdi, rsi
    mov     [rsp + 8 + cfz.stream_out + 16], rdi
    mov     [rsp + 8 + cfz.stream_out + 24], rbx
    jmp     .four_turns
.one_stream:
    xor     r8d, r8d
    call    .stream_loaded
    jc      .streams_slow
.one_turns:
    ; as many turns as it has 8 octets, and no more than its literals allow. For a valid stream the octets decide, as a literal
    ; takes 11 bits of them at the most; one with more bits than its literals take is refused in the end, having written none past them
    mov     rax, [rsp + 8 + cfz.stream_at]
    sub     rax, [rsp + 8 + cfz.stream_start]
    shr     rax, 3
    mov     rcx, [rsp + 8 + cfz.stream_left]
    imul    rcx, rcx, 52429
    shr     rcx, 18
    cmp     rax, rcx
    cmova   rax, rcx
    test    eax, eax
    jz      .streams_slow_loaded
    mov     [rsp + 8 + cfz.turns], eax
    lea     eax, [rax + rax * 4]
    sub     [rsp + 8 + cfz.stream_left], rax
    mov     r8, [rsp + 8 + cfz.stream_bits]
    mov     r12, [rsp + 8 + cfz.stream_at]
    mov     rdi, [rsp + 8 + cfz.stream_out]
    mov     edx, 64
    sub     edx, [r13 + cdz.huffman_log]
    lea     rbp, [r13 + cdz.huffman]
    sub     rsp, 16
    HA_CPU_PICK1 HTTPASM_CPU_BMI2, .one_bmi2
    CDZ_ONE 0
    jmp     .one_done
.one_bmi2:
    CDZ_ONE 1
.one_done:
    add     rsp, 16
    mov     [rsp + 8 + cfz.stream_bits], r8
    mov     [rsp + 8 + cfz.stream_at], r12
    mov     [rsp + 8 + cfz.stream_out], rdi
    jmp     .one_turns
.streams_slow_loaded:
    ; how many bits each has left, from its place and its bits
    mov     r8d, [rsp + 8 + cfz.streams]
.stream_counted:
    dec     r8d
    js      .streams_slow
    mov     rax, [rsp + 8 + cfz.stream_at + r8 * 8]
    sub     rax, [rsp + 8 + cfz.stream_start + r8 * 8]
    bsf     rcx, [rsp + 8 + cfz.stream_bits + r8 * 8]
    lea     rax, [rax * 8 + 64]
    sub     rax, rcx
    mov     [rsp + 8 + cfz.stream_unread + r8 * 8], rax
    jmp     .stream_counted
.streams_slow:
    ; ---- a stream's last literals, one by one: rbx its first octet, rbp its unread bits. A code is looked up by as many
    ; bits as the table wants, zeros behind the stream's first one; more bits than there are it may not have
    xor     r8d, r8d
    mov     r9d, [r13 + cdz.huffman_log]
.slow_stream:
    mov     rbx, [rsp + 8 + cfz.stream_start + r8 * 8]
    mov     rbp, [rsp + 8 + cfz.stream_unread + r8 * 8]
    mov     rdi, [rsp + 8 + cfz.stream_out + r8 * 8]
    mov     r10, [rsp + 8 + cfz.stream_left + r8 * 8]
    test    r10d, r10d
    jz      .slow_read
.slow_literal:
    mov     rax, rbp
    sub     rax, r9
    jb      .slow_beginning
    mov     ecx, eax
    and     ecx, 7
    shr     rax, 3
    mov     eax, [rbx + rax]
    shr     eax, cl
    and     eax, [r13 + cdz.masks + r9 * 8]
    jmp     .slow_found
.slow_beginning:
    mov     eax, [rbx]
    and     eax, [r13 + cdz.masks + rbp * 8]
    mov     ecx, r9d
    sub     ecx, ebp
    shl     eax, cl
.slow_found:
    movzx   eax, word [r13 + cdz.huffman + rax * 2]
    movzx   ecx, al
    sub     rbp, rcx
    jb      .slow_bad
    mov     [rdi], ah
    inc     rdi
    dec     r10d
    jnz     .slow_literal
.slow_read:
    test    rbp, rbp
    jnz     .slow_bad                       ; (3.1.1.3.1.6: read to its first bit exactly)
    inc     r8d
    cmp     r8d, [rsp + 8 + cfz.streams]
    jb      .slow_stream
    clc
    ret
.slow_bad:
    stc
    ret
; .stream_loaded: r8d = a stream that .stream_begin took -> its place and its bits for the loops; CF set when it has fewer
; than 8 octets. Called one deeper than .streams_read's body: the frame is at rsp + 16. Clobbers rax, rcx, rdx.
.stream_loaded:
    mov     rax, [rsp + 16 + cfz.stream_unread + r8 * 8]
    mov     ecx, eax
    and     ecx, 7                          ; the bits that its last octet has below the mark
    shr     rax, 3
    sub     rax, 7
    jb      .stream_loaded_not
    add     rax, [rsp + 16 + cfz.stream_start + r8 * 8]
    mov     [rsp + 16 + cfz.stream_at + r8 * 8], rax
    mov     rdx, [rax]
    or      rdx, 1
    xor     ecx, 7
    inc     ecx                             ; (8 less them: the mark and what is above it)
    shl     rdx, cl
    mov     [rsp + 16 + cfz.stream_bits + r8 * 8], rdx
    clc
.stream_loaded_not:
    ret

; CDZ_WEIGHT cell, its low half, its lowest 16 bits: (.tree) the weight that a state's cell says to r10 + rdi, and the
; state's next cell from the edx unread bits of rsi. Clobbers rax, rcx, r12.
%macro CDZ_WEIGHT 3
    mov     rax, %1
    shr     rax, 32
    mov     [r10 + rdi], al
    inc     edi
    movzx   r12d, %3
    shr     r12d, 8
    sub     edx, r12d
    mov     ecx, edx
    mov     rax, rsi
    shr     rax, cl
    and     rax, [r13 + cdz.masks + r12 * 8]
    shr     %2, 16
    add     eax, %2
    mov     %1, [r11 + rax * 8]
%endmacro

; -----------------------------------------------------------------------------
; .tree: r14 = a Huffman_Tree_Description (4.2.1), r15 = the end of what it stands in -> the table in cdz.huffman, its bits in
;   cdz.huffman_log, r14 behind the description, an octet or more before r15; CF set when it does not read. The weights
;   come as they are, 4 bits each, or coded by an FSE table of their own that two states read in turns; the last one is
;   what is missing to a power of two. Clobbers all registers but rsp, r13, r15.
; -----------------------------------------------------------------------------
.tree:
    cmp     r14, r15
    jae     .tree_bad
    movzx   eax, byte [r14]
    inc     r14
    cmp     eax, 128
    jb      .tree_coded
    ; 127 less than that many weights, two an octet, the first in its high half
    sub     eax, 127
    mov     r12d, eax
    lea     ecx, [rax + 1]
    shr     ecx, 1
    add     rcx, r14
    cmp     rcx, r15
    jae     .tree_bad                       ; (none, or no octet left for the streams, which would find that as well)
    xor     ecx, ecx
    lea     rdx, [r13 + cdz.weights]
.tree_direct:
    movzx   eax, byte [r14]
    inc     r14
    mov     r8d, eax
    shr     r8d, 4
    and     eax, 15
    mov     [rdx + rcx], r8b
    mov     [rdx + rcx + 1], al
    add     ecx, 2
    cmp     ecx, r12d
    jb      .tree_direct
    jmp     .tree_weights
.tree_coded:
    test    eax, eax
    jz      .tree_bad
    lea     rbx, [r14 + rax]                ; the coded weights' end
    cmp     rbx, r15
    jae     .tree_bad
    mov     edx, 255 | 6 << 8               ; the last symbol, the largest accuracy
    call    .counts_read                    ; -> eax = the accuracy, ecx = the symbols
    jc      .tree_bad
    mov     [rsp + 8 + cfz.spare], eax
    lea     rdi, [r13 + cdz.weight_cells]
    xor     esi, esi
    call    .cells_make
    mov     rcx, rbx
    mov     r12, rbx                        ; (where the streams begin)
    mov     rbx, r14
    mov     r14, r12
    call    .bits_begin
    jc      .tree_bad
    mov     ecx, [rsp + 8 + cfz.spare]
    call    .bits_read
    jc      .tree_bad
    mov     r8, [r13 + cdz.weight_cells + rax * 8]
    mov     ecx, [rsp + 8 + cfz.spare]
    call    .bits_read
    jc      .tree_bad
    mov     r9, [r13 + cdz.weight_cells + rax * 8]
    xor     edi, edi                        ; the weights so far
    lea     r10, [r13 + cdz.weights]
    lea     r11, [r13 + cdz.weight_cells]
.tree_eight:
    ; four of each state between two looks at the bitstream: 48 bits at the most, of 56
    cmp     rbp, 56 + 48
    jb      .tree_weight
    cmp     edi, 253 - 8
    ja      .tree_weight
    lea     rax, [rbp - 56]
    shr     rax, 3
    mov     rsi, [rbx + rax]                ; its lowest 56 to 63 bits are unread
    mov     edx, ebp
    and     edx, 7
    or      edx, 56
    sub     rbp, rdx
%rep 4
    CDZ_WEIGHT r8, r8d, r8w
    CDZ_WEIGHT r9, r9d, r9w
%endrep
    add     rbp, rdx
    jmp     .tree_eight
.tree_weight:
    ; one state gives a weight and moves on; when there are no bits for that, the other one's weight is the last
    cmp     edi, 253
    ja      .tree_bad
    mov     rax, r8
    shr     rax, 32
    mov     [r10 + rdi], al
    inc     edi
    movzx   ecx, r8w
    shr     ecx, 8
    call    .bits_read
    jc      .tree_last
    shr     r8d, 16
    add     eax, r8d
    mov     r8, [r13 + cdz.weight_cells + rax * 8]
    xchg    r8, r9
    jmp     .tree_weight
.tree_last:
    shr     r9, 32
    mov     [r10 + rdi], r9b
    inc     edi
    mov     r12d, edi
.tree_weights:
    ; ---- r12d weights: how many of each. In four quarters side by side: in one row each count would wait until the one
    ; before it is stored, and neighbours often weigh the same
    mov     [rsp + 8 + cfz.spare_long], r14
    lea     r10, [r13 + cdz.weights]
    mov     qword [r10 + r12], 0            ; (the last literal's, not known yet, and zeros up to a multiple of four)
    lea     ebp, [r12 + 4]
    shr     ebp, 2                          ; a quarter's literals
    lea     r11, [r10 + rbp]
    lea     r14, [r10 + rbp * 2]
    lea     rbx, [r11 + rbp * 2]
    pxor    xmm0, xmm0
%assign cdz_i 0
%rep 8
    movdqu  [r13 + cdz.quarters + cdz_i], xmm0
  %assign cdz_i cdz_i + 16
%endrep
    xor     r9d, r9d
    xor     ecx, ecx
.tree_count:
    movzx   eax, byte [r10 + rcx]
    movzx   edx, byte [r11 + rcx]
    movzx   esi, byte [r14 + rcx]
    movzx   edi, byte [rbx + rcx]
    or      r9d, eax
    or      r9d, edx
    or      r9d, esi
    or      r9d, edi
    and     eax, 15
    and     edx, 15
    and     esi, 15
    and     edi, 15
    inc     word [r13 + cdz.quarters + rax * 2]
    inc     word [r13 + cdz.quarters + 32 + rdx * 2]
    inc     word [r13 + cdz.quarters + 64 + rsi * 2]
    inc     word [r13 + cdz.quarters + 96 + rdi * 2]
    inc     ecx
    cmp     ecx, ebp
    jb      .tree_count
    cmp     r9d, 15
    ja      .tree_bad
    ; what they add up to, 2^(w - 1) each: from the heaviest down, twice as much and the next ones
    xor     r8d, r8d
    mov     ecx, 15
.tree_sum:
    movzx   eax, word [r13 + cdz.quarters + rcx * 2]
    add     ax, [r13 + cdz.quarters + 32 + rcx * 2]
    add     ax, [r13 + cdz.quarters + 64 + rcx * 2]
    add     ax, [r13 + cdz.quarters + 96 + rcx * 2]
    lea     r8d, [rax + r8 * 2]
    dec     ecx
    jnz     .tree_sum
    mov     esi, eax                        ; (how many there are of weight 1)
    test    r8d, r8d
    jz      .tree_bad                       ; all of them 0
    bsr     ecx, r8d
    inc     ecx                             ; the table's bits
    cmp     ecx, CDZ_HUFFMAN_MOST
    ja      .tree_bad                       ; (a weight past 12 alone is as much)
    mov     r9d, ecx
    mov     eax, 1
    shl     eax, cl
    sub     eax, r8d                        ; the last literal's share
    lea     edx, [rax - 1]
    test    edx, eax
    jnz     .tree_bad                       ; no power of two
    bsr     edx, eax
    inc     edx                             ; its weight
    cmp     edx, 1
    jne     .tree_pairs
    inc     esi
.tree_pairs:
    test    esi, esi
    jz      .tree_bad                       ; none of the least weight. (If there are any they are even in number: all others add
                                            ;  even shares to a sum that is a power of two)
    mov     [r13 + cdz.huffman_log], r9d
    ; ---- the literals by weight, each weight's in the order of their values: where each quarter's go, then each to its
    ; place. The last literal of all goes behind the others of its weight
    xor     eax, eax
    mov     [r13 + cdz.ranks], eax
    mov     ecx, 1
.tree_first:
%assign cdz_i 0
%rep 4
    movzx   esi, word [r13 + cdz.quarters + cdz_i + rcx * 2]
    mov     [r13 + cdz.quarters + cdz_i + rcx * 2], ax
    add     eax, esi
  %assign cdz_i cdz_i + 32
%endrep
    cmp     ecx, edx
    jne     .tree_first_kept
    mov     [r13 + cdz.sorted + rax], r12b
    inc     eax
.tree_first_kept:
    mov     [r13 + cdz.ranks + rcx * 4], eax
    inc     ecx
    cmp     ecx, r9d
    jbe     .tree_first
%assign cdz_i 0
%rep 4
    mov     word [r13 + cdz.quarters + cdz_i], 256
  %assign cdz_i cdz_i + 32
%endrep
    lea     rdi, [r13 + cdz.sorted]
    xor     ecx, ecx
.tree_sort:
    movzx   eax, byte [r10 + rcx]
    movzx   edx, word [r13 + cdz.quarters + rax * 2]
    inc     word [r13 + cdz.quarters + rax * 2]
    mov     [rdi + rdx], cl
    movzx   eax, byte [r11 + rcx]
    movzx   edx, word [r13 + cdz.quarters + 32 + rax * 2]
    inc     word [r13 + cdz.quarters + 32 + rax * 2]
    lea     esi, [rcx + rbp]
    mov     [rdi + rdx], sil
    movzx   eax, byte [r14 + rcx]
    movzx   edx, word [r13 + cdz.quarters + 64 + rax * 2]
    inc     word [r13 + cdz.quarters + 64 + rax * 2]
    add     esi, ebp
    mov     [rdi + rdx], sil
    movzx   eax, byte [rbx + rcx]
    movzx   edx, word [r13 + cdz.quarters + 96 + rax * 2]
    inc     word [r13 + cdz.quarters + 96 + rax * 2]
    add     esi, ebp
    mov     [rdi + rdx], sil
    inc     ecx
    cmp     ecx, ebp
    jb      .tree_sort
    mov     r14, [rsp + 8 + cfz.spare_long]
    ; ---- the table (4.2.1.3): from the smallest weight up each literal has 2^(w - 1) entries, one behind the other
    lea     rdi, [r13 + cdz.huffman]
    mov     r8d, 1                          ; the weight
.tree_fill:
    mov     ecx, [r13 + cdz.ranks + r8 * 4 - 4]     ; its first literal,
    mov     r10d, [r13 + cdz.ranks + r8 * 4]        ;  and behind its last
    cmp     ecx, r10d
    jae     .tree_filled
    lea     eax, [r9 + 1]
    sub     eax, r8d                        ; its codes' bits
    movd    xmm1, eax
    mov     r11d, ecx
    mov     ecx, r8d
    mov     edx, 1
    shl     edx, cl                         ; the octets of a literal's entries
.tree_literal:
    movzx   eax, byte [r13 + cdz.sorted + r11]
    shl     eax, 8
    movd    xmm0, eax
    por     xmm0, xmm1
    pshuflw xmm0, xmm0, 0
    punpcklqdq xmm0, xmm0
    xor     eax, eax
.tree_entries:
    movdqu  [rdi + rax], xmm0               ; (past them, too, where fewer are wanted: the next ones' place)
    add     eax, 16
    cmp     eax, edx
    jb      .tree_entries
    add     rdi, rdx
    inc     r11d
    cmp     r11d, r10d
    jb      .tree_literal
.tree_filled:
    inc     r8d
    cmp     r8d, r9d
    jbe     .tree_fill
    clc
    ret
.tree_bad:
    stc
    ret

; -----------------------------------------------------------------------------
; .table: a sequence table (3.1.1.3.2.1): ecx = its mode, rdi = its cells' place, rsi = its symbols' cells without the
;   state's part, r9 = the predefined distribution's cells, edx = the last symbol | the largest accuracy << 8 | the
;   predefined one's << 16, r8d = which of cdz.logs is its; r14 = where its description is, if it has one, rbx = the
;   block's end -> the table made, or left as it was; r14 behind the description; CF set when it does not read.
;   Clobbers all registers but rsp, rbx, r13, r14.
; -----------------------------------------------------------------------------
.table:
    cmp     ecx, 1
    je      .table_rle
    ja      .table_coded
    ; Predefined_Mode
    shr     edx, 16
    mov     [r13 + cdz.logs + r8 * 4], edx
    mov     ecx, edx
    mov     eax, 1
    shl     eax, cl
    mov     ecx, eax
    mov     rsi, r9
    rep     movsq
    clc
    ret
.table_rle:
    ; one symbol for all sequences, and no bits for its states
    cmp     r14, rbx
    jae     .table_bad
    movzx   eax, byte [r14]
    inc     r14
    cmp     al, dl
    ja      .table_bad
    mov     rax, [rsi + rax * 8]
    mov     [rdi], rax
    mov     dword [r13 + cdz.logs + r8 * 4], 0
    clc
    ret
.table_coded:
    cmp     ecx, 3
    je      .table_repeat
    mov     [rsp + 8 + cfz.spare], r8d
    push    rdi
    push    rsi
    call    .counts_read
    pop     rsi
    pop     rdi
    jc      .table_bad
    mov     r8d, [rsp + 8 + cfz.spare]
    mov     [r13 + cdz.logs + r8 * 4], eax
    call    .cells_make
    clc
    ret
.table_repeat:
    cmp     dword [r13 + cdz.repeatable], 1 ; (CF set for 0: no block of the frame had one yet)
    ret
.table_bad:
    stc
    ret

; -----------------------------------------------------------------------------
; .counts_read: r14 = an FSE table's description (4.1.1), rbx = the end of what it stands in, dl = the last symbol allowed, dh
;   the largest accuracy -> cdz.counts of the symbols, eax = the accuracy, ecx = how many symbols it names, r14 behind
;   it; CF set when it does not read: an accuracy or a symbol past those, counts that do not add up, or bits past the
;   end. Reads up to CDZ_PEEK octets past the end. Clobbers rdx, rsi, rdi, r8-r12, rbp.
;
;   A count is written in as few bits as the counts left could need, less one bit for the smaller ones; after a count of 0
;   come 2-bit numbers of more such symbols, 3 with another behind it.
; -----------------------------------------------------------------------------
.counts_read:
    movzx   r8d, dl
    movzx   ecx, dh
    mov     r9d, ecx
    lea     rdi, [r13 + cdz.counts]
    lea     ecx, [r8 + 1]
    xor     eax, eax
    rep     stosw
    mov     eax, [r14]
    and     eax, 15
    add     eax, 5
    cmp     eax, r9d
    ja      .counts_bad
    mov     r12d, eax                       ; the accuracy
    mov     ecx, eax
    mov     r11d, 1
    shl     r11d, cl                        ; the threshold: the highest bit of what is left
    lea     r10d, [r11 + 1]                 ; what is left, and 1
    lea     ebp, [rax + 1]                  ; the bits of the next count
    mov     r9d, 4                          ; the bits read
    xor     edi, edi                        ; the symbol
.counts_next:
    mov     eax, r9d
    shr     eax, 3
    add     rax, r14
    cmp     rax, rbx
    ja      .counts_bad                     ; (far past the end already)
    mov     rax, [rax]
    mov     ecx, r9d
    and     ecx, 7
    shr     rax, cl                         ; 57 bits, of which a count takes 10
    lea     esi, [r11 * 2 - 1]
    sub     esi, r10d                       ; so many of the smallest values are a bit shorter
    lea     ecx, [r11 - 1]
    and     ecx, eax
    cmp     ecx, esi
    jae     .counts_long
    lea     r9d, [r9 + rbp - 1]
    jmp     .counts_value
.counts_long:
    lea     ecx, [r11 * 2 - 1]
    and     ecx, eax
    add     r9d, ebp
    cmp     ecx, r11d
    jb      .counts_value
    sub     ecx, esi
.counts_value:
    dec     ecx                             ; the count; -1: "less than 1", which takes one cell
    mov     [r13 + cdz.counts + rdi * 2], cx
    inc     edi
    mov     eax, ecx
    neg     eax
    cmovs   eax, ecx                        ; its size
    sub     r10d, eax
    test    ecx, ecx
    jnz     .counts_spent
    ; a count of 0: more of them
.counts_zeros:
    mov     eax, r9d
    shr     eax, 3
    add     rax, r14
    cmp     rax, rbx
    ja      .counts_bad
    movzx   eax, word [rax]
    mov     ecx, r9d
    and     ecx, 7
    shr     eax, cl
    and     eax, 3
    add     r9d, 2
    add     edi, eax
    cmp     eax, 3
    je      .counts_zeros                   ; (past the last symbol the counts end, and do not add up)
.counts_spent:
    cmp     r10d, 1
    jle     .counts_end
    ; the next count's bits: as the highest one of what is left
    bsr     ecx, r10d
    cmp     r10d, r11d
    jge     .counts_same
    mov     r11d, 1
    shl     r11d, cl
    lea     ebp, [rcx + 1]
.counts_same:
    cmp     edi, r8d
    jbe     .counts_next
.counts_end:
    cmp     r10d, 1
    jne     .counts_bad                     ; more than all, or not all with the last symbol
    add     r9d, 7
    shr     r9d, 3
    add     r14, r9
    cmp     r14, rbx
    ja      .counts_bad                     ; (or else what comes next would find no octet left)
    mov     eax, r12d
    mov     ecx, edi
    clc
    ret
.counts_bad:
    stc
    ret

; -----------------------------------------------------------------------------
; .cells_make: eax = an accuracy, ecx = how many symbols cdz.counts names, rdi = the cells' place, rsi = the symbols' cells
;   without the state's part, or 0 for symbols that stand for themselves -> the table's cells (4.1.1): a symbol of "less
;   than 1" has one cell, from the last one down; the others' are spread over what is left by a fixed step. A symbol's
;   cells, in their order, stand for its count and up; what is short of a power of two is read. The counts have to add up
;   to 2^accuracy. Clobbers rax, rcx, rdx, r8-r12, rbp, and cdz.ring, which nobody needs before a block's sequences.
;
;   A small block has three such tables, of 32 or 64 cells for some twenty symbols each, and they take as long as much of its
;   content. So nothing here goes by a symbol's count but the few that have more than eight cells: a loop for each of twenty symbols
;   ends twenty times where the processor did not expect it. (2.9 ns a cell until 2026-12-26, and libzstd's 1.45, on a Xeon 6975P-C.)
; -----------------------------------------------------------------------------
.cells_make:
    push    rbx
    push    r14
    push    r15
    mov     r12d, eax                       ; the accuracy
    mov     r15d, ecx                       ; the symbols
    mov     ecx, eax
    mov     ebp, 1
    shl     ebp, cl                         ; the cells
    ; ---- the symbols in a row, each as often as it has cells, eight at a time (what is too many of one is the next one's place),
    ; and the first state of each. A rare one's cell is not in the row
    lea     rbx, [r13 + cdz.next]
    lea     r10, [r13 + cdz.ring]           ; the row: as many octets as cells, and seven that are written behind them
    lea     r11d, [rbp - 1]                 ; the last cell that is no rare symbol's
    mov     r14, 0x0101010101010101
    xor     r8d, r8d                        ; the symbol, eight times over
    xor     edx, edx                        ; the row's length
    xor     ecx, ecx
.cells_row:
    movsx   r9d, word [r13 + cdz.counts + rcx * 2]
    mov     eax, r9d
    sar     eax, 31                         ; -1 for a rare one, else 0
    add     r11d, eax
    xor     r9d, eax                        ; its cells in the row: its count, or none
    mov     [r10 + rdx], r8
    cmp     r9d, 8
    ja      .cells_many
.cells_laid:
    add     edx, r9d
    add     r8, r14
    sub     r9d, eax
    mov     [rbx + rcx * 2], r9w            ; (a rare one's only state is 1)
    inc     ecx
    cmp     ecx, r15d
    jb      .cells_row
    ; ---- what makes a state of a symbol's number, by the number's highest bit: this accuracy's part of cdz_shares, 8 octets for
    ; each bit from 0 up, behind those of the accuracies from 5 up to it
    lea     eax, [r12 + 1]
    imul    eax, r12d
    lea     r14, [rel cdz_shares - 4 * 5 * 6]
    lea     r14, [r14 + rax * 4]
    lea     r9d, [rbp - 1]
    cmp     r11d, r9d
    jne     .cells_rare
    ; ---- no rare ones: the step, which is odd, comes to each cell once, and to cell n as its (n * inverse)th. So a cell's symbol lies there in the
    ; row, and one way over the cells does all
    lea     rax, [rel cdz_inverses - 2 * 5]
    movzx   r15d, word [rax + r12 * 2]
    mov     r12d, r9d
    xor     edx, edx                        ; the place in the row
    xor     r8d, r8d                        ; the cell
    HA_CPU_PICK1 HTTPASM_CPU_V3, .cells_v3
    CDZ_CELLS 0, 1
.cells_v3:
    CDZ_CELLS 1, 1
.cells_many:
    ; more than eight of it: eight more at the end, and so on down to those that are there. (rax is 0, and is again)
    push    r9
    lea     rax, [r10 + rdx]
.cells_more:
    sub     r9d, 8
    mov     [rax + r9], r8
    cmp     r9d, 8
    ja      .cells_more
    pop     r9
    xor     eax, eax
    jmp     .cells_laid
.cells_rare:
    ; ---- the row spread over the cells by the step; at a rare symbol's cell the row waits, and what is written there does not stay
    mov     eax, ebp
    shr     eax, 1
    mov     ecx, ebp
    shr     ecx, 3
    lea     r8d, [rax + rcx + 3]            ; the step
    xor     edx, edx                        ; the cell
    xor     ecx, ecx                        ; the place in the row
    mov     r15d, ebp
.cells_spread:
    movzx   eax, byte [r10 + rcx]
    mov     [rdi + rdx * 8], rax
    cmp     r11d, edx
    sbb     ecx, -1                         ; (one on, but behind the last cell that is no rare one's)
    add     edx, r8d
    and     edx, r9d
    dec     r15d
    jnz     .cells_spread
    ; the rare ones from the last cell down
    xor     ecx, ecx
.cells_rare_one:
    cmp     word [r13 + cdz.counts + rcx * 2], -1
    jne     .cells_rare_next
    mov     [rdi + r9 * 8], rcx
    dec     r9d
.cells_rare_next:
    inc     ecx
    cmp     r9d, r11d
    jne     .cells_rare_one
    xor     r8d, r8d
    CDZ_CELLS 0, 0
.cells_made:
    pop     r15
    pop     r14
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_coding_zstd_room: -> rax = the octets of memory a decoder for zstd begins with. A leaf: clobbers nothing else.
; -----------------------------------------------------------------------------
global ha_coding_zstd_room:function hidden (ha_coding_zstd_room.end - ha_coding_zstd_room)
align 16
ha_coding_zstd_room:
    mov     eax, cdz_size + CDZ_SCRATCH_FIRST + CDZ_WINDOW_FIRST + CD_SLACK
    ret
.end:

; -----------------------------------------------------------------------------
; ha_coding_zstd_init: rdi = memory of ha_coding_zstd_room octets or more, its cd zeros but for .coding, .room and .wanted ->
;   the decoder begun in all of it; a frame's header parts it (.header_lap). Clobbers rax, rcx, rsi, xmm0.
; -----------------------------------------------------------------------------
global ha_coding_zstd_init:function hidden (ha_coding_zstd_init.end - ha_coding_zstd_init)
align 16
ha_coding_zstd_init:
    mov     qword [rdi + cd.window], cdz_size + CDZ_SCRATCH_FIRST
    mov     rax, [rdi + cd.room]
    mov     [rdi + cd.wanted], rax          ; (the window is all that is left: it cannot be carried into less)
    sub     rax, cdz_size + CDZ_SCRATCH_FIRST + CD_SLACK
    mov     [rdi + cd.window_size], rax
    mov     dword [rdi + cdz.scratch_size], CDZ_SCRATCH_FIRST
    xor     eax, eax
    mov     [rdi + cdz.want_scratch], eax
    mov     [rdi + cdz.have], eax
    mov     [rdi + cdz.lap], rax
    mov     [rdi + cdz.lap_most], rax
    mov     [rdi + cdz.lap_end], rax
    lea     rsi, [rel cdz_masks]
    xor     ecx, ecx
.mask:
    movdqu  xmm0, [rsi + rcx]
    movdqu  [rdi + cdz.masks + rcx], xmm0
    add     ecx, 16
    cmp     ecx, 64 * 8
    jb      .mask
    ret
.end:

; -----------------------------------------------------------------------------
; ha_coding_zstd_move: rdi = memory, rsi = its octets, cd.wanted of the decoder rdx at the least; they do not overlap -> the
;   decoder carried there, its scratch memory and its window as large as it had asked for or larger. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
global ha_coding_zstd_move:function hidden (ha_coding_zstd_move.end - ha_coding_zstd_move)
align 16
ha_coding_zstd_move:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rdi
    mov     r14, rsi
    mov     r13, rdx
    mov     rsi, rdx
    mov     eax, [r13 + cdz.have]
    lea     rdx, [rax + cdz_size]
    call    ha_coding_copy                  ; all but the window, and what the scratch memory has free
    mov     eax, [r13 + cdz.scratch_size]
    mov     ecx, [r13 + cdz.want_scratch]
    cmp     eax, ecx
    cmovb   eax, ecx
    mov     [r12 + cdz.scratch_size], eax
    lea     rbx, [rax + cdz_size]           ; the window's place
    mov     rcx, r14
    sub     rcx, rbx
    sub     rcx, CD_SLACK                   ;  and its octets
    mov     [r12 + cd.window], rbx
    mov     [r12 + cd.window_size], rcx
    mov     [r12 + cd.room], r14
    mov     [r12 + cd.wanted], r14
    mov     rax, [r13 + cdz.lap_most]
    cmp     rax, rcx
    cmova   rax, rcx
    mov     [r12 + cdz.lap], rax
    ; what it holds: up to where it stands, and, once it went round, up to where its last lap ended (0 before that): each of the two
    ; may lie behind the other, as a lap ends where the next block may not fit
    mov     rdx, [r13 + cd.pos]
    mov     rax, [r13 + cdz.lap_end]
    cmp     rdx, rax
    cmovb   rdx, rax
    lea     rdi, [r12 + rbx]
    mov     rsi, [r13 + cd.window]
    add     rsi, r13
    call    ha_coding_copy
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:
