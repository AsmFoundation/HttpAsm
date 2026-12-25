; =============================================================================
; compress/coding_brotli.asm - the content coding "br" (RFC 7932) undone as its octets come: a part of
; httpasm_decoder_decode (compress/coding.asm). M5's client, C5. compress/brotli_decode.asm is the one-shot
; decoder of certificate compression, with a small bound on what it holds; this one keeps its place between
; calls, holds any window and any codes the format has, and is built for speed on whole pages.
;
; WHAT IS TAKEN
;   What the format allows, as the reference library does (the differential fuzzer holds both to the same
;   verdicts): WBITS 10 to 24 (0010001, the "large window" of later drafts, is HTTPASM_ERROR_CODING_WINDOW);
;   meta-blocks empty, of metadata (passed over), stored and compressed, with every kind of prefix code, block
;   switch, context map, distance code and dictionary word. Everything the RFC says a decoder rejects is
;   refused: a reserved bit, a length written with more nibbles than it needs, fill bits that are not zero, a
;   code that is not whole, a command that goes past its meta-block's end, a word or a transform there is not,
;   a distance of 0 or less. compress/brotli_decode.asm's header has the list with its sections.
;
; HOW IT GOES
;   A call goes round .turn: what stands decoded in the window is handed on, then the state says what comes
;   next: a piece of a meta-block's header, or its data. A piece that the input ends inside is read again
;   whole, its bits waiting in the bit buffer: none has more than 54.
;
;   The window is a ring: at its end it goes on at its start. It holds what a distance can reach and CDB_BEHIND
;   octets more, or, for a stream that is shorter, all of it. So most streams never go round, and the others'
;   copies seldom reach behind the window's start, into its last lap: the loop looks for that where it looks
;   for words of the dictionary, which are distances past what there is.
;
; WHAT IT HOLDS
;   The memory begins with room for the codes of an ordinary page and for 64 KiB of window. A meta-block's
;   header names its length, and the decoder asks for a larger window (HTTPASM_DECODER_ROOM) when what there is
;   would not hold it: the window the stream names at the most, 16 MiB. The tables of its prefix codes lie in an
;   arena that is asked for in the same way, twice as large each time: 6 MiB for the most codes the format allows,
;   256 of each kind, all as long as they can be.
;
; WHAT MAKES IT FAST (the figures: docs/DESIGN.md, "C5, content codings")
;   - One lookup a symbol, with all the symbol says in its entry: a command's two lengths, the extra bits of
;     both and where its distance's code is; a distance's extra bits, base, and which of the last distances it
;     adds to - for a distance that adds to none a place that holds 0, so that no branch asks which kind it is.
;   - A literal's entry has what the literal gives to the contexts of the next two.
;   - The last distances are pushed down a small array, and one not to be kept is written and not counted.
;   - Copies of 64 octets at once, whatever a copy's length; dictionary words 24.
; Nothing here is secret: a response's octets are the caller's, and the decoder's time says no more of them
; than their length does.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "compress/coding.inc"

extern ha_coding_copy                       ; (compress/coding.asm)
extern br_ndbits                            ; (compress/brotli_decode.asm: generated/brotli_tables.inc)
extern br_doffset
extern br_transforms
extern br_dictionary

; The bits each kind of code's first table is read by. Where there is one literal code for all contexts its table
; can be larger: many tables of 1,024 entries would drive each other out of the nearest cache
CDB_LITERAL_ROOT_LONE equ 10
CDB_COMMAND_ROOT equ 9
CDB_LITERAL_ROOT equ 8                      ; (8: the loops take the lowest octet of the bits)
CDB_DISTANCE_ROOT equ 8
CDB_PLAIN_ROOT  equ 8                       ; block types, block counts, context maps
CDB_CLEN_ROOT   equ 5                       ; the code length code: its longest code

CDB_ARENA_FIRST equ 40960                   ; the arena to begin with: an ordinary page's codes
CDB_ARENA_LARGE equ 262144                  ; and the least once a larger window is asked for
CDB_ARENA_MOST  equ 6 << 20                 ; what is enough whatever the codes are (CDB_CODES_MOST)
CDB_ARENA_STEP  equ 16384                   ; what an arena grows by at the least: more than any code's table takes
%define CDB_LEAD 64                         ; octets before the window: a context looks two back (64: a cache line's;
                                            ;  %define: a %rep asks)
CDB_BEHIND      equ 512                     ; what the ring has beyond the farthest distance: a copy writes ahead of
                                            ;  itself, and must not write over what the next ones reach
CDB_WINDOW_FIRST equ 65536 + CDB_BEHIND     ; the window to begin with
CDB_WINDOW_MOST equ ((1 << 24) - 16 + CDB_BEHIND + 63) & -64 ; and at the most: what the largest that a stream may name
                                            ;  needs, a multiple of 64 as .more_room asks for it
CDB_RUN_LEAST   equ 4096                    ; octets decoded at a time: at the least, however small the room is,
CDB_RUN_MOST    equ 65536                   ;  and at the most: they are to be in the near caches when they are handed on
CDB_RING        equ 128                     ; the last distances' array: so many commands between two moves back
CDB_ONE_BLOCK   equ 1 << 24                 ; symbols in the block of a category that has one type (10: 16777216), and it
                                            ;  has no other. Of literals a meta-block has no more; but a command may put
                                            ;  out nothing, a word cut down to none, and there is no end to how many such
                                            ;  commands, and distances, can be written into one: .switch refuses the next
%define CDB_EXTRA_MOST 31                   ; a command with more extra bits than this is left to the careful reader: so
                                            ;  one refill has every bit of a command, and 10 more (%define: an %if asks)
CDB_CONTEXTS    equ 80                      ; the 64 there are, and 16 that a sum leads to where the RFC has an or
                                            ;  (specs/brotli.cs: Contexts)
CDB_ALPHABET_COMMANDS equ 704
CDB_ALPHABET_COUNTS equ 26
CDB_ALPHABET_DISTANCES equ 520              ; the most: 16 + 120 + (48 << 3)
BR_TRANSFORMS   equ 121

; CDB_TABLE_MOST(first, symbols, an entry's octets): what the table of a prefix code takes of the arena at the most. Its first
; table has 2^first entries. The second tables have one for each symbol - their codes of one length fill them - but for those
; in which codes of two lengths or more meet. The codes come in the order of their lengths, so each such table's longest
; length is longer than that of the one before it: they are of 4, 8, ... 2^(15 - first) entries at the most, 2^(16 - first)
; less 4 in all. 8 octets before the table say how many bits it is read by, and it ends at a multiple of 8.
%define CDB_TABLE_MOST(first, symbols, entry) (((1 << (first)) + (symbols) + (1 << (16 - (first))) - 4) * (entry) + 16)
; What a meta-block's header puts there before its codes: the block switches' of three categories, both context maps, and the
; code that the second one is read by (the first one's has gone by then). It fits into the first arena, so nothing looks for it
CDB_HEADER_MOST equ 3 * (CDB_TABLE_MOST(CDB_PLAIN_ROOT, 258, 4) + CDB_TABLE_MOST(CDB_PLAIN_ROOT, CDB_ALPHABET_COUNTS, 4)) \
                    + 64 * 256 + 4 * 256 + 16 + CDB_TABLE_MOST(CDB_PLAIN_ROOT, 256 + 16, 4)
; and the most there ever is: that, and 256 codes of each kind
CDB_CODES_MOST  equ CDB_HEADER_MOST + 256 * (CDB_TABLE_MOST(CDB_LITERAL_ROOT, 256, 4) \
                    + CDB_TABLE_MOST(CDB_COMMAND_ROOT, CDB_ALPHABET_COMMANDS, 8) + CDB_TABLE_MOST(CDB_DISTANCE_ROOT, CDB_ALPHABET_DISTANCES, 8))
section .text                               ; (the assembler refuses a count below 0)
    times -(CDB_HEADER_MOST > CDB_ARENA_FIRST) db 0
    times -(CDB_CODES_MOST > CDB_ARENA_MOST) db 0

; An entry of a table. All kinds have in bits 0-5 the bits the symbol takes, extra bits included, and in 8-15 those of
; its code, where its extra bits begin. CDB_E_RARE marks what a loop does not read at once: a second table, whose place
; in the table is in bits 16-31 (or, in an entry of 8 octets, in 32-63, with CDB_E_SECOND set) and the bits it is read
; by in 8-15; or a command with many extra bits.
;   a literal, 4 octets: 16-23 the octet; 24-31 and 8-15 what it adds to the place of the next literal and of the one after
;     that in cdb.contexts (it has no extra bits: 0-5 alone say what it takes)
;   a command, 8 octets: 16-23 the insert length's extra bits; 24-26 the place of its distance's code in cdb.slots, or
;     CDB_IMPLICIT; 32-47 the least copy length; 48-63 the least insert length
;   a distance, 8 octets: 16-23 which place of the array of the last distances is added to it; 24-31 8 when it is to be
;     kept there, else 0; 32-63 its least value, or what is added to that place's
;   another symbol, 4 octets: 16-31 its value
CDB_E_RARE      equ 0x80
CDB_E_SECOND    equ 1 << 31
CDB_IMPLICIT    equ 4                       ; the distance is the last one, and no code says so

; cd.state: where the stream stands. First what needs no place in the window
CDB_WBITS       equ 0                       ; the window's size
CDB_META        equ 1                       ; a meta-block's first bits
CDB_SKIP        equ 2                       ; metadata
CDB_TYPES       equ 3                       ; a category's number of block types,
CDB_COUNT       equ 4                       ;  its first block's count
CDB_PARAMS      equ 5                       ; NPOSTFIX and NDIRECT
CDB_MODES       equ 6                       ; the literal block types' context modes
CDB_MAP         equ 7                       ; a context map's number of codes and RLEMAX,
CDB_MAP_VALUES  equ 8                       ;  its values,
CDB_MAP_FRONT   equ 9                       ;  whether they were moved to the front
CDB_CODE        equ 10                      ; a prefix code: its kind,
CDB_CLENS       equ 11                      ;  its code length code,
CDB_LENGTHS     equ 12                      ;  its codes' lengths
CDB_ENDED       equ 13                      ; the last meta-block is read
CDB_DONE        equ 14
; then what decodes into it
CDB_STORED      equ 15                      ; a stored meta-block's octets
CDB_COMMAND     equ 16                      ; a command: its symbol, and the insert length's extra bits,
CDB_COPY_EXTRA  equ 17                      ;  the copy length's,
CDB_LITERALS    equ 18                      ;  its literals,
CDB_DISTANCE    equ 19                      ;  its distance,
CDB_COPY        equ 20                      ;  its copy

; cdb.group: what the prefix code being read is for
CDB_G_TYPE      equ 0                       ; block types
CDB_G_COUNT     equ 1                       ; block counts
CDB_G_MAP       equ 2                       ; a context map
CDB_G_LITERAL   equ 3
CDB_G_COMMAND   equ 4                       ; (from here on entries of 8 octets)
CDB_G_DISTANCE  equ 5

; cdb.loop: which loop reads the current block type's literals
CDB_L_LONE      equ 0                       ; all contexts have one code
CDB_L_CONTEXTS  equ 1
CDB_L_MIXED     equ 2                       ; none: the block types' context modes differ, which no encoder is known to
                                            ;  write, and a literal's entry knows one mode

; The three categories of blocks (RFC 7932 6), as an index
CDB_C_LITERAL   equ 0
CDB_C_COMMAND   equ 1
CDB_C_DISTANCE  equ 2

; The decoder's memory: this, the arena, CDB_LEAD octets, the window, CD_SLACK octets
struc cdb
    .head:          resb cd_size
    .reach:         resd 1      ; the farthest a distance reaches back: (1 << WBITS) - 16
    .last:          resd 1      ; the meta-block's ISLAST
    .left:          resq 1      ; its octets still to come, as far as the last run got
    .category:      resd 1      ; the category whose block types are being read, or whose block switches
    .group:         resd 1      ; CDB_G_*
    .index:         resd 1      ; which code of its group is being read (or context mode, or context map)
    .alphabet:      resd 1      ; its alphabet's size
    .symbol:        resd 1      ; the next symbol whose length is to be read (or value of a context map)
    .space:         resd 1      ; the space its codes have left
    .previous:      resd 1      ; the last length that was not 0
    .repeat:        resd 1      ; how often the last repeat repeated,
    .repeated:      resd 1      ;  and which length
    .npostfix:      resd 1
    .distance_alphabet: resd 1
    .distance_params: resd 1    ; the NPOSTFIX and NDIRECT that .distances_of was made for, and 1; 0: none
    .codes:         resd 2      ; NTREESL, NTREESD
    .maps:          resd 2      ; the context maps: a place in the memory
    .map_code:      resd 1      ; the table a map's values are read by
    .map_size:      resd 1      ; how many values it has
    .rle_most:      resd 1      ; its RLEMAX
    .mixed:         resd 1      ; 1: the literal block types' context modes differ
    .types:         resd 3      ; by category: how many block types there are,
    .type:          resd 3      ;  the current one,
    .type_before:   resd 3      ;  the one before it,
    .block_left:    resd 3      ;  the symbols left in the current block,
    .type_codes:    resd 3      ;  the tables a block switch is read by
    .count_codes:   resd 3
    .loop:          resd 1      ; CDB_L_*
    .insert:        resd 1      ; the command's literals still to come,
    .copy:          resd 1      ;  its copy's octets,
    .copy_extra:    resd 1      ;  the extra bits still to read for them,
    .slot:          resd 1      ;  where its distance's code is (cdb.slots), or CDB_IMPLICIT,
    .distance:      resd 1      ;  its distance
    .last_distances: resd 1     ; the place of the last distance in .ring; the older ones follow
    .command_table: resd 1      ; the current block type's
    .slots:         resd 4      ; the distances' tables of the current block type, by the copy length's context
    .arena_at:      resd 1      ; where the next table goes
    .arena_end:     resd 1
    .want_arena:    resd 1      ; the arena's octets when more memory was asked for (0: never)
    .second:        resd 1      ; (.build) a second table's first entry,
    .prefix:        resd 1      ;  and the first table's index it is for
    .roots:         resb 8      ; by group: the bits its first tables are read by
    .modes:         resb 256    ; the literal block types' context modes
    .clens:         resb 32     ; the code length code's lengths
    alignb 16
    .counts:        resw 16     ; (.build) the codes of each length,
    .tails:         resw 16     ;  the last node of each length's list,
    .lists:         resw 16 + CDB_ALPHABET_COMMANDS     ; the lists: 16 heads, then a node for each symbol, each with
                                ;  the next one's number. So the symbols of a length are in order as they are read
    .front_slack:   resb 16
    .front:         resb 256    ; (a context map's inverse move-to-front, which writes into the slack before it)
    alignb 16
    .clen_table:    resq 1 << CDB_CLEN_ROOT
    .contexts:      resq CDB_CONTEXTS   ; the literals' tables of the current block type, by context: addresses, the only
                                ;  ones in here (a literal's code waits for this lookup), which .move makes anew
    .literal_tables: resd 256   ; every table's place
    .command_tables: resd 256
    .distance_tables: resd 256
    .masks:         resq 64     ; the lowest n bits, for what has no bzhi
    .ring:          resq CDB_RING + 4   ; the last distances, each with 32 zero bits above it
    .distances_of:  resq CDB_ALPHABET_DISTANCES         ; the distance symbols' entries without their codes' lengths
    alignb 64
    .arena:
endstruc

; The frame of a call: cf, and
struc cfb
    .head:          resb cf_size
    .window:        resq 1      ; the window's address, and its end's
    .window_end:    resq 1
    .from:          resq 1      ; r12 where the run began
    .origin:        resq 1      ; r12 less this: the octets of the stream so far
    .meta_end:      resq 1      ; where the meta-block ends
    .octets:        resq 1      ; br_literals for the meta-block's context mode
    .slot:          resd 1      ; (a loop's) the command's cdb.slot, while its literals are read
    .budget:        resd 1      ; the commands a loop may still take, 0 or more,
    .budgeted:      resd 1      ;  how many it was given,
    .undistanced:   resd 1      ;  and for how many of them it read no distance
    .run:           resd 1      ; the literals a run was given
    .pad2:          resd 1
endstruc
CDB_FRAME       equ ((cfb_size + 15) & ~15) + 8

section .rodata
%include "generated/brotli_literals.inc"

; CDB_SERIES name, first, extra bits...: for the i-th symbol of an alphabet whose symbols each stand for a range of
; values, one right after the other, cdb_NAME_bits_i = its extra bits and cdb_NAME_base_i = its least value
%macro CDB_SERIES 3-*
  %define cdb_name %1
  %assign cdb_base %2
  %assign cdb_i 0
  %rep %0 - 2
    %assign cdb_%[cdb_name]_bits_%[cdb_i] %3
    %assign cdb_%[cdb_name]_base_%[cdb_i] cdb_base
    %assign cdb_base cdb_base + (1 << %3)
    %assign cdb_i cdb_i + 1
    %rotate 1
  %endrep
%endmacro
CDB_SERIES insert, 0, 0,0,0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,7,8,9,10,12,14,24             ; RFC 7932 5
CDB_SERIES copy, 2, 0,0,0,0,0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,7,8,9,10,24
CDB_SERIES count, 1, 2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,6,6,7,8,9,10,11,12,13,24          ; 6

; CDB_CELLS insert, copy, ...: the first insert and copy length codes of each cell of 64 command symbols (5's table)
%macro CDB_CELLS 2-*
  %assign cdb_i 0
  %rep %0 / 2
    %assign cdb_cell_insert_%[cdb_i] %1
    %assign cdb_cell_copy_%[cdb_i] %2
    %assign cdb_i cdb_i + 1
    %rotate 2
  %endrep
%endmacro
CDB_CELLS 0,0, 0,8, 0,0, 0,8, 8,0, 8,8, 0,16, 16,0, 8,16, 16,8, 16,16

align 64
; What .build makes entries of: each symbol's without its code's length, which it adds to both fields that hold it.
cdb_commands:
%assign cdb_s 0
%rep 704
  %assign cdb_cell cdb_s >> 6
  %assign cdb_n cdb_cell_insert_%[cdb_cell] + ((cdb_s >> 3) & 7)
  %assign cdb_c cdb_cell_copy_%[cdb_cell] + (cdb_s & 7)
  %assign cdb_extra cdb_insert_bits_%[cdb_n] + cdb_copy_bits_%[cdb_c]
  %if cdb_s < 128                           ; the first two cells: the last distance again
    %assign cdb_slot 4
  %elif cdb_c < 3                           ; copies of 2, 3 and 4 octets have a distance context each (7.2), the
    %assign cdb_slot cdb_c                  ;  longer ones share one
  %else
    %assign cdb_slot 3
  %endif
  %if cdb_extra > CDB_EXTRA_MOST
    %assign cdb_extra cdb_extra | 0x80      ; CDB_E_RARE
  %endif
    dq (cdb_insert_base_%[cdb_n] << 48) | (cdb_copy_base_%[cdb_c] << 32) | (cdb_slot << 24) | (cdb_insert_bits_%[cdb_n] << 16) | cdb_extra
  %assign cdb_s cdb_s + 1
%endrep
; The distance symbols' (4) where NPOSTFIX and NDIRECT are 0. The first 16 are the same for all others
cdb_distances:
    dq (0 << 16)                            ; the last distance, which is not kept again
    dq (8 << 16) | (8 << 24), (16 << 16) | (8 << 24), (24 << 16) | (8 << 24)    ; the three before it
%assign cdb_i 0
%rep 2                                      ; the last one and the one before it, 1 to 3 less or more
  %assign cdb_d 1
  %rep 3
    dq ((-cdb_d) << 32) | (8 << 24) | (cdb_i << 16), (cdb_d << 32) | (8 << 24) | (cdb_i << 16)
    %assign cdb_d cdb_d + 1
  %endrep
  %assign cdb_i cdb_i + 8
%endrep
%assign cdb_i 0
%rep 48                                     ; (4 << 16: the zeros above the last distance)
  %assign cdb_n 1 + (cdb_i >> 1)
    dq ((((2 + (cdb_i & 1)) << cdb_n) - 4 + 1) << 32) | (8 << 24) | (4 << 16) | cdb_n
  %assign cdb_i cdb_i + 1
%endrep
; Symbols that stand for themselves: block types, block counts, context maps' values
cdb_plain:
%assign cdb_i 0
%rep 272
    dd cdb_i << 16
  %assign cdb_i cdb_i + 1
%endrep
; The code length code's: 16-23 the symbol, 32-63 the space a code of that length takes of 32,768
align 8
cdb_lengths:
    dq 0
%assign cdb_i 1
%rep 15
    dq (cdb_i << 16) | ((32768 >> cdb_i) << 32)
  %assign cdb_i cdb_i + 1
%endrep
    dq 16 << 16, 17 << 16
; The block count symbols (6): the least count << 8 | the extra bits
cdb_block_counts:
%assign cdb_i 0
%rep 26
    dd (cdb_count_base_%[cdb_i] << 8) | cdb_count_bits_%[cdb_i]
  %assign cdb_i cdb_i + 1
%endrep
; The lowest n bits
align 16
cdb_masks:
%assign cdb_i 0
%rep 64
    dq (1 << cdb_i) - 1
  %assign cdb_i cdb_i + 1
%endrep
cdb_heads:      dw 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15     ; empty lists: each ends in its head
cdb_first_distances: dq 4, 11, 15, 16       ; the last distances where a stream begins (4), the last one first
cdb_clen_order: db 1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15         ; 3.5
; The code its lengths are written in (3.5), by the next 4 bits: the length << 4 | the bits it takes
cdb_clen_code:  db (0 << 4) | 2, (4 << 4) | 2, (3 << 4) | 2, (2 << 4) | 3
                db (0 << 4) | 2, (4 << 4) | 2, (3 << 4) | 2, (1 << 4) | 4
                db (0 << 4) | 2, (4 << 4) | 2, (3 << 4) | 2, (2 << 4) | 3
                db (0 << 4) | 2, (4 << 4) | 2, (3 << 4) | 2, (5 << 4) | 4
align 4
cdb_56:         dd 56
; For a distance d under 16: the 16 octets it stands for, as a shuffle of those from the copy's source on, of which only
; the first d are there yet; and how far back the octets after those can be read, a multiple of d that is 16 at the least
align 16
cdb_periods:
%assign cdb_d 0
%rep 16
  %assign cdb_i 0
  %rep 16
    %if cdb_d == 0
    db 0
    %else
    db cdb_i % cdb_d
    %endif
    %assign cdb_i cdb_i + 1
  %endrep
  %assign cdb_d cdb_d + 1
%endrep
cdb_period_back:
    db 0                                    ; (no distance is 0)
%assign cdb_d 1
%rep 15
    db ((15 / cdb_d) + 1) * cdb_d
  %assign cdb_d cdb_d + 1
%endrep
; The states' places in the code, those that decode into the window by way of .region
align 4
cdb_states:
    dd  ha_coding_brotli.wbits - cdb_states
    dd  ha_coding_brotli.meta - cdb_states
    dd  ha_coding_brotli.skip - cdb_states
    dd  ha_coding_brotli.types - cdb_states
    dd  ha_coding_brotli.count - cdb_states
    dd  ha_coding_brotli.params - cdb_states
    dd  ha_coding_brotli.modes - cdb_states
    dd  ha_coding_brotli.map - cdb_states
    dd  ha_coding_brotli.map_values - cdb_states
    dd  ha_coding_brotli.map_front - cdb_states
    dd  ha_coding_brotli.code - cdb_states
    dd  ha_coding_brotli.clens - cdb_states
    dd  ha_coding_brotli.lengths - cdb_states
    dd  ha_coding_brotli.ended - cdb_states
    dd  ha_coding_brotli.done - cdb_states
    times CDB_COPY - CDB_STORED + 1 dd ha_coding_brotli.region - cdb_states

section .text align=64

; -----------------------------------------------------------------------------
; The registers of everything that decodes into the window: rbx, ebp, r13 and r14 as CD_ENTER has them, and
;   ebp   in a loop only its low six bits say how many bits count, and rbx has the stream's bits above that count
;         too: the next refill puts the same ones there again
;   r11   where to stop: the run's end, no farther than the window's and the meta-block's. A loop looks before each
;         command, whose lengths tell where it ends; only a word of the dictionary may end some 30 octets later
;   r12   where the next octet goes
;   r15   the last place of r14 from where 16 octets can be read, enough for two refills; compared signed, as an
;         input of fewer lets it lie before the input, or below 0
; and in a loop over commands
;   r8    the commands' table
;   r9    the place of the last distance
; -----------------------------------------------------------------------------

; CDB_REFILL bmi2, temp, temp's low half: 56 bits or more counted in rbx, from the 8 octets at r14: one load, whatever
; is left. Without BMI2 it clobbers rcx besides.
%macro CDB_REFILL 3
%if %1
    shlx    %2, [r14], rbp
    or      rbx, %2
    andn    %3, ebp, [rel cdb_56]           ; 56 less the whole octets' bits there are
    shr     %3, 3
    add     r14, %2
    or      ebp, 56
%else
    mov     %2, [r14]
    mov     ecx, ebp
    shl     %2, cl
    or      rbx, %2
    mov     %3, ebp
    not     %3
    shr     %3, 3
    and     %3, 7
    add     r14, %2
    or      ebp, 56
%endif
%endmacro

; CDB_DROP bmi2: the bits that the entry in eax takes, off. Without BMI2 it clobbers rcx.
%macro CDB_DROP 1
%if %1
    shrx    rbx, rbx, rax
%else
    mov     ecx, eax
    shr     rbx, cl
%endif
    sub     ebp, eax
%endmacro

; CDB_TAKE bmi2, to: the bits that the entry in rax takes, off, and its extra bits in a register. Clobbers rcx.
%macro CDB_TAKE 2
%if %1
    bzhi    %2, rbx, rax                    ; (the count is the entry's lowest octet)
    shrx    rbx, rbx, rax
    sub     ebp, eax
    movzx   ecx, ah
    shrx    %2, %2, rcx
%else
    mov     ecx, eax
    mov     %2, rbx
    shr     rbx, cl
    sub     ebp, eax
    movzx   ecx, al
    and     %2, [r13 + cdb.masks + rcx * 8]
    movzx   ecx, ah
    shr     %2, cl
%endif
%endmacro

; CDB_SECOND bmi2, table, entry's octets: eax/rax = the entry of a second table -> the symbol's own entry from it; the
; first table's bits off. Clobbers rcx (and the entry's register).
%macro CDB_SECOND 3
    CDB_DROP %1                             ; (its count has CDB_E_RARE's bit as well, which no shift looks at, and
    movzx   ecx, ah                         ;  which the count of bits is masked for in the end)
%if %1
    bzhi    ecx, ebx, ecx
%else
    mov     ecx, [r13 + cdb.masks + rcx * 8]
    and     ecx, ebx
%endif
%if %3 == 4
    shr     eax, 16
    add     eax, ecx
    mov     eax, [%2 + rax * 4]
%else
    shr     rax, 32
    add     eax, ecx
    mov     rax, [%2 + rax * 8]
%endif
%endmacro

; CDB_READ_LITERALS bmi2, contexts, done, short: edx literals, 1 or more, to r12, by the context of each (1) or all by one
; code (0). Goes on at done, or, once the input has fewer than 16 octets, at short with edx of them left. The first
; refill needs no more than r14 where a check before left it. Clobbers rax, rcx, rdi, r10; keeps rsi.
%macro CDB_READ_LITERALS 4
%if %2
    movzx   eax, byte [r12 - 1]
    movzx   ecx, byte [r12 - 2]
    mov     rdi, [rsp + cfb.octets]
    mov     eax, [rdi + rax * 4]            ; the last two octets' entries, as if they were literals
    movzx   ecx, byte [rdi + rcx * 4 + 1]
    lea     r10, [r13 + rcx * 8 + cdb.contexts]
%else
    mov     r10, [r13 + cdb.contexts]
%endif
align 16
%%next:
    CD_BRANCH 9
    cmp     r14, r15
    jg      %4
%if %2
    ; each literal waits for the one before it: for its length, and for its share of the context, which picks the table.
    ; So that share is one shift away; that of the literal before is known long since, and is in r10
    CDB_REFILL %1, rdi, edi
    mov     ecx, eax
    shr     ecx, 24
    mov     rdi, [r10 + rcx * 8]
    movzx   ecx, ah
    lea     r10, [r13 + rcx * 8 + cdb.contexts]
    movzx   eax, bl
    mov     eax, [rdi + rax * 4]
%else
    mov     eax, ebx                        ; (before the refill: 10 bits are there)
    and     eax, [r10 - 8]
    CDB_REFILL %1, rdi, edi
    mov     eax, [r10 + rax * 4]
%endif
    CD_BRANCH 8
    test    al, al
    js      %%second
%%whole:
    CDB_DROP %1
    mov     ecx, eax
    shr     ecx, 16
    mov     [r12], cl
    inc     r12
    CD_BRANCH 8
    dec     edx
    jnz     %%next
    jmp     %3
%%second:
%if %2
    CDB_SECOND %1, rdi, 4
%else
    CDB_SECOND %1, r10, 4
%endif
    jmp     %%whole
%endmacro

; CDB_ORDER a, b, temp: the smaller of two in a, the larger in b
%macro CDB_ORDER 3
    mov     %3, %1
    cmp     %1, %2
    cmova   %1, %2
    cmova   %2, %3
%endmacro

; CDB_COPY64: a copy's first 64 octets from rdx to r12, its distance 16 or more: 16 at a time, so that each is there when
; a later one is read from it. Clobbers xmm0.
%macro CDB_COPY64 0
%assign cdb_i 0
%rep 4
    movdqu  xmm0, [rdx + cdb_i]
    movdqu  [r12 + cdb_i], xmm0
  %assign cdb_i cdb_i + 16
%endrep
%endmacro

; -----------------------------------------------------------------------------
; CDB_LOOP bmi2, contexts: the loop over a meta-block's commands. Leaves by .loop_left with the state set, or by .bad.
;
; Bits: a refill makes 56 of them count. A command takes 46 at most here (CDB_EXTRA_MOST), which leaves 8 for the first
; lookup of a distance; a distance takes 39 after its own refill, a literal 15, which leaves the 9 that the next
; command's first lookup needs. Input: r14 is looked at before a command and before each literal, and at most two refills
; follow before it is looked at again.
; -----------------------------------------------------------------------------
%macro CDB_LOOP 2
    CDB_REFILL %1, rdx, edx                 ; (whatever was left before: the bits of the first lookup are there)
    jmp     %%fetch
align 32
%%next:
    CDB_REFILL %1, rdx, edx
    CD_BRANCH 10                            ; rax = the command's entry
    dec     dword [rsp + cfb.budget]
    js      .loop_spent
    CD_BRANCH 8
    test    al, al
    js      %%rare
%%whole:
    CDB_TAKE %1, rsi                        ; both lengths' extra bits
    shr     rax, 16
%if %1
    bzhi    rdx, rsi, rax
    shrx    rsi, rsi, rax
%else
    movzx   ecx, al
    mov     rdx, rsi
    shr     rsi, cl
    and     rdx, [r13 + cdb.masks + rcx * 8]
%endif
    movzx   ecx, ah                         ; where its distance's code is
    mov     rdi, rax
    shr     rdi, 32
    add     edx, edi                        ; its literals
    shr     eax, 16
    add     esi, eax                        ; its copy's octets
    lea     rdi, [r12 + rdx]
    add     rdi, rsi
    CD_BRANCH 9
    cmp     rdi, r11
    ja      .loop_long                      ; farther than the run goes
    CD_BRANCH 8
    test    edx, edx
    jnz     %%literals
%%distance:                                 ; ecx = where its code is, esi = the copy's octets
    CD_BRANCH 9
    cmp     ecx, CDB_IMPLICIT
    je      %%implicit
    movzx   eax, bl
    mov     edi, [r13 + cdb.slots + rcx * 4]
    add     rdi, r13
    mov     rax, [rdi + rax * 8]
    CDB_REFILL %1, rdx, edx
    CD_BRANCH 8
    test    al, al
    js      %%distance_second
%%distance_whole:
    CDB_TAKE %1, rdi
    mov     ecx, [r13 + cdb.npostfix]
%if %1
    shlx    rdi, rdi, rcx
%else
    shl     rdi, cl
%endif
    mov     ecx, eax
    shr     ecx, 16                         ; cl: which of the last distances is added; ch: whether this is kept
    shr     rax, 32
    add     edi, eax
    movzx   eax, cl
    add     edi, [r9 + rax]
%%reach:                                    ; edi = the distance, ch as above
    lea     eax, [rdi - 1]
    CD_BRANCH 12
    cmp     eax, [r13 + cdb.reach]          ; (0 and less are far too large here)
    jae     %%far
    mov     rdx, r12
    sub     rdx, rdi
    CD_BRANCH 12
    cmp     rdx, [rsp + cfb.window]
    jb      %%far
%%from:                                     ; rdx = where the copy comes from
    mov     [r9 - 8], rdi                   ; kept as the last distance: written always, counted if it is to be
    movzx   ecx, ch
    sub     r9, rcx
    CD_BRANCH 9
    cmp     edi, 16
    jb      %%near
    CDB_COPY64
    CD_BRANCH 9
    cmp     esi, 64
    ja      %%longer
    add     r12, rsi
%%fetch:
    mov     eax, ebx                        ; the next command's entry, before the refill
    and     eax, [r8 - 8]
    mov     rax, [r8 + rax * 8]
    CD_BRANCH 9
    cmp     r14, r15
    jg      %%out
    CD_BRANCH 9
    cmp     r12, r11
    jb      %%next
%%out:
    mov     dword [r13 + cd.state], CDB_COMMAND
    jmp     .loop_left

align 16
%%literals:
    sub     [r13 + cdb.block_left + 4 * CDB_C_LITERAL], edx
    js      .loop_switch                    ; the block of literals ends among them
    mov     [rsp + cfb.slot], ecx
    CDB_READ_LITERALS %1, %2, %%literals_read, .loop_short
%%literals_read:
    mov     ecx, [rsp + cfb.slot]
    jmp     %%distance

align 16
%%longer:
    ; the rest of a copy of more than 64 octets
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
    jmp     %%fetch

%%near:
    ; a distance under 16: 16 octets of its period first, the others from a whole number of periods back
    add     rsi, r12                        ; the copy's end
    lea     rcx, [rel cdb_period_back]
    movzx   ecx, byte [rcx + rdi]
    neg     rcx
    add     rcx, r12
%if %1
    shl     edi, 4
    movdqu  xmm0, [rdx]
    lea     rdx, [rel cdb_periods]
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
    jmp     %%fetch

align 16
%%implicit:
    inc     dword [rsp + cfb.undistanced]
    mov     edi, [r9]
    xor     ecx, ecx
    jmp     %%reach

%%rare:
    ; a command whose code is longer than the first table's bits, or one with many extra bits, which may have a long code
    ; as well: so nothing is taken before its own entry says that it is not such a one
    test    eax, CDB_E_SECOND
    jz      .loop_rare
%if %1
    shrx    rdx, rbx, rax
    movzx   ecx, ah
    bzhi    ecx, edx, ecx
%else
    mov     ecx, eax
    mov     rdx, rbx
    shr     rdx, cl
    movzx   ecx, ah
    mov     ecx, [r13 + cdb.masks + rcx * 8]
    and     ecx, edx
%endif
    mov     edi, eax
    shr     rax, 32
    add     eax, ecx
    mov     rax, [r8 + rax * 8]
    test    al, al
    js      .loop_rare
    mov     rbx, rdx
    sub     ebp, edi
    jmp     %%whole

%%distance_second:
    CDB_SECOND %1, rdi, 8
    jmp     %%distance_whole

%%far:
    ; farther back than the window's start, or than a distance reaches: a word of the dictionary, or a copy from the
    ; window's last lap
    test    edi, edi
    jle     .bad
    mov     rax, r12
    sub     rax, [rsp + cfb.origin]         ; the octets there are
    mov     edx, [r13 + cdb.reach]
    cmp     rax, rdx
    cmova   rax, rdx
    mov     edx, edi
    sub     rdx, rax
    jbe     %%last_lap
    lea     eax, [rdx - 1]
    call    .word
    jc      .bad
    jmp     %%fetch
%%last_lap:
    mov     rdx, r12
    sub     rdx, rdi
    add     rdx, [r13 + cd.window_size]
    mov     rax, [rsp + cfb.window_end]
    sub     rax, rdx
    cmp     rax, rsi
    jae     %%from
    ; it goes on past the window's end, at its start
    movzx   ecx, ch
    mov     [r9 - 8], rdi
    sub     r9, rcx
    jmp     .loop_torn
%endmacro

; -----------------------------------------------------------------------------
; ha_coding_brotli: rdi = a decoder begun for br, rsi = httpasm_decoder_io -> eax = HTTPASM_DECODER_INPUT, _OUTPUT,
;   _DONE or _ROOM, or a negated HTTPASM_ERROR_CODING_*; the io moved on. httpasm_decoder_decode's contract
;   (compress/coding.asm). Reads only the input given, writes only the room given. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
global ha_coding_brotli:function hidden (ha_coding_brotli.end - ha_coding_brotli)
align 16
ha_coding_brotli:
    CD_ENTER CDB_FRAME

    CD_TURN
    cmp     dword [rsp + cf.starved], 0
    jne     .hungry
    mov     eax, [r13 + cd.state]
    cmp     eax, CDB_COPY
    ja      .failed_before
    lea     rdx, [rel cdb_states]
    movsxd  rax, dword [rdx + rax * 4]
    add     rax, rdx
    jmp     rax

; =============================================================================
; What decodes into the window
; =============================================================================
.region:
    mov     rax, [r13 + cd.pos]
    mov     rcx, [r13 + cd.window_size]
    cmp     rax, rcx
    jb      .window_room
    ; ---- the window is full, and all of it is handed on: it goes on at its start, behind the last two octets, which the
    ; next literals' contexts want. What was written past its end comes along
    sub     rax, rcx
    mov     [r13 + cd.pos], rax
    mov     [r13 + cd.from], rax
    lea     rdx, [rax + CDB_LEAD]
    mov     rdi, [r13 + cd.window]
    add     rdi, r13
    lea     rsi, [rdi + rcx - CDB_LEAD]
    sub     rdi, CDB_LEAD
    call    ha_coding_copy
.window_room:
    mov     rdx, [r13 + cd.window]
    add     rdx, r13
    mov     [rsp + cfb.window], rdx
    mov     rcx, rdx
    add     rcx, [r13 + cd.window_size]
    mov     [rsp + cfb.window_end], rcx
    mov     r12, rdx
    add     r12, [r13 + cd.pos]
    mov     [rsp + cfb.from], r12
    mov     rax, r12
    sub     rax, [r13 + cd.total]
    mov     [rsp + cfb.origin], rax
    movzx   eax, byte [r13 + cdb.modes]
    shl     eax, 10
    lea     rdx, [rel br_literals]
    add     rax, rdx
    mov     [rsp + cfb.octets], rax
    mov     rax, r12
    add     rax, [r13 + cdb.left]
    mov     [rsp + cfb.meta_end], rax
    cmp     rcx, rax
    cmova   rcx, rax
    mov     rax, [rsp + cf.out_end]
    sub     rax, [rsp + cf.out]
    mov     edx, CDB_RUN_LEAST
    cmp     rax, rdx
    cmovb   rax, rdx
    mov     edx, CDB_RUN_MOST
    cmp     rax, rdx
    cmova   rax, rdx
    add     rax, r12
    cmp     rcx, rax
    cmova   rcx, rax
    mov     r11, rcx
    mov     r15, [rsp + cf.in_end]
    sub     r15, 16
    mov     eax, [r13 + cd.state]
    cmp     eax, CDB_COMMAND
    je      .commands
    jb      .stored
    cmp     eax, CDB_LITERALS
    je      .literals
    jb      .copy_extra
    cmp     eax, CDB_COPY
    je      .copy
    jmp     .distance

.starved:
    mov     dword [rsp + cf.starved], 1
.stop:
    ; ---- a run ends, r12 past what it wrote
    mov     rax, r12
    sub     rax, [rsp + cfb.window]
    mov     [r13 + cd.pos], rax
    mov     rax, r12
    sub     rax, [rsp + cfb.from]
    sub     [r13 + cdb.left], rax
    jmp     .turn
.run_over:
    ; (r12 is where the run was to stop: the meta-block's end, or another reason to stop)
    cmp     r12, [rsp + cfb.meta_end]
    jne     .stop
.meta_done:
    mov     eax, CDB_META
    mov     ecx, CDB_ENDED
    cmp     dword [r13 + cdb.last], 0
    cmovne  eax, ecx
    mov     [r13 + cd.state], eax
    jmp     .stop
.bad:
    ; (what came before the fault is whole, and is handed on first)
    mov     dword [r13 + cd.error], -HTTPASM_ERROR_CODING_DATA
    mov     dword [r13 + cd.state], CD_FAILED
    xor     ebx, ebx
    xor     ebp, ebp
    jmp     .stop

.stored:
    ; ---- a stored meta-block's octets (9.2: ISUNCOMPRESSED), as they are
    mov     rdx, r11
    sub     rdx, r12
    jbe     .run_over
    mov     rax, [rsp + cf.in_end]
    sub     rax, r14
    jz      .starved
    cmp     rdx, rax
    cmova   rdx, rax
    mov     rdi, r12
    mov     rsi, r14
    add     r12, rdx
    add     r14, rdx
    call    ha_coding_copy
    jmp     .stored

.commands:
    ; ---- commands (9.3), up to the run's end: by a loop as long as the input has 16 octets, else, and where a block ends
    ; or a command is a rare one, one piece at a time with every bound looked at
    cmp     r12, r11
    jae     .run_over
    cmp     r14, r15
    jg      .command
    mov     r9d, [r13 + cdb.last_distances]
    add     r9, r13
    lea     rax, [r13 + cdb.ring]
    mov     rcx, r9
    sub     rcx, rax
    shr     ecx, 3                          ; so many distances can be kept before the array begins anew
    cmp     ecx, 8                          ; (with none left the loop would take nothing, and .distance_put begin it anew)
    jae     .ring_has_room
    call    .ring_anew
    mov     ecx, CDB_RING
.ring_has_room:
    mov     eax, [r13 + cdb.block_left + 4 * CDB_C_COMMAND]
    cmp     ecx, eax
    cmova   ecx, eax
    mov     eax, [r13 + cdb.block_left + 4 * CDB_C_DISTANCE]
    cmp     ecx, eax
    cmova   ecx, eax
    test    ecx, ecx
    jz      .command                        ; a block ended
    mov     [rsp + cfb.budget], ecx
    mov     [rsp + cfb.budgeted], ecx
    mov     dword [rsp + cfb.undistanced], 0
    mov     r8d, [r13 + cdb.command_table]
    add     r8, r13
    mov     eax, [r13 + cdb.loop]
    cmp     eax, CDB_L_CONTEXTS
    je      .loop_contexts
    ja      .command
    HA_CPU_PICK1 HTTPASM_CPU_BMI2, .loop_lone_bmi2
    jmp     .loop_lone_v1
.loop_contexts:
    HA_CPU_PICK1 HTTPASM_CPU_BMI2, .loop_contexts_bmi2
    jmp     .loop_contexts_v1
align 32
.loop_lone_bmi2:
    CDB_LOOP 1, 0
align 32
.loop_contexts_bmi2:
    CDB_LOOP 1, 1
align 32
.loop_lone_v1:
    CDB_LOOP 0, 0
align 32
.loop_contexts_v1:
    CDB_LOOP 0, 1

.loop_spent:
    ; as many commands as it was given: more of them, or a block switch
    inc     dword [rsp + cfb.budget]
    mov     dword [r13 + cd.state], CDB_COMMAND
    jmp     .loop_left
.loop_rare:
    ; a command with many extra bits, nothing of it taken: the careful reader's
    inc     dword [rsp + cfb.budget]
    call    .loop_close
    jmp     .command
.loop_short:
    ; the input's end among a command's literals: edx of them are left
    mov     ecx, [rsp + cfb.slot]
.loop_switch:
    ; the block of literals ends among them: the careful reader goes block by block
    add     [r13 + cdb.block_left + 4 * CDB_C_LITERAL], edx
.loop_long:
    ; a command that goes farther than the run: edx literals, a copy of esi octets, ecx where its distance is
    mov     [r13 + cdb.insert], edx
    mov     [r13 + cdb.copy], esi
    mov     [r13 + cdb.slot], ecx
    inc     dword [rsp + cfb.undistanced]
    mov     dword [r13 + cd.state], CDB_LITERALS
    jmp     .loop_left
.loop_torn:
    ; a copy from the window's last lap that goes on at its start: esi octets from edi back
    mov     [r13 + cdb.copy], esi
    mov     [r13 + cdb.distance], edi
    mov     dword [r13 + cd.state], CDB_COPY
.loop_left:
    call    .loop_close
    mov     eax, [r13 + cd.state]
    cmp     eax, CDB_LITERALS
    je      .literals
    jb      .commands
    jmp     .copy

; .loop_close: what a loop kept in registers to where it stays: the count of bits, the last distance's place, and the
; symbols that are left in the blocks of commands and of distances. Called from the body, whose frame is at rsp + 8.
; Clobbers rax, rcx.
.loop_close:
    and     ebp, 63
    mov     rax, r9
    sub     rax, r13
    mov     [r13 + cdb.last_distances], eax
    mov     ecx, [rsp + 8 + cfb.budgeted]
    sub     ecx, [rsp + 8 + cfb.budget]
    sub     [r13 + cdb.block_left + 4 * CDB_C_COMMAND], ecx
    sub     ecx, [rsp + 8 + cfb.undistanced]
    sub     [r13 + cdb.block_left + 4 * CDB_C_DISTANCE], ecx
    ret

; .ring_anew: r9 = the last distance's place -> the last four moved to the array's end, r9 there. Clobbers xmm0, xmm1.
.ring_anew:
    movdqu  xmm0, [r9]
    movdqu  xmm1, [r9 + 16]
    lea     r9, [r13 + cdb.ring + 8 * CDB_RING]
    movdqu  [r9], xmm0
    movdqu  [r9 + 16], xmm1
    mov     dword [r13 + cdb.last_distances], cdb.ring + 8 * CDB_RING
    ret

.command:
    ; ---- a command's symbol with the insert length's extra bits, then the copy length's (5): 39 bits, then 24
    mov     dword [r13 + cd.state], CDB_COMMAND
    mov     ecx, CDB_C_COMMAND
    cmp     dword [r13 + cdb.block_left + 4 * CDB_C_COMMAND], 0
    je      .switch
    mov     ecx, 39
    call    .need                           ; (or all there are)
    mov     edi, [r13 + cdb.command_table]
    add     rdi, r13
    mov     eax, ebx
    and     eax, [rdi - 8]
    mov     rax, [rdi + rax * 8]
    mov     rsi, rbx                        ; rsi, edx: the bits and their count as they will be after it, which only a
    mov     edx, ebp                        ;  whole command makes them
    test    eax, CDB_E_SECOND
    jz      .command_entry
    call    .second_table
    jc      .starved
.command_entry:
    movzx   ecx, ah                         ; the code's bits
    mov     r10d, eax
    shr     r10d, 16
    and     r10d, 31                        ; the insert length's extra bits
    sub     edx, ecx
    jb      .starved
    sub     edx, r10d
    jb      .starved
    shr     rsi, cl
    mov     r8d, eax
    and     r8d, 63
    sub     r8d, ecx
    sub     r8d, r10d
    mov     [r13 + cdb.copy_extra], r8d
    mov     ecx, eax
    shr     ecx, 24
    mov     [r13 + cdb.slot], ecx
    shr     rax, 32
    movzx   ecx, ax
    mov     [r13 + cdb.copy], ecx
    shr     eax, 16
    lea     r8, [rel cdb_masks]
    mov     edi, [r8 + r10 * 8]
    and     edi, esi
    add     eax, edi
    mov     [r13 + cdb.insert], eax
    mov     ecx, r10d
    shr     rsi, cl
    mov     rbx, rsi
    mov     ebp, edx
    dec     dword [r13 + cdb.block_left + 4 * CDB_C_COMMAND]
.copy_extra:
    mov     dword [r13 + cd.state], CDB_COPY_EXTRA
    mov     ecx, [r13 + cdb.copy_extra]
    call    .need
    jc      .starved
    lea     rax, [rel cdb_masks]
    mov     eax, [rax + rcx * 8]
    and     eax, ebx
    add     [r13 + cdb.copy], eax
    shr     rbx, cl
    sub     ebp, ecx
    mov     dword [r13 + cd.state], CDB_LITERALS

.literals:
    ; ---- a command's literals: as many at once as there are, as the run has room for and as the block goes on for
    mov     esi, [r13 + cdb.insert]
    test    esi, esi
    jz      .inserted
    mov     rax, [rsp + cfb.meta_end]
    sub     rax, r12
    cmp     rsi, rax
    ja      .bad                            ; they go past the meta-block's end
    mov     rdx, r11
    sub     rdx, r12
    jbe     .stop
    mov     eax, [r13 + cdb.block_left + 4 * CDB_C_LITERAL]
    xor     ecx, ecx                        ; (CDB_C_LITERAL)
    test    eax, eax
    jz      .switch
    cmp     rdx, rsi
    cmova   rdx, rsi
    cmp     edx, eax
    cmova   edx, eax
    cmp     r14, r15
    jg      .literal
    mov     [rsp + cfb.run], edx
    cmp     dword [r13 + cdb.loop], CDB_L_CONTEXTS
    je      .run_contexts
    ja      .literal
    HA_CPU_PICK1 HTTPASM_CPU_BMI2, .run_lone_bmi2
    jmp     .run_lone_v1
.run_contexts:
    HA_CPU_PICK1 HTTPASM_CPU_BMI2, .run_contexts_bmi2
    jmp     .run_contexts_v1
align 32
.run_lone_bmi2:
    CDB_REFILL 1, rdi, edi
    CDB_READ_LITERALS 1, 0, .run_read, .run_read
align 32
.run_contexts_bmi2:
    CDB_REFILL 1, rdi, edi
    CDB_READ_LITERALS 1, 1, .run_read, .run_read
align 32
.run_lone_v1:
    CDB_REFILL 0, rdi, edi
    CDB_READ_LITERALS 0, 0, .run_read, .run_read
align 32
.run_contexts_v1:
    CDB_REFILL 0, rdi, edi
    CDB_READ_LITERALS 0, 1, .run_read, .run_read
.run_read:
    ; (edx of them are left: none, or the input is at its last octets)
    and     ebp, 63
    mov     eax, [rsp + cfb.run]
    sub     eax, edx
    sub     [r13 + cdb.insert], eax
    sub     [r13 + cdb.block_left + 4 * CDB_C_LITERAL], eax
    jmp     .literals
.literal:
    ; one by itself, its context by its own block type's mode (7.1)
    mov     ecx, 15
    call    .need                           ; (or all there are)
    movzx   eax, byte [r12 - 1]
    movzx   ecx, byte [r12 - 2]
    mov     edx, [r13 + cdb.type + 4 * CDB_C_LITERAL]
    movzx   edx, byte [r13 + cdb.modes + rdx]
    shl     edx, 10
    lea     rdi, [rel br_literals]
    add     rdi, rdx
    movzx   eax, byte [rdi + rax * 4 + 3]
    movzx   ecx, byte [rdi + rcx * 4 + 1]
    add     eax, ecx
    mov     rdi, [r13 + cdb.contexts + rax * 8]
    mov     rsi, rbx
    mov     edx, ebp
    call    .look
    jc      .starved
    mov     rbx, rsi
    mov     ebp, edx
    mov     [r12], al
    inc     r12
    dec     dword [r13 + cdb.insert]
    dec     dword [r13 + cdb.block_left + 4 * CDB_C_LITERAL]
    jmp     .literals

.inserted:
    mov     dword [r13 + cd.state], CDB_DISTANCE
    cmp     r12, [rsp + cfb.meta_end]
    je      .meta_done                      ; the meta-block ends with a command's literals: no copy follows (9.3)
.distance:
    ; ---- the copy's distance (4)
    mov     r9d, [r13 + cdb.last_distances]
    add     r9, r13
    mov     r10d, [r13 + cdb.slot]
    mov     edi, [r9]
    xor     ecx, ecx
    cmp     r10d, CDB_IMPLICIT
    je      .distance_known
    mov     ecx, CDB_C_DISTANCE
    cmp     dword [r13 + cdb.block_left + 4 * CDB_C_DISTANCE], 0
    je      .switch
    mov     ecx, 39
    call    .need                           ; (or all there are)
    mov     edi, [r13 + cdb.slots + r10 * 4]
    add     rdi, r13
    mov     eax, ebx
    and     eax, [rdi - 8]
    mov     rax, [rdi + rax * 8]
    mov     rsi, rbx
    mov     edx, ebp
    test    eax, CDB_E_SECOND
    jz      .distance_entry
    call    .second_table
    jc      .starved
.distance_entry:
    movzx   ecx, al
    sub     edx, ecx
    jb      .starved
    lea     r8, [rel cdb_masks]
    mov     rdi, [r8 + rcx * 8]
    and     rdi, rsi
    shr     rsi, cl
    movzx   ecx, ah
    shr     rdi, cl                         ; its extra bits
    mov     rbx, rsi
    mov     ebp, edx
    dec     dword [r13 + cdb.block_left + 4 * CDB_C_DISTANCE]
    mov     ecx, [r13 + cdb.npostfix]
    shl     edi, cl
    mov     ecx, eax
    shr     ecx, 16
    shr     rax, 32
    add     edi, eax
    movzx   eax, cl
    add     edi, [r9 + rax]
    movzx   ecx, ch                         ; 8 when it is to be kept as the last distance
.distance_known:
    test    edi, edi
    jle     .bad                            ; (4: "should be rejected as invalid")
    mov     esi, [r13 + cdb.copy]
    mov     rax, r12
    sub     rax, [rsp + cfb.origin]         ; the octets there are,
    mov     edx, [r13 + cdb.reach]
    cmp     rax, rdx
    cmova   rax, rdx                        ;  and how far back a distance reaches
    mov     edx, edi
    sub     rdx, rax
    jbe     .distance_kept
    ; past that: a word of the dictionary (8), and no distance to keep
    lea     eax, [rdx - 1]
    call    .word
    jc      .bad
    mov     dword [r13 + cd.state], CDB_COMMAND
    jmp     .commands
.distance_kept:
    test    ecx, ecx
    jz      .copy_begins
    lea     rax, [r13 + cdb.ring]
    cmp     r9, rax
    ja      .distance_put
    call    .ring_anew
.distance_put:
    sub     r9, 8
    mov     [r9], rdi                       ; (its upper half zeros)
    sub     dword [r13 + cdb.last_distances], 8
.copy_begins:
    mov     rax, [rsp + cfb.meta_end]
    sub     rax, r12
    cmp     rsi, rax
    ja      .bad                            ; the copy goes past the meta-block's end
    mov     [r13 + cdb.distance], edi
    mov     dword [r13 + cd.state], CDB_COPY
.copy:
    ; ---- a command's copy, as far as the run goes
    mov     edx, [r13 + cdb.copy]
    test    edx, edx
    jz      .copied
    mov     rax, r11
    sub     rax, r12
    jbe     .stop
    cmp     rdx, rax
    cmova   rdx, rax
    mov     edi, [r13 + cdb.distance]
    mov     rsi, r12
    sub     rsi, rdi
    cmp     rsi, [rsp + cfb.window]
    jae     .copy_near
    ; from the window's last lap, up to its end: far enough ahead of what is written for any copy
    add     rsi, [r13 + cd.window_size]
    mov     rax, [rsp + cfb.window_end]
    sub     rax, rsi
    cmp     rdx, rax
    cmova   rdx, rax
    sub     [r13 + cdb.copy], edx
    mov     rdi, r12
    add     r12, rdx
    call    ha_coding_copy
    jmp     .copy
.copied:
    mov     dword [r13 + cd.state], CDB_COMMAND
    jmp     .commands
.copy_near:
    sub     [r13 + cdb.copy], edx
    lea     rcx, [r12 + rdx]                ; its end
    cmp     edi, 32
    jae     .copy_step
    ; what repeats itself within 32 octets: 64 one by one, the others from a whole number of repetitions back
    lea     r8, [r12 + 64]
.copy_octet:
    cmp     r12, rcx
    jae     .copy
    movzx   eax, byte [rsi]
    mov     [r12], al
    inc     rsi
    inc     r12
    cmp     r12, r8
    jb      .copy_octet
    mov     eax, 31
    xor     edx, edx
    div     edi
    inc     eax
    imul    eax, edi                        ; 32 to 62
    mov     rsi, r12
    sub     rsi, rax
    cmp     r12, rcx
    jae     .copy
.copy_step:
    movdqu  xmm0, [rsi]
    movdqu  xmm1, [rsi + 16]
    movdqu  [r12], xmm0
    movdqu  [r12 + 16], xmm1
    add     rsi, 32
    add     r12, 32
    cmp     r12, rcx
    jb      .copy_step
    mov     r12, rcx
    jmp     .copy

.switch:
    ; ---- the category ecx goes on with another block (6): its type, its count; 54 bits at the most
    cmp     dword [r13 + cdb.types + rcx * 4], 2
    jb      .bad                            ; (one type: no code was read that could say so. The tables' places are then
                                            ;  an earlier meta-block's, or none)
    mov     [r13 + cdb.category], ecx
    mov     ecx, 54
    call    .need                           ; (or all there are)
    mov     r10d, [r13 + cdb.category]
    mov     rsi, rbx
    mov     edx, ebp
    mov     edi, [r13 + cdb.type_codes + r10 * 4]
    add     rdi, r13
    call    .look
    jc      .starved
    mov     r9d, eax
    mov     edi, [r13 + cdb.count_codes + r10 * 4]
    add     rdi, r13
    call    .look
    jc      .starved
    call    .block_count
    jc      .starved
    mov     [r13 + cdb.block_left + r10 * 4], eax
    mov     rbx, rsi
    mov     ebp, edx
    mov     ecx, [r13 + cdb.type + r10 * 4]
    mov     eax, [r13 + cdb.type_before + r10 * 4]
    cmp     r9d, 1
    jb      .switch_to                      ; 0: the type before this one
    lea     eax, [rcx + 1]
    ja      .switch_named
    cmp     eax, [r13 + cdb.types + r10 * 4]        ; 1: the next one, after the last the first
    jb      .switch_to
    xor     eax, eax
    jmp     .switch_to
.switch_named:
    lea     eax, [r9 - 2]                   ; else the one it names
.switch_to:
    mov     [r13 + cdb.type_before + r10 * 4], ecx
    mov     [r13 + cdb.type + r10 * 4], eax
    cmp     r10d, CDB_C_COMMAND
    je      .switch_commands
    ja      .switch_distances
    call    .use_literals
    jmp     .literals
.switch_commands:
    call    .use_commands
    jmp     .commands
.switch_distances:
    call    .use_distances
    jmp     .distance

; .word: eax = a word's number, esi = its length -> the word, transformed (8, Appendix B), at r12 and r12 behind it; CF
; set when there is no such word or transform, or when it goes past the meta-block's end (then nothing is written).
; Called from the body, whose frame is at rsp + 8. Clobbers rax, rcx, rdx, rsi, rdi, r10, xmm0. It writes 40 octets
; past r12's new place at the most.
.word:
    lea     ecx, [rsi - 4]
    cmp     ecx, 24 - 4
    ja      .word_none                      ; words have 4 to 24 octets
    lea     rdx, [rel br_ndbits]
    movzx   ecx, byte [rdx + rsi]
    mov     edi, eax
    shr     edi, cl                         ; the transform,
    cmp     edi, BR_TRANSFORMS
    jae     .word_none
    and     eax, [r13 + cdb.masks + rcx * 8]        ; and which of the words of its length
    imul    eax, esi
    lea     rdx, [rel br_doffset]
    add     eax, [rdx + rsi * 4]
    lea     rdx, [rel br_dictionary]
    add     rdx, rax
    test    edi, edi
    jnz     .word_changed
    ; the first transform changes nothing, and is the one of most words
    lea     rcx, [r12 + rsi]
    cmp     rcx, [rsp + 8 + cfb.meta_end]
    ja      .word_none
    movdqu  xmm0, [rdx]
    mov     rax, [rdx + 16]
    movdqu  [r12], xmm0
    mov     [r12 + 16], rax
    mov     r12, rcx
    clc
    ret
.word_changed:
    ; a transform's 32 octets: its prefix's length, the prefix, the kind of change, its suffix's length, the suffix
    shl     edi, 5
    lea     rax, [rel br_transforms]
    add     rdi, rax
    movzx   eax, byte [rdi + 16]
    cmp     eax, 3
    jb      .word_sized
    lea     ecx, [rax - 11]                 ; 12 to 20: without its last 1 to 9 octets
    cmp     eax, 12
    jae     .word_shorter
    lea     ecx, [rax - 2]                  ; 3 to 11: without its first
    add     rdx, rcx
.word_shorter:
    xor     eax, eax
    sub     esi, ecx
    cmovs   esi, eax                        ; (more than it has: nothing is left of it)
.word_sized:
    movzx   ecx, byte [rdi]
    movzx   eax, byte [rdi + 17]
    add     eax, ecx
    add     eax, esi
    add     rax, r12                        ; where it ends
    cmp     rax, [rsp + 8 + cfb.meta_end]
    ja      .word_none
    movdqu  xmm0, [rdi + 1]
    movdqu  [r12], xmm0
    add     r12, rcx
    movdqu  xmm0, [rdx]
    mov     rdx, [rdx + 16]
    movdqu  [r12], xmm0
    mov     [r12 + 16], rdx
    movzx   ecx, byte [rdi + 16]
    dec     ecx
    cmp     ecx, 2
    jb      .word_upper
.word_suffix:
    add     r12, rsi
    movdqu  xmm0, [rdi + 18]                ; (two octets past the record: the next one's, or the dictionary's)
    movdqu  [r12], xmm0
    mov     r12, rax
    clc
    ret
.word_none:
    stc
    ret
.word_upper:
    ; upper case (8's Ferment), its first letter (ecx 0) or all: one, two or three octets a letter by its first one. A
    ; letter that the word's end cuts is changed past it, where the suffix or what comes later is written over it
    mov     r10, r12
.word_letter:
    movzx   edx, byte [r10]
    cmp     edx, 192
    jae     .word_letter_wide
    sub     edx, 'a'
    cmp     edx, 'z' - 'a'
    ja      .word_letter_one
    xor     byte [r10], 32
.word_letter_one:
    inc     r10
    jmp     .word_letter_done
.word_letter_wide:
    cmp     edx, 224
    jae     .word_letter_three
    xor     byte [r10 + 1], 32
    add     r10, 2
    jmp     .word_letter_done
.word_letter_three:
    xor     byte [r10 + 2], 5
    add     r10, 3
.word_letter_done:
    test    ecx, ecx
    jz      .word_suffix
    lea     rdx, [r12 + rsi]
    cmp     r10, rdx
    jb      .word_letter
    jmp     .word_suffix

; =============================================================================
; The header of the stream and those of its meta-blocks (9.1, 9.2). Every piece is read whole or not at all; the
; registers that the runs use are free here, but for r13, r14, rbx and ebp.
; =============================================================================
.wbits:
    ; ---- WBITS: one bit, four or seven
    mov     ecx, 7
    call    .need
    jc      .hungry                         ; (no octet yet)
    mov     edx, 1                          ; the bits it takes,
    mov     ecx, 16                         ;  and the window's size as a power of two
    test    ebx, 1
    jz      .wbits_read
    mov     eax, ebx
    shr     eax, 1
    mov     edx, 4
    mov     ecx, 17
    and     eax, 7
    jz      .wbits_seven
    add     ecx, eax
    jmp     .wbits_read
.wbits_seven:
    mov     eax, ebx
    shr     eax, 4
    mov     edx, 7
    and     eax, 7
    jz      .wbits_read
    lea     ecx, [rax + 8]
    cmp     eax, 1
    je      .window_refused
.wbits_read:
    mov     eax, 1
    shl     eax, cl
    sub     eax, 16
    mov     [r13 + cdb.reach], eax
    mov     ecx, edx
    shr     rbx, cl
    sub     ebp, ecx
    ; a window of more than two laps would only take more of the processor's caches; and one of more than the largest needs
    ; would keep from the tables, in a block that another body grew, what they may come to want: the decoder would ask for more
    ; than httpasm.h says it ever does
    lea     rax, [rax * 2 + CDB_BEHIND]
    mov     ecx, CDB_WINDOW_FIRST
    cmp     rax, rcx
    cmovb   rax, rcx
    mov     ecx, CDB_WINDOW_MOST
    cmp     rax, rcx
    cmova   rax, rcx
    cmp     [r13 + cd.window_size], rax
    jbe     .meta
    mov     [r13 + cd.window_size], rax

.meta:
    ; ---- a meta-block's first bits: ISLAST, ISLASTEMPTY, MNIBBLES, MLEN, ISUNCOMPRESSED, or metadata's; 31 at the most
    mov     dword [r13 + cd.state], CDB_META
    mov     ecx, 31
    call    .need                           ; (or all there are: what is missing reads as zeros, and is found missing
    mov     rsi, rbx                        ;  before anything is refused)
    xor     r8d, r8d
    mov     edx, 1                          ; the bits read
    shr     rsi, 1
    adc     r8d, r8d                        ; ISLAST
    jz      .meta_length
    inc     edx
    shr     rsi, 1
    jc      .meta_empty
.meta_length:
    mov     eax, esi
    and     eax, 3
    shr     rsi, 2
    add     edx, 2
    cmp     eax, 3
    je      .metadata
    lea     ecx, [rax * 4 + 16]             ; MNIBBLES: 4, 5 or 6
    add     edx, ecx
    lea     rax, [rel cdb_masks]
    mov     r9d, [rax + rcx * 8]
    and     r9d, esi                        ; MLEN - 1
    shr     rsi, cl
    xor     r10d, r10d
    test    r8d, r8d
    jnz     .meta_read
    inc     edx
    mov     r10d, esi
    and     r10d, 1                         ; ISUNCOMPRESSED
.meta_read:
    cmp     edx, ebp
    ja      .hungry
    sub     ecx, 16
    jz      .meta_length_good
    mov     eax, r9d
    add     ecx, 12
    shr     eax, cl
    jz      .bad_header                     ; more nibbles than it needs
.meta_length_good:
    inc     r9d                             ; MLEN
    ; the window has to hold what a distance reaches, or all of the stream up to this meta-block's end. (One octet more would do:
    ; it would stand at the window's start alone, where nothing is reached any more but what it is copied from)
    mov     ecx, [r13 + cdb.reach]
    add     ecx, CDB_BEHIND
    mov     rsi, [r13 + cd.window_size]
    cmp     rcx, rsi
    jbe     .window_holds
    mov     rax, [r13 + cd.pos]
    add     rax, r9
    cmp     rax, rsi
    jbe     .window_holds
    ; twice as much at the least, for streams of many small meta-blocks: they are then not asked for more at each
    add     rsi, rsi
    cmp     rax, rsi
    cmovb   rax, rsi
    cmp     rax, rcx
    cmova   rax, rcx
    mov     ecx, [r13 + cdb.arena_end]
    sub     ecx, cdb.arena
    mov     edx, CDB_ARENA_LARGE
    cmp     ecx, edx
    cmovb   ecx, edx
    jmp     .more_room
.window_holds:
    mov     ecx, edx
    shr     rbx, cl
    sub     ebp, ecx
    mov     [r13 + cdb.last], r8d
    mov     [r13 + cdb.left], r9
    test    r10d, r10d
    jnz     .meta_stored
    mov     dword [r13 + cdb.category], 0
    mov     dword [r13 + cdb.arena_at], cdb.arena
    jmp     .types
.meta_stored:
    call    .fill
    jc      .bad_header
    mov     dword [r13 + cd.state], CDB_STORED
    jmp     .region

.metadata:
    ; a reserved bit, MSKIPBYTES, MSKIPLEN - 1 in so many octets, then that many octets passed over
    mov     r10d, esi
    and     r10d, 1
    mov     eax, esi
    shr     eax, 1
    and     eax, 3
    shr     rsi, 3
    lea     ecx, [rax * 8]
    lea     edx, [rdx + rcx + 3]
    cmp     edx, ebp
    ja      .hungry
    test    r10d, r10d
    jnz     .bad_header
    xor     r9d, r9d
    test    eax, eax
    jz      .metadata_length
    lea     rax, [rel cdb_masks]
    mov     r9d, [rax + rcx * 8]
    and     r9d, esi
    sub     ecx, 8
    jz      .metadata_one
    mov     eax, r9d
    shr     eax, cl
    jz      .bad_header                     ; more octets than it needs
.metadata_one:
    inc     r9d
.metadata_length:
    mov     ecx, edx
    shr     rbx, cl
    sub     ebp, ecx
    mov     [r13 + cdb.last], r8d
    mov     [r13 + cdb.left], r9
    call    .fill
    jc      .bad_header
.skip:
    mov     dword [r13 + cd.state], CDB_SKIP
    mov     rdx, [r13 + cdb.left]
    mov     rax, [rsp + cf.in_end]
    sub     rax, r14
    cmp     rdx, rax
    cmova   rdx, rax
    add     r14, rdx
    sub     [r13 + cdb.left], rdx
    jnz     .hungry
    cmp     dword [r13 + cdb.last], 0
    je      .meta
    jmp     .ended

.meta_empty:
    ; (both bits are ones, so both are there: what is missing reads as zeros)
    shr     rbx, 2
    sub     ebp, 2
.ended:
    ; ---- the stream's end: the rest of its last octet is zeros (2), and whole octets read ahead go back
    mov     dword [r13 + cd.state], CDB_ENDED
    call    .fill
    jc      .bad_header
    mov     dword [r13 + cd.state], CDB_DONE
.done:
    mov     eax, HTTPASM_DECODER_DONE
    jmp     .return

; .fill: the bits up to the next octet passed over, and the whole octets after them given back to the input -> CF set
; when one of those bits is not zero. Clobbers rax, rcx.
.fill:
    mov     ecx, ebp
    and     ecx, 7
    lea     rax, [rel cdb_masks]
    mov     eax, [rax + rcx * 8]
    test    eax, ebx
    jnz     .fill_bad
    shr     ebp, 3
    sub     r14, rbp
    xor     ebp, ebp
    xor     ebx, ebx                        ; (CF clear)
    ret
.fill_bad:
    stc
    ret

.types:
    ; ---- each category's block types (6): how many; if more than one, the codes of block switches and the first
    ; block's count
    mov     dword [r13 + cd.state], CDB_TYPES
    mov     ecx, 11
    call    .need
    call    .number
    cmp     edx, ebp
    ja      .hungry
    mov     ecx, edx
    shr     rbx, cl
    sub     ebp, ecx
    mov     ecx, [r13 + cdb.category]
    mov     [r13 + cdb.types + rcx * 4], eax
    mov     dword [r13 + cdb.type + rcx * 4], 0
    mov     dword [r13 + cdb.type_before + rcx * 4], 1
    mov     dword [r13 + cdb.block_left + rcx * 4], CDB_ONE_BLOCK
    cmp     eax, 2
    jb      .types_next
    add     eax, 2
    mov     [r13 + cdb.alphabet], eax
    mov     dword [r13 + cdb.group], CDB_G_TYPE
    jmp     .code
.count:
    mov     dword [r13 + cd.state], CDB_COUNT
    mov     ecx, 39
    call    .need
    mov     rsi, rbx
    mov     edx, ebp
    mov     r10d, [r13 + cdb.category]
    mov     edi, [r13 + cdb.count_codes + r10 * 4]
    add     rdi, r13
    call    .look
    jc      .hungry
    call    .block_count
    jc      .hungry
    mov     [r13 + cdb.block_left + r10 * 4], eax
    mov     rbx, rsi
    mov     ebp, edx
.types_next:
    inc     dword [r13 + cdb.category]
    cmp     dword [r13 + cdb.category], 3
    jb      .types

.params:
    ; ---- NPOSTFIX and NDIRECT (4)
    mov     dword [r13 + cd.state], CDB_PARAMS
    mov     ecx, 6
    call    .need
    jc      .hungry
    mov     eax, ebx
    and     eax, 63
    shr     rbx, 6
    sub     ebp, 6
    mov     ecx, eax
    and     ecx, 3
    mov     [r13 + cdb.npostfix], ecx
    mov     edx, 48
    shl     edx, cl
    mov     edi, eax
    shr     edi, 2
    shl     edi, cl                         ; NDIRECT
    lea     esi, [rdx + rdi + 16]
    mov     [r13 + cdb.distance_alphabet], esi
    inc     eax
    cmp     eax, [r13 + cdb.distance_params]
    je      .params_known
    mov     [r13 + cdb.distance_params], eax
    call    .distance_symbols
.params_known:
    mov     dword [r13 + cdb.index], 0
    mov     dword [r13 + cdb.mixed], 0
.modes:
    ; ---- the context mode of each literal block type (7.1)
    mov     dword [r13 + cd.state], CDB_MODES
    mov     r8d, [r13 + cdb.index]
.mode:
    mov     ecx, 2
    call    .need
    jc      .modes_hungry
    mov     eax, ebx
    and     eax, 3
    shr     rbx, 2
    sub     ebp, 2
    mov     [r13 + cdb.modes + r8], al
    cmp     al, [r13 + cdb.modes]
    je      .mode_same
    mov     dword [r13 + cdb.mixed], 1
.mode_same:
    inc     r8d
    cmp     r8d, [r13 + cdb.types + 4 * CDB_C_LITERAL]
    jb      .mode
    mov     dword [r13 + cdb.index], 0
    jmp     .map
.modes_hungry:
    mov     [r13 + cdb.index], r8d
    jmp     .hungry

.map:
    ; ---- a context map, the literals' and then the distances' (7.3): how many codes it names, and RLEMAX; 16 bits at
    ; the most
    mov     dword [r13 + cd.state], CDB_MAP
    mov     ecx, 16
    call    .need
    call    .number
    xor     r10d, r10d                      ; RLEMAX
    cmp     eax, 1
    je      .map_headed
    mov     rsi, rbx
    mov     ecx, edx
    shr     rsi, cl
    inc     edx
    test    esi, 1
    jz      .map_headed
    add     edx, 4
    mov     r10d, esi
    shr     r10d, 1
    and     r10d, 15
    inc     r10d
.map_headed:
    cmp     edx, ebp
    ja      .hungry
    ; its place: 64 values for each literal block type, 4 for each of distances
    mov     r8d, [r13 + cdb.index]
    mov     r9d, [r13 + cdb.types + r8 * 8] ; (the literals' category is the first, the distances' the third)
    mov     ecx, 6
    lea     edi, [r8 * 4]
    sub     ecx, edi
    shl     r9d, cl
    mov     esi, [r13 + cdb.arena_at]
    lea     ecx, [rsi + r9 + 7]             ; (it fits: CDB_HEADER_MOST)
    and     ecx, -8
    mov     [r13 + cdb.arena_at], ecx
    mov     [r13 + cdb.maps + r8 * 4], esi
    mov     [r13 + cdb.codes + r8 * 4], eax
    mov     [r13 + cdb.map_size], r9d
    mov     [r13 + cdb.rle_most], r10d
    mov     ecx, edx
    shr     rbx, cl
    sub     ebp, ecx
    add     r10d, eax
    lea     rdi, [r13 + rsi]                ; zeros: all of it where there is one code, and else what runs of them mean
    mov     ecx, r9d
    mov     r8d, eax
    xor     eax, eax
    rep     stosb
    cmp     r8d, 1
    je      .map_next
    mov     [r13 + cdb.alphabet], r10d
    mov     dword [r13 + cdb.group], CDB_G_MAP
    jmp     .code
.map_values:
    ; its values: 0; a run of zeros, 2^symbol of them and as many extra bits more; or the symbol less RLEMAX
    mov     dword [r13 + cd.state], CDB_MAP_VALUES
    mov     r9d, [r13 + cdb.symbol]
    mov     r10d, [r13 + cdb.map_size]
    mov     eax, [r13 + cdb.index]
    mov     r11d, [r13 + cdb.maps + rax * 4]
    add     r11, r13
.map_value:
    cmp     r9d, r10d
    jae     .map_front
    mov     ecx, 31
    call    .need                           ; (or all there are)
    mov     rsi, rbx
    mov     edx, ebp
    mov     edi, [r13 + cdb.map_code]
    add     rdi, r13
    call    .look
    jc      .map_hungry
    mov     ecx, eax
    sub     ecx, [r13 + cdb.rle_most]
    ja      .map_plain
    mov     ecx, eax
    test    eax, eax
    mov     eax, 1
    jz      .map_run                        ; one zero
    sub     edx, ecx
    jb      .map_hungry
    shl     eax, cl
    lea     edi, [rax - 1]
    and     edi, esi
    add     eax, edi
    shr     rsi, cl
.map_run:
    add     eax, r9d
    cmp     eax, r10d
    ja      .bad_header                     ; past the map's end
    mov     r9d, eax                        ; (the zeros are there)
    jmp     .map_taken
.map_plain:
    mov     [r11 + r9], cl
    inc     r9d
.map_taken:
    mov     rbx, rsi
    mov     ebp, edx
    jmp     .map_value
.map_hungry:
    mov     [r13 + cdb.symbol], r9d
    jmp     .hungry
.map_front:
    ; IMTF: whether the values were moved to the front
    mov     dword [r13 + cd.state], CDB_MAP_FRONT
    mov     ecx, 1
    call    .need
    jc      .hungry
    mov     eax, [r13 + cdb.map_code]
    sub     eax, 8
    mov     [r13 + cdb.arena_at], eax       ; (the map's code has served)
    mov     eax, ebx
    shr     rbx, 1
    dec     ebp
    test    eax, 1
    jz      .map_next
    ; each value is a place in a list of all octets; what stands there is meant, and goes to the list's front. Those before
    ; it move one place up, 16 at once from the farthest on, the last of them into the slack before the list as well. (A map of
    ; 16,384 values that all name the list's end fits in 460 octets of a body: one place at a time, a megabyte of such maps took
    ; 3.7 seconds)
    lea     rdi, [r13 + cdb.front]
    mov     rax, 0x0706050403020100
    mov     rdx, 0x0808080808080808
    xor     ecx, ecx
.front_fill:
    mov     [rdi + rcx], rax
    add     rax, rdx
    add     ecx, 8
    cmp     ecx, 256
    jb      .front_fill
    mov     eax, [r13 + cdb.index]
    mov     esi, [r13 + cdb.maps + rax * 4]
    add     rsi, r13
    mov     ecx, [r13 + cdb.map_size]
    add     rcx, rsi                        ; its end
.front_value:
    movzx   eax, byte [rsi]
    movzx   r8d, byte [rdi + rax]
    mov     [rsi], r8b
    test    eax, eax
    jz      .front_next
.front_shift:
    movdqu  xmm0, [rdi + rax - 16]
    movdqu  [rdi + rax - 15], xmm0
    sub     eax, 16
    ja      .front_shift
    mov     [rdi], r8b
.front_next:
    inc     rsi
    cmp     rsi, rcx
    jb      .front_value
.map_next:
    inc     dword [r13 + cdb.index]
    cmp     dword [r13 + cdb.index], 2
    jb      .map
    ; ---- the codes themselves (9.2): one for each that the literals' map names, one for each block type of commands,
    ; one for each that the distances' map names
    mov     dword [r13 + cdb.index], 0
    mov     dword [r13 + cdb.group], CDB_G_LITERAL
    mov     eax, CDB_LITERAL_ROOT
    mov     ecx, CDB_LITERAL_ROOT_LONE
    cmp     dword [r13 + cdb.codes], 1
    cmove   eax, ecx
    mov     [r13 + cdb.roots + CDB_G_LITERAL], al
.next_code:
    mov     eax, [r13 + cdb.index]
    mov     ecx, [r13 + cdb.group]
    cmp     ecx, CDB_G_COMMAND
    je      .next_command_code
    ja      .next_distance_code
    mov     dword [r13 + cdb.alphabet], 256
    cmp     eax, [r13 + cdb.codes]
    jb      .code
    mov     dword [r13 + cdb.group], CDB_G_COMMAND
    xor     eax, eax
    mov     [r13 + cdb.index], eax
.next_command_code:
    mov     dword [r13 + cdb.alphabet], CDB_ALPHABET_COMMANDS
    cmp     eax, [r13 + cdb.types + 4 * CDB_C_COMMAND]
    jb      .code
    mov     dword [r13 + cdb.group], CDB_G_DISTANCE
    xor     eax, eax
    mov     [r13 + cdb.index], eax
.next_distance_code:
    mov     ecx, [r13 + cdb.distance_alphabet]
    mov     [r13 + cdb.alphabet], ecx
    cmp     eax, [r13 + cdb.codes + 4]
    jb      .code
    ; ---- the header is read: each category begins with its block type 0
    call    .use_literals
    call    .use_commands
    call    .use_distances
    mov     dword [r13 + cd.state], CDB_COMMAND
    jmp     .region

.code:
    ; ---- a prefix code (3.2 to 3.5): first whether the arena has room for the largest table it can need (CDB_TABLE_MOST)
    mov     dword [r13 + cd.state], CDB_CODE
    mov     eax, [r13 + cdb.group]
    movzx   r8d, byte [r13 + cdb.roots + rax]
    mov     edx, 1
    mov     esi, 1
    mov     ecx, 16
    sub     ecx, r8d
    shl     edx, cl
    mov     ecx, r8d
    shl     esi, cl
    lea     edx, [rdx + rsi - 4]
    add     edx, [r13 + cdb.alphabet]
    mov     ecx, 2
    cmp     eax, CDB_G_COMMAND
    sbb     ecx, -1                         ; entries of 4 octets, or of 8
    shl     edx, cl
    add     edx, 16
    add     edx, [r13 + cdb.arena_at]
    cmp     edx, [r13 + cdb.arena_end]
    ja      .arena_full
    mov     ecx, 45
    call    .need                           ; (a simple code whole, or all there are)
    cmp     ebp, 4
    jb      .hungry
    mov     eax, ebx
    and     eax, 3
    cmp     eax, 1
    je      .simple
    ; ---- a complex one (3.5). The lengths of the code its lengths are written in, HSKIP of them left out, until they
    ; have spent their space
    shr     rbx, 2
    sub     ebp, 2
    mov     [r13 + cdb.symbol], eax
    mov     dword [r13 + cdb.space], 32
    mov     dword [r13 + cdb.repeat], 0     ; (here: how many are not 0)
    pxor    xmm0, xmm0
    movdqu  [r13 + cdb.clens], xmm0
    movdqu  [r13 + cdb.clens + 16], xmm0
.clens:
    mov     dword [r13 + cd.state], CDB_CLENS
    mov     r8d, [r13 + cdb.symbol]
    mov     r9d, [r13 + cdb.space]
    mov     r10d, [r13 + cdb.repeat]
    lea     r11, [rel cdb_clen_code]
    lea     rsi, [rel cdb_clen_order]
.clen:
    mov     ecx, 4
    call    .need                           ; (or all there are)
    mov     eax, ebx
    and     eax, 15
    movzx   eax, byte [r11 + rax]
    mov     ecx, eax
    and     ecx, 15
    cmp     ecx, ebp
    ja      .clens_hungry
    shr     rbx, cl
    sub     ebp, ecx
    shr     eax, 4                          ; the length, 0 to 5
    movzx   edx, byte [rsi + r8]
    mov     [r13 + cdb.clens + rdx], al
    inc     r8d
    test    eax, eax
    jz      .clen_next
    inc     r10d
    mov     ecx, eax
    mov     eax, 32
    shr     eax, cl
    sub     r9d, eax
    jle     .clens_read
.clen_next:
    cmp     r8d, 18
    jb      .clen
.clens_read:
    test    r9d, r9d
    jz      .clens_table
    cmp     r10d, 1
    jne     .bad_header                     ; neither a whole code nor one symbol alone
.clens_table:
    call    .lists_anew
    xor     r8d, r8d
.clen_list:
    movzx   ecx, byte [r13 + cdb.clens + r8]
    mov     eax, r8d
    test    ecx, ecx
    jz      .clen_listed
    mov     r9d, r8d                        ; (one symbol alone is this one)
    call    .list
.clen_listed:
    inc     r8d
    cmp     r8d, 18
    jb      .clen_list
    lea     rdi, [r13 + cdb.clen_table]
    lea     rsi, [rel cdb_lengths]
    cmp     r10d, 1
    je      .clens_one
    mov     r8d, CDB_CLEN_ROOT
    call    .build8
    jmp     .lengths_begin
.clens_one:
    mov     rax, [rsi + r9 * 8]             ; one symbol takes no bits
    mov     ecx, 1 << CDB_CLEN_ROOT
    rep     stosq
.lengths_begin:
    call    .lists_anew
    mov     dword [r13 + cdb.symbol], 0
    mov     dword [r13 + cdb.space], 32768
    mov     dword [r13 + cdb.previous], 8
    mov     qword [r13 + cdb.repeat], 0     ; (and .repeated)
    jmp     .lengths
.clens_hungry:
    mov     [r13 + cdb.symbol], r8d
    mov     [r13 + cdb.space], r9d
    mov     [r13 + cdb.repeat], r10d
    jmp     .hungry

.lengths:
    ; ---- the lengths of the code's symbols, until they have spent their space or the alphabet ends. Each symbol goes to
    ; the end of its length's list, so the table is made without sorting them
    mov     dword [r13 + cd.state], CDB_LENGTHS
    mov     r8d, [r13 + cdb.symbol]
    mov     r9d, [r13 + cdb.space]
    mov     r10d, [r13 + cdb.previous]
    mov     r11d, [r13 + cdb.repeat]
    mov     esi, [r13 + cdb.repeated]
    mov     r12d, [r13 + cdb.alphabet]
.length:
    cmp     ebp, 8                          ; (5 bits of code and 3 more)
    jb      .length_refill
.length_here:
    mov     eax, ebx
    and     eax, (1 << CDB_CLEN_ROOT) - 1
    mov     rax, [r13 + cdb.clen_table + rax * 8]
    movzx   ecx, al
    mov     edx, eax
    shr     edx, 16
    cmp     edx, 16
    jae     .length_repeat
    shr     rbx, cl
    sub     ebp, ecx
    movzx   edi, word [r13 + cdb.tails + rdx * 2]
    lea     ecx, [r8 + 16]
    mov     [r13 + cdb.lists + rdi * 2], cx ; (those of length 0 make a list as well, which nobody reads)
    mov     [r13 + cdb.tails + rdx * 2], cx
    inc     word [r13 + cdb.counts + rdx * 2]
    xor     r11d, r11d
    test    edx, edx
    cmovnz  r10d, edx
    inc     r8d
    shr     rax, 32
    sub     r9d, eax
    jle     .lengths_read
    cmp     r8d, r12d
    jb      .length
    jmp     .lengths_read
.length_refill:
    mov     ecx, 8
    call    .need
    jnc     .length_here
    ; the input's last bits: as many as the next length takes, or it waits
    mov     eax, ebx
    and     eax, (1 << CDB_CLEN_ROOT) - 1
    mov     eax, [r13 + cdb.clen_table + rax * 8]
    movzx   ecx, al
    shr     eax, 16
    sub     eax, 14                         ; 16: two bits more, 17: three
    jle     .length_bits
    cmp     eax, 2
    jb      .length_bits                    ; (15)
    add     ecx, eax
.length_bits:
    cmp     ecx, ebp
    jbe     .length_here
    mov     [r13 + cdb.symbol], r8d
    mov     [r13 + cdb.space], r9d
    mov     [r13 + cdb.previous], r10d
    mov     [r13 + cdb.repeat], r11d
    mov     [r13 + cdb.repeated], esi
    jmp     .hungry
.length_repeat:
    ; 16: the last length that was not 0 again, 3 to 6 times (2 bits); 17: 0, 3 to 10 times (3). One right after another
    ; of its kind takes that one's count further: (count - 2) times 4 or 8
    shr     rbx, cl
    sub     ebp, ecx
    xor     edi, edi
    lea     ecx, [rdx - 14]
    cmp     edx, 16
    cmove   edi, r10d                       ; the length it is of
    xor     eax, eax
    cmp     edi, esi
    cmovne  r11d, eax
    mov     esi, edi
    mov     edx, r11d                       ; the count so far
    test    r11d, r11d
    jz      .length_repeat_new
    lea     eax, [r11 - 2]
    shl     eax, cl
.length_repeat_new:
    mov     edi, 1
    shl     edi, cl
    dec     edi
    and     edi, ebx
    shr     rbx, cl
    sub     ebp, ecx
    lea     r11d, [rax + rdi + 3]           ; the count now
    mov     eax, r11d
    sub     eax, edx                        ; how many symbols that adds
    lea     edx, [r8 + rax]
    cmp     edx, r12d
    ja      .bad_header                     ; past the alphabet
    test    esi, esi
    jnz     .length_run
    mov     r8d, edx
    cmp     r8d, r12d
    jb      .length
    jmp     .lengths_read
.length_run:
    movzx   edi, word [r13 + cdb.tails + rsi * 2]
    add     [r13 + cdb.counts + rsi * 2], ax
    mov     ecx, 15
    sub     ecx, esi
    shl     eax, cl
    sub     r9d, eax
.length_run_one:
    lea     ecx, [r8 + 16]
    mov     [r13 + cdb.lists + rdi * 2], cx
    mov     edi, ecx
    inc     r8d
    cmp     r8d, edx
    jb      .length_run_one
    mov     [r13 + cdb.tails + rsi * 2], di
    test    r9d, r9d
    jle     .lengths_read
    cmp     r8d, r12d
    jb      .length
.lengths_read:
    test    r9d, r9d
    jnz     .bad_header                     ; the code is not whole
    jmp     .table

.simple:
    ; ---- a simple code (3.4): one to four symbols, each in as many bits as the alphabet's last one has; with four of
    ; them a bit more says which shape the code has
    mov     r8d, ebx
    shr     r8d, 2
    and     r8d, 3                          ; NSYM - 1
    mov     r10d, [r13 + cdb.alphabet]
    lea     eax, [r10 - 1]
    bsr     r9d, eax
    inc     r9d
    lea     edx, [r8 + 1]
    imul    edx, r9d
    add     edx, 4
    cmp     r8d, 3
    jne     .simple_sized
    inc     edx
.simple_sized:
    cmp     edx, ebp
    ja      .hungry
    sub     ebp, edx
    shr     rbx, 4
    lea     rsi, [r13 + cdb.clens]          ; (their room serves for the symbols)
    xor     edi, edi
.simple_symbol:
    mov     ecx, r9d
    mov     eax, 1
    shl     eax, cl
    dec     eax
    and     eax, ebx
    shr     rbx, cl
    cmp     eax, r10d
    jae     .bad_header                     ; past the alphabet
    xor     ecx, ecx
.simple_other:
    cmp     ecx, edi
    jae     .simple_new
    cmp     [rsi + rcx * 4], eax
    je      .bad_header                     ; named twice
    inc     ecx
    jmp     .simple_other
.simple_new:
    mov     [rsi + rdi * 4], eax
    inc     edi
    cmp     edi, r8d
    jbe     .simple_symbol
    mov     eax, [rsi]
    test    r8d, r8d
    jz      .table_one
    ; their codes' lengths by the shape: 1, 1; 1, 2, 2; 2, 2, 2, 2; 1, 2, 3, 3. Those of one length go into its list in the
    ; order of their values
    call    .lists_anew
    mov     r9d, [rsi + 4]
    mov     r10d, [rsi + 8]
    mov     r11d, [rsi + 12]
    mov     esi, eax
    mov     edi, 1                          ; the first one's length
    cmp     r8d, 2
    jb      .simple_two
    je      .simple_three
    shr     rbx, 1                          ; (the shape's bit)
    jc      .simple_uneven
    ; four of two bits
    mov     edi, 2
    CDB_ORDER esi, r9d, eax
    CDB_ORDER r10d, r11d, eax
    CDB_ORDER esi, r10d, eax
    CDB_ORDER r9d, r11d, eax
    CDB_ORDER r9d, r10d, eax
    mov     eax, esi
    mov     ecx, edi
    call    .list
    mov     eax, r9d
    call    .list
    mov     eax, r10d
    call    .list
    jmp     .simple_last
.simple_two:
    CDB_ORDER esi, r9d, eax
    mov     eax, esi
    mov     ecx, 1
    call    .list
    mov     eax, r9d
    call    .list
    jmp     .table
.simple_three:
    CDB_ORDER r9d, r10d, eax
    mov     eax, esi
    mov     ecx, 1
    call    .list
    mov     eax, r9d
    mov     ecx, 2
    call    .list
    mov     eax, r10d
    call    .list
    jmp     .table
.simple_uneven:
    CDB_ORDER r10d, r11d, eax
    mov     eax, esi
    mov     ecx, 1
    call    .list
    mov     eax, r9d
    mov     ecx, 2
    call    .list
    mov     eax, r10d
    mov     ecx, 3
    call    .list
.simple_last:
    mov     eax, r11d
    call    .list

.table:
    ; ---- a code's symbols are in their lists: its table
    call    .table_for
    test    r9d, r9d
    jnz     .table_root                     ; the loops read it by so many bits whatever it is
    mov     edx, 15                         ; else by no more than its longest code has
.table_longest:
    cmp     word [r13 + cdb.counts + rdx * 2], 0
    jne     .table_shorter
    dec     edx
    jmp     .table_longest
.table_shorter:
    cmp     r8d, edx
    cmova   r8d, edx
.table_root:
    push    rdi
    push    r8
    cmp     dword [r13 + cdb.group], CDB_G_COMMAND
    jae     .table_wide
    call    .build4
    jmp     .table_built
.table_wide:
    call    .build8
.table_built:
    pop     r8
    pop     rdi
    jmp     .table_made
.table_one:
    ; one symbol alone, eax: it takes no bits, so one entry will do where the loops look for how many there are
    mov     r11d, eax
    call    .table_for
    test    r9d, r9d
    mov     ecx, 0
    cmovz   r8d, ecx
    mov     ecx, r8d
    mov     r9d, 1
    shl     r9d, cl
    mov     r10, rdi
    mov     ecx, r9d
    cmp     dword [r13 + cdb.group], CDB_G_COMMAND
    jae     .table_one_wide
    mov     eax, [rsi + r11 * 4]
    rep     stosd
    jmp     .table_one_made
.table_one_wide:
    mov     rax, [rsi + r11 * 8]
    rep     stosq
.table_one_made:
    mov     rdi, r10
    mov     eax, r9d
.table_made:
    ; ---- rdi = the table, eax = its entries, r8d = the bits its first one is read by: where it is goes to what it is for
    mov     edx, 1
    mov     ecx, r8d
    shl     edx, cl
    dec     edx
    mov     [rdi - 8], rdx                  ; before it, as many ones as its index has bits
    mov     ecx, [r13 + cdb.group]
    mov     edx, 2
    cmp     ecx, CDB_G_COMMAND
    sbb     edx, -1
    xchg    ecx, edx
    shl     eax, cl
    mov     ecx, edx
    add     eax, 8 + 7
    and     eax, -8
    mov     edx, [r13 + cdb.arena_at]
    add     eax, edx
    mov     [r13 + cdb.arena_at], eax
    add     edx, 8
    cmp     ecx, CDB_G_MAP
    ja      .table_kept
    je      .table_of_map
    mov     eax, [r13 + cdb.category]
    test    ecx, ecx
    jnz     .table_of_counts
    mov     [r13 + cdb.type_codes + rax * 4], edx
    mov     dword [r13 + cdb.group], CDB_G_COUNT
    mov     dword [r13 + cdb.alphabet], CDB_ALPHABET_COUNTS
    jmp     .code
.table_of_counts:
    mov     [r13 + cdb.count_codes + rax * 4], edx
    jmp     .count
.table_of_map:
    mov     [r13 + cdb.map_code], edx
    mov     dword [r13 + cdb.symbol], 0
    jmp     .map_values
.table_kept:
    sub     ecx, CDB_G_LITERAL
    shl     ecx, 8                          ; (cdb.literal_tables, .command_tables and .distance_tables, 256 places each)
    add     ecx, [r13 + cdb.index]
    mov     [r13 + cdb.literal_tables + rcx * 4], edx
    inc     dword [r13 + cdb.index]
    jmp     .next_code

.arena_full:
    ; ---- the arena twice as large, up to what is enough for any codes. In a block that another body grew the window may
    ; have more than it needs: then the arena takes that, as much of it as there is, and the window goes up to make place
    mov     r9, [r13 + cd.window_size]
    lea     r10, [r9 + CD_SLACK]
    mov     rcx, [r13 + cd.pos]
    cmp     rcx, [r13 + cd.total]
    jne     .arena_behind                   ; (it went round: its places stay as they are, and all of it)
    mov     r10, rcx
    ; it keeps what .meta wants of it, and what there is in it
    mov     rax, [r13 + cdb.left]
    add     rax, rcx
    mov     edx, [r13 + cdb.reach]
    add     edx, CDB_BEHIND
    cmp     rax, rdx
    cmova   rax, rdx
    cmp     rax, rcx
    cmovb   rax, rcx
    mov     edx, CDB_WINDOW_FIRST
    cmp     rax, rdx
    cmovb   rax, rdx
    cmp     r9, rax
    cmova   r9, rax
.arena_behind:
    ; r9 = the octets the window keeps, r10 = how many of them there are to move; r8 = how far up it can go
    mov     r8, [r13 + cd.room]
    sub     r8, CD_SLACK
    sub     r8, [r13 + cd.window]
    sub     r8, r9
    and     r8, -64
    mov     ecx, [r13 + cdb.arena_end]
    sub     ecx, cdb.arena
    mov     eax, CDB_ARENA_MOST
    sub     eax, ecx
    cmp     eax, ecx
    cmova   eax, ecx                        ; (twice as much, and no more than is enough)
    cmp     r8, rax
    cmova   r8, rax
    cmp     r8, CDB_ARENA_STEP
    jb      .arena_ask
    ; from its last octets on, in pieces that end where the ones before them went
    add     r10, CDB_LEAD
    mov     r9, [r13 + cd.window]
    sub     r9, CDB_LEAD
    add     r9, r13
.arena_shift:
    mov     rdx, r10
    cmp     rdx, r8
    cmova   rdx, r8
    sub     r10, rdx
    lea     rsi, [r9 + r10]
    lea     rdi, [rsi + r8]
    call    ha_coding_copy                  ; (keeps r8, r9 and r10)
    test    r10, r10
    jnz     .arena_shift
    add     [r13 + cdb.arena_end], r8d
    mov     rcx, [r13 + cd.window]
    add     rcx, r8
    mov     [r13 + cd.window], rcx
    mov     rax, [r13 + cd.room]
    sub     rax, CD_SLACK
    sub     rax, rcx
    mov     rdx, [r13 + cd.window_size]
    cmp     rax, rdx
    cmova   rax, rdx
    mov     [r13 + cd.window_size], rax
    lea     rax, [rax + rcx + CD_SLACK]
    mov     [r13 + cd.wanted], rax
    jmp     .turn                           ; the state reads what it was at again
.arena_ask:
    ; ecx = the arena's octets. The window as it is
    add     ecx, ecx
    mov     eax, CDB_ARENA_MOST
    cmp     ecx, eax
    cmova   ecx, eax
    mov     rax, [r13 + cd.window_size]
.more_room:
    ; ---- rax = the window's octets wanted, ecx = the arena's. Nothing of what asks for them is taken yet: the state reads
    ; it again, now or after httpasm_decoder_move
    add     rax, 63                         ; (all of the memory a multiple of 64)
    and     rax, -64
    mov     [r13 + cdb.want_arena], ecx
    lea     rax, [rax + rcx + cdb_size + CDB_LEAD + CD_SLACK]
    mov     [r13 + cd.wanted], rax
    mov     r12d, HTTPASM_DECODER_ROOM
    jmp     .give_back

.window_refused:
    mov     eax, -HTTPASM_ERROR_CODING_WINDOW
    jmp     .failed
.bad_header:
    mov     eax, -HTTPASM_ERROR_CODING_DATA
.failed:
    ; (nothing decoded waits here: the answer at once, and at every call after this one)
    mov     [r13 + cd.error], eax
    mov     dword [r13 + cd.state], CD_FAILED
    jmp     .return
.failed_before:
    mov     eax, [r13 + cd.error]
    jmp     .return
.hungry:
    mov     eax, HTTPASM_DECODER_INPUT
    jmp     .return
.full:
    mov     r12d, HTTPASM_DECODER_OUTPUT
.give_back:
    CD_GIVE_BACK
    mov     eax, r12d
.return:
    CD_LEAVE CDB_FRAME

; =============================================================================
; Routines of the body. Those that say nothing of the frame do not look at it
; =============================================================================
    CD_NEED

; .number: a number from 1 to 256 as 9.2 writes NBLTYPES and NTREES, from the bits in rbx -> eax = it, edx = the bits it
; takes, 11 at the most (none taken: the caller looks whether they are there). Clobbers rcx, rdi, r8.
.number:
    mov     eax, 1
    mov     edx, 1
    test    ebx, 1
    jz      .number_read
    mov     ecx, ebx
    shr     ecx, 1
    and     ecx, 7
    lea     edx, [rcx + 4]
    shl     eax, cl
    lea     edi, [rax - 1]
    mov     r8d, ebx
    shr     r8d, 4
    and     r8d, edi
    lea     eax, [rax + r8 + 1]
.number_read:
    ret

; .look: the next symbol of a code whose table has entries of 4 octets, every bound looked at. rdi = the table, rsi = the
; bits, edx = their count -> eax = the symbol (its entry from bit 16 on), rsi and edx past it; CF set when there are
; too few. Clobbers rcx, r8.
.look:
    mov     eax, esi
    and     eax, [rdi - 8]
    mov     eax, [rdi + rax * 4]
    test    al, al
    jns     .look_entry
    movzx   ecx, al
    and     ecx, 63
    sub     edx, ecx
    jb      .look_done
    shr     rsi, cl
    movzx   ecx, ah
    lea     r8, [rel cdb_masks]
    mov     r8d, [r8 + rcx * 8]
    and     r8d, esi
    shr     eax, 16
    add     eax, r8d
    mov     eax, [rdi + rax * 4]
.look_entry:
    movzx   ecx, al
    sub     edx, ecx
    jb      .look_done
    shr     rsi, cl
    shr     eax, 16
    clc
.look_done:
    ret

; .second_table: rax = an entry of 8 octets that leads to a second table; the others as .look has them -> rax = the
; symbol's own entry, the first table's bits off rsi and edx; CF set when there are too few. Clobbers rcx, r8.
.second_table:
    movzx   ecx, al
    and     ecx, 63
    sub     edx, ecx
    jb      .second_done
    shr     rsi, cl
    movzx   ecx, ah
    lea     r8, [rel cdb_masks]
    mov     r8d, [r8 + rcx * 8]
    and     r8d, esi
    shr     rax, 32
    add     eax, r8d
    mov     rax, [rdi + rax * 8]
    clc
.second_done:
    ret

; .block_count: eax = a block count's symbol, rsi and edx the bits after it -> eax = the count (6), rsi and edx past its
; extra bits; CF set when there are too few. Clobbers rcx, r8.
.block_count:
    lea     r8, [rel cdb_block_counts]
    mov     r8d, [r8 + rax * 4]
    movzx   ecx, r8b
    sub     edx, ecx
    jb      .block_counted
    lea     rax, [rel cdb_masks]
    mov     eax, [rax + rcx * 8]
    and     eax, esi
    shr     rsi, cl
    shr     r8d, 8
    add     eax, r8d
    clc
.block_counted:
    ret

; .use_literals, .use_commands, .use_distances: the codes of a category's current block type to where the loops look for
; them. Clobber rax, rcx, rsi, xmm0, xmm1.
.use_literals:
    mov     eax, [r13 + cdb.type + 4 * CDB_C_LITERAL]
    shl     eax, 6
    add     eax, [r13 + cdb.maps]
    lea     rsi, [r13 + rax]                ; its 64 contexts' codes
    lea     rdi, [r13 + cdb.contexts]
    xor     ecx, ecx
.use_context:
    ; (eight to a round: JSON at quality 11 goes on with another block every 100 to 250 literals)
%assign cdb_i 0
%rep 8
    movzx   eax, byte [rsi + rcx + cdb_i]
    mov     eax, [r13 + cdb.literal_tables + rax * 4]
    add     rax, r13
    mov     [rdi + rcx * 8 + cdb_i * 8], rax
  %assign cdb_i cdb_i + 1
%endrep
    add     ecx, 8
    cmp     ecx, 64
    jb      .use_context
    ; 64 + 4a + b: the context a | b, both of them 0 to 3. By pairs: 0 1 2 3, 1 1 3 3, 2 3 2 3, 3 3 3 3
    movdqu  xmm0, [rdi]
    movdqu  xmm1, [rdi + 16]
    movdqa  xmm2, xmm0
    punpckhqdq xmm2, xmm2
    movdqa  xmm3, xmm1
    punpckhqdq xmm3, xmm3
    add     rdi, 64 * 8
    movdqu  [rdi], xmm0
    movdqu  [rdi + 16], xmm1
    movdqu  [rdi + 32], xmm2
    movdqu  [rdi + 48], xmm3
    movdqu  [rdi + 64], xmm1
    movdqu  [rdi + 80], xmm1
    movdqu  [rdi + 96], xmm3
    movdqu  [rdi + 112], xmm3
    ; are they all the same one? Then no context has to be made out
    movd    xmm0, dword [rsi]
    punpcklbw xmm0, xmm0
    pshuflw xmm0, xmm0, 0
    punpcklqdq xmm0, xmm0
    movdqu  xmm1, [rsi]
    pcmpeqb xmm1, xmm0
%assign cdb_i 16
%rep 3
    movdqu  xmm2, [rsi + cdb_i]
    pcmpeqb xmm2, xmm0
    pand    xmm1, xmm2
  %assign cdb_i cdb_i + 16
%endrep
    pmovmskb ecx, xmm1
    mov     eax, CDB_L_CONTEXTS
    add     eax, [r13 + cdb.mixed]          ; (CDB_L_MIXED)
    cmp     ecx, 0xFFFF
    mov     ecx, CDB_L_LONE
    cmove   eax, ecx
    mov     [r13 + cdb.loop], eax
    ret
.use_commands:
    mov     eax, [r13 + cdb.type + 4 * CDB_C_COMMAND]
    mov     eax, [r13 + cdb.command_tables + rax * 4]
    mov     [r13 + cdb.command_table], eax
    ret
.use_distances:
    mov     eax, [r13 + cdb.type + 4 * CDB_C_DISTANCE]
    shl     eax, 2
    add     eax, [r13 + cdb.maps + 4]
    lea     rsi, [r13 + rax]
    xor     ecx, ecx
.use_slot:
    movzx   eax, byte [rsi + rcx]
    mov     eax, [r13 + cdb.distance_tables + rax * 4]
    mov     [r13 + cdb.slots + rcx * 4], eax
    inc     ecx
    cmp     ecx, 4
    jb      .use_slot
    ret

; .distance_symbols: ecx = NPOSTFIX, edi = NDIRECT -> cdb.distances_of made for them (4). Clobbers rax, rcx, rdx, rsi,
; rdi, r8-r12, xmm0, xmm1.
.distance_symbols:
    push    rcx
    push    rdi
    sub     rsp, 8
    lea     rdi, [r13 + cdb.distances_of]
    lea     rsi, [rel cdb_distances]
    mov     edx, 64 * 8
    call    ha_coding_copy
    add     rsp, 8
    pop     rdi
    pop     rcx
    mov     eax, ecx
    or      eax, edi
    jz      .distances_made                 ; both 0: it is that table
    lea     rsi, [r13 + cdb.distances_of + 16 * 8]
    mov     r8, (8 << 24) | (4 << 16)       ; kept, and added to nothing
    mov     r9, 1 << 32
    mov     r10d, edi
    lea     rax, [r8 + r9]
.distance_direct:
    dec     r10d                            ; 1 to NDIRECT
    js      .distance_ranges
    mov     [rsi], rax
    add     rax, r9
    add     rsi, 8
    jmp     .distance_direct
.distance_ranges:
    ; the others stand for ranges, 2^NPOSTFIX of them side by side: with n extra bits, the value of the lowest is
    ; ((2 or 3) << n) - 4, times 2^NPOSTFIX, and NDIRECT + 1 more
    mov     r11d, 48
    shl     r11d, cl
    xor     r9d, r9d
.distance_range:
    mov     r10d, r9d
    shr     r10d, cl
    mov     eax, r10d
    and     eax, 1
    add     eax, 2
    shr     r10d, 1
    inc     r10d                            ; its extra bits
    mov     edx, ecx
    mov     ecx, r10d
    shl     eax, cl
    mov     ecx, edx
    sub     eax, 4
    shl     eax, cl
    mov     edx, 1
    shl     edx, cl
    dec     edx
    and     edx, r9d                        ; which of those side by side
    add     eax, edx
    lea     eax, [rax + rdi + 1]
    shl     rax, 32
    or      rax, r8
    or      rax, r10
    mov     [rsi], rax
    add     rsi, 8
    inc     r9d
    cmp     r9d, r11d
    jb      .distance_range
.distances_made:
    ret

; .lists_anew: the lists of .build empty. Clobbers rdx, xmm0, xmm1.
.lists_anew:
    lea     rdx, [rel cdb_heads]
    movdqu  xmm0, [rdx]
    movdqu  xmm1, [rdx + 16]
    movdqu  [r13 + cdb.tails], xmm0
    movdqu  [r13 + cdb.tails + 16], xmm1
    pxor    xmm0, xmm0
    movdqu  [r13 + cdb.counts], xmm0
    movdqu  [r13 + cdb.counts + 16], xmm0
    ret
; .list: eax = a symbol, ecx = its code's length -> the symbol at the end of that length's list. The symbols of a length
; have to come in the order of their values. Clobbers rax, rdx.
.list:
    add     eax, 16
    movzx   edx, word [r13 + cdb.tails + rcx * 2]
    mov     [r13 + cdb.lists + rdx * 2], ax
    mov     [r13 + cdb.tails + rcx * 2], ax
    inc     word [r13 + cdb.counts + rcx * 2]
    ret

; .table_for: what cdb.group says the next table is for -> rdi = its place, rsi = its symbols' entries without their
; codes' lengths, r8d = the bits its first table is read by, r9d = 1 when the loops read it by so many whatever it
; needs, else 0. Clobbers rax, rcx.
.table_for:
    mov     ecx, [r13 + cdb.group]
    movzx   r8d, byte [r13 + cdb.roots + rcx]
    mov     edi, [r13 + cdb.arena_at]
    lea     rdi, [r13 + rdi + 8]
    xor     r9d, r9d
    cmp     ecx, CDB_G_COMMAND
    je      .table_for_commands
    ja      .table_for_distances
    lea     rsi, [rel cdb_plain]
    cmp     ecx, CDB_G_LITERAL
    jne     .table_found
    movzx   eax, byte [r13 + cdb.modes]
    shl     eax, 10
    lea     rsi, [rel br_literals]
    add     rsi, rax
    cmp     dword [r13 + cdb.codes], 1
    setne   r9b
.table_found:
    ret
.table_for_commands:
    lea     rsi, [rel cdb_commands]
    ret
.table_for_distances:
    lea     rsi, [r13 + cdb.distances_of]
    inc     r9d
    ret

; -----------------------------------------------------------------------------
; .build4, .build8: the table of a prefix code (3.2) with entries of 4 or of 8 octets, from cdb.lists and cdb.counts. rdi =
;   the table, rsi = the symbols' entries without their codes' lengths, r8d = the bits the first table is read by ->
;   eax = the entries it has, second tables included. The code is whole: its lengths spend all of the space, which the
;   callers have made sure of. Clobbers rcx, rdx, r9-r12, r15, xmm0, xmm1; keeps rdi, rsi, r8.
;
;   As compress/coding_deflate.asm's .build: made as if it were read by one bit, then by two and so on, each length's codes
;   one entry each, and what is there doubled for the next. Which entry the next code has: codes of one length follow each
;   other as numbers, and the table's index has their first bit lowest; so where a number's step turns its lowest ones to
;   zeros and the next zero to a one, the same happens at the index's upper end.
; -----------------------------------------------------------------------------
; CDB_NEXT_CODE: r9d = the number of a code of r11d's length (r11d = 2^length), r10d = its index -> those of the next. After
; the last code of all r9d is r11d. Clobbers rax, rcx, rdx.
%macro CDB_NEXT_CODE 0
    inc     r9d
    bsf     ecx, r9d                        ; the zeros it ends in now: so many ones are gone
    mov     eax, r11d
    shr     eax, 1
    shr     eax, cl
    mov     edx, r11d
    sub     edx, eax
    xor     r10d, edx
%endmacro
; CDB_BUILD name, an entry's octets, a register for one, another, what a bit of a code's length adds to an entry: 0x101 for
; those that also say where the extra bits begin
%macro CDB_BUILD 5
%1:
    push    rbx
    push    rbp
    push    r14
    xor     r9d, r9d
    xor     r10d, r10d
    mov     ebx, 1                          ; the length
    mov     r11d, 2
%{1}_length:
    movzx   r12d, word [r13 + cdb.counts + rbx * 2]
    test    r12d, r12d
    jz      %{1}_longer
    mov     r14d, ebx                       ; its list's head
    imul    r15d, ebx, %5
%{1}_symbol:
    movzx   r14d, word [r13 + cdb.lists + r14 * 2]
    mov     %3, [rsi + r14 * %2 - 16 * %2]
    add     %3, %4
    mov     [rdi + r10 * %2], %3
    CDB_NEXT_CODE
    dec     r12d
    jnz     %{1}_symbol
    cmp     r9d, r11d
    je      %{1}_last
%{1}_longer:
    add     r9d, r9d
    cmp     ebx, r8d
    jae     %{1}_seconds
    inc     ebx
    imul    ecx, r11d, %2
    call    .double
    add     r11d, r11d
    jmp     %{1}_length
%{1}_last:
    ; all codes have their entries: doubled up to the size it is read by
    cmp     ebx, r8d
    jae     %{1}_whole
    inc     ebx
    imul    ecx, r11d, %2
    call    .double
    add     r11d, r11d
    jmp     %{1}_last
%{1}_whole:
    mov     eax, r11d
    jmp     %{1}_return
%{1}_seconds:
    ; codes of more bits: for each beginning a second table behind what is there, read by as many bits as its longest code
    ; has beyond the first table's
    mov     ebp, r11d                       ; the entries in use
    mov     dword [r13 + cdb.prefix], -1
%{1}_second_length:
    inc     ebx
    add     r11d, r11d
    movzx   r12d, word [r13 + cdb.counts + rbx * 2]
    test    r12d, r12d
    jz      %{1}_second_longer
    mov     r14d, ebx
%{1}_second_symbol:
    mov     ecx, r8d
    mov     edx, 1
    shl     edx, cl
    dec     edx
    and     edx, r10d
    cmp     edx, [r13 + cdb.prefix]
    je      %{1}_second_entry
    mov     [r13 + cdb.prefix], edx
    mov     [r13 + cdb.second], ebp
    ; its bits: as many as the codes left fill, those of this length first, then the longer ones
    mov     ecx, ebx
    sub     ecx, r8d
    mov     eax, r12d
%{1}_second_size:
    mov     r15d, 1
    shl     r15d, cl
    cmp     eax, r15d
    jae     %{1}_second_sized
    inc     ecx
    lea     r15d, [r8 + rcx]
    movzx   r15d, word [r13 + cdb.counts + r15 * 2]
    lea     eax, [r15 + rax * 2]
    jmp     %{1}_second_size
%{1}_second_sized:
    shl     ecx, 8
%if %2 == 4
    mov     eax, ebp
    shl     eax, 16
    lea     eax, [rax + rcx + CDB_E_RARE]
    or      eax, r8d
    mov     [rdi + rdx * 4], eax
%else
    or      ecx, r8d
    or      ecx, CDB_E_SECOND | CDB_E_RARE
    mov     [rdi + rdx * 8], ecx
    mov     [rdi + rdx * 8 + 4], ebp
%endif
    add     ebp, r15d
%{1}_second_entry:
    movzx   r14d, word [r13 + cdb.lists + r14 * 2]
    mov     ecx, ebx
    sub     ecx, r8d
    imul    r15d, ecx, %5
    add     %4, [rsi + r14 * %2 - 16 * %2]
    mov     eax, 1
    shl     eax, cl                         ; from one place of it to its next
    mov     ecx, r8d
    mov     edx, r10d
    shr     edx, cl
    add     edx, [r13 + cdb.second]
%{1}_second_place:
    mov     [rdi + rdx * %2], %4
    add     edx, eax
    cmp     edx, ebp
    jb      %{1}_second_place
    CDB_NEXT_CODE
    dec     r12d
    jnz     %{1}_second_symbol
    cmp     r9d, r11d
    je      %{1}_second_last
%{1}_second_longer:
    add     r9d, r9d
    jmp     %{1}_second_length
%{1}_second_last:
    mov     eax, ebp
%{1}_return:
    pop     r14
    pop     rbp
    pop     rbx
    ret
%endmacro
    CDB_BUILD .build4, 4, eax, r15d, 1
    CDB_BUILD .build8, 8, rax, r15, 0x101

; .double: rdi = a table, ecx = its octets so far (8, 16, ...) -> the same again behind them. Clobbers rax, rdx, xmm0, xmm1.
.double:
    lea     rax, [rdi + rcx]
    cmp     ecx, 16
    jbe     .double_little
    xor     edx, edx
.double_step:
    movdqu  xmm0, [rdi + rdx]
    movdqu  xmm1, [rdi + rdx + 16]
    movdqu  [rax + rdx], xmm0
    movdqu  [rax + rdx + 16], xmm1
    add     edx, 32
    cmp     edx, ecx
    jb      .double_step
    ret
.double_little:
    movdqu  xmm0, [rdi]                     ; (8 octets, or 16: what is written past them is written again)
    movdqu  [rax], xmm0
    ret
.end:

; -----------------------------------------------------------------------------
; ha_coding_brotli_room: -> rax = the octets of memory a decoder for br begins with. A leaf: clobbers nothing else.
; -----------------------------------------------------------------------------
global ha_coding_brotli_room:function hidden (ha_coding_brotli_room.end - ha_coding_brotli_room)
align 16
ha_coding_brotli_room:
    mov     eax, cdb_size + CDB_ARENA_FIRST + CDB_LEAD + CDB_WINDOW_FIRST + CD_SLACK
    ret
.end:

; -----------------------------------------------------------------------------
; ha_coding_brotli_init: rdi = memory of ha_coding_brotli_room octets or more, its cd zeros but for .coding, .room and
;   .wanted -> the decoder begun in all of it. What there is beyond the least goes to the arena first, until that has
;   CDB_ARENA_LARGE, then to the window, as .more_room and .move part it: so a body like the one that a kept block
;   grew for asks for nothing (.arena_full sees to those whose codes take more). Clobbers rax, rcx, rsi, xmm0.
; -----------------------------------------------------------------------------
global ha_coding_brotli_init:function hidden (ha_coding_brotli_init.end - ha_coding_brotli_init)
align 16
ha_coding_brotli_init:
    mov     rax, [rdi + cd.room]
    mov     [rdi + cd.wanted], rax          ; (the window is all that is left: it cannot be carried into less)
    lea     rcx, [rax - (cdb_size + CDB_LEAD + CDB_WINDOW_FIRST + CD_SLACK)]        ; the arena's at the most,
    and     rcx, -64                        ;  CDB_ARENA_FIRST at the least
    cmp     rcx, CDB_ARENA_LARGE
    jbe     .arena
    mov     ecx, CDB_ARENA_LARGE
.arena:
    add     ecx, cdb.arena
    mov     [rdi + cdb.arena_end], ecx
    add     ecx, CDB_LEAD
    mov     [rdi + cd.window], rcx
    sub     rax, rcx
    sub     rax, CD_SLACK
    mov     [rdi + cd.window_size], rax
    pxor    xmm0, xmm0
%assign cdb_i CDB_LEAD
%rep CDB_LEAD / 16                          ; the octets "before the stream" are zeros (7.1)
    movdqu  [rdi + rcx - cdb_i], xmm0
  %assign cdb_i cdb_i - 16
%endrep
    xor     eax, eax
    mov     [rdi + cdb.reach], eax
    mov     [rdi + cdb.last], eax
    mov     [rdi + cdb.left], rax
    mov     [rdi + cdb.distance_params], eax
    mov     [rdi + cdb.want_arena], eax
    mov     [rdi + cdb.modes], al
    mov     dword [rdi + cdb.arena_at], cdb.arena
    mov     dword [rdi + cdb.roots], CDB_PLAIN_ROOT * 0x010101 | CDB_LITERAL_ROOT << 24
    mov     word [rdi + cdb.roots + CDB_G_COMMAND], CDB_COMMAND_ROOT | CDB_DISTANCE_ROOT << 8
    mov     dword [rdi + cdb.last_distances], cdb.ring + 8 * CDB_RING
    lea     rsi, [rel cdb_first_distances]
    movdqu  xmm0, [rsi]
    movdqu  [rdi + cdb.ring + 8 * CDB_RING], xmm0
    movdqu  xmm0, [rsi + 16]
    movdqu  [rdi + cdb.ring + 8 * CDB_RING + 16], xmm0
    lea     rsi, [rel cdb_masks]
    xor     ecx, ecx
.mask:
    movdqu  xmm0, [rsi + rcx]
    movdqu  [rdi + cdb.masks + rcx], xmm0
    add     ecx, 16
    cmp     ecx, 64 * 8
    jb      .mask
    ret
.end:

; -----------------------------------------------------------------------------
; ha_coding_brotli_move: rdi = memory, rsi = its octets, cd.wanted of the decoder rdx at the least; they do not overlap ->
;   the decoder carried there, its arena and its window as large as it had asked for or larger. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
global ha_coding_brotli_move:function hidden (ha_coding_brotli_move.end - ha_coding_brotli_move)
align 16
ha_coding_brotli_move:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rdi
    mov     r14, rsi
    mov     r13, rdx
    mov     rsi, rdx
    mov     edx, [r13 + cdb.arena_at]
    call    ha_coding_copy                  ; all but what the arena has free, and the window
    mov     ecx, [r13 + cdb.arena_end]
    mov     eax, [r13 + cdb.want_arena]
    add     eax, cdb.arena
    cmp     eax, ecx
    cmovb   eax, ecx
    mov     [r12 + cdb.arena_end], eax
    lea     rbx, [rax + CDB_LEAD]           ; the window's place
    mov     rcx, [r13 + cd.window_size]
    mov     rdx, [r13 + cd.pos]
    mov     rax, [r13 + cd.total]
    cmp     rax, [r13 + cd.from]
    jne     .round
    ; it did not go round yet: all the room there is, but not more than two laps, nor than the largest window needs (as .wbits
    ; has it)
    mov     rcx, r14
    sub     rcx, rbx
    sub     rcx, CD_SLACK
    mov     eax, [r13 + cdb.reach]
    test    eax, eax
    jz      .sized                          ; (its size is not read yet)
    lea     rax, [rax * 2 + CDB_BEHIND]
    mov     esi, CDB_WINDOW_FIRST
    cmp     rax, rsi
    cmovb   rax, rsi
    mov     esi, CDB_WINDOW_MOST
    cmp     rax, rsi
    cmova   rax, rsi
    cmp     rcx, rax
    cmova   rcx, rax
    jmp     .sized
.round:
    ; it did: what lies behind .pos is the last lap's, and its places stay as they are
    lea     rdx, [rcx + CD_SLACK]
.sized:
    mov     [r12 + cd.window], rbx
    mov     [r12 + cd.window_size], rcx
    mov     [r12 + cd.room], r14
    lea     rax, [rbx + rcx + CD_SLACK]
    mov     [r12 + cd.wanted], rax
    ; the addresses of the literals' tables
    mov     rax, r12
    sub     rax, r13
    xor     ecx, ecx
.context:
    add     [r12 + cdb.contexts + rcx * 8], rax
    inc     ecx
    cmp     ecx, CDB_CONTEXTS
    jb      .context
    lea     rdi, [r12 + rbx - CDB_LEAD]
    mov     rsi, [r13 + cd.window]
    lea     rsi, [r13 + rsi - CDB_LEAD]
    add     rdx, CDB_LEAD
    call    ha_coding_copy
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:
