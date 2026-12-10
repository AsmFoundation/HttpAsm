; =============================================================================
; qpack/qpack.asm - QPACK (RFC 9204; M4 step 7a): HTTP/3's field compression, the decoder's half - field sections to
; fields against a dynamic table the peer's encoder fills through its encoder stream (include/qpack/qpack.inc). Sans-
; I/O like the rest of the core: the caller owns every byte of memory, nothing is allocated.
;
; The encoder stream (httpasm_qpack_decoder_feed): instructions applied whole, in order - Set Dynamic Table Capacity
; (at most the capacity this side advertised: RFC9204-4.3.1-3#2), Insert With Name Reference (a static name, or a live
; dynamic entry's by its relative index), Insert With Literal Name, Duplicate. An entry larger than the capacity is
; refused (RFC9204-3.2.2-2#2), as is a reference to an entry evicted or never inserted (RFC9204-2.2.3-2) and an
; invalid static index (RFC9204-3.1-4#2); duplicates of an entry are no error (RFC9204-3.2-2). A new entry evicts the
; oldest until the table fits (the encoder answers for evicting only what may be: RFC 9204 2.1.1), and a name or entry
; it references that its own insertion evicts is copied before the eviction (RFC 9204 3.2.2). An instruction is
; measured before anything in it is decoded: one not yet whole waits - the octets before it are reported taken, and
; giving it again costs only its integers, so an encoder stream that arrives an octet at a time costs no more than one
; that arrives whole - and one whose declared strings could never fit the table is refused before they come (a
; Huffman string may be longer than what it decodes to: the caller holds at most about four tables' worth of one).
;
; Field sections (httpasm_qpack_decode): the prefix's Required Insert Count decoded per RFC 9204 4.5.1.1 (one no
; encoder could send refused: RFC9204-4.5.1.1-8) and its Base (a Sign bit with RIC <= Delta Base refused:
; RFC9204-4.5.1.2-5#2); a section needing entries not inserted yet waits, its stream counted as blocked up to the
; SETTINGS_QPACK_BLOCKED_STREAMS this side advertised (one more is an error: RFC9204-2.1.2-4#2); then the field lines,
; in order (RFC9204-2.2-2): indexed (static, dynamic relative to the Base, post-Base), literal with a name reference
; (static, dynamic, post-Base) and literal with a literal name. A dynamic reference evicted or at or past the
; Required Insert Count is an error (RFC9204-2.2.3-1, RFC9204-2.2.1-3#1), as is a Required Insert Count larger than
; the largest reference needs (RFC9204-2.2.1-3#2's MAY, taken: such a section could only block a stream for nothing),
; and an invalid static index (RFC9204-3.1-4#1). The 'N' bit is kept on the record as
; HTTPASM_FIELD_FLAG_NEVER_INDEXED, so a forwarder keeps the field literal (RFC 9204 4.5.4, 7.1.3). Output as HPACK's
; decoder writes it (hpack/hpack.asm): static text pointed at, everything else copied into the caller's space - a later
; instruction may evict an entry a record came from - and once the output is full the rest only measured, at a
; constant cost per octet (an amplification attack's references cost what any octet does).
;
; Integers of up to 62 bits are read everywhere (RFC9204-4.1.1-2), string lengths included (HPACK's reader stops at
; 32: QPACK's strings share only its octet decoder, ha_hpack_string_at). One past that, in a field section, is a value
; this decoder cannot decode: a stream error, the table untouched (RFC9204-7.4-3, -HTTPASM_ERROR_QPACK_TOO_LARGE, as
; is a section of 2 GiB or more, whose strings could decode past the records' 32-bit lengths); on the encoder stream,
; a connection error like any refusal there.
;
; The decoder stream: after a section that referenced the dynamic table a Section Acknowledgment is queued
; (RFC9204-2.2.2.1-1); httpasm_qpack_decoder_cancel queues a Stream Cancellation (omitted when the table's maximum is
; 0: RFC9204-2.2.2.2-1's MAY); httpasm_qpack_decoder_drain hands the queue over with an Insert Count Increment for the
; entries the encoder does not know were received (RFC 9204 4.4.3), so it can evict them.
;
; After a connection error the decoder takes nothing more (QD_BROKEN): its table may no longer be the peer's.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "qpack/qpack.inc"

extern ha_hpack_string_at                   ; hpack/hpack.asm: a string literal's octets after its length
extern ha_octets_equal                      ; hpack/hpack.asm: repe cmpsb's ZF, eight octets a compare (M4 step 10f)
extern ha_huff_code                         ; hpack/hpack.asm's generated/huffman.inc: each symbol's code (dd)
extern ha_huff_length                       ; ... and its length in bits (db)

section .rodata
%include "generated/qpack.inc"              ; ha_qpack_static, ha_qpack_by_id(_list), ha_qpack_text

section .text

; The encoder's header keeps the decoder's offsets for every field the table's code reads (qpack.inc): checked here, as
; the file assembles - a TIMES of a negative count is an error, of 0 nothing - since NASM's %if cannot read struc
; offsets.
%macro QP_SAME_OFFSET 1
    times -((qpenc.%1 - qpdec.%1) * (qpenc.%1 - qpdec.%1)) db 0
%endmacro
QP_SAME_OFFSET size
QP_SAME_OFFSET capacity
QP_SAME_OFFSET data_cap
QP_SAME_OFFSET ring_mask
QP_SAME_OFFSET first
QP_SAME_OFFSET end
QP_SAME_OFFSET ring_offset
QP_SAME_OFFSET data_offset
QP_SAME_OFFSET flags
QP_SAME_OFFSET inserted
QP_SAME_OFFSET dropped
QP_SAME_OFFSET known
QP_SAME_OFFSET queue_length

QP_TRUNCATED            equ -1              ; qp_int, qp_string: the input ends inside it
QP_TOO_LARGE            equ -2              ; qp_int, qp_string: an integer past 2^62 - 1, or past 9 continuation octets
QP_SECTION_MAX          equ 0x80000000      ; a field section this long or longer is refused as too large: its strings
                                            ; could decode past 2^32 - 1 octets (Huffman's shortest code is 5 bits)

; -----------------------------------------------------------------------------
; qp_int: an integer with an N-bit prefix (RFC 9204 4.1.1, RFC 7541 5.1's encoding), of up to 62 bits
; (RFC9204-4.1.1-2: HPACK's own reader stops at 32).
;   In: r12 = its first octet (the prefix's bits are its low N), r13 = the input's end, ecx = 2^N - 1.
;   Out: rax = the value (0 to 2^62 - 1), r12 past it; or rax = QP_TRUNCATED (the input ends inside it: r12 then
;   undefined) or QP_TOO_LARGE (past 2^62 - 1, or a tenth continuation octet: leading zero octets are allowed, up to
;   the nine that 62 bits can need). Clobbers rcx, rdx, r8 and the flags; keeps r9-r11.
; -----------------------------------------------------------------------------
align 16
qp_int:
    cmp     r12, r13
    jae     .truncated
    movzx   eax, byte [r12]
    inc     r12
    and     eax, ecx
    cmp     eax, ecx
    jb      .done                           ; it fits the prefix
    xor     edx, edx                        ; the next 7 bits' shift
.more:
    cmp     r12, r13
    jae     .truncated
    movzx   r8d, byte [r12]
    inc     r12
    mov     ecx, edx
    add     edx, 7
    cmp     ecx, 63
    jae     .too_large                      ; a tenth continuation octet
    test    r8d, 0x80
    jz      .last
    and     r8d, 0x7F
    shl     r8, cl
    add     rax, r8                         ; (at most 2^63 + 254 after nine: no carry out of bit 63)
    jmp     .more
.last:
    shl     r8, cl
    add     rax, r8
    mov     r8, 0x3FFFFFFFFFFFFFFF
    cmp     rax, r8
    ja      .too_large
.done:
    ret
.truncated:
    mov     rax, QP_TRUNCATED
    ret
.too_large:
    mov     rax, QP_TOO_LARGE
    ret

; -----------------------------------------------------------------------------
; qp_int_write: an integer with an N-bit prefix, written (the decoder stream's instructions).
;   In: rdi = where, al = the first octet's pattern (its low N bits 0), ecx = 2^N - 1, rdx = the value.
;   Out: rdi past it (at most 10 octets for a value below 2^64 with N >= 6: HA_QPACK_INSTRUCTION). Clobbers rax, rdx
;   and the flags; keeps rcx.
; -----------------------------------------------------------------------------
align 16
qp_int_write:
    cmp     rdx, rcx
    jae     .long
    or      al, dl                          ; it fits the prefix
    mov     [rdi], al
    inc     rdi
    ret
.long:
    or      al, cl                          ; the prefix all ones, the rest 7 bits an octet, low bits first
    mov     [rdi], al
    inc     rdi
    sub     rdx, rcx
.more:
    cmp     rdx, 0x80
    jb      .last
    mov     eax, edx
    or      al, 0x80                        ; more follow
    mov     [rdi], al
    inc     rdi
    shr     rdx, 7
    jmp     .more
.last:
    mov     [rdi], dl
    inc     rdi
    ret

; -----------------------------------------------------------------------------
; qp_string: a string literal (RFC 9204 4.1.2): an H bit above an N-bit prefix of its length (up to 62 bits), then the
; octets, raw or Huffman-coded, decoded into rdi[0..r9) by HPACK's string decoder.
;   In: r12 = its first octet, r13 = the input's end, ecx = 2^N - 1, rdi = where it goes, r9 = the room (0: only check
;   and measure it).
;   Out: rax = its decoded length (past r9: only r9 octets written, and within r9 octets past the length may be
;   written: hp_string's contract), r12 past it; or a negative rax: QP_TOO_LARGE (a length past 2^62 - 1), QP_TRUNCATED
;   or -HTTPASM_ERROR_HPACK_TRUNCATED (it ends past r13), -HTTPASM_ERROR_HPACK_HUFFMAN (EOS in it, or bad padding).
;   Clobbers rcx, rdx, rsi, rdi, r8-r11 and the flags; keeps rbx, rbp, r13-r15.
; -----------------------------------------------------------------------------
align 16
qp_string:
    cmp     r12, r13
    jae     .truncated                      ; not even the length's first octet
    movzx   r10d, byte [r12]
    lea     eax, [rcx + 1]
    and     r10d, eax                       ; H: the bit above the prefix
    jz      .raw
    mov     r10d, 0x80                      ; hp_string's body reads H at bit 7
.raw:
    call    qp_int                          ; (keeps r9, r10)
    test    rax, rax
    js      .out
    jmp     ha_hpack_string_at              ; (its ret is ours)
.truncated:
    mov     rax, QP_TRUNCATED
.out:
    ret

; -----------------------------------------------------------------------------
; qf_whole: an encoder instruction's string literal measured without decoding it - whole in the input or not, and
; refused when no string of its declared length could decode into the room: raw, a length past the room; Huffman, past
; 4 * room + 1 (a code is at most 30 bits and the padding at most 7, so a string that fits has 8 * length - 7 <=
; 30 * room). Measuring first is what keeps a partial instruction cheap: given again with more, only its integers are
; read again, never its strings.
;   In: r12 = its first octet (r13 when nothing of it has come), r13 = the input's end, ecx = 2^N - 1 (the length's
;   prefix; H is the bit above it), r9 = the room.
;   Out: eax = 0 (whole: rdx = past it), 1 (not whole yet) or -1 (refused: the length past the room's bound, or past
;   2^62 - 1). r12 unchanged. Clobbers rcx, rdx, r8, r10, r11 and the flags.
; -----------------------------------------------------------------------------
align 16
qf_whole:
    cmp     r12, r13
    jae     .wait
    mov     r10, r12                        ; given back whatever the answer
    movzx   r11d, byte [r12]
    lea     eax, [rcx + 1]
    and     r11d, eax                       ; H
    call    qp_int
    mov     r8, r12                         ; past the length (when it was whole)
    mov     r12, r10
    test    rax, rax
    js      .int
    mov     rdx, r9                         ; the longest raw string that can fit
    test    r11d, r11d
    jz      .bound
    lea     rdx, [r9 * 4 + 1]               ; the longest Huffman string that can
.bound:
    cmp     rax, rdx
    ja      .refused
    mov     rdx, r13
    sub     rdx, r8                         ; the octets after the length
    cmp     rax, rdx
    ja      .wait
    lea     rdx, [r8 + rax]
    xor     eax, eax
    ret
.int:
    cmp     rax, QP_TRUNCATED
    jne     .refused                        ; past 62 bits: no string of it fits
.wait:
    mov     eax, 1
    ret
.refused:
    mov     eax, -1
    ret

; -----------------------------------------------------------------------------
; qp_static: an entry of the static table (RFC 9204 Appendix A, generated/qpack.inc).
;   In: rax = the index. Out: CF clear and rsi = name, ecx = its length, rdx = value, r8d = its length, r9d = the
;   field id; or CF set for an index past the table (0 to 98 only). Clobbers rax, r11.
; -----------------------------------------------------------------------------
align 16
qp_static:
    cmp     rax, HA_QPACK_STATIC_COUNT
    jae     .bad
    shl     rax, 4                          ; 16 octets an entry, from index 0
    lea     r11, [rel ha_qpack_static]
    add     rax, r11
    lea     r11, [rel ha_qpack_text]
    mov     esi, [rax]
    add     rsi, r11
    mov     edx, [rax + 4]
    add     rdx, r11
    movzx   ecx, word [rax + 8]
    movzx   r8d, word [rax + 10]
    movzx   r9d, byte [rax + 12]
    clc                                     ; (add may have set it)
    ret
.bad:
    stc
    ret

; -----------------------------------------------------------------------------
; qd_entry: a live dynamic entry by its absolute index (the caller checked .dropped <= index < .inserted).
;   In: rbx = decoder, rax = the absolute index. Out: rsi = name, ecx = its length, rdx = value, r8d = its length,
;   r9d = the field id - valid until the table changes. Clobbers rax, r11 and the flags; keeps rdi.
; -----------------------------------------------------------------------------
align 16
qd_entry:
    mov     r11d, [rbx + qpdec.ring_mask]
    and     rax, r11
    mov     r11d, [rbx + qpdec.ring_offset]
    add     r11, rbx
    mov     eax, [r11 + rax * 4]            ; its offset in the data area
    mov     r11d, [rbx + qpdec.data_offset]
    add     r11, rbx
    add     r11, rax                        ; the entry
    mov     ecx, [r11]
    mov     r8d, [r11 + 4]
    mov     r9d, [r11 + 8]
    lea     rsi, [r11 + HA_QPACK_ENTRY_HEADER]
    lea     rdx, [rsi + rcx]
    ret

; -----------------------------------------------------------------------------
; qd_relative: an encoder instruction's relative index (RFC 9204 3.2.5: 0 is the most recently inserted entry) as an
; absolute one.
;   In: rbx = decoder, rax = the relative index. Out: CF clear and rax = the absolute index of a live entry; or CF set
;   when none is there (evicted, or never inserted: RFC9204-2.2.3-2). Clobbers rcx.
; -----------------------------------------------------------------------------
align 16
qd_relative:
    mov     rcx, [rbx + qpdec.inserted]
    sub     rcx, [rbx + qpdec.dropped]      ; live entries
    cmp     rax, rcx
    jae     .bad
    mov     rcx, [rbx + qpdec.inserted]
    dec     rcx
    sub     rcx, rax
    mov     rax, rcx
    clc
    ret
.bad:
    stc
    ret

; -----------------------------------------------------------------------------
; qd_evict_to: evicts the oldest entries until the table's size is at most esi (RFC 9204 3.2.2). Eviction only moves
; .first and .dropped: the data stays until a compaction or an append reuses it. An emptied table starts its data area
; over, so a table that empties often never compacts.
;   In: rbx = decoder, esi = the size to reach. Clobbers rax, rcx, rdx, r8 and the flags.
; -----------------------------------------------------------------------------
align 16
qd_evict_to:
.loop:
    cmp     [rbx + qpdec.size], esi
    jbe     .done
    mov     rax, [rbx + qpdec.dropped]      ; the oldest's absolute index
    mov     ecx, [rbx + qpdec.ring_mask]
    and     rax, rcx
    mov     ecx, [rbx + qpdec.ring_offset]
    add     rcx, rbx
    mov     eax, [rcx + rax * 4]            ; its data offset
    mov     edx, [rbx + qpdec.data_offset]
    add     rdx, rbx
    mov     ecx, [rdx + rax]                ; name + value lengths
    add     ecx, [rdx + rax + 4]
    lea     r8d, [rax + rcx + HA_QPACK_ENTRY_HEADER]
    mov     [rbx + qpdec.first], r8d        ; the next oldest starts after it
    add     ecx, HA_QPACK_ENTRY_OVERHEAD
    sub     [rbx + qpdec.size], ecx
    inc     qword [rbx + qpdec.dropped]
    jmp     .loop
.done:
    mov     rax, [rbx + qpdec.dropped]
    cmp     rax, [rbx + qpdec.inserted]
    jne     .out
    ; (Without this - mutation testing's D21 of step 7a - the next insertion finds its room by a compaction instead:
    ; every field, table and error comes out the same; only the compactions it spares tell them apart.)
    mov     dword [rbx + qpdec.first], 0    ; empty: the data area starts over
    mov     dword [rbx + qpdec.end], 0
.out:
    ret

; -----------------------------------------------------------------------------
; qd_compact: moves the live entries to the data area's front, and their ring offsets with them. Never called with
; them at the front already (.first 0): the live data is then at most the table's size, so qd_reserve finds room
; without it - and were it called, every move would be by 0, a slow no-op rather than a fault.
;   In: rbx = decoder. Clobbers rax, rcx, rdx, rsi, rdi, r8 and the flags.
; -----------------------------------------------------------------------------
align 16
qd_compact:
    mov     r8d, [rbx + qpdec.first]
    mov     edi, [rbx + qpdec.data_offset]
    add     rdi, rbx
    lea     rsi, [rdi + r8]
    mov     ecx, [rbx + qpdec.end]
    sub     ecx, r8d
    rep     movsb                           ; forward is safe: the destination is below the source
    sub     [rbx + qpdec.end], r8d
    mov     dword [rbx + qpdec.first], 0
    mov     rax, [rbx + qpdec.dropped]      ; every live entry's offset moves down with it
    mov     ecx, [rbx + qpdec.ring_offset]
    add     rcx, rbx
.offset:
    cmp     rax, [rbx + qpdec.inserted]
    jae     .done
    mov     edx, [rbx + qpdec.ring_mask]
    and     rdx, rax
    sub     [rcx + rdx * 4], r8d
    inc     rax
    jmp     .offset
.done:
    ret

; -----------------------------------------------------------------------------
; qd_reserve: room for esi octets at the data area's end, compacting when they do not fit. After a compaction at least
; .max_capacity + 64 octets are free (the live entries' data is at most the table's size), and esi is at most the
; capacity less 20 (a placed entry fits the table): room is always found.
;   In: rbx = decoder, esi = octets. Out: rax = where they go. Clobbers rcx, rdx, rsi, rdi, r8 and the flags.
; -----------------------------------------------------------------------------
align 16
qd_reserve:
    mov     eax, [rbx + qpdec.data_cap]
    sub     eax, [rbx + qpdec.end]
    cmp     eax, esi
    jae     .room
    call    qd_compact
.room:
    mov     eax, [rbx + qpdec.data_offset]
    add     rax, rbx
    mov     ecx, [rbx + qpdec.end]
    add     rax, rcx
    ret

; -----------------------------------------------------------------------------
; qd_commit: the entry whose name and value qd_reserve's caller wrote after the 12-octet header becomes the newest
; (absolute index .inserted), then older entries are evicted until the table fits its capacity (the new one was
; checked to fit: it survives). Its ring slot is free: the ring has more slots than the table can hold entries, plus
; this one before the eviction.
;   In: rbx = decoder, ecx = name length, edx = value length, esi = field id.
;   Clobbers rax, rcx, rdx, rsi, rdi, r8 and the flags.
; -----------------------------------------------------------------------------
align 16
qd_commit:
    mov     edi, [rbx + qpdec.data_offset]
    add     rdi, rbx
    mov     eax, [rbx + qpdec.end]
    add     rdi, rax
    mov     [rdi], ecx
    mov     [rdi + 4], edx
    mov     [rdi + 8], esi
    mov     rsi, [rbx + qpdec.inserted]
    mov     r8d, [rbx + qpdec.ring_mask]
    and     rsi, r8
    mov     r8d, [rbx + qpdec.ring_offset]
    add     r8, rbx
    mov     [r8 + rsi * 4], eax
    inc     qword [rbx + qpdec.inserted]
    lea     eax, [rax + rcx + HA_QPACK_ENTRY_HEADER]
    add     eax, edx
    mov     [rbx + qpdec.end], eax
    add     ecx, edx
    add     ecx, HA_QPACK_ENTRY_OVERHEAD
    add     [rbx + qpdec.size], ecx
    mov     esi, [rbx + qpdec.capacity]
    jmp     qd_evict_to

; -----------------------------------------------------------------------------
; qd_queue: a decoder instruction - an integer after its pattern bits - appended to the decoder stream's queue.
;   In: rbx = decoder, al = the pattern (the prefix's bits 0), ecx = 2^N - 1, rdx = the value.
;   Out: eax = 0, or -HTTPASM_ERROR_QPACK_LIMIT (no room for the longest instruction: the caller did not drain the
;   queue - nothing queued). Clobbers rcx, rdx, rdi and the flags.
; -----------------------------------------------------------------------------
align 16
qd_queue:
    mov     edi, [rbx + qpdec.queue_length]
    cmp     edi, HA_QPACK_QUEUE - HA_QPACK_INSTRUCTION
    ja      .full
    add     rdi, rbx
    add     rdi, HA_QPACK_HEADER
    call    qp_int_write
    lea     rax, [rbx + HA_QPACK_HEADER]
    sub     rdi, rax
    mov     [rbx + qpdec.queue_length], edi
    xor     eax, eax
    ret
.full:
    mov     eax, -HTTPASM_ERROR_QPACK_LIMIT
    ret

; -----------------------------------------------------------------------------
; The blocked streams: HA_QPACK_BLOCKED_RECORD octets each - dq the stream, dq the Required Insert Count its section
; waits for -, the first .blocked_count of the array.
;
; qd_blocked_find: a stream's slot among the blocked ones.
;   In: rbx = decoder, rdx = the stream. Out: eax = its slot, or -1. Clobbers rcx, r8 and the flags.
; qd_blocked_remove: a slot leaves the blocked streams (the last one takes its place: their order means nothing).
;   In: rbx = decoder, eax = the slot. Keeps eax; clobbers rcx, r8, xmm0 and the flags.
; qd_blocked_prune: every stream whose section waits no more - its Required Insert Count reached by the Insert Count -
;   leaves the blocked streams: it is not blocked (RFC 9204 2.2.1: "the stream becomes unblocked" when the Insert Count
;   reaches it), whether or not its section was given again yet. Without this, a stream the caller had not retried
;   yet would still count against SETTINGS_QPACK_BLOCKED_STREAMS while the encoder, told of the insertions, rightly
;   counts it no more - and a correct encoder's next blocking section would read as one too many (the encoder's
;   random connections found it: QpackEncoderTests.RoundTripsRandomConnections).
;   In: rbx = decoder. Clobbers rax, rcx, rdx, r8 and the flags.
; -----------------------------------------------------------------------------
align 16
qd_blocked_find:
    mov     r8d, [rbx + qpdec.blocked_offset]
    add     r8, rbx
    xor     eax, eax
.loop:
    cmp     eax, [rbx + qpdec.blocked_count]
    jae     .none
    mov     rcx, rax
    shl     rcx, 4
    cmp     [r8 + rcx], rdx
    je      .found
    inc     eax
    jmp     .loop
.none:
    mov     eax, -1
.found:
    ret

align 16
qd_blocked_remove:
    mov     r8d, [rbx + qpdec.blocked_offset]
    add     r8, rbx
    mov     ecx, [rbx + qpdec.blocked_count]
    dec     ecx
    mov     [rbx + qpdec.blocked_count], ecx
    shl     rcx, 4
    movdqu  xmm0, [r8 + rcx]                ; the last record
    mov     ecx, eax
    shl     rcx, 4
    movdqu  [r8 + rcx], xmm0
    ret

align 16
qd_blocked_prune:
    mov     rdx, [rbx + qpdec.inserted]
    xor     eax, eax                        ; the slot looked at
.loop:
    cmp     eax, [rbx + qpdec.blocked_count]
    jae     .done
    mov     r8d, [rbx + qpdec.blocked_offset]
    add     r8, rbx
    mov     ecx, eax
    shl     rcx, 4
    cmp     [r8 + rcx + 8], rdx
    ja      .keep                           ; still waits
    call    qd_blocked_remove               ; (the last record moves here: looked at next)
    jmp     .loop
.keep:
    inc     eax
    jmp     .loop
.done:
    ret

; -----------------------------------------------------------------------------
; qd_layout: a decoder's layout for a capacity and a count of blocked streams (qpack.inc's header).
;   In: edi = capacity, esi = blocked (both checked against their maximums). Out: rax = the octets in all, r8d = the
;   ring's offset, r9d = the blocked streams', r10d = the scratch area's, r11d = the data area's, ecx = the ring's
;   slots: a power of two above capacity / 32 + 1 (so it holds every entry the table can have and one more while an
;   insertion has not evicted yet). Clobbers rdx and the flags.
; -----------------------------------------------------------------------------
align 16
qd_layout:
    mov     eax, edi
    shr     eax, 5
    inc     eax                             ; capacity / 32 + 1 >= 1: bsr is defined
    bsr     ecx, eax
    mov     eax, 2
    shl     eax, cl
    mov     ecx, eax                        ; the slots
    mov     r8d, HA_QPACK_HEADER + HA_QPACK_QUEUE
    lea     r9d, [r8 + rcx * 4]             ; (8-aligned: 384 + a multiple of 8)
    mov     r10d, esi
    shl     r10, 4                          ; HA_QPACK_BLOCKED_RECORD octets a blocked stream
    add     r10, r9
    mov     r11d, edi
    lea     r11, [r10 + r11 + 7]
    and     r11, -8                         ; the data area 8-aligned
    mov     eax, edi
    lea     rax, [r11 + rax * 2 + 64]
    ret

; -----------------------------------------------------------------------------
; size_t httpasm_qpack_decoder_size(uint32_t capacity, uint32_t blocked)
;   The octets a decoder needs for the SETTINGS_QPACK_MAX_TABLE_CAPACITY and SETTINGS_QPACK_BLOCKED_STREAMS this side
;   advertises: 384 + the ring (4 octets a slot, about capacity / 8 at most) + 16 * blocked + capacity (scratch) +
;   2 * capacity + 64 (data). 0 past HTTPASM_QPACK_MAX_CAPACITY or HTTPASM_QPACK_MAX_BLOCKED.
; -----------------------------------------------------------------------------
global httpasm_qpack_decoder_size:function (httpasm_qpack_decoder_size.end - httpasm_qpack_decoder_size)
align 16
httpasm_qpack_decoder_size:
    xor     eax, eax
    cmp     edi, HTTPASM_QPACK_MAX_CAPACITY
    ja      .out
    cmp     esi, HTTPASM_QPACK_MAX_BLOCKED
    ja      .out
    call    qd_layout
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_qpack_decoder_init(void *memory, size_t size, uint32_t capacity, uint32_t blocked)
;   Makes memory (httpasm_qpack_decoder_size's octets at least) an empty decoder: its table's capacity 0 until the
;   encoder sets one (at most capacity), no entry, nothing blocked or queued. Returns 0, or -HTTPASM_ERROR_QPACK_LIMIT
;   (capacity or blocked past its maximum, or size too small: memory untouched).
; -----------------------------------------------------------------------------
global httpasm_qpack_decoder_init:function (httpasm_qpack_decoder_init.end - httpasm_qpack_decoder_init)
align 16
httpasm_qpack_decoder_init:
    cmp     edx, HTTPASM_QPACK_MAX_CAPACITY
    ja      .bad
    cmp     ecx, HTTPASM_QPACK_MAX_BLOCKED
    ja      .bad
    push    rbx
    mov     rbx, rdi                        ; memory
    push    rsi                             ; size
    mov     edi, edx
    mov     esi, ecx
    call    qd_layout                       ; rax = needed; r8d-r11d the offsets, ecx the slots
    pop     rdx                             ; size
    cmp     rdx, rax
    jb      .small
    pxor    xmm0, xmm0                      ; a clean header: every count and offset 0
    movdqu  [rbx], xmm0
    movdqu  [rbx + 16], xmm0
    movdqu  [rbx + 32], xmm0
    movdqu  [rbx + 48], xmm0
    movdqu  [rbx + 64], xmm0
    movdqu  [rbx + 80], xmm0
    movdqu  [rbx + 96], xmm0
    movdqu  [rbx + 112], xmm0
    mov     [rbx + qpdec.max_capacity], edi
    mov     eax, edi
    shr     eax, 5
    mov     [rbx + qpdec.max_entries], eax
    lea     eax, [rdi * 2 + 64]
    mov     [rbx + qpdec.data_cap], eax
    dec     ecx
    mov     [rbx + qpdec.ring_mask], ecx
    mov     [rbx + qpdec.ring_offset], r8d
    mov     [rbx + qpdec.blocked_offset], r9d
    mov     [rbx + qpdec.scratch_offset], r10d
    mov     [rbx + qpdec.data_offset], r11d
    mov     [rbx + qpdec.max_blocked], esi
    xor     eax, eax
    pop     rbx
    ret
.small:
    pop     rbx
.bad:
    mov     eax, -HTTPASM_ERROR_QPACK_LIMIT
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_qpack_decoder_feed(httpasm_qpack_decoder *decoder, const uint8_t *in, size_t length)
;   The peer's encoder stream (this file's header): every whole instruction applied, in order; returns the octets
;   taken - up to the first instruction not yet whole, which the caller gives again with what follows it - or
;   -HTTPASM_ERROR_QPACK_ENCODER_STREAM (an instruction refused: the decoder takes nothing more).
;
;   Registers: rbx the decoder, rbp the input's start, r12 the cursor, r13 the input's end, r14 the instruction's
;   start (what is taken when it is not whole), r15 the room its strings have.
; -----------------------------------------------------------------------------
F_NAME      equ 0       ; the new entry's name: the static table's text, or the scratch area (F_KIND 0)
F_VALUE     equ 8       ; its value, in the scratch area (F_KIND 0, 1)
F_REF       equ 16      ; the dynamic entry whose name (F_KIND 1) or whole entry (F_KIND 2) it takes
F_NLEN      equ 24
F_VLEN      equ 28
F_ID        equ 32
F_KIND      equ 36      ; 0: name at F_NAME; 1: the name of entry F_REF; 2: a duplicate of entry F_REF
F_FIRST     equ 40      ; the instruction's first octet
F_FRAME     equ 56      ; six pushes and 56: rsp 16-aligned for the calls

global httpasm_qpack_decoder_feed:function (httpasm_qpack_decoder_feed.end - httpasm_qpack_decoder_feed)
align 16
httpasm_qpack_decoder_feed:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, F_FRAME
    mov     rbx, rdi
    mov     rbp, rsi                        ; the input's start: the octets taken are counted from it
    mov     r12, rsi
    lea     r13, [rsi + rdx]
    test    dword [rbx + qpdec.flags], QD_BROKEN
    jnz     .refused
.next:
    mov     r14, r12                        ; this instruction's start: taken only once it is applied
    cmp     r12, r13
    jae     .taken
    movzx   eax, byte [r12]
    mov     [rsp + F_FIRST], eax
    test    al, 0x80
    jnz     .name_reference
    test    al, 0x40
    jnz     .literal_name
    test    al, 0x20
    jnz     .capacity

    ; Duplicate (000, a 5-bit relative index): the entry again, as the newest - no error however often it is there
    ; (RFC9204-3.2-2), and it fits: every live entry does.
    mov     ecx, 31
    call    qp_int
    test    rax, rax
    js      .int_failed
    call    qd_relative
    jc      .refused                        ; evicted, or never inserted (RFC9204-2.2.3-2)
    mov     [rsp + F_REF], rax
    mov     dword [rsp + F_KIND], 2
    call    qd_entry
    mov     [rsp + F_NLEN], ecx
    mov     [rsp + F_VLEN], r8d
    mov     [rsp + F_ID], r9d
    jmp     .insert

.name_reference:
    ; Insert With Name Reference (1, T, a 6-bit index): the name of a static entry (T = 1) or of a live dynamic one by
    ; its relative index, then the value (H, a 7-bit length).
    mov     ecx, 63
    call    qp_int
    test    rax, rax
    js      .int_failed
    test    dword [rsp + F_FIRST], 0x40
    jz      .dynamic_name
    call    qp_static
    jc      .refused                        ; past the static table (RFC9204-3.1-4#2)
    mov     [rsp + F_NAME], rsi
    mov     [rsp + F_NLEN], ecx
    mov     [rsp + F_ID], r9d
    mov     dword [rsp + F_KIND], 0
    jmp     .named
.dynamic_name:
    call    qd_relative
    jc      .refused                        ; evicted, or never inserted (RFC9204-2.2.3-2)
    mov     [rsp + F_REF], rax
    mov     dword [rsp + F_KIND], 1
    call    qd_entry
    mov     [rsp + F_NLEN], ecx
    mov     [rsp + F_ID], r9d
.named:
    ; The value's room: the capacity less the entry's 32 and its name - below 0, no value makes an entry that fits
    ; (RFC9204-3.2.2-2#2: refused before the value comes).
    mov     r15d, [rbx + qpdec.capacity]
    sub     r15, HA_QPACK_ENTRY_OVERHEAD
    mov     eax, [rsp + F_NLEN]
    sub     r15, rax
    js      .refused
    mov     ecx, 127
    mov     r9, r15
    call    qf_whole
    test    eax, eax
    jnz     .measured
    mov     edi, [rbx + qpdec.scratch_offset]
    add     rdi, rbx                        ; the value at the scratch area's start
    jmp     .value

.literal_name:
    ; Insert With Literal Name (01, H, a 5-bit length): the name, then the value (H, a 7-bit length) - both measured
    ; whole before either is decoded. Their room together: the capacity less the entry's 32 (below 0: no entry fits).
    mov     r15d, [rbx + qpdec.capacity]
    sub     r15, HA_QPACK_ENTRY_OVERHEAD
    js      .refused                        ; RFC9204-3.2.2-2#2
    mov     ecx, 31
    mov     r9, r15
    call    qf_whole                        ; the name
    test    eax, eax
    jnz     .measured
    mov     r12, rdx                        ; the value, after it
    mov     ecx, 127
    mov     r9, r15
    call    qf_whole
    mov     r12, r14                        ; back to the name
    test    eax, eax
    jnz     .measured
    mov     edi, [rbx + qpdec.scratch_offset]
    add     rdi, rbx
    mov     [rsp + F_NAME], rdi
    mov     r9, r15
    mov     ecx, 31
    call    qp_string
    test    rax, rax
    js      .refused                        ; a Huffman string with EOS or bad padding (whole: measured above)
    cmp     rax, r15
    ja      .refused                        ; decodes past the room (RFC9204-3.2.2-2#2)
    mov     [rsp + F_NLEN], eax
    sub     r15, rax                        ; the value's room: what the name left
    mov     rdi, [rsp + F_NAME]
    mov     esi, eax
    call    ha_field_lookup                 ; the known-field id, once per name
    mov     [rsp + F_ID], eax
    mov     dword [rsp + F_KIND], 0
    mov     rdi, [rsp + F_NAME]
    mov     eax, [rsp + F_NLEN]
    add     rdi, rax                        ; the value after the name

.value:
    ; The value (whole: measured), decoded into the scratch area at rdi within the room r15 (an exact check: the
    ; measurement's bound only refused what could never fit).
    mov     [rsp + F_VALUE], rdi
    mov     r9, r15
    mov     ecx, 127
    call    qp_string
    test    rax, rax
    js      .refused                        ; a Huffman string with EOS or bad padding
    cmp     rax, r15
    ja      .refused                        ; the entry would not fit (RFC9204-3.2.2-2#2)
    mov     [rsp + F_VLEN], eax

.insert:
    ; Placed: room reserved at the data area's end (a compaction moves live entries, so a referenced one is looked up
    ; again after it), the strings copied, the entry made the newest and the oldest evicted until the table fits - a
    ; referenced entry among them, copied already (RFC 9204 3.2.2).
    mov     esi, [rsp + F_NLEN]
    add     esi, [rsp + F_VLEN]
    add     esi, HA_QPACK_ENTRY_HEADER
    call    qd_reserve
    lea     rdi, [rax + HA_QPACK_ENTRY_HEADER]
    cmp     dword [rsp + F_KIND], 0
    je      .copy_name
    mov     rax, [rsp + F_REF]
    call    qd_entry                        ; (keeps rdi) after the reserve: where the entry is now
    rep     movsb                           ; the name: rsi, rcx
    cmp     dword [rsp + F_KIND], 2
    jne     .copy_value
    mov     rsi, rdx                        ; a duplicate's value: the entry's own
    mov     ecx, r8d
    rep     movsb
    jmp     .commit
.copy_name:
    mov     rsi, [rsp + F_NAME]
    mov     ecx, [rsp + F_NLEN]
    rep     movsb
.copy_value:
    mov     rsi, [rsp + F_VALUE]
    mov     ecx, [rsp + F_VLEN]
    rep     movsb
.commit:
    mov     ecx, [rsp + F_NLEN]
    mov     edx, [rsp + F_VLEN]
    mov     esi, [rsp + F_ID]
    call    qd_commit
    jmp     .next

.capacity:
    ; Set Dynamic Table Capacity (001, a 5-bit capacity): at most the maximum this side advertised
    ; (RFC9204-4.3.1-3#2); a smaller one evicts what no longer fits.
    mov     ecx, 31
    call    qp_int
    test    rax, rax
    js      .int_failed
    mov     ecx, [rbx + qpdec.max_capacity]
    cmp     rax, rcx
    ja      .refused
    mov     [rbx + qpdec.capacity], eax
    mov     esi, eax
    call    qd_evict_to
    jmp     .next

.measured:
    ; qf_whole's 1: the instruction is not whole yet; -1: no string of its declared length could fit.
    test    eax, eax
    js      .refused
    jmp     .taken
.int_failed:
    cmp     rax, QP_TRUNCATED
    jne     .refused                        ; past 62 bits: on the encoder stream a connection error (RFC9204-7.4-3)
.taken:
    mov     rax, r14
    sub     rax, rbp                        ; the octets before the instruction not yet whole
    jmp     .out
.refused:
    or      dword [rbx + qpdec.flags], QD_BROKEN
    mov     rax, -HTTPASM_ERROR_QPACK_ENCODER_STREAM
.out:
    add     rsp, F_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_qpack_decode(httpasm_qpack_decoder *decoder, uint64_t stream, const uint8_t *section,
;                              size_t length, httpasm_hpack_output *output)
;   One complete field section of a stream (this file's header). Returns 0 when every field was written to output; 1
;   when the section was decoded but the fields or the space ran out (the records written are the first ones, in
;   order; list_size counts them all); HTTPASM_QPACK_BLOCKED when the section needs entries not inserted yet (nothing
;   written; the stream counted as blocked); -HTTPASM_ERROR_QPACK_DECOMPRESSION for a malformed one (the decoder takes
;   nothing more); -HTTPASM_ERROR_QPACK_TOO_LARGE for an integer past 62 bits or a section of 2 GiB or more (the
;   stream's error alone: the table untouched); -HTTPASM_ERROR_QPACK_LIMIT when the section would be acknowledged and
;   the decoder stream's queue has no room (nothing done: drain, then call again).
;
;   Registers: rbx the decoder, rbp the output, r12 the cursor, r13 the section's end, r14 the room a string decodes
;   into, r15 QF_OVERFLOW once a field did not fit.
; -----------------------------------------------------------------------------
Q_NAME      equ 0       ; the current field's name (in space, or the static table's text)
Q_VALUE     equ 8       ; its value
Q_CURSOR    equ 16      ; where space's next string goes (tentative until the record is written)
Q_RIC       equ 24      ; the Required Insert Count
Q_BASE      equ 32      ; the Base
Q_STREAM    equ 40
Q_MAXREF    equ 48      ; the largest absolute index referenced + 1 (0: none)
Q_NLEN      equ 56
Q_VLEN      equ 60
Q_ID        equ 64
Q_FFLAGS    equ 68      ; the record's flags
Q_FITS      equ 72      ; 1 while the output takes this field's strings
Q_FIRST     equ 76      ; the representation's first octet
Q_FRAME     equ 88      ; six pushes and 88: rsp 16-aligned for the calls

QF_OVERFLOW equ 1       ; r15d: a field did not fit, no more records are written

; Q_OUTPUT_OPEN: Q_FITS = 1 while the output can take another record, 0 once it cannot (a field did not fit, or
; max_fields records are written) - from then on nothing is copied into space: the strings are only measured, so
; every octet past the limits costs the same small, constant work (hpack.asm's D_OUTPUT_OPEN, which says why).
; Clobbers eax and the flags.
%macro Q_OUTPUT_OPEN 0
    mov     dword [rsp + Q_FITS], 0
    test    r15d, QF_OVERFLOW
    jnz     %%closed
    mov     eax, [rbp + httpasm_hpack_output.count]
    cmp     eax, [rbp + httpasm_hpack_output.max_fields]
    jae     %%closed
    mov     dword [rsp + Q_FITS], 1
%%closed:
%endmacro

global httpasm_qpack_decode:function (httpasm_qpack_decode.end - httpasm_qpack_decode)
align 16
httpasm_qpack_decode:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, Q_FRAME
    mov     rbx, rdi
    mov     [rsp + Q_STREAM], rsi
    mov     r12, rdx
    lea     r13, [rdx + rcx]
    mov     rbp, r8                         ; output
    test    dword [rbx + qpdec.flags], QD_BROKEN
    jnz     .malformed
    cmp     rcx, QP_SECTION_MAX - 1         ; (2^31 itself is no sign-extended imm32)
    ja      .too_large                      ; refused before a single octet is read

    ; The prefix: the Required Insert Count (an 8-bit prefix), decoded per RFC 9204 4.5.1.1 against MaxEntries.
    mov     ecx, 255
    call    qp_int
    test    rax, rax
    js      .failed
    jz      .ric_done                       ; no dynamic reference
    mov     r10d, [rbx + qpdec.max_entries]
    add     r10, r10                        ; FullRange = 2 * MaxEntries
    cmp     rax, r10
    ja      .malformed                      ; no encoder could send it (RFC9204-4.5.1.1-8; MaxEntries 0 included)
    mov     r9, rax                         ; EncodedInsertCount
    mov     r8d, [rbx + qpdec.max_entries]
    add     r8, [rbx + qpdec.inserted]      ; MaxValue = TotalNumberOfInserts + MaxEntries
    mov     rax, r8
    xor     edx, edx
    div     r10                             ; (FullRange >= EncodedInsertCount >= 1)
    imul    rax, r10                        ; MaxWrapped
    lea     rax, [rax + r9 - 1]             ; ReqInsertCount
    cmp     rax, r8
    jbe     .ric_nonzero
    cmp     rax, r10
    jbe     .malformed                      ; it would have wrapped below 0
    sub     rax, r10                        ; the encoder's value wrapped one time fewer
.ric_nonzero:
    test    rax, rax
    jz      .malformed                      ; 0 is encoded as 0, never as FullRange
.ric_done:
    mov     [rsp + Q_RIC], rax
    ; The Base: a Sign bit and a 7-bit Delta Base.
    cmp     r12, r13
    jae     .malformed
    movzx   r14d, byte [r12]
    mov     ecx, 127
    call    qp_int
    test    rax, rax
    js      .failed
    test    r14d, 0x80
    jz      .base_up
    mov     rcx, [rsp + Q_RIC]
    cmp     rcx, rax
    jbe     .malformed                      ; Sign 1 with RIC <= Delta Base (RFC9204-4.5.1.2-5#2): a Base below 0
    sub     rcx, rax
    dec     rcx
    mov     [rsp + Q_BASE], rcx
    jmp     .based
.base_up:
    add     rax, [rsp + Q_RIC]              ; (two values below 2^62: no overflow)
    mov     [rsp + Q_BASE], rax
.based:
    ; Blocked: the entries it needs are not all inserted. The stream waits, counted once, up to the blocked streams
    ; this side promised (RFC9204-2.1.2-4#2) - counted among the streams that still wait: those whose sections the
    ; Insert Count has reached since are not blocked any more (qd_blocked_prune).
    mov     rdx, [rsp + Q_STREAM]
    mov     rax, [rsp + Q_RIC]
    cmp     rax, [rbx + qpdec.inserted]
    jbe     .unblocked
    call    qd_blocked_find
    cmp     eax, -1
    jne     .blocked_again                  ; waiting already
    call    qd_blocked_prune
    mov     eax, [rbx + qpdec.blocked_count]
    cmp     eax, [rbx + qpdec.max_blocked]
    jae     .malformed                      ; one blocked stream more than promised
    mov     r8d, [rbx + qpdec.blocked_offset]
    add     r8, rbx
    shl     rax, 4
    mov     rdx, [rsp + Q_STREAM]           ; (the prune took rdx)
    mov     [r8 + rax], rdx
    mov     rcx, [rsp + Q_RIC]
    mov     [r8 + rax + 8], rcx
    inc     dword [rbx + qpdec.blocked_count]
    jmp     .blocked
.blocked_again:
    ; The stream's record names the Required Insert Count of the section it waits with now.
    mov     r8d, [rbx + qpdec.blocked_offset]
    add     r8, rbx
    shl     rax, 4
    mov     rcx, [rsp + Q_RIC]
    mov     [r8 + rax + 8], rcx
.blocked:
    mov     eax, HTTPASM_QPACK_BLOCKED
    jmp     .out
.unblocked:
    ; A section that will be acknowledged needs room for its acknowledgment: without it nothing is done (the caller
    ; drains and calls again), rather than a section decoded and its acknowledgment lost.
    test    rax, rax
    jz      .unblock
    cmp     dword [rbx + qpdec.queue_length], HA_QPACK_QUEUE - HA_QPACK_INSTRUCTION
    ja      .limit
.unblock:
    cmp     dword [rbx + qpdec.blocked_count], 0
    je      .lines
    ; (Removed now rather than left to qd_blocked_prune: the next stream to block would prune the record anyway, its
    ; Required Insert Count reached - mutation testing's D64 of step 7a, leaving it, changed no verdict. Kept so the
    ; count is exact meanwhile.)
    call    qd_blocked_find                 ; a stream that waited is no longer blocked
    cmp     eax, -1
    je      .lines
    call    qd_blocked_remove

.lines:
    xor     r15d, r15d
    xor     eax, eax
    mov     [rbp + httpasm_hpack_output.count], eax
    mov     [rbp + httpasm_hpack_output.space_used], rax
    mov     [rbp + httpasm_hpack_output.list_size], rax
    mov     [rsp + Q_MAXREF], rax
.next:
    cmp     r12, r13
    jae     .done
    movzx   eax, byte [r12]
    mov     [rsp + Q_FIRST], eax
    mov     rcx, [rbp + httpasm_hpack_output.space]
    add     rcx, [rbp + httpasm_hpack_output.space_used]
    mov     [rsp + Q_CURSOR], rcx
    mov     dword [rsp + Q_FFLAGS], 0
    test    al, 0x80
    jnz     .indexed
    test    al, 0x40
    jnz     .name_reference
    test    al, 0x20
    jnz     .literal_name
    test    al, 0x10
    jnz     .post_indexed

    ; Literal Field Line With Post-Base Name Reference (0000, N, a 3-bit index).
    test    al, 0x08
    jz      .post_name_plain
    mov     dword [rsp + Q_FFLAGS], HTTPASM_FIELD_FLAG_NEVER_INDEXED
.post_name_plain:
    mov     ecx, 7
    call    qp_int
    test    rax, rax
    js      .failed
    add     rax, [rsp + Q_BASE]             ; the absolute index: Base + index
    jmp     .dynamic_name

.name_reference:
    ; Literal Field Line With Name Reference (01, N, T, a 4-bit index).
    test    al, 0x20
    jz      .name_plain
    mov     dword [rsp + Q_FFLAGS], HTTPASM_FIELD_FLAG_NEVER_INDEXED
.name_plain:
    mov     ecx, 15
    call    qp_int
    test    rax, rax
    js      .failed
    test    dword [rsp + Q_FIRST], 0x10
    jz      .relative_name
    call    qp_static
    jc      .malformed                      ; past the static table (RFC9204-3.1-4#1)
    mov     [rsp + Q_NLEN], ecx
    mov     [rsp + Q_ID], r9d
    mov     [rsp + Q_NAME], rsi             ; the static table's text: no copy
    Q_OUTPUT_OPEN
    jmp     .value
.relative_name:
    mov     rcx, [rsp + Q_BASE]
    cmp     rax, rcx
    jae     .malformed                      ; Base - 1 - index below 0
    ; (An index at or past the Base wraps the absolute index to at least 2^64 - Base, which .reference refuses as past
    ; the Required Insert Count all the same - mutation testing's D69 of step 7a, letting an index equal to the Base
    ; through, was refused there. Kept: the refusal says why first, before the arithmetic wraps.)
    sub     rcx, rax
    dec     rcx
    mov     rax, rcx
.dynamic_name:
    call    .reference                      ; checked, counted; rsi, ecx, r9d the entry's name
    jc      .malformed
    mov     [rsp + Q_NLEN], ecx
    mov     [rsp + Q_ID], r9d
    Q_OUTPUT_OPEN
    cmp     dword [rsp + Q_FITS], 0
    je      .value                          ; the output is closed: the name is not copied
    mov     rax, [rbp + httpasm_hpack_output.space]
    add     rax, [rbp + httpasm_hpack_output.space_size]
    sub     rax, [rsp + Q_CURSOR]           ; the room left
    cmp     rcx, rax
    ja      .name_no_room
    mov     rdi, [rsp + Q_CURSOR]
    mov     [rsp + Q_NAME], rdi
    rep     movsb                           ; a copy: a later instruction may evict the entry
    mov     [rsp + Q_CURSOR], rdi
    jmp     .value
.name_no_room:
    mov     dword [rsp + Q_FITS], 0
    jmp     .value

.literal_name:
    ; Literal Field Line With Literal Name (001, N, H, a 3-bit length).
    test    al, 0x10
    jz      .literal_plain
    mov     dword [rsp + Q_FFLAGS], HTTPASM_FIELD_FLAG_NEVER_INDEXED
.literal_plain:
    Q_OUTPUT_OPEN
    xor     r14d, r14d                      ; the output closed: the name only measured
    cmp     dword [rsp + Q_FITS], 0
    je      .literal_room
    mov     r14, [rbp + httpasm_hpack_output.space]
    add     r14, [rbp + httpasm_hpack_output.space_size]
    sub     r14, [rsp + Q_CURSOR]           ; the room left
.literal_room:
    mov     rdi, [rsp + Q_CURSOR]
    mov     r9, r14
    mov     ecx, 7
    call    qp_string
    test    rax, rax
    js      .failed
    mov     [rsp + Q_NLEN], eax
    mov     dword [rsp + Q_ID], 0
    cmp     rax, r14
    ja      .name_no_room
    mov     rdi, [rsp + Q_CURSOR]
    mov     [rsp + Q_NAME], rdi
    add     [rsp + Q_CURSOR], rax
    mov     rsi, rax
    call    ha_field_lookup                 ; the known-field id, once per decoded name
    mov     [rsp + Q_ID], eax

.value:
    ; The value (H, a 7-bit length), into space while the output is open, else only measured.
    xor     r14d, r14d
    cmp     dword [rsp + Q_FITS], 0
    je      .value_decode
    mov     r14, [rbp + httpasm_hpack_output.space]
    add     r14, [rbp + httpasm_hpack_output.space_size]
    sub     r14, [rsp + Q_CURSOR]
.value_decode:
    mov     rdi, [rsp + Q_CURSOR]
    mov     r9, r14
    mov     ecx, 127
    call    qp_string
    test    rax, rax
    js      .failed
    mov     [rsp + Q_VLEN], eax
    cmp     rax, r14
    ja      .value_no_room
    mov     rdi, [rsp + Q_CURSOR]
    mov     [rsp + Q_VALUE], rdi
    add     [rsp + Q_CURSOR], rax
    jmp     .record
.value_no_room:
    mov     dword [rsp + Q_FITS], 0
    jmp     .record

.indexed:
    ; Indexed Field Line (1, T, a 6-bit index).
    mov     ecx, 63
    call    qp_int
    test    rax, rax
    js      .failed
    test    dword [rsp + Q_FIRST], 0x40
    jz      .indexed_relative
    call    qp_static
    jc      .malformed                      ; past the static table (RFC9204-3.1-4#1)
    mov     [rsp + Q_NLEN], ecx
    mov     [rsp + Q_VLEN], r8d
    mov     [rsp + Q_ID], r9d
    mov     [rsp + Q_NAME], rsi
    mov     [rsp + Q_VALUE], rdx
    Q_OUTPUT_OPEN
    jmp     .record
.indexed_relative:
    mov     rcx, [rsp + Q_BASE]
    cmp     rax, rcx
    jae     .malformed                      ; Base - 1 - index below 0
    sub     rcx, rax
    dec     rcx
    mov     rax, rcx
    jmp     .indexed_dynamic
.post_indexed:
    ; Indexed Field Line With Post-Base Index (0001, a 4-bit index).
    mov     ecx, 15
    call    qp_int
    test    rax, rax
    js      .failed
    add     rax, [rsp + Q_BASE]
.indexed_dynamic:
    call    .reference
    jc      .malformed
    mov     [rsp + Q_NLEN], ecx
    mov     [rsp + Q_VLEN], r8d
    mov     [rsp + Q_ID], r9d
    Q_OUTPUT_OPEN
    ; Copies of both: a later instruction may evict the entry. None once the output is closed.
    cmp     dword [rsp + Q_FITS], 0
    je      .record
    mov     rdi, [rsp + Q_CURSOR]
    mov     r10, [rbp + httpasm_hpack_output.space]
    add     r10, [rbp + httpasm_hpack_output.space_size]
    sub     r10, rdi                        ; the room left
    mov     eax, ecx
    add     rax, r8
    cmp     rax, r10
    ja      .value_no_room
    mov     [rsp + Q_NAME], rdi
    rep     movsb                           ; the name: rsi, rcx
    mov     [rsp + Q_VALUE], rdi
    mov     rsi, rdx
    mov     ecx, r8d
    rep     movsb
    mov     [rsp + Q_CURSOR], rdi

.record:
    ; The section's size counts every field, written or not (RFC 9114 4.2.2: name + value + 32); a record is written
    ; while the output is open (Q_OUTPUT_OPEN checked max_fields), and the first field that does not fit closes it.
    mov     eax, [rsp + Q_NLEN]
    mov     ecx, [rsp + Q_VLEN]
    add     rax, rcx
    add     rax, HA_QPACK_ENTRY_OVERHEAD
    add     [rbp + httpasm_hpack_output.list_size], rax
    test    r15d, QF_OVERFLOW
    jnz     .next
    ; (The test above is a shortcut: once a field overflowed, Q_OUTPUT_OPEN left Q_FITS at 0, so this one would reach
    ; .overflow, which only sets QF_OVERFLOW again - mutation testing's D78 of step 7a, without it, changed nothing.)
    cmp     dword [rsp + Q_FITS], 0
    je      .overflow
    mov     eax, [rbp + httpasm_hpack_output.count]
    shl     rax, 5                          ; 32 octets per httpasm_field
    add     rax, [rbp + httpasm_hpack_output.fields]
    mov     rcx, [rsp + Q_NAME]
    mov     [rax + httpasm_field.name], rcx
    mov     rcx, [rsp + Q_VALUE]
    mov     [rax + httpasm_field.value], rcx
    mov     ecx, [rsp + Q_NLEN]
    mov     [rax + httpasm_field.name_length], ecx
    mov     ecx, [rsp + Q_VLEN]
    mov     [rax + httpasm_field.value_length], ecx
    mov     ecx, [rsp + Q_ID]
    mov     [rax + httpasm_field.id], cx
    mov     ecx, [rsp + Q_FFLAGS]
    mov     [rax + httpasm_field.flags], cx
    mov     dword [rax + httpasm_field.reserved], 0
    inc     dword [rbp + httpasm_hpack_output.count]
    mov     rax, [rsp + Q_CURSOR]           ; the strings are the record's now
    sub     rax, [rbp + httpasm_hpack_output.space]
    mov     [rbp + httpasm_hpack_output.space_used], rax
    jmp     .next
.overflow:
    or      r15d, QF_OVERFLOW
    jmp     .next

.done:
    ; The Required Insert Count must be exactly the largest reference + 1 (RFC 9204 4.5.1.1's definition; a larger
    ; one could only block the stream for nothing: RFC9204-2.2.1-3#2's MAY, taken). A section that referenced the
    ; table is acknowledged (RFC9204-2.2.2.1-1) - the queue's room was checked before the lines - and the encoder will
    ; know its entries were received.
    mov     rax, [rsp + Q_RIC]
    cmp     rax, [rsp + Q_MAXREF]
    jne     .malformed
    test    rax, rax
    jz      .result
    mov     al, 0x80                        ; Section Acknowledgment: 1, the stream ID with a 7-bit prefix
    mov     ecx, 127
    mov     rdx, [rsp + Q_STREAM]
    call    qd_queue                        ; (room checked: it cannot fail)
    mov     rax, [rsp + Q_RIC]
    cmp     rax, [rbx + qpdec.known]
    jbe     .result
    mov     [rbx + qpdec.known], rax
.result:
    xor     eax, eax
    test    r15d, QF_OVERFLOW
    setnz   al
    jmp     .out
.failed:
    ; qp_int's or qp_string's failure: past 62 bits a stream error (RFC9204-7.4-3), anything else malformed.
    cmp     rax, QP_TOO_LARGE
    jne     .malformed
.too_large:
    mov     rax, -HTTPASM_ERROR_QPACK_TOO_LARGE
    jmp     .out
.limit:
    mov     rax, -HTTPASM_ERROR_QPACK_LIMIT
    jmp     .out
.malformed:
    or      dword [rbx + qpdec.flags], QD_BROKEN
    mov     rax, -HTTPASM_ERROR_QPACK_DECOMPRESSION
.out:
    add     rsp, Q_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; .reference: a dynamic reference of a field line checked and counted - below the Required Insert Count, not evicted
; (RFC9204-2.2.3-1) - and its entry looked up.
;   In: rax = the absolute index (an unsigned sum or difference: a wrap reads as too large). Out: CF clear and rsi,
;   ecx, rdx, r8d, r9d as qd_entry's; or CF set. Clobbers rax, r11. (A call from inside: rsp + 8 is the frame.)
.reference:
    cmp     rax, [rsp + 8 + Q_RIC]
    jae     .reference_bad
    cmp     rax, [rbx + qpdec.dropped]
    jb      .reference_bad
    lea     r11, [rax + 1]
    cmp     r11, [rsp + 8 + Q_MAXREF]
    jbe     .reference_counted
    mov     [rsp + 8 + Q_MAXREF], r11
.reference_counted:
    call    qd_entry
    clc                                     ; (qd_entry's add may have set it)
    ret
.reference_bad:
    stc
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_qpack_decoder_cancel(httpasm_qpack_decoder *decoder, uint64_t stream)
;   The stream was reset or its reading abandoned (RFC 9204 4.4.2): it stops counting as blocked, and, with a table
;   maximum above 0, a Stream Cancellation (01, the stream ID with a 6-bit prefix) is queued - with 0 the encoder can
;   hold no reference to release (RFC9204-2.2.2.2-1's MAY). Returns 0, or -HTTPASM_ERROR_QPACK_LIMIT (the queue full:
;   the stream unblocked all the same; drain, then call again).
; -----------------------------------------------------------------------------
global httpasm_qpack_decoder_cancel:function (httpasm_qpack_decoder_cancel.end - httpasm_qpack_decoder_cancel)
align 16
httpasm_qpack_decoder_cancel:
    push    rbx
    mov     rbx, rdi
    mov     rdx, rsi
    call    qd_blocked_find
    cmp     eax, -1
    je      .unblocked
    call    qd_blocked_remove
.unblocked:
    xor     eax, eax
    cmp     dword [rbx + qpdec.max_capacity], 0
    je      .out
    mov     al, 0x40
    mov     ecx, 63
    mov     rdx, rsi
    call    qd_queue
.out:
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; uint32_t httpasm_qpack_decoder_table(const httpasm_qpack_decoder *decoder, uint32_t *capacity, uint64_t *inserted,
;                                      uint64_t *first)
;   The dynamic table now: its size (RFC 9204 3.2.1) returned; its capacity (the encoder's last Set Dynamic Table
;   Capacity), the Insert Count and the absolute index of its oldest entry (the entries evicted) through the pointers,
;   each of which may be NULL. For tests and diagnostics: nothing here changes the decoder.
; -----------------------------------------------------------------------------
global httpasm_qpack_decoder_table:function (httpasm_qpack_decoder_table.end - httpasm_qpack_decoder_table)
align 16
httpasm_qpack_decoder_table:
    test    rsi, rsi
    jz      .no_capacity
    mov     eax, [rdi + qpdec.capacity]
    mov     [rsi], eax
.no_capacity:
    test    rdx, rdx
    jz      .no_inserted
    mov     rax, [rdi + qpdec.inserted]
    mov     [rdx], rax
.no_inserted:
    test    rcx, rcx
    jz      .no_first
    mov     rax, [rdi + qpdec.dropped]
    mov     [rcx], rax
.no_first:
    mov     eax, [rdi + qpdec.size]
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_qpack_decoder_entry(const httpasm_qpack_decoder *decoder, uint64_t index, httpasm_field *field)
; int httpasm_qpack_encoder_entry(const httpasm_qpack_encoder *encoder, uint64_t index, httpasm_field *field)
;   The live entry at an absolute index (RFC 9204 3.2.4: the first inserted is 0) into *field: name and value point
;   into the decoder's (encoder's) memory, valid until its table next changes (a feed's insertion, an encode's: either
;   may evict or move it); id the known field's, flags 0. Returns 0, or -HTTPASM_ERROR_QPACK_DECOMPRESSION when no live
;   entry has the index (evicted, or not inserted yet: what a field line's reference to it would be). Changes nothing.
;   One body for both sides: the encoder's header keeps the decoder's offsets for the table (qpack.inc).
; -----------------------------------------------------------------------------
global httpasm_qpack_decoder_entry:function (httpasm_qpack_decoder_entry.end - httpasm_qpack_decoder_entry)
global httpasm_qpack_encoder_entry:function (httpasm_qpack_decoder_entry.end - httpasm_qpack_encoder_entry)
align 16
httpasm_qpack_encoder_entry:
httpasm_qpack_decoder_entry:
    push    rbx
    mov     rbx, rdi
    mov     rdi, rdx                        ; the field (qd_entry keeps rdi)
    cmp     rsi, [rbx + qpdec.inserted]
    jae     .none
    cmp     rsi, [rbx + qpdec.dropped]
    jb      .none
    mov     rax, rsi
    call    qd_entry
    mov     [rdi + httpasm_field.name], rsi
    mov     [rdi + httpasm_field.value], rdx
    mov     [rdi + httpasm_field.name_length], ecx
    mov     [rdi + httpasm_field.value_length], r8d
    mov     [rdi + httpasm_field.id], r9w
    mov     word [rdi + httpasm_field.flags], 0
    mov     dword [rdi + httpasm_field.reserved], 0
    xor     eax, eax
    pop     rbx
    ret
.none:
    mov     eax, -HTTPASM_ERROR_QPACK_DECOMPRESSION
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; size_t httpasm_qpack_decoder_drain(httpasm_qpack_decoder *decoder, uint8_t *out, size_t cap)
;   The decoder stream's octets: the queued instructions, in order, then an Insert Count Increment (00, a 6-bit
;   increment) for the entries inserted since the encoder was last told (RFC 9204 4.4.3: it may then evict them; never
;   an increment of 0, which the encoder must refuse: RFC9204-4.4.3-3). Returns the octets written; 0 when there is
;   nothing to say, or cap is below HTTPASM_QPACK_DRAIN_MIN (nothing moved).
; -----------------------------------------------------------------------------
global httpasm_qpack_decoder_drain:function (httpasm_qpack_decoder_drain.end - httpasm_qpack_decoder_drain)
align 16
httpasm_qpack_decoder_drain:
    xor     eax, eax
    cmp     rdx, HTTPASM_QPACK_DRAIN_MIN
    jb      .out
    push    rbx
    mov     rbx, rdi
    mov     rdi, rsi                        ; out
    mov     r9, rsi                         ; its start
    lea     rsi, [rbx + HA_QPACK_HEADER]
    mov     ecx, [rbx + qpdec.queue_length]
    rep     movsb
    mov     dword [rbx + qpdec.queue_length], 0
    mov     rdx, [rbx + qpdec.inserted]
    sub     rdx, [rbx + qpdec.known]
    jz      .told                           ; (never below: an acknowledgment raises known to at most inserted)
    xor     eax, eax                        ; 00: Insert Count Increment
    mov     ecx, 63
    call    qp_int_write
    mov     rax, [rbx + qpdec.inserted]
    mov     [rbx + qpdec.known], rax
.told:
    mov     rax, rdi
    sub     rax, r9
    pop     rbx
.out:
    ret
.end:

; =============================================================================
; The encoder (M4 step 7a): fields to field sections against the static table, and - with HTTPASM_QPACK_DYNAMIC - a
; dynamic table it fills through its encoder stream, within the peer's settings (httpasm_qpack_encoder_settings).
;
; Every field is represented in order (RFC9204-2.1-3): an exact static match is indexed; else, dynamic, an exact entry
; the section may reference; else - dynamic, the field worth keeping - it is inserted when the table can make room by
; evicting only evictable entries (RFC9204-2.1.1-3) and the queue has room, and referenced post-Base when the section
; may; else a literal, its name the static table's, a referenceable entry's or a literal one. The 'N' bit (RFC 9204
; 4.5.4) for fields flagged NEVER_INDEXED and credentials (authorization, proxy-authorization, a cookie shorter than 20
; octets: HPACK's rule), which are never inserted and never indexed (RFC9204-4.5.4-3#1). Strings are Huffman-coded
; when the options ask for it and that is not longer.
;
; A reference is to an acknowledged entry (below the Known Received Count) or - when the stream may block - to any
; live one: a section may block when its stream holds one that may already, or when fewer outstanding sections may
; block than the peer's SETTINGS_QPACK_BLOCKED_STREAMS (sections, not streams: never more blocked streams than allowed,
; RFC9204-2.1.2-4#1, at the cost of a reference forgone now and then). Insertions follow HPACK's choice: not the
; fields that rarely repeat (unless HTTPASM_QPACK_INDEX_ALL), nor any taking more than 3/4 of the table, nor a field
; whose entry exists already and waits for its acknowledgment. An entry is evictable once acknowledged and below the
; smallest absolute index every outstanding section references - this one's included (RFC 9204 2.1.1); a section with
; dynamic references is kept outstanding (its stream, Required Insert Count and smallest reference) until the peer
; acknowledges it or cancels its stream. With every record taken, a section references nothing dynamic.
;
; The decoder stream (httpasm_qpack_encoder_feed): a Section Acknowledgment acknowledges its stream's oldest
; outstanding section and raises the Known Received Count to its Required Insert Count - one for a stream with none is
; refused (RFC9204-4.4.1-4); a Stream Cancellation forgets the stream's sections; an Insert Count Increment of 0, or one
; past the insertions sent, is refused (RFC9204-4.4.3-3). The encoder stream (httpasm_qpack_encoder_drain): whole
; instructions only, so a caller that drains within its flow-control credit never sends part of one (RFC9204-2.1.3-4).
; =============================================================================

; -----------------------------------------------------------------------------
; qe_string: a string literal written (RFC 9204 4.1.2): Huffman-coded when the encoder's options ask for it and that is
; not longer (a tie goes to Huffman, as hpack.asm's hp_string_encode, RFC 7541's examples), raw otherwise.
;   In: rbx = encoder, rdi = where it goes, rsi = the string, rcx = its length, eax = the first octet's bits above H
;   (H and the prefix's bits 0), r9d = 2^N - 1 (the length's prefix; H is the bit above it).
;   Out: rdi past it (at most 11 + the length octets for a length below 2^32). Clobbers rax, rcx, rdx, rsi, r8-r11 and
;   the flags.
;   The codes go out 32 bits at a time (hp_string_encode's loop: the bits not written yet wait in rax's low end, below
;   32 between codes, so with a code of at most 30 bits at most 61 wait).
; -----------------------------------------------------------------------------
align 16
qe_string:
    push    rax                             ; the pattern
    push    r9                              ; the prefix's mask
    mov     r10, rcx                        ; the length
    mov     r11, rsi                        ; the octets
    test    dword [rbx + qpenc.options], HTTPASM_QPACK_HUFFMAN
    jz      .raw
    lea     r8, [rel ha_huff_length]
    xor     edx, edx                        ; the code's bits
    xor     ecx, ecx
.measure:
    cmp     rcx, r10
    jae     .measured
    movzx   eax, byte [r11 + rcx]
    movzx   eax, byte [r8 + rax]
    add     rdx, rax
    inc     rcx
    jmp     .measure
.measured:
    add     rdx, 7
    shr     rdx, 3                          ; whole octets, the last one padded
    cmp     rdx, r10
    ja      .raw                            ; longer coded: raw
    pop     rcx                             ; the mask
    pop     rax                             ; the pattern
    lea     eax, [rax + rcx + 1]            ; | H: the bit above the prefix (clear in the pattern: + is |)
    call    qp_int_write                    ; the coded length
    lea     r8, [rel ha_huff_code]
    lea     r9, [rel ha_huff_length]
    xor     eax, eax                        ; the bits not written yet, in the low end
    xor     edx, edx                        ; how many
.symbol:
    test    r10, r10
    jz      .tail
    movzx   esi, byte [r11]
    inc     r11
    dec     r10
    movzx   ecx, byte [r9 + rsi]
    shl     rax, cl
    mov     esi, [r8 + rsi * 4]
    or      rax, rsi
    add     edx, ecx
    cmp     edx, 32
    jb      .symbol
    sub     edx, 32
    mov     ecx, edx
    mov     rsi, rax
    shr     rsi, cl                         ; the 32 oldest waiting bits
    bswap   esi                             ; into the wire's order
    mov     [rdi], esi
    add     rdi, 4
    jmp     .symbol
.tail:                                      ; 0-31 bits wait: their whole octets first
    cmp     edx, 8
    jb      .pad
    sub     edx, 8
    mov     ecx, edx
    mov     rsi, rax
    shr     rsi, cl
    mov     [rdi], sil
    inc     rdi
    jmp     .tail
.pad:
    test    edx, edx
    jz      .done
    mov     ecx, 8                          ; the last octet: the bits left, then ones (EOS's start)
    sub     ecx, edx
    shl     rax, cl
    mov     esi, 1
    shl     esi, cl
    dec     esi
    or      eax, esi
    mov     [rdi], al
    inc     rdi
.done:
    ret
.raw:
    pop     rcx                             ; the mask
    pop     rax                             ; the pattern (H clear)
    mov     rdx, r10
    call    qp_int_write
    mov     rsi, r11
    mov     rcx, r10
    rep     movsb
    ret

; -----------------------------------------------------------------------------
; qe_layout: an encoder's layout for a capacity and a count of outstanding sections (qpack.inc's header).
;   In: edi = capacity, esi = sections (both checked against their maximums). Out: rax = the octets in all, r8d = the
;   ring's offset, r9d = the sections', r10d = the queue's, r11d = the data area's, ecx = the ring's slots (as
;   qd_layout's: a power of two above capacity / 32 + 1). Clobbers rdx and the flags.
; -----------------------------------------------------------------------------
align 16
qe_layout:
    mov     eax, edi
    shr     eax, 5
    inc     eax                             ; capacity / 32 + 1 >= 1: bsr is defined
    bsr     ecx, eax
    mov     eax, 2
    shl     eax, cl
    mov     ecx, eax                        ; the slots
    mov     r8d, HA_QPACK_HEADER
    lea     r9d, [r8 + rcx * 4]             ; (8-aligned: 128 + a multiple of 8)
    mov     r10d, esi
    lea     r10, [r10 + r10 * 2]
    lea     r10, [r9 + r10 * 8]             ; + 24 a section
    mov     r11d, edi
    lea     r11, [r10 + r11 * 2 + 64 + 7]
    and     r11, -8                         ; the data area 8-aligned
    mov     eax, edi
    lea     rax, [r11 + rax * 2 + 64]
    ret

; -----------------------------------------------------------------------------
; size_t httpasm_qpack_encoder_size(uint32_t capacity, uint32_t sections)
;   The octets an encoder needs to use a dynamic table of up to capacity octets (0: the static table alone; the peer's
;   SETTINGS_QPACK_MAX_TABLE_CAPACITY caps it) and to track up to sections outstanding field sections: 128 + the ring
;   (4 octets a slot, about capacity / 8 at most) + 24 * sections + the queue (2 * capacity + 64) + the data area
;   (2 * capacity + 64). 0 past HTTPASM_QPACK_MAX_CAPACITY or HTTPASM_QPACK_MAX_SECTIONS.
; -----------------------------------------------------------------------------
global httpasm_qpack_encoder_size:function (httpasm_qpack_encoder_size.end - httpasm_qpack_encoder_size)
align 16
httpasm_qpack_encoder_size:
    xor     eax, eax
    cmp     edi, HTTPASM_QPACK_MAX_CAPACITY
    ja      .out
    cmp     esi, HTTPASM_QPACK_MAX_SECTIONS
    ja      .out
    call    qe_layout
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_qpack_encoder_init(void *memory, size_t size, uint32_t capacity, uint32_t sections, uint32_t flags)
;   Makes memory (httpasm_qpack_encoder_size's octets at least) an encoder: the static table alone until the peer's
;   settings (httpasm_qpack_encoder_settings), no entry, nothing outstanding or queued. flags: HTTPASM_QPACK_HUFFMAN,
;   _DYNAMIC, _INDEX_ALL (other bits ignored). Returns 0, or -HTTPASM_ERROR_QPACK_LIMIT (capacity or sections past its
;   maximum, or size too small: memory untouched).
; -----------------------------------------------------------------------------
global httpasm_qpack_encoder_init:function (httpasm_qpack_encoder_init.end - httpasm_qpack_encoder_init)
align 16
httpasm_qpack_encoder_init:
    cmp     edx, HTTPASM_QPACK_MAX_CAPACITY
    ja      .bad
    cmp     ecx, HTTPASM_QPACK_MAX_SECTIONS
    ja      .bad
    push    rbx
    push    r12
    push    rsi                             ; size
    mov     rbx, rdi                        ; memory
    mov     r12d, r8d                       ; flags
    mov     edi, edx
    mov     esi, ecx
    call    qe_layout                       ; rax = needed; r8d-r11d the offsets, ecx the slots
    pop     rdx                             ; size
    cmp     rdx, rax
    jb      .small
    pxor    xmm0, xmm0                      ; a clean header: every count and offset 0
    movdqu  [rbx], xmm0
    movdqu  [rbx + 16], xmm0
    movdqu  [rbx + 32], xmm0
    movdqu  [rbx + 48], xmm0
    movdqu  [rbx + 64], xmm0
    movdqu  [rbx + 80], xmm0
    movdqu  [rbx + 96], xmm0
    movdqu  [rbx + 112], xmm0
    mov     [rbx + qpenc.max_capacity], edi
    lea     eax, [rdi * 2 + 64]
    mov     [rbx + qpenc.data_cap], eax
    mov     [rbx + qpenc.queue_cap], eax
    dec     ecx
    mov     [rbx + qpenc.ring_mask], ecx
    mov     [rbx + qpenc.ring_offset], r8d
    mov     [rbx + qpenc.sections_offset], r9d
    mov     [rbx + qpenc.queue_offset], r10d
    mov     [rbx + qpenc.data_offset], r11d
    mov     [rbx + qpenc.max_sections], esi
    and     r12d, HTTPASM_QPACK_HUFFMAN | HTTPASM_QPACK_DYNAMIC | HTTPASM_QPACK_INDEX_ALL
    mov     [rbx + qpenc.options], r12d
    xor     eax, eax
    pop     r12
    pop     rbx
    ret
.small:
    pop     r12
    pop     rbx
.bad:
    mov     eax, -HTTPASM_ERROR_QPACK_LIMIT
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_qpack_encoder_settings(httpasm_qpack_encoder *encoder, uint64_t max_capacity, uint64_t blocked)
;   The peer's SETTINGS_QPACK_MAX_TABLE_CAPACITY and SETTINGS_QPACK_BLOCKED_STREAMS (RFC 9204 5), once. With
;   HTTPASM_QPACK_DYNAMIC the table's capacity becomes the smaller of the peer's maximum and the encoder's own, and a
;   Set Dynamic Table Capacity is queued for the encoder stream (none for 0: the decoder's capacity starts at 0, and with
;   a maximum of 0 no instruction may be sent, RFC9204-3.2.3-4#2); a capacity never exceeds the peer's maximum
;   (RFC9204-3.2.3-1). Without the flag, or before this call, the static table alone. Returns 0, or
;   -HTTPASM_ERROR_QPACK_LIMIT for a second call (nothing changed: HTTP/3 has one SETTINGS frame a connection).
; -----------------------------------------------------------------------------
global httpasm_qpack_encoder_settings:function (httpasm_qpack_encoder_settings.end - httpasm_qpack_encoder_settings)
align 16
httpasm_qpack_encoder_settings:
    test    dword [rdi + qpenc.flags], QE_SETTINGS
    jnz     .again
    or      dword [rdi + qpenc.flags], QE_SETTINGS
    mov     eax, 0xFFFFFFFF
    cmp     rdx, rax
    cmova   rdx, rax                        ; (more than 2^32 - 1 blocked streams: as many as the count can hold)
    mov     [rdi + qpenc.peer_blocked], edx
    mov     rax, rsi
    shr     rax, 5
    mov     [rdi + qpenc.peer_entries], rax ; MaxEntries: floor(the peer's maximum / 32)
    test    dword [rdi + qpenc.options], HTTPASM_QPACK_DYNAMIC
    jz      .done
    mov     eax, [rdi + qpenc.max_capacity]
    cmp     rsi, rax
    cmovb   rax, rsi                        ; the smaller
    test    eax, eax
    jz      .done
    mov     [rdi + qpenc.capacity], eax
    push    rbx
    mov     rbx, rdi
    mov     edx, eax                        ; Set Dynamic Table Capacity: 001, a 5-bit capacity
    mov     edi, [rbx + qpenc.queue_offset]
    add     rdi, rbx                        ; (the queue is empty: nothing could be queued before a capacity)
    mov     al, 0x20
    mov     ecx, 31
    call    qp_int_write
    mov     eax, [rbx + qpenc.queue_offset]
    add     rax, rbx
    sub     rdi, rax
    mov     [rbx + qpenc.queue_length], edi
    pop     rbx
.done:
    xor     eax, eax
    ret
.again:
    mov     eax, -HTTPASM_ERROR_QPACK_LIMIT
    ret
.end:

; -----------------------------------------------------------------------------
; size_t httpasm_qpack_encode_bound(const httpasm_field *fields, uint32_t count)
;   The most octets httpasm_qpack_encode can write for these fields: 20 for the prefix, and for each field its name and
;   value and 12 (the longest form, a literal with a literal name, raw: two lengths of up to 6 octets).
; -----------------------------------------------------------------------------
global httpasm_qpack_encode_bound:function (httpasm_qpack_encode_bound.end - httpasm_qpack_encode_bound)
align 16
httpasm_qpack_encode_bound:
    mov     eax, HA_QPACK_SECTION_PREFIX
.field:
    test    esi, esi
    jz      .done
    mov     ecx, [rdi + httpasm_field.name_length]
    add     rax, rcx
    mov     ecx, [rdi + httpasm_field.value_length]
    add     rax, rcx
    add     rax, 12
    add     rdi, httpasm_field_size
    dec     esi
    jmp     .field
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_qpack_encode(httpasm_qpack_encoder *encoder, uint64_t stream, const httpasm_field *fields,
;                              uint32_t count, uint8_t *out, size_t cap)
;   Encodes the fields, in order, as one field section of the stream into out (this part's header for the choices);
;   insertions go to the encoder stream's queue (httpasm_qpack_encoder_drain: the caller sends them before the section).
;   Returns the section's length; 0 when cap is below httpasm_qpack_encode_bound (nothing written, nothing changed);
;   -HTTPASM_ERROR_QPACK_DECODER_STREAM after the peer's decoder stream was refused (the connection is over).
;
;   Registers: rbx the encoder, rbp out, r12 the field, r13d the fields left, r14 the cursor, r15d the section's SF_
;   flags. With the dynamic table the lines are written from out + 20 and the prefix, known at the end, before them.
; -----------------------------------------------------------------------------
X_STREAM    equ 0       ; the stream
X_BASE      equ 8       ; the Base: the Insert Count when the section began
X_MAXREF    equ 16      ; the largest absolute index referenced + 1 (0: none): the Required Insert Count
X_MINREF    equ 24      ; the smallest absolute index referenced (all ones: none)
X_DEXACT    equ 32      ; a dynamic entry equal to the field: its absolute index + 1 (0: none)
X_DNAME     equ 40      ; the newest dynamic entry with the field's name: its absolute index + 1 (0: none)
X_SCAN      equ 48      ; the dynamic search's entry: absolute index + 1
X_ID        equ 56      ; the field's known-field id
X_NEVER     equ 60      ; 1: the field is never indexed (N set, never inserted)
X_SEXACT    equ 64      ; a static entry equal to the field: its index + 1 (0: none)
X_SNAME     equ 68      ; the first static entry with the field's name: its index + 1 (0: none)
X_PREFIX    equ 72      ; the prefix, built at the end (20 octets at most)
X_FRAME     equ 104     ; six pushes and 104: rsp 16-aligned for the calls

SF_DYN      equ 1       ; the dynamic table is in use (HTTPASM_QPACK_DYNAMIC and a capacity above 0)
SF_CANREF   equ 2       ; the section may reference it (SF_DYN and a free record for the section)
SF_BLOCKSET equ 4       ; whether the section may block has been worked out
SF_BLOCKOK  equ 8       ; ... and it may

global httpasm_qpack_encode:function (httpasm_qpack_encode.end - httpasm_qpack_encode)
align 16
httpasm_qpack_encode:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, X_FRAME
    mov     rbx, rdi
    mov     [rsp + X_STREAM], rsi
    mov     r12, rdx
    mov     r13d, ecx
    mov     rbp, r8
    mov     r14, r9                         ; cap, until the bound is checked
    test    dword [rbx + qpenc.flags], QD_BROKEN
    jnz     .broken
    mov     rdi, r12
    mov     esi, r13d
    call    httpasm_qpack_encode_bound
    cmp     r14, rax
    jb      .too_small

    xor     r15d, r15d
    test    dword [rbx + qpenc.options], HTTPASM_QPACK_DYNAMIC
    jz      .static_prefix
    cmp     dword [rbx + qpenc.capacity], 0
    je      .static_prefix
    or      r15d, SF_DYN
    mov     eax, [rbx + qpenc.sections]
    cmp     eax, [rbx + qpenc.max_sections]
    jae     .no_reference                   ; every record taken: nothing dynamic referenced this time
    or      r15d, SF_CANREF
.no_reference:
    mov     rax, [rbx + qpenc.inserted]
    mov     [rsp + X_BASE], rax
    mov     qword [rsp + X_MAXREF], 0
    mov     qword [rsp + X_MINREF], -1
    lea     r14, [rbp + HA_QPACK_SECTION_PREFIX]
    jmp     .field
.static_prefix:
    mov     word [rbp], 0                   ; Required Insert Count 0, Base 0 (Sign 0, Delta Base 0)
    lea     r14, [rbp + 2]

.field:
    test    r13d, r13d
    jz      .finish
    mov     rdi, [r12 + httpasm_field.name]
    mov     esi, [r12 + httpasm_field.name_length]
    call    ha_field_lookup                 ; the caller's id is not trusted: a match must be real
    mov     [rsp + X_ID], eax
    ; Never indexed: the caller's flag, or a credential (RFC 9204 7.1.3; a short cookie can be guessed from the
    ; compressed size alone - HPACK's rule, RFC 7541 7.1.3).
    xor     edx, edx
    test    word [r12 + httpasm_field.flags], HTTPASM_FIELD_FLAG_NEVER_INDEXED
    jnz     .never
    cmp     eax, HA_FIELD_AUTHORIZATION
    je      .never
    cmp     eax, HA_FIELD_PROXY_AUTHORIZATION
    je      .never
    cmp     eax, HA_FIELD_COOKIE
    jne     .never_set
    cmp     dword [r12 + httpasm_field.value_length], 20
    jae     .never_set
.never:
    mov     edx, 1
.never_set:
    mov     [rsp + X_NEVER], edx
    xor     edx, edx
    mov     [rsp + X_SEXACT], edx
    mov     [rsp + X_SNAME], edx
    mov     [rsp + X_DEXACT], rdx
    mov     [rsp + X_DNAME], rdx

    ; The static table: the entries with this name, from the generated by-id index (indices ascend).
    test    eax, eax
    jz      .dynamic
    lea     rcx, [rel ha_qpack_by_id]
    movzx   ecx, word [rcx + rax * 2]
    test    ecx, ecx
    jz      .dynamic
    movzx   r9d, cl                         ; how many
    shr     ecx, 8
    lea     r8, [rel ha_qpack_by_id_list]
    add     r8, rcx                         ; their indices
    movzx   eax, byte [r8]
    inc     eax
    mov     [rsp + X_SNAME], eax
.static_entry:
    movzx   eax, byte [r8]
    lea     r10, [rel ha_qpack_static]
    shl     eax, 4
    add     r10, rax                        ; static + index * 16
    movzx   ecx, word [r10 + 10]
    cmp     ecx, [r12 + httpasm_field.value_length]
    jne     .static_next
    mov     esi, [r10 + 4]
    lea     rax, [rel ha_qpack_text]
    add     rsi, rax
    mov     rdi, [r12 + httpasm_field.value]
    call    ha_octets_equal                 ; (10f) ZF: the same octets (an empty value too)
    jne     .static_next
    movzx   eax, byte [r8]
    inc     eax
    mov     [rsp + X_SEXACT], eax
    jmp     .choose                         ; nothing in the dynamic table can beat it
.static_next:
    inc     r8
    dec     r9d
    jnz     .static_entry

.dynamic:
    ; The dynamic table, newest first: an exact match, else the newest entry with the name (hpack.asm's search).
    test    r15d, SF_DYN
    jz      .choose
    mov     rax, [rbx + qpenc.inserted]     ; absolute index + 1 of the newest
.dynamic_entry:
    cmp     rax, [rbx + qpenc.dropped]
    jbe     .choose                         ; past the oldest
    mov     [rsp + X_SCAN], rax
    dec     rax
    call    qd_entry                        ; rsi name, ecx its length, rdx value, r8d its length, r9d id
    mov     eax, [rsp + X_ID]
    test    eax, eax
    jz      .compare_name
    cmp     eax, r9d                        ; a known name: the ids say it
    jne     .dynamic_next
    ; The ids settle it for a name with a static entry: every such field went into the table by that entry's name,
    ; the static table's spelling, which this name folds to. A known name without one went in as its caller spelled
    ; it: it serves only a name spelled the same, octet for octet (hpack.asm's rule, and its reason).
    lea     r10, [rel ha_qpack_by_id]
    cmp     word [r10 + rax * 2], 0
    jne     .same_name
    jmp     .compare_octets                 ; (the same id: the same length, the fold changes letters only)
.compare_name:
    cmp     ecx, [r12 + httpasm_field.name_length]
    jne     .dynamic_next
    test    r9d, r9d
    jnz     .dynamic_next                   ; a known name cannot equal an unknown one
    ; (A shortcut: the lookup that named the field unknown and the entry known reads their octets alone, so the compare
    ; below would refuse the pair anyway - mutation testing's E22 of step 7a, without it, chose the same entries.)
.compare_octets:
    mov     rdi, [r12 + httpasm_field.name]
    call    ha_octets_equal                 ; (keeps rdx, r8)
    jne     .dynamic_next
.same_name:
    cmp     qword [rsp + X_DNAME], 0
    jne     .name_known
    mov     rax, [rsp + X_SCAN]
    mov     [rsp + X_DNAME], rax
.name_known:
    cmp     r8d, [r12 + httpasm_field.value_length]
    jne     .dynamic_next
    mov     rsi, rdx
    mov     rdi, [r12 + httpasm_field.value]
    mov     ecx, r8d
    call    ha_octets_equal
    jne     .dynamic_next
    mov     rax, [rsp + X_SCAN]
    mov     [rsp + X_DEXACT], rax
    jmp     .choose
.dynamic_next:
    mov     rax, [rsp + X_SCAN]
    dec     rax
    jmp     .dynamic_entry

.choose:
    ; An exact static match is indexed - never for a never-indexed field, which keeps a literal form
    ; (RFC9204-4.5.4-3#1).
    mov     edx, [rsp + X_SEXACT]
    test    edx, edx
    jz      .dynamic_exact
    cmp     dword [rsp + X_NEVER], 0
    jne     .literal
    dec     edx
    mov     eax, 0xC0                       ; Indexed Field Line: 1, T = 1, a 6-bit index
    mov     ecx, 63
    call    .put_int
    jmp     .next_field
.dynamic_exact:
    mov     rax, [rsp + X_DEXACT]
    test    rax, rax
    jz      .literal
    cmp     dword [rsp + X_NEVER], 0
    jne     .literal
    dec     rax
    call    .referenceable
    jc      .literal                        ; (no copy inserted: this one waits for its acknowledgment)
    call    .note
    cmp     rax, [rsp + X_BASE]
    jae     .indexed_post
    mov     rdx, [rsp + X_BASE]
    sub     rdx, rax
    dec     rdx                             ; relative: Base - 1 - absolute
    mov     eax, 0x80                       ; Indexed Field Line: 1, T = 0, a 6-bit index
    mov     ecx, 63
    call    .put_int
    jmp     .next_field

.literal:
    ; Inserted when worth keeping (this part's header), the table can make room evicting only what may go, and the
    ; queue holds the instruction.
    test    r15d, SF_DYN
    jz      .represent
    cmp     dword [rsp + X_NEVER], 0
    jne     .represent
    cmp     qword [rsp + X_DEXACT], 0
    jne     .represent
    test    word [r12 + httpasm_field.flags], HTTPASM_FIELD_FLAG_NO_INDEX
    jnz     .represent
    test    dword [rbx + qpenc.options], HTTPASM_QPACK_INDEX_ALL
    jnz     .worth
    mov     eax, [rsp + X_ID]
    cmp     eax, HA_FIELD_PSEUDO_PATH       ; fields that rarely repeat would only push useful entries out
    je      .represent
    cmp     eax, HA_FIELD_AGE
    je      .represent
    cmp     eax, HA_FIELD_CONTENT_LENGTH
    je      .represent
    cmp     eax, HA_FIELD_ETAG
    je      .represent
    cmp     eax, HA_FIELD_IF_MODIFIED_SINCE
    je      .represent
    cmp     eax, HA_FIELD_IF_NONE_MATCH
    je      .represent
    cmp     eax, HA_FIELD_LOCATION
    je      .represent
    cmp     eax, HA_FIELD_SET_COOKIE
    je      .represent
.worth:
    mov     eax, [r12 + httpasm_field.name_length]
    mov     ecx, [r12 + httpasm_field.value_length]
    add     rax, rcx
    add     rax, HA_QPACK_ENTRY_OVERHEAD    ; the entry's size
    lea     rcx, [rax * 4]
    mov     edx, [rbx + qpenc.capacity]
    lea     rdx, [rdx + rdx * 2]
    cmp     rcx, rdx
    ja      .represent                      ; more than 3/4 of the table
    call    .room
    jc      .represent
    mov     eax, [rbx + qpenc.queue_length]
    mov     ecx, [r12 + httpasm_field.name_length]
    add     rax, rcx
    mov     ecx, [r12 + httpasm_field.value_length]
    add     rax, rcx
    add     rax, 22                         ; the instruction's longest: two strings and their two prefixes
    mov     ecx, [rbx + qpenc.queue_cap]
    cmp     rax, rcx
    ja      .represent                      ; the queue is full: the caller has not drained it

    ; The instruction, into the queue: the name by the static table's index, a live entry's relative index (an
    ; encoder-stream reference never keeps an entry from eviction: RFC 9204 2.1.1), or literal; then the value.
    mov     edi, [rbx + qpenc.queue_offset]
    add     rdi, rbx
    mov     eax, [rbx + qpenc.queue_length]
    add     rdi, rax
    mov     edx, [rsp + X_SNAME]
    test    edx, edx
    jz      .insert_dynamic_name
    dec     edx
    mov     eax, 0xC0                       ; Insert With Name Reference: 1, T = 1, a 6-bit index
    mov     ecx, 63
    call    qp_int_write
    jmp     .insert_value
.insert_dynamic_name:
    mov     rdx, [rsp + X_DNAME]
    test    rdx, rdx
    jz      .insert_literal_name
    neg     rdx
    add     rdx, [rbx + qpenc.inserted]     ; relative: Insert Count - 1 - absolute (X_DNAME is absolute + 1)
    mov     eax, 0x80                       ; Insert With Name Reference: 1, T = 0
    mov     ecx, 63
    call    qp_int_write
    jmp     .insert_value
.insert_literal_name:
    mov     rsi, [r12 + httpasm_field.name]
    mov     ecx, [r12 + httpasm_field.name_length]
    mov     eax, 0x40                       ; Insert With Literal Name: 01, H, a 5-bit length
    mov     r9d, 31
    call    qe_string
.insert_value:
    mov     rsi, [r12 + httpasm_field.value]
    mov     ecx, [r12 + httpasm_field.value_length]
    xor     eax, eax
    mov     r9d, 127
    call    qe_string
    mov     eax, [rbx + qpenc.queue_offset]
    add     rax, rbx
    sub     rdi, rax
    mov     [rbx + qpenc.queue_length], edi

    ; The entry, as the decoder will hold it: the name the instruction names (the static table's spelling, or the
    ; entry's, looked up again after the reserve, which may move it), the value; then the oldest evicted to fit -
    ; evictable all, .room made sure.
    mov     esi, [r12 + httpasm_field.name_length]
    add     esi, [r12 + httpasm_field.value_length]
    add     esi, HA_QPACK_ENTRY_HEADER
    call    qd_reserve
    lea     rdi, [rax + HA_QPACK_ENTRY_HEADER]
    mov     eax, [rsp + X_SNAME]
    test    eax, eax
    jz      .copy_dynamic_name
    dec     eax
    call    qp_static                       ; (keeps rdi)
    jmp     .copy_name
.copy_dynamic_name:
    mov     rax, [rsp + X_DNAME]
    test    rax, rax
    jz      .copy_literal_name
    dec     rax
    call    qd_entry                        ; (keeps rdi)
    jmp     .copy_name
.copy_literal_name:
    mov     rsi, [r12 + httpasm_field.name]
.copy_name:
    mov     ecx, [r12 + httpasm_field.name_length]  ; (the same length whichever spelling: the ids matched)
    rep     movsb
    mov     rsi, [r12 + httpasm_field.value]
    mov     ecx, [r12 + httpasm_field.value_length]
    rep     movsb
    mov     ecx, [r12 + httpasm_field.name_length]
    mov     edx, [r12 + httpasm_field.value_length]
    mov     esi, [rsp + X_ID]
    call    qd_commit
    ; The new entry referenced post-Base when the section may (it is not acknowledged yet: the section may block).
    mov     rax, [rbx + qpenc.inserted]
    dec     rax
    call    .referenceable
    jc      .represent
    call    .note
.indexed_post:
    mov     rdx, rax
    sub     rdx, [rsp + X_BASE]             ; post-Base: absolute - Base
    mov     eax, 0x10                       ; Indexed Field Line With Post-Base Index: 0001, a 4-bit index
    mov     ecx, 15
    call    .put_int
    jmp     .next_field

.represent:
    ; A literal: the static table's name, else a live entry's the section may reference, else a literal name; then
    ; the value. N for a never-indexed field.
    mov     edx, [rsp + X_SNAME]
    test    edx, edx
    jz      .represent_dynamic
    dec     edx
    mov     eax, [rsp + X_NEVER]
    shl     eax, 5
    or      eax, 0x50                       ; Literal Field Line With Name Reference: 01, N, T = 1, a 4-bit index
    mov     ecx, 15
    call    .put_int
    jmp     .represent_value
.represent_dynamic:
    mov     rax, [rsp + X_DNAME]
    test    rax, rax
    jz      .represent_literal
    dec     rax
    cmp     rax, [rbx + qpenc.dropped]
    jb      .represent_literal              ; this field's own insertion evicted it
    call    .referenceable
    jc      .represent_literal
    call    .note
    cmp     rax, [rsp + X_BASE]
    jae     .represent_post
    mov     rdx, [rsp + X_BASE]
    sub     rdx, rax
    dec     rdx
    mov     eax, [rsp + X_NEVER]
    shl     eax, 5
    or      eax, 0x40                       ; ... T = 0, relative to the Base
    mov     ecx, 15
    call    .put_int
    jmp     .represent_value
.represent_post:
    mov     rdx, rax
    sub     rdx, [rsp + X_BASE]
    mov     eax, [rsp + X_NEVER]
    shl     eax, 3                          ; Literal Field Line With Post-Base Name Reference: 0000, N, a 3-bit index
    mov     ecx, 7
    call    .put_int
    jmp     .represent_value
.represent_literal:
    mov     rdi, r14
    mov     rsi, [r12 + httpasm_field.name]
    mov     ecx, [r12 + httpasm_field.name_length]
    mov     eax, [rsp + X_NEVER]
    shl     eax, 4
    or      eax, 0x20                       ; Literal Field Line With Literal Name: 001, N, H, a 3-bit length
    mov     r9d, 7
    call    qe_string
    mov     r14, rdi
.represent_value:
    mov     rdi, r14
    mov     rsi, [r12 + httpasm_field.value]
    mov     ecx, [r12 + httpasm_field.value_length]
    xor     eax, eax
    mov     r9d, 127
    call    qe_string
    mov     r14, rdi

.next_field:
    add     r12, httpasm_field_size
    dec     r13d
    jmp     .field

.finish:
    test    r15d, SF_DYN
    jz      .static_done
    ; The prefix (RFC 9204 4.5.1): the Required Insert Count - the largest reference + 1 - encoded against the peer's
    ; MaxEntries (4.5.1.1), and the Base as a Sign and a Delta Base (4.5.1.2); a section with dynamic references stays
    ; outstanding until the peer acknowledges it or cancels its stream.
    lea     rdi, [rsp + X_PREFIX]
    mov     rax, [rsp + X_MAXREF]
    test    rax, rax
    jz      .zero_prefix
    mov     ecx, [rbx + qpenc.sections]     ; (SF_CANREF: a record is free)
    lea     rcx, [rcx + rcx * 2]
    mov     edx, [rbx + qpenc.sections_offset]
    add     rdx, rbx
    lea     rdx, [rdx + rcx * 8]
    mov     rcx, [rsp + X_STREAM]
    mov     [rdx], rcx
    mov     [rdx + 8], rax
    mov     rcx, [rsp + X_MINREF]
    mov     [rdx + 16], rcx
    inc     dword [rbx + qpenc.sections]
    mov     rcx, [rbx + qpenc.peer_entries]
    add     rcx, rcx                        ; FullRange = 2 * MaxEntries (above 0: an entry was referenced)
    xor     edx, edx
    div     rcx
    inc     rdx                             ; EncodedInsertCount = (ReqInsertCount mod FullRange) + 1
    mov     al, 0x00
    mov     ecx, 255
    call    qp_int_write
    mov     rax, [rsp + X_MAXREF]
    mov     rdx, [rsp + X_BASE]
    cmp     rax, rdx
    ja      .sign
    sub     rdx, rax                        ; Sign 0: Delta Base = Base - Required Insert Count
    mov     al, 0x00
    mov     ecx, 127
    call    qp_int_write
    jmp     .place
.sign:
    sub     rax, rdx
    lea     rdx, [rax - 1]                  ; Sign 1: Delta Base = Required Insert Count - Base - 1
    mov     al, 0x80
    mov     ecx, 127
    call    qp_int_write
    jmp     .place
.zero_prefix:
    mov     word [rdi], 0
    add     rdi, 2
.place:
    ; The lines move down to follow the prefix (forward: the destination is below the source), the prefix before them.
    lea     rcx, [rsp + X_PREFIX]
    sub     rdi, rcx                        ; the prefix's length
    mov     r8, rdi
    lea     rsi, [rbp + HA_QPACK_SECTION_PREFIX]
    mov     rcx, r14
    sub     rcx, rsi                        ; the lines' length
    lea     rdi, [rbp + r8]
    rep     movsb
    mov     r14, rdi                        ; the section's end
    mov     rdi, rbp
    lea     rsi, [rsp + X_PREFIX]
    mov     rcx, r8
    rep     movsb
.static_done:
    mov     rax, r14
    sub     rax, rbp
    jmp     .out
.too_small:
    xor     eax, eax
    jmp     .out
.broken:
    mov     rax, -HTTPASM_ERROR_QPACK_DECODER_STREAM
.out:
    add     rsp, X_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; .put_int: a line's integer at the cursor. In: eax = the first octet's bits above the prefix, ecx = 2^N - 1, rdx = the
; value. Out: r14 past it. Clobbers rax, rdx, rdi.
.put_int:
    mov     rdi, r14
    call    qp_int_write
    mov     r14, rdi
    ret

; .referenceable: whether the section may reference the live entry at an absolute index - acknowledged (below the
; Known Received Count), or the section may block: its stream holds an outstanding section that may block already, or
; fewer outstanding sections may block than the peer allows (worked out once a section, the first time an
; unacknowledged entry is wanted; references keep it so).
;   In: rax = the absolute index. Out: CF clear when it may, set when not. Keeps rax; clobbers rcx, rdx, r8-r11.
;   (A call from inside: rsp + 8 is the frame.)
.referenceable:
    test    r15d, SF_CANREF
    jz      .refuse
    cmp     rax, [rbx + qpenc.known]
    jb      .allow
    test    r15d, SF_BLOCKSET
    jnz     .decided
    or      r15d, SF_BLOCKSET
    mov     r8, [rbx + qpenc.known]
    mov     r9d, [rbx + qpenc.sections_offset]
    add     r9, rbx
    mov     ecx, [rbx + qpenc.sections]
    xor     r10d, r10d                      ; outstanding sections that may block
    mov     r11, [rsp + 8 + X_STREAM]
.scan:
    test    ecx, ecx
    jz      .counted
    cmp     [r9 + 8], r8
    jbe     .scan_next                      ; its Required Insert Count is known received: it cannot block
    cmp     [r9], r11
    je      .may                            ; this stream may block already
    inc     r10d
.scan_next:
    add     r9, HA_QPACK_SECTION
    dec     ecx
    jmp     .scan
.counted:
    cmp     r10d, [rbx + qpenc.peer_blocked]
    jae     .decided                        ; as many as the peer allows: no more
.may:
    or      r15d, SF_BLOCKOK
.decided:
    test    r15d, SF_BLOCKOK
    jz      .refuse
.allow:
    clc
    ret
.refuse:
    stc
    ret

; .note: a reference to the entry at an absolute index counted: the Required Insert Count (the largest + 1) and the
; smallest, which keeps every entry from it on from eviction while the section is outstanding.
;   In: rax = the absolute index. Keeps rax; clobbers rcx. (A call from inside: rsp + 8 is the frame.)
.note:
    lea     rcx, [rax + 1]
    cmp     rcx, [rsp + 8 + X_MAXREF]
    jbe     .note_smallest
    mov     [rsp + 8 + X_MAXREF], rcx
.note_smallest:
    cmp     rax, [rsp + 8 + X_MINREF]
    jae     .noted
    mov     [rsp + 8 + X_MINREF], rax
.noted:
    ret

; .room: whether an entry of rax octets fits - free space, plus the oldest entries while each is evictable: below the
; Known Received Count (its insertion acknowledged) and below the smallest absolute index any outstanding section, this
; one included, references (RFC 9204 2.1.1). Nothing changes: qd_commit's eviction takes those same entries.
;   In: rax = the entry's size (at most the capacity: 3/4 of it, .worth checked). Out: CF clear when it fits. Keeps rax;
;   clobbers rcx, rdx, r8-r10. (A call from inside: rsp + 8 is the frame.)
.room:
    mov     ecx, [rbx + qpenc.capacity]
    sub     ecx, [rbx + qpenc.size]         ; free now
    cmp     rax, rcx
    jbe     .fits
    mov     r8, [rbx + qpenc.known]         ; the bound: the smallest of the three
    cmp     r8, [rsp + 8 + X_MINREF]
    jbe     .bound_sections
    mov     r8, [rsp + 8 + X_MINREF]
.bound_sections:
    mov     r9d, [rbx + qpenc.sections_offset]
    add     r9, rbx
    mov     edx, [rbx + qpenc.sections]
.bound_scan:
    test    edx, edx
    jz      .evict
    cmp     r8, [r9 + 16]
    jbe     .bound_next
    mov     r8, [r9 + 16]
.bound_next:
    add     r9, HA_QPACK_SECTION
    dec     edx
    jmp     .bound_scan
.evict:
    mov     r9, [rbx + qpenc.dropped]       ; the oldest
.evict_entry:
    cmp     r9, r8
    jae     .no_room                        ; not evictable: the entry cannot be inserted (RFC9204-2.1.1-3)
    mov     edx, [rbx + qpenc.ring_mask]
    and     rdx, r9
    mov     r10d, [rbx + qpenc.ring_offset]
    add     r10, rbx
    mov     edx, [r10 + rdx * 4]            ; its data offset
    mov     r10d, [rbx + qpenc.data_offset]
    add     r10, rbx
    add     r10, rdx
    mov     edx, [r10]
    add     edx, [r10 + 4]
    add     edx, HA_QPACK_ENTRY_OVERHEAD
    add     rcx, rdx                        ; freed with it
    inc     r9
    cmp     rax, rcx
    ja      .evict_entry
.fits:
    clc
    ret
.no_room:
    stc
    ret
.end:

; -----------------------------------------------------------------------------
; qe_forget: an outstanding section's record removed, the later ones moved down one place (their order is the
; encoding's: a stream's oldest comes first, which is the one its next acknowledgment names).
;   In: rbx = encoder, rdi = the record. Clobbers rcx, rsi, rdi and the flags.
; -----------------------------------------------------------------------------
align 16
qe_forget:
    mov     ecx, [rbx + qpenc.sections]
    lea     rcx, [rcx + rcx * 2]
    mov     esi, [rbx + qpenc.sections_offset]
    add     rsi, rbx
    lea     rcx, [rsi + rcx * 8]            ; the records' end
    lea     rsi, [rdi + HA_QPACK_SECTION]   ; the record after it
    sub     rcx, rsi                        ; the octets after the one removed
    rep     movsb                           ; forward: down by one record
    dec     dword [rbx + qpenc.sections]
    ret

; -----------------------------------------------------------------------------
; int64_t httpasm_qpack_encoder_feed(httpasm_qpack_encoder *encoder, const uint8_t *in, size_t length)
;   The peer's decoder stream (this part's header): every whole instruction applied, in order; returns the octets taken -
;   up to the first instruction not yet whole, which the caller gives again with what follows it - or
;   -HTTPASM_ERROR_QPACK_DECODER_STREAM (an instruction refused: the encoder takes nothing more, and encodes nothing).
;
;   Registers: rbx the encoder, rbp the input's start, r12 the cursor, r13 the input's end, r14 the instruction's start.
; -----------------------------------------------------------------------------
global httpasm_qpack_encoder_feed:function (httpasm_qpack_encoder_feed.end - httpasm_qpack_encoder_feed)
align 16
httpasm_qpack_encoder_feed:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    mov     rbx, rdi
    mov     rbp, rsi
    mov     r12, rsi
    lea     r13, [rsi + rdx]
    test    dword [rbx + qpenc.flags], QD_BROKEN
    jnz     .refused
.next:
    mov     r14, r12                        ; this instruction's start: taken only once it is applied
    cmp     r12, r13
    jae     .taken
    movzx   eax, byte [r12]
    test    al, 0x80
    jnz     .acknowledgment
    test    al, 0x40
    jnz     .cancellation

    ; Insert Count Increment (00, a 6-bit increment): never 0, never past the insertions sent (RFC9204-4.4.3-3).
    mov     ecx, 63
    call    qp_int
    test    rax, rax
    js      .int_failed
    jz      .refused
    add     rax, [rbx + qpenc.known]        ; (two values below 2^62: no overflow)
    cmp     rax, [rbx + qpenc.inserted]
    ja      .refused
    mov     [rbx + qpenc.known], rax
    jmp     .next

.acknowledgment:
    ; Section Acknowledgment (1, a 7-bit stream ID): the stream's oldest outstanding section, which raises the Known
    ; Received Count to its Required Insert Count; none outstanding is refused (RFC9204-4.4.1-4).
    mov     ecx, 127
    call    qp_int
    test    rax, rax
    js      .int_failed
    mov     edi, [rbx + qpenc.sections_offset]
    add     rdi, rbx
    mov     ecx, [rbx + qpenc.sections]
.find:
    test    ecx, ecx
    jz      .refused
    cmp     [rdi], rax
    je      .found
    add     rdi, HA_QPACK_SECTION
    dec     ecx
    jmp     .find
.found:
    mov     rax, [rdi + 8]
    cmp     rax, [rbx + qpenc.known]
    jbe     .known
    mov     [rbx + qpenc.known], rax
.known:
    call    qe_forget
    jmp     .next

.cancellation:
    ; Stream Cancellation (01, a 6-bit stream ID): every outstanding section of the stream forgotten - its references
    ; no longer keep entries from eviction (none is no error: the stream may never have had one).
    mov     ecx, 63
    call    qp_int
    test    rax, rax
    js      .int_failed
    mov     rdx, rax
    mov     edi, [rbx + qpenc.sections_offset]
    add     rdi, rbx
    mov     r8d, [rbx + qpenc.sections]     ; the records left to look at
.cancel:
    test    r8d, r8d
    jz      .next
    dec     r8d
    cmp     [rdi], rdx
    jne     .cancel_next
    call    qe_forget                       ; (the next record moves into this place: looked at again)
    mov     edi, [rbx + qpenc.sections_offset]
    add     rdi, rbx
    mov     eax, [rbx + qpenc.sections]
    sub     eax, r8d                        ; the place: as many records before it as were kept
    lea     rax, [rax + rax * 2]
    lea     rdi, [rdi + rax * 8]
    jmp     .cancel
.cancel_next:
    add     rdi, HA_QPACK_SECTION
    jmp     .cancel

.int_failed:
    cmp     rax, QP_TRUNCATED
    jne     .refused                        ; past 62 bits: on the decoder stream a connection error (RFC9204-7.4-3)
.taken:
    mov     rax, r14
    sub     rax, rbp                        ; the octets before the instruction not yet whole
    jmp     .out
.refused:
    or      dword [rbx + qpenc.flags], QD_BROKEN
    mov     rax, -HTTPASM_ERROR_QPACK_DECODER_STREAM
.out:
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; qe_instruction: the length of the encoder instruction at r12 (one of the encoder's own, whole in its queue).
;   In: r12 = its first octet, r13 = the queue's end. Out: rax = its octets. Keeps r12; clobbers rcx, rdx, r8 and the
;   flags.
; -----------------------------------------------------------------------------
align 16
qe_instruction:
    push    r12
    movzx   eax, byte [r12]
    test    al, 0x80
    jnz     .name_reference
    test    al, 0x40
    jnz     .literal_name
    mov     ecx, 31                         ; Set Dynamic Table Capacity (001) and Duplicate (000): one integer
    call    qp_int
    jmp     .measured
.name_reference:
    mov     ecx, 63                         ; the index, then the value
    call    qp_int
    jmp     .value
.literal_name:
    mov     ecx, 31                         ; the name's length, then the name
    call    qp_int
    add     r12, rax
.value:
    mov     ecx, 127
    call    qp_int
    add     r12, rax
.measured:
    mov     rax, r12
    pop     r12
    sub     rax, r12
    ret

; -----------------------------------------------------------------------------
; size_t httpasm_qpack_encoder_drain(httpasm_qpack_encoder *encoder, uint8_t *out, size_t cap)
;   The encoder stream's octets: as many whole instructions as cap holds, in order, moved into out (the rest stays
;   queued). A caller that gives its flow-control credit as cap never sends part of an instruction (RFC9204-2.1.3-4);
;   an instruction is at most the table's capacity + 20 octets (raw strings: a Huffman one is no longer). Returns the
;   octets written: 0 when nothing is queued or the first instruction does not fit.
; -----------------------------------------------------------------------------
global httpasm_qpack_encoder_drain:function (httpasm_qpack_encoder_drain.end - httpasm_qpack_encoder_drain)
align 16
httpasm_qpack_encoder_drain:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     rbx, rdi
    mov     r14, rsi                        ; out
    mov     r15, rdx                        ; cap
    mov     r12d, [rbx + qpenc.queue_offset]
    add     r12, rbx                        ; the queue's start
    mov     r13d, [rbx + qpenc.queue_length]
    add     r13, r12                        ; its end
    xor     r9d, r9d                        ; the octets that fit
.instruction:
    lea     rsi, [r12 + r9]
    cmp     rsi, r13
    jae     .move
    push    r12
    mov     r12, rsi                        ; the instruction (qe_instruction gives r12 back; the queue's start
    call    qe_instruction                  ; comes back from the stack)
    pop     r12
    lea     rdx, [r9 + rax]
    cmp     rdx, r15
    ja      .move                           ; the next one does not fit
    mov     r9, rdx
    jmp     .instruction
.move:
    mov     rdi, r14
    mov     rsi, r12
    mov     rcx, r9
    rep     movsb                           ; out: the whole instructions
    mov     rdi, r12
    mov     rcx, r13
    sub     rcx, rsi                        ; the rest, down to the queue's start
    rep     movsb
    sub     [rbx + qpenc.queue_length], r9d
    mov     rax, r9
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; uint32_t httpasm_qpack_encoder_table(const httpasm_qpack_encoder *encoder, uint32_t *capacity, uint64_t *inserted,
;                                      uint64_t *first, uint64_t *known)
;   The encoder's dynamic table now (tests, diagnostics): its size returned; its capacity, the Insert Count, the oldest
;   live entry's absolute index and the Known Received Count through the pointers, each of which may be NULL. Changes
;   nothing. (httpasm_qpack_encoder_entry reads an entry: one body with httpasm_qpack_decoder_entry.)
; -----------------------------------------------------------------------------
global httpasm_qpack_encoder_table:function (httpasm_qpack_encoder_table.end - httpasm_qpack_encoder_table)
align 16
httpasm_qpack_encoder_table:
    test    rsi, rsi
    jz      .no_capacity
    mov     eax, [rdi + qpenc.capacity]
    mov     [rsi], eax
.no_capacity:
    test    rdx, rdx
    jz      .no_inserted
    mov     rax, [rdi + qpenc.inserted]
    mov     [rdx], rax
.no_inserted:
    test    rcx, rcx
    jz      .no_first
    mov     rax, [rdi + qpenc.dropped]
    mov     [rcx], rax
.no_first:
    test    r8, r8
    jz      .no_known
    mov     rax, [rdi + qpenc.known]
    mov     [r8], rax
.no_known:
    mov     eax, [rdi + qpenc.size]
    ret
.end:
