; =============================================================================
; quic/quic_stream.asm - the QUIC connection's streams as they come (M4 step 4b; RFC 9000 2-4,
; 19.4-19.14; RFC 9221 5 for the DATAGRAM frames received) and the caller's stream calls. The send
; side - the frames we owe, the schedule, the frame records and what their acknowledgment releases -
; is quic/quic_flow.asm.
;
; The table: every stream the connection knows has a slot (ha_quic_stream, 512 octets since M4 step
; 5a's recovery window: conn.inc) in the caller's memory - as many slots as the peer may have bidirectional streams
; (our initial_max_streams_bidi) and unidirectional ones (initial_max_streams_uni) and we of ours
; (config.streams), any slot for any of them - found by ID through an
; open-addressed index (dwords of slot + 1, at least twice the slots, linear probing, deletion by
; backward shift so no tombstone ever slows a lookup). A slot is written when it gets its first stream, and the last one
; given back is the next one taken: so a connection touches as many as it ever had streams open at once. (Until 2026-12-27
; each kind had slots of its own in a list made at the start: 119 slots with the usual limits, 64 KiB written before the
; first octet of a connection that needs seven of them.) A peer's stream named for the first time
; opens every lower one of its type with it (RFC 9000 3.2-6), each into a slot of its own: so an ID
; below what the peer opened that the index no longer holds is a stream that ended, and its frames
; are retransmissions, ignored. Nothing grows: what we advertise (MAX_STREAMS) is exactly what the
; slots hold, raised only as the peer's streams end (live streams = opened - retired <= slots).
;
; Receiving (RFC 9000 2.2, 4): the octets of a frame from the stream's delivered offset on are told
; as a STREAM event pointing into the datagram; octets past that offset wait in the reassembly pool
; (blocks of HTTPASM_QUIC_POOL_BLOCK octets, one chunk record each, kept per stream by ascending
; offset) and are told from it once the gap fills. Data that finds the caller's event array full is
; copied into the pool as well and told by the report pass, at the end of this call or a later one.
; (C4g) The pool starts in the connection's own memory (config.reassembly) and moves into the caller's
; (config.room) as it fills, up to what our flow control lets the peer have on its way: a stream's order
; "requires that an endpoint buffer any data that is received out of order, up to the advertised flow
; control limit" (RFC 9000 2.2). A pool that stays small is worse than slow: a peer that sends new data
; before what it lost, as msquic does, has every later packet dropped, hears no acknowledgment, and
; never comes to what the pool waits for (found 2026-12-23: .NET's uploads, for good, after one loss).
; A pool with no room drops the packet (ha_quic_frames' "drop" answer: it is never acknowledged, so
; the peer sends its frames again - RFC 9000 13.1). The frames of that packet before the one that
; found no room were acted on: every stream frame's effect is idempotent (offsets, limits that only
; grow), so their second coming changes nothing - a DATAGRAM before it would be told twice if the
; network also duplicated the packet, the one cost of not parsing every packet twice. The peer is
; held to the flow control we advertised as its data comes (4.1, 4.5); our windows open as the
; caller consumes (httpasm_quic_stream_consumed), never as data merely arrives.
;
; The report pass (ha_quic_report) tells what is state rather than data - held data now in order,
; the peer's resets and STOP_SENDINGs, acknowledged octets, the peer's raised stream limits: a bit
; in the stream's .news, the stream in the news list once, oldest first - into the slots the array
; has left; what does not fit waits for a later call (httpasm_quic_deadline answers 0 meanwhile).
;
; A stream leaves its slot (ha_quic_settle) once both parts are over and told: receiving - its FIN
; told and its data consumed to the final size, or its reset told, or stopped by us with the final
; size known; sending - its FIN and every octet acknowledged, or our reset acknowledged. (M5's client) It is out of its send
; list by then, wherever it stood (quic_flow.asm's ha_quic_unlist), so its slot is free when the call that tells its end returns.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "quic/conn.inc"

extern ha_quic_sendable
extern ha_quic_unlist
extern ha_quic_ids_reclaim
extern ha_quic_ids_report
extern ha_quic_ids_pending
extern ha_quic_paths_report
extern ha_quic_paths_pending
extern ha_quic_closed_told

; The stream's layout is what the index arithmetic shifts by (HA_QUIC_STREAM_SHIFT, 9: 512 octets a slot
; since 5a's recovery window), and a chunk's (5: 32 octets); either changed without the shifts would
; corrupt every lookup.
section .rodata
    times ha_quic_stream_size - (1 << HA_QUIC_STREAM_SHIFT) db 0
    times (1 << HA_QUIC_STREAM_SHIFT) - ha_quic_stream_size db 0
    times ha_quic_chunk_size - 32 db 0
    times 32 - ha_quic_chunk_size db 0

HQ_HASH_K           equ 0x9E3779B97F4A7C15  ; the index's multiplier (2^64 / the golden ratio): IDs
                                            ; of one type step by 4, which it spreads across the
                                            ; product's bits the index takes its home from (from
                                            ; .hash_shift up: ha_quic_layout chooses them by size)
HQ_STREAM_SHIFT     equ HA_QUIC_STREAM_SHIFT    ; (conn.inc: the memory walk shares it)
HQ_CHUNK_SHIFT      equ 5
HQ_BLOCK_SHIFT      equ 8                   ; HTTPASM_QUIC_POOL_BLOCK (256)
HQ_WALK             equ 4096                ; (C4g) the steps a call takes along the held chunks at most, whatever its
                                            ; datagram asks: a frame's place is found from the last chunk or the
                                            ; first, and one further in than this is dropped, for the peer to send again
                                            ; - by when the gap before it is filled
HQ_POOL_MORE        equ 512                 ; (C4g) blocks beside four times the last ones, as the pool grows: twice what the
                                            ; longest datagram's octets fill in order (65,527: 256), so one move a call is
                                            ; enough (one cut into thousands of pieces apart may find it is not: dropped, and
                                            ; the next call moves again)
HQ_WINDOW_MOST      equ 1 << 30             ; (C4g) a receive window past it counts as that for the pool's bound
HQ_MAX_FRAME_DATAGRAM equ HTTPASM_QUIC_MIN_DATAGRAM - (1 + HTTPASM_QUIC_CID_MAX + 4) - HTTPASM_QUIC_TAG
                                            ; the longest DATAGRAM frame a 1,200-octet 1-RTT packet
                                            ; holds whatever the peer's ID (1,159): what
                                            ; httpasm_quic_datagram_send accepts at most

section .text

; -----------------------------------------------------------------------------
; ha_quic_stream_find - the stream with ID rsi, through the index.
;   In: rbx the connection, rsi the ID. Out: rax the stream (0: none), edx its slot. Clobbers rcx,
;   r8, r9.
; -----------------------------------------------------------------------------
global ha_quic_stream_find:function hidden (ha_quic_stream_find.end - ha_quic_stream_find)
align 16
ha_quic_stream_find:
    mov     rax, HQ_HASH_K
    imul    rax, rsi
    mov     ecx, [rbx + ha_quic_conn.hash_shift]
    shr     rax, cl                         ; the product's bits the index's size chose
    and     eax, [rbx + ha_quic_conn.hash_mask]
    mov     r8, [rbx + ha_quic_conn.stream_hash]
    mov     r9, [rbx + ha_quic_conn.streams]
.probe:
    mov     edx, [r8 + rax * 4]
    test    edx, edx
    jz      .none                           ; an empty entry ends every probe (no tombstones)
    dec     edx
    mov     ecx, edx
    shl     rcx, HQ_STREAM_SHIFT
    cmp     [r9 + rcx + ha_quic_stream.id], rsi
    je      .found
    inc     eax
    and     eax, [rbx + ha_quic_conn.hash_mask]
    jmp     .probe                          ; (the index is at most half full: an empty entry comes)
.found:
    lea     rax, [r9 + rcx]
    ret
.none:
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_hash_insert - slot esi's stream (its .id set) into the index.
;   In: rbx the connection, esi the slot. Clobbers rax, rcx, rdx, r8, r9.
; -----------------------------------------------------------------------------
align 16
ha_quic_hash_insert:
    mov     r9, [rbx + ha_quic_conn.streams]
    mov     ecx, esi
    shl     rcx, HQ_STREAM_SHIFT
    mov     rax, [r9 + rcx + ha_quic_stream.id]
    mov     rdx, HQ_HASH_K
    imul    rax, rdx
    mov     ecx, [rbx + ha_quic_conn.hash_shift]
    shr     rax, cl                         ; (as ha_quic_stream_find)
    mov     r8, [rbx + ha_quic_conn.stream_hash]
    mov     edx, [rbx + ha_quic_conn.hash_mask]
.probe:
    and     eax, edx
    cmp     dword [r8 + rax * 4], 0
    je      .put
    inc     eax
    jmp     .probe
.put:
    lea     ecx, [rsi + 1]
    mov     [r8 + rax * 4], ecx
    ret

; -----------------------------------------------------------------------------
; ha_quic_hash_remove - slot esi out of the index, by backward shift: each later entry of the
; probe run whose home is not between the hole and itself moves into the hole, so every remaining
; entry stays reachable from its home without tombstones.
;   In: rbx the connection, esi the slot (in the index). Clobbers rax, rcx, rdx, rsi, rdi, r8-r11
;   (its one caller, ha_quic_stream_free, keeps rsi itself).
; -----------------------------------------------------------------------------
align 16
ha_quic_hash_remove:
    mov     r9, [rbx + ha_quic_conn.streams]
    mov     r8, [rbx + ha_quic_conn.stream_hash]
    mov     r10d, [rbx + ha_quic_conn.hash_mask]
    mov     ecx, esi
    shl     rcx, HQ_STREAM_SHIFT
    mov     rax, [r9 + rcx + ha_quic_stream.id]
    mov     rdx, HQ_HASH_K
    imul    rax, rdx
    mov     ecx, [rbx + ha_quic_conn.hash_shift]
    shr     rax, cl                         ; (as ha_quic_stream_find)
    and     eax, r10d
    lea     r11d, [rsi + 1]
.find:
    cmp     [r8 + rax * 4], r11d
    je      .hole
    inc     eax
    and     eax, r10d
    jmp     .find                           ; (it is there: the caller's slot is indexed)
.hole:
    ; (The hole's index lives in esi, so that cl stays free for the homes' shift: x86-64's baseline
    ; shifts by a variable count in cl alone.)
    mov     dword [r8 + rax * 4], 0
    mov     esi, eax                        ; i: the hole
    mov     edx, eax                        ; j: the entry looked at
.next:
    inc     edx
    and     edx, r10d
    mov     r11d, [r8 + rdx * 4]
    test    r11d, r11d
    jz      .done                           ; the run ended: nothing behind it can need the hole
    ; Its home k: it may fill the hole unless k lies cyclically in (i, j] - in distances from j,
    ; when (j - k) & mask >= (j - i) & mask.
    lea     edi, [r11 - 1]
    shl     rdi, HQ_STREAM_SHIFT
    mov     rax, [r9 + rdi + ha_quic_stream.id]
    mov     rdi, HQ_HASH_K
    imul    rax, rdi
    mov     ecx, [rbx + ha_quic_conn.hash_shift]
    shr     rax, cl                         ; (its bits above the mask fall out below)
    mov     edi, edx
    sub     edi, eax
    and     edi, r10d                       ; (j - k) & mask
    mov     eax, edx
    sub     eax, esi
    and     eax, r10d                       ; (j - i) & mask
    cmp     edi, eax
    jb      .next                           ; its home is past the hole: it stays
    mov     [r8 + rsi * 4], r11d
    mov     dword [r8 + rdx * 4], 0
    mov     esi, edx                        ; the hole moves to where it was
    jmp     .next
.done:
    ret

; -----------------------------------------------------------------------------
; ha_quic_streams_setup - a connection's stream state from its configuration (ha_quic_setup, after
; the carve): no slot used yet, and none of them touched; the index empty; the pool's chunks free; the limits we
; advertise (our parameters' initial_max_streams_* and initial_max_data); the datagrams' urgency. (Run again when a server
; refuses 0-RTT: its word comes before the first packet a client could open with stream data in it, so
; the pool is where it was, in the connection's own memory, and empty.)
;   In: rbx the connection (carved). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_streams_setup:function hidden (ha_quic_streams_setup.end - ha_quic_streams_setup)
align 16
ha_quic_streams_setup:
    push    r12
    mov     r12, [rbx + ha_quic_conn.config]
    mov     rax, [r12 + httpasm_quic_config.params + httpasm_quic_params.initial_max_streams_bidi]
    mov     [rbx + ha_quic_conn.peer_slots], rax
    mov     [rbx + ha_quic_conn.peer_limit], rax
    mov     rax, [r12 + httpasm_quic_config.params + httpasm_quic_params.initial_max_streams_uni]
    mov     [rbx + ha_quic_conn.peer_slots + 8], rax
    mov     [rbx + ha_quic_conn.peer_limit + 8], rax
    mov     rax, [r12 + httpasm_quic_config.params + httpasm_quic_params.initial_max_data]
    mov     [rbx + ha_quic_conn.recv_window], rax
    mov     [rbx + ha_quic_conn.recv_limit], rax
    mov     dword [rbx + ha_quic_conn.dgram_urgency], HA_QUIC_URGENCY
    mov     eax, [r12 + httpasm_quic_config.segments]
    mov     [rbx + ha_quic_conn.segment_slots], eax
    mov     eax, [r12 + httpasm_quic_config.streams]
    mov     [rbx + ha_quic_conn.local_free], eax    ; (C4a) ours, every one free
    ; The index, empty: whatever the slots hold, nothing names one.
    mov     rdi, [rbx + ha_quic_conn.stream_hash]
    mov     ecx, [rbx + ha_quic_conn.hash_mask]
    inc     ecx
    xor     eax, eax
    rep     stosd
    mov     [rbx + ha_quic_conn.free_slot], eax
    mov     [rbx + ha_quic_conn.slots_used], eax
    mov     [rbx + ha_quic_conn.spent_chunks], eax
    pop     r12
    ; (falls through: the pool)

; -----------------------------------------------------------------------------
; ha_quic_pool_home - the reassembly pool in the connection's own memory, every block free: where it starts, and
; where it comes back to from memory of config.room's (ha_quic_pool_settle).
;   In: rbx the connection, .pool_taken 0. Clobbers rax, rcx, rdi, r8.
; -----------------------------------------------------------------------------
ha_quic_pool_home:
    mov     rdi, [rbx + ha_quic_conn.pool_own]
    mov     [rbx + ha_quic_conn.pool], rdi
    mov     r8, [rbx + ha_quic_conn.config]
    mov     ecx, [r8 + httpasm_quic_config.reassembly]
    add     rdi, rcx                        ; the blocks' records, right behind them (ha_quic_layout)
    mov     [rbx + ha_quic_conn.chunks], rdi
    mov     edi, [rbx + ha_quic_conn.hash_mask]     ; and their free map behind the ID index, 16-aligned: every connection writes
    lea     rdi, [rdi * 4 + 4 + 15]                 ; both, few a block
    and     rdi, -16
    add     rdi, [rbx + ha_quic_conn.stream_hash]
    mov     [rbx + ha_quic_conn.chunk_map], rdi
    shr     ecx, HQ_BLOCK_SHIFT             ; the blocks (config_init rounded the pool to them)
    mov     [rbx + ha_quic_conn.pool_blocks], ecx
    mov     dword [rbx + ha_quic_conn.pool_walk], HQ_WALK
    mov     dword [rbx + ha_quic_conn.chunk_hint], 0    ; (as it is by now: no free block lies below the hint, and all are)
    ; Each chunk free: the map's first ones set, the rest of its last qword clear (no chunk there to take).
.map:
    cmp     ecx, 64
    jb      .map_tail
    mov     qword [rdi], -1
    add     rdi, 8
    sub     ecx, 64
    jmp     .map
.map_tail:
    test    ecx, ecx
    jz      .mapped                         ; (a whole number of qwords)
    mov     rax, 1
    shl     rax, cl
    dec     rax                             ; the low ecx bits
    mov     [rdi], rax
.mapped:
    ret
ha_quic_streams_setup.end:

; -----------------------------------------------------------------------------
; ha_quic_pool_settle - (C4g) memory of config.room's that no event points into any more goes back to it: what the pool left
; during the last call and, once nothing is held, what the pool is in - it is in the connection's own again.
;   In: rbx the connection (.pool_grown not 0), the last call's events done with. Clobbers rax, rcx, rdx,
;   r8-r11 and the vector registers (config.room's); keeps rsi, which httpasm_quic_expire's time is in.
; -----------------------------------------------------------------------------
global ha_quic_pool_settle:function hidden (ha_quic_pool_settle.end - ha_quic_pool_settle)
align 16
ha_quic_pool_settle:
    push    rsi
    push    rdi
    mov     rsi, [rbx + ha_quic_conn.pool_left]
    mov     qword [rbx + ha_quic_conn.pool_left], 0
    test    rsi, rsi
    jz      .now
    call    .give
.now:
    cmp     dword [rbx + ha_quic_conn.pool_taken], 0
    jne     .out
    mov     rsi, [rbx + ha_quic_conn.pool_grown]
    mov     qword [rbx + ha_quic_conn.pool_grown], 0
    call    .give
    call    ha_quic_pool_home
.out:
    pop     rdi
    pop     rsi
    ret

; .give: rsi, memory of config.room's, back to it.
.give:
    push    rbp
    mov     rbp, rsp
    mov     rax, [rbx + ha_quic_conn.config]
    mov     rdi, [rax + httpasm_quic_config.room_context]
    xor     edx, edx                        ; no octets: taken back
    and     rsp, -16                        ; (the core's own calls keep no alignment)
    call    [rax + httpasm_quic_config.room]
    mov     rsp, rbp
    pop     rbp
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_pool_grow - (C4g) every block is taken: the pool moves, whole, into memory of config.room's with four times its blocks
; and HQ_POOL_MORE, within what our flow control lets the peer have on its way: the receive window, a quarter more
; for blocks that are not full, and HQ_POOL_MORE. The chunks keep their numbers, so every list stays as it is. The last call's
; and this one's events may point into what it leaves: the connection's own memory stays as it is, and config.room's
; goes back in the next call (ha_quic_pool_settle).
;   In: rbx the connection, no chunk free. Out: CF clear, new chunks free; or CF set, the pool as it was: there is no
;   config.room, it gave nothing, the bound is reached, or the pool left memory of config.room's in this call already
;   (.pool_left keeps one). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_pool_grow:
    push    r12
    push    r13
    push    r14
    push    rbp
    mov     rbp, rsp
    mov     r12, [rbx + ha_quic_conn.config]
    cmp     qword [r12 + httpasm_quic_config.room], 0
    je      .stays
    cmp     qword [rbx + ha_quic_conn.pool_left], 0
    jne     .stays
    mov     rdx, [rbx + ha_quic_conn.recv_window]
    mov     eax, HQ_WINDOW_MOST
    cmp     rdx, rax
    cmova   rdx, rax
    lea     rdx, [rdx + rdx * 4]
    shr     rdx, 2 + HQ_BLOCK_SHIFT         ; five quarters of the window, in blocks
    add     edx, HQ_POOL_MORE
    mov     r13d, [rbx + ha_quic_conn.pool_blocks]
    lea     r14d, [r13 * 4 + HQ_POOL_MORE]
    cmp     r14d, edx
    cmova   r14d, edx
    and     r14d, -64                       ; (whole qwords of the map)
    cmp     r14d, r13d
    jbe     .stays
    ; The memory: the blocks, a record for each, their map.
    mov     edx, r14d
    imul    rdx, rdx, HTTPASM_QUIC_POOL_BLOCK + ha_quic_chunk_size
    mov     eax, r14d
    shr     eax, 3
    add     rdx, rax
    mov     rdi, [r12 + httpasm_quic_config.room_context]
    xor     esi, esi                        ; (none taken back)
    and     rsp, -16                        ; (the core's own calls keep no alignment)
    call    [r12 + httpasm_quic_config.room]
    mov     rsp, rbp
    test    rax, rax
    jz      .stays
    mov     r8, rax
    mov     rdi, r8
    mov     rsi, [rbx + ha_quic_conn.pool]
    mov     ecx, r13d
    shl     rcx, HQ_BLOCK_SHIFT
    rep     movsb
    mov     edi, r14d
    shl     rdi, HQ_BLOCK_SHIFT
    add     rdi, r8
    mov     rsi, [rbx + ha_quic_conn.chunks]
    mov     [rbx + ha_quic_conn.chunks], rdi
    mov     ecx, r13d
    shl     rcx, HQ_CHUNK_SHIFT
    rep     movsb
    ; The map: the old chunks taken, the new ones free.
    mov     edi, r14d
    imul    rdi, rdi, HTTPASM_QUIC_POOL_BLOCK + ha_quic_chunk_size
    add     rdi, r8
    mov     [rbx + ha_quic_conn.chunk_map], rdi
    mov     ecx, r13d
    shr     ecx, 6                          ; the qwords of old chunks alone
    mov     edx, ecx
    xor     eax, eax
    rep     stosq
    mov     ecx, r13d
    or      rax, -1
    shl     rax, cl                         ; (by the old chunks past the last whole qword: cl's low six bits)
    stosq
    mov     ecx, r14d
    shr     ecx, 6
    sub     ecx, edx
    dec     ecx
    or      rax, -1
    rep     stosq
    mov     [rbx + ha_quic_conn.chunk_hint], edx
    mov     rax, [rbx + ha_quic_conn.pool_grown]
    mov     [rbx + ha_quic_conn.pool_left], rax     ; (0 when it was the connection's own)
    mov     [rbx + ha_quic_conn.pool_grown], r8
    mov     [rbx + ha_quic_conn.pool], r8
    mov     [rbx + ha_quic_conn.pool_blocks], r14d
    clc
.out:
    pop     rbp
    pop     r14
    pop     r13
    pop     r12
    ret
.stays:
    stc
    jmp     .out

; -----------------------------------------------------------------------------
; ha_quic_chunk_take - a free chunk, the lowest (so the blocks one frame takes lie side by side when
; the pool's free space does): its map bit cleared, the search's hint moved to its qword. (C4g) With none free, the pool
; grows where it may.
;   In: rbx the connection. Out: eax the chunk's index, CF clear; or CF set when every chunk is taken.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_chunk_take:
    mov     r9d, [rbx + ha_quic_conn.pool_blocks]
    add     r9d, 63
    shr     r9d, 6                          ; the map's qwords
    mov     r8, [rbx + ha_quic_conn.chunk_map]
    mov     ecx, [rbx + ha_quic_conn.chunk_hint]
.scan:
    cmp     ecx, r9d
    jae     .none
    mov     rax, [r8 + rcx * 8]
    test    rax, rax
    jnz     .found
    inc     ecx
    jmp     .scan
.found:
    mov     [rbx + ha_quic_conn.chunk_hint], ecx
    inc     dword [rbx + ha_quic_conn.pool_taken]
    bsf     rdx, rax
    btr     qword [r8 + rcx * 8], rdx
    mov     eax, ecx
    shl     eax, 6
    add     eax, edx                        ; (CF: bsf found one, btr's CF the bit's old 1 - set:
    ; How many blocks of its own pool ever held octets, for the wipe. (In memory of config.room's the chunks' numbers go on past
    ; the own pool's: it is left when every block of it is taken, so all of them were counted by then.)
    cmp     qword [rbx + ha_quic_conn.pool_grown], 0
    jne     .taken
    cmp     eax, [rbx + ha_quic_conn.pool_used]
    jb      .taken
    lea     edx, [rax + 1]
    mov     [rbx + ha_quic_conn.pool_used], edx
.taken:
    clc                                     ; cleared here, the answer's convention)
    ret
.none:
    mov     [rbx + ha_quic_conn.chunk_hint], ecx
    call    ha_quic_pool_grow
    jnc     ha_quic_chunk_take
    ret                                     ; (CF set)

; -----------------------------------------------------------------------------
; ha_quic_chunk_put - chunk eax free again: its map bit set, the hint moved back to its qword when
; that is lower.
;   In: rbx the connection, eax the chunk's index. Clobbers rcx, rdx.
; -----------------------------------------------------------------------------
align 16
ha_quic_chunk_put:
    dec     dword [rbx + ha_quic_conn.pool_taken]
    mov     ecx, eax
    shr     ecx, 6
    mov     rdx, [rbx + ha_quic_conn.chunk_map]
    push    rax
    and     eax, 63
    bts     qword [rdx + rcx * 8], rax
    pop     rax
    cmp     ecx, [rbx + ha_quic_conn.chunk_hint]
    jae     .done
    mov     [rbx + ha_quic_conn.chunk_hint], ecx
.done:
    ret

; -----------------------------------------------------------------------------
; ha_quic_stream_new - a stream with ID rsi, of kind edx, in the slot given back last, or in the first one never
; used: its parts as its kind has
; them (ours unidirectional: no receiving part; the peer's unidirectional: no sending part), the
; receive window ours for its kind, the send limit the peer's for its kind (.stream_limits), the
; default urgency, indexed.
;   In: rbx the connection, rsi the ID, edx the kind (SP_*). Out: rax the stream, or 0 when no slot is free (never:
;   each kind's streams stay within its count, and the slots are all of these together). Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_stream_new:
    push    r12
    push    r13
    push    r14
    mov     r13, rsi
    mov     r14d, edx
    mov     r12, [rbx + ha_quic_conn.streams]
    mov     eax, [rbx + ha_quic_conn.free_slot]
    dec     eax                             ; (the list has slot + 1, 0 at its end)
    js      .unused
    mov     ecx, eax
    shl     rcx, HQ_STREAM_SHIFT
    add     r12, rcx
    mov     ecx, [r12 + ha_quic_stream.next_news]
    mov     [rbx + ha_quic_conn.free_slot], ecx
    jmp     .slot
.unused:
    ; Every slot that ever had a stream has one: the first of the others, whose octets are the caller's until now.
    mov     eax, [rbx + ha_quic_conn.slots_used]
    cmp     eax, [rbx + ha_quic_conn.slot_count]
    jae     .none
    inc     dword [rbx + ha_quic_conn.slots_used]
    mov     ecx, eax
    shl     rcx, HQ_STREAM_SHIFT
    add     r12, rcx
.slot:
    push    rax                             ; the slot
    ; Its segment ring: they follow the slots, one for each, 16 octets a segment (ha_quic_layout).
    mov     r8d, [rbx + ha_quic_conn.segment_slots]
    shl     r8, 4
    imul    r8, rax
    mov     ecx, [rbx + ha_quic_conn.slot_count]
    shl     rcx, HQ_STREAM_SHIFT
    add     r8, rcx
    add     r8, [rbx + ha_quic_conn.streams]
    mov     rdi, r12
    xor     eax, eax
    mov     ecx, ha_quic_stream_size / 8
    rep     stosq
    mov     [r12 + ha_quic_stream.segments], r8
    mov     [r12 + ha_quic_stream.id], r13
    mov     byte [r12 + ha_quic_stream.urgency], HA_QUIC_URGENCY
    mov     r8, [rbx + ha_quic_conn.config]
    mov     eax, 0
    cmp     r14d, SP_LOCAL
    jne     .kind
    mov     eax, SS_LOCAL
    dec     dword [rbx + ha_quic_conn.local_free]
.kind:
    test    r13d, 2
    jz      .bidi
    or      eax, SS_UNI
    test    eax, SS_LOCAL
    jz      .peer_uni
    ; Ours, unidirectional: sending only.
    or      eax, SS_RECV_DONE
    mov     rcx, [rbx + ha_quic_conn.stream_limits + 16]
    mov     [r12 + ha_quic_stream.send_limit], rcx
    jmp     .made
.peer_uni:
    ; The peer's, unidirectional: receiving only, under our initial_max_stream_data_uni.
    or      eax, SS_SEND_DONE
    mov     rcx, [r8 + httpasm_quic_config.params + httpasm_quic_params.initial_max_stream_data_uni]
    jmp     .window
.bidi:
    ; Bidirectional: ours under our bidi_local and the peer's bidi_remote (its limit on the streams
    ; its peer opens), the peer's under our bidi_remote and its bidi_local.
    test    eax, SS_LOCAL
    jz      .peer_bidi
    mov     rcx, [rbx + ha_quic_conn.stream_limits + 8]
    mov     [r12 + ha_quic_stream.send_limit], rcx
    mov     rcx, [r8 + httpasm_quic_config.params + httpasm_quic_params.initial_max_stream_data_bidi_local]
    jmp     .window
.peer_bidi:
    mov     rcx, [rbx + ha_quic_conn.stream_limits]
    mov     [r12 + ha_quic_stream.send_limit], rcx
    mov     rcx, [r8 + httpasm_quic_config.params + httpasm_quic_params.initial_max_stream_data_bidi_remote]
.window:
    mov     [r12 + ha_quic_stream.recv_window], rcx
    mov     [r12 + ha_quic_stream.recv_limit], rcx
.made:
    mov     [r12 + ha_quic_stream.state], eax
    pop     rsi                             ; the slot
    call    ha_quic_hash_insert
    mov     rax, r12
.out:
    pop     r14
    pop     r13
    pop     r12
    ret
.none:
    xor     eax, eax
    jmp     .out

; -----------------------------------------------------------------------------
; ha_quic_stream_for - the stream a received frame names, by its rules (RFC 9000 2.1, 3.2, 4.6,
; 19.4-19.13): part 0 for the frames about the peer's sending (STREAM, RESET_STREAM,
; STREAM_DATA_BLOCKED), part 1 for those about ours (MAX_STREAM_DATA, STOP_SENDING). Our
; unidirectional stream takes no part-0 frame and the peer's no part-1 frame (STREAM_STATE_ERROR:
; 19.8-3, 19.4-3, 19.13-2, 19.10-2#2, 19.5-2#2); a stream of ours not opened yet is
; STREAM_STATE_ERROR (19.8-3, 19.5-2#1, 19.10-2#1); a stream of the peer's past the limit we
; advertised is STREAM_LIMIT_ERROR (4.6-3#2, 19.11-7#2), and one not seen yet opens with every lower
; one of its type (3.2-6) - a peer bidi stream by part 1 too (3.2: MAX_STREAM_DATA or STOP_SENDING
; creates its receiving part).
;   In: rbx the connection, rsi the ID, ecx the part. Out: rax the stream; 0 for a stream that
;   ended (the frame is ignored); or rax = -error. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_stream_for:function hidden (ha_quic_stream_for.end - ha_quic_stream_for)
align 16
ha_quic_stream_for:
    push    r12
    push    r13
    push    r14
    mov     r12, rsi
    ; Ours when its initiator bit (0 client, 1 server) is our role's.
    mov     eax, esi
    and     eax, 1
    mov     edx, [rbx + ha_quic_conn.flags]
    and     edx, QF_SERVER                  ; (QF_SERVER is bit 0, as the initiator bit)
    xor     eax, edx
    mov     r13d, esi
    shr     r13d, 1
    and     r13d, 1                         ; the kind: 0 bidirectional, 1 unidirectional
    test    eax, eax
    jnz     .peer
    test    r13d, r13d
    jz      .ours_opened
    test    ecx, ecx
    jz      .state_error                    ; about the peer's sending, on our send-only stream
.ours_opened:
    mov     rax, r12
    shr     rax, 2                          ; its sequence among ours of the kind
    cmp     rax, [rbx + ha_quic_conn.local_opened + r13 * 8]
    jae     .state_error                    ; not opened yet
    mov     rsi, r12
    call    ha_quic_stream_find             ; (0: it ended)
    jmp     .out
.peer:
    test    r13d, r13d
    jz      .peer_kind
    test    ecx, ecx
    jnz     .state_error                    ; about our sending, on the peer's receive-only stream
.peer_kind:
    mov     r14, r12
    shr     r14, 2                          ; its sequence among the peer's of the kind
    cmp     r14, [rbx + ha_quic_conn.peer_limit + r13 * 8]
    jae     .limit_error
    cmp     r14, [rbx + ha_quic_conn.peer_opened + r13 * 8]
    jb      .find                           ; opened before: in the index, or ended
    ; Opened now, with every lower one of its kind not opened yet (3.2-6): each takes a slot of
    ; the kind's pool, which has room - what we advertise never passes retired + slots.
.open:
    mov     rax, [rbx + ha_quic_conn.peer_opened + r13 * 8]
    shl     rax, 2
    mov     ecx, r12d
    and     ecx, 3
    or      rax, rcx
    mov     rsi, rax                        ; the next ID of the kind
    mov     edx, r13d                       ; (SP_BIDI 0, SP_UNI 1: the kind)
    call    ha_quic_stream_new
    test    rax, rax
    jz      .internal                       ; (never: the limit keeps live streams within the slots)
    inc     qword [rbx + ha_quic_conn.peer_opened + r13 * 8]
    cmp     r14, [rbx + ha_quic_conn.peer_opened + r13 * 8]
    jae     .open
    mov     esi, r13d
    call    ha_quic_credit_streams          ; (the peer's credit left shrank)
.find:
    mov     rsi, r12
    call    ha_quic_stream_find
.out:
    pop     r14
    pop     r13
    pop     r12
    ret
.state_error:
    mov     rax, -HTTPASM_QUIC_STREAM_STATE_ERROR
    jmp     .out
.limit_error:
    mov     rax, -HTTPASM_QUIC_STREAM_LIMIT_ERROR
    jmp     .out
.internal:
    mov     rax, -HTTPASM_QUIC_INTERNAL_ERROR
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; ha_quic_event_data - an event of a kind given any number of times a call (a stream's, a
; datagram's): appended while the array has room below its reserve (HTTPASM_QUIC_EVENTS_RESERVE,
; kept for the once-a-call kinds, so CLOSED always fits behind any amount of data).
;   In: rbx the connection, esi the kind, edx the flags, rcx a, r8 b, r9 data, [rsp+8] length (a
;   seventh argument). Out: CF clear when written, set when there is no room. Clobbers rax, r10,
;   r11.
; -----------------------------------------------------------------------------
global ha_quic_event_data:function hidden (ha_quic_event_data.end - ha_quic_event_data)
align 16
ha_quic_event_data:
    mov     rax, [rbx + ha_quic_conn.event_capacity]
    sub     rax, HTTPASM_QUIC_EVENTS_RESERVE
    jbe     .full                           ; (an array of the reserve or less - accept's none -
                                            ; takes no data: it waits in the pool)
    mov     r10, [rbx + ha_quic_conn.event_count]
    cmp     r10, rax
    jae     .full
    inc     qword [rbx + ha_quic_conn.event_count]
    imul    r10, r10, httpasm_quic_event_size
    add     r10, [rbx + ha_quic_conn.events]
    mov     [r10 + httpasm_quic_event.kind], esi
    mov     [r10 + httpasm_quic_event.flags], edx
    mov     [r10 + httpasm_quic_event.a], rcx
    mov     [r10 + httpasm_quic_event.b], r8
    mov     [r10 + httpasm_quic_event.data], r9
    mov     r11, [rsp + 8]
    mov     [r10 + httpasm_quic_event.length], r11
    clc
    ret
.full:
    stc
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_news - news for the report pass: bits eax into the stream's .news, the stream appended to
; the news list unless it is in it already.
;   In: rbx the connection, r12 the stream, al the SN_* bits. Clobbers rcx, rdx.
; -----------------------------------------------------------------------------
global ha_quic_news:function hidden (ha_quic_news.end - ha_quic_news)
align 16
ha_quic_news:
    or      [r12 + ha_quic_stream.news], al
    test    dword [r12 + ha_quic_stream.state], SS_LISTED_NEWS
    jnz     .listed
    or      dword [r12 + ha_quic_stream.state], SS_LISTED_NEWS
    mov     dword [r12 + ha_quic_stream.next_news], 0
    mov     rcx, r12
    sub     rcx, [rbx + ha_quic_conn.streams]
    shr     rcx, HQ_STREAM_SHIFT
    inc     ecx                             ; slot + 1
    mov     edx, [rbx + ha_quic_conn.news_tail]
    test    edx, edx
    jz      .first
    dec     edx
    shl     rdx, HQ_STREAM_SHIFT
    add     rdx, [rbx + ha_quic_conn.streams]
    mov     [rdx + ha_quic_stream.next_news], ecx
    jmp     .tail
.first:
    mov     [rbx + ha_quic_conn.news_head], ecx
.tail:
    mov     [rbx + ha_quic_conn.news_tail], ecx
.listed:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_owe - control frames owed for a stream (quic_flow's control list): bits al into its .owed,
; the stream appended to the control list unless it is in it already.
;   In: rbx the connection, r12 the stream, al the SO_* bits. Clobbers rcx, rdx.
; -----------------------------------------------------------------------------
global ha_quic_owe:function hidden (ha_quic_owe.end - ha_quic_owe)
align 16
ha_quic_owe:
    or      [r12 + ha_quic_stream.owed], al
    test    dword [r12 + ha_quic_stream.state], SS_LISTED_CONTROL
    jnz     .listed
    or      dword [r12 + ha_quic_stream.state], SS_LISTED_CONTROL
    mov     dword [r12 + ha_quic_stream.next_control], 0
    mov     rcx, r12
    sub     rcx, [rbx + ha_quic_conn.streams]
    shr     rcx, HQ_STREAM_SHIFT
    inc     ecx
    mov     edx, [rbx + ha_quic_conn.control_tail]
    test    edx, edx
    jz      .first
    dec     edx
    shl     rdx, HQ_STREAM_SHIFT
    add     rdx, [rbx + ha_quic_conn.streams]
    mov     [rdx + ha_quic_stream.next_control], ecx
    jmp     .tail
.first:
    mov     [rbx + ha_quic_conn.control_head], ecx
.tail:
    mov     [rbx + ha_quic_conn.control_tail], ecx
.listed:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_settle - frees the stream's slot when it is over: both parts done (SS_RECV_DONE and
; SS_SEND_DONE: done and told), nothing waiting to be told or sent for it, in no list. (Of the lists, the news and the control list
; settle a stream as they let it go. The send lists do not, and hold none whose sending is over: whatever ends that takes it out of
; its list first - ha_quic_unlist. SS_LISTED_SEND is asked all the same: a slot freed with a list still naming it would be worse than
; one kept.)
;   In: rbx the connection, r12 the stream. Clobbers the caller-saved registers (and the stream:
;   after a free, r12 points at a free slot - the caller must not use it as the stream).
; -----------------------------------------------------------------------------
global ha_quic_settle:function hidden (ha_quic_settle.end - ha_quic_settle)
align 16
ha_quic_settle:
    mov     eax, [r12 + ha_quic_stream.state]
    mov     ecx, eax
    and     ecx, SS_RECV_DONE | SS_SEND_DONE
    cmp     ecx, SS_RECV_DONE | SS_SEND_DONE
    jne     .kept
    test    eax, SS_LISTED_SEND | SS_LISTED_CONTROL | SS_LISTED_NEWS
    jnz     .kept
    cmp     word [r12 + ha_quic_stream.news], 0     ; .news and .owed together
    jne     .kept
    jmp     ha_quic_stream_free
.kept:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_stream_free - the stream's slot free, the first one to be taken again: out of the index, its held chunks freed,
; and - a peer's stream - counted retired, which may make MAX_STREAMS due.
;   In: rbx the connection, r12 the stream. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_stream_free:
    mov     rsi, r12
    sub     rsi, [rbx + ha_quic_conn.streams]
    shr     rsi, HQ_STREAM_SHIFT
    push    rsi
    call    ha_quic_hash_remove
    call    ha_quic_chunks_free
    pop     rsi
    mov     eax, [r12 + ha_quic_stream.state]
    mov     edx, SP_LOCAL
    test    eax, SS_LOCAL
    jnz     .kind
    mov     edx, SP_UNI
    test    eax, SS_UNI
    jnz     .kind
    mov     edx, SP_BIDI
.kind:
    mov     ecx, [rbx + ha_quic_conn.free_slot]
    mov     [r12 + ha_quic_stream.next_news], ecx
    lea     ecx, [rsi + 1]
    mov     [rbx + ha_quic_conn.free_slot], ecx
    mov     dword [r12 + ha_quic_stream.state], 0
    cmp     edx, SP_LOCAL
    je      .local
    inc     qword [rbx + ha_quic_conn.retired + rdx * 8]
    mov     esi, edx
    jmp     ha_quic_credit_streams
.local:
    inc     dword [rbx + ha_quic_conn.local_free]
    ret

; -----------------------------------------------------------------------------
; ha_quic_credit_streams - MAX_STREAMS owed for the peer's kind esi when its credit can grow
; (streams of it retired) and what it has left of the current one is half its slots or less
; (RFC 9000 4.6: never waiting for STREAMS_BLOCKED, 4.6-6#2). The value goes out when the frame is
; written: retired + slots, the most that keeps live streams within the slots.
;   In: rbx the connection, esi the kind (SP_BIDI or SP_UNI). Clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
global ha_quic_credit_streams:function hidden (ha_quic_credit_streams.end - ha_quic_credit_streams)
align 16
ha_quic_credit_streams:
    mov     rax, [rbx + ha_quic_conn.retired + rsi * 8]
    mov     rdx, [rbx + ha_quic_conn.peer_slots + rsi * 8]
    add     rax, rdx
    cmp     rax, [rbx + ha_quic_conn.peer_limit + rsi * 8]
    jbe     .done                           ; nothing to raise
    mov     rcx, [rbx + ha_quic_conn.peer_limit + rsi * 8]
    sub     rcx, [rbx + ha_quic_conn.peer_opened + rsi * 8]
    add     rcx, rcx
    cmp     rcx, rdx
    ja      .done                           ; more than half its slots' credit left: later
    mov     eax, CO_MAX_STREAMS_BIDI
    test    esi, esi
    jz      .owed
    mov     eax, CO_MAX_STREAMS_UNI
.owed:
    or      [rbx + ha_quic_conn.conn_owed], eax
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_credit_stream - MAX_STREAM_DATA owed for the stream once its caller consumed half a window
; past what we last advertised (RFC 9000 4.2; never waiting for STREAM_DATA_BLOCKED, 4.2-5): the
; value goes out when the frame is written, consumed + window. Not once its final size is known
; (no more data can come), it is stopped, or the peer reset it; not with a window of 0 (the
; caller's choice: the peer never sends on such streams). (M5's client, C4h) A stream narrower than what another of the
; connection grew to takes that over, once a quarter of its own is consumed: early enough that the peer need not
; wait for it, and never for a stream as short as that.
;   In: rbx the connection, r12 the stream. Clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
align 16
ha_quic_credit_stream:
    test    dword [r12 + ha_quic_stream.state], SS_FINAL | SS_STOPPED | SS_RESET_IN
    jnz     .done
    mov     rcx, [r12 + ha_quic_stream.recv_window]
    test    rcx, rcx
    jz      .done
    mov     rax, [r12 + ha_quic_stream.consumed]
    cmp     rcx, [rbx + ha_quic_conn.window_learned]
    jb      .narrow
    add     rax, rcx
    sub     rax, [r12 + ha_quic_stream.recv_limit]
    jbe     .done                           ; (consumed + window at or below what was advertised)
    shr     rcx, 1
    cmp     rax, rcx
    jb      .done
.owe:
    mov     al, SO_MAX_DATA
    call    ha_quic_owe
.done:
    ret
.narrow:
    shr     rcx, 2
    cmp     rax, rcx
    jae     .owe
    ret

; -----------------------------------------------------------------------------
; ha_quic_window_next - (M5's client, C4h) the receive window that a MAX_STREAM_DATA about to be written keeps for its stream: the
; one it has, or twice that, config.window_most at most, when it is what the peer waits for. It is when the caller consumed half
; of it in less than two round trips since the half before (Chromium's rule): a peer that sends all it may and then waits
; brings a window a round trip, and one that is never held up less. So a window ends at four to eight times what comes in a round
; trip, and on a slow path or under a slow reader where it began. A frame written again after a loss adds less than half a window:
; it says nothing. A stream narrower than what the connection learned takes that.
;   In: rbx the connection (.now the call's time), r12 the stream. Out: rax the window. Changes nothing, for the packet may have no
;   room for the frame: ha_quic_window_told keeps it once it is written. Clobbers rcx, rdx.
; -----------------------------------------------------------------------------
global ha_quic_window_next:function hidden (ha_quic_window_next.end - ha_quic_window_next)
align 16
ha_quic_window_next:
    mov     rax, [rbx + ha_quic_conn.window_learned]
    cmp     rax, [r12 + ha_quic_stream.recv_window]
    ja      .done
    mov     rax, [r12 + ha_quic_stream.recv_window]
    mov     rdx, [rbx + ha_quic_conn.config]
    cmp     rax, [rdx + httpasm_quic_config.window_most]
    jae     .done                           ; as wide as it may get (0: windows do not grow)
    mov     rcx, [r12 + ha_quic_stream.consumed]
    add     rcx, rax
    sub     rcx, [r12 + ha_quic_stream.recv_limit]
    add     rcx, rcx
    cmp     rcx, rax
    jb      .done                           ; less than half a window more: one written again
    mov     rcx, [rbx + ha_quic_conn.now]
    sub     rcx, [r12 + ha_quic_stream.credit_at]   ; since the half before (the first: since the clock began)
    shr     rcx, 1
    cmp     rcx, [rbx + ha_quic_conn.smoothed_rtt]
    jae     .done                           ; two round trips or more (or none measured yet: 0)
    add     rax, rax
    cmp     rax, [rdx + httpasm_quic_config.window_most]
    cmova   rax, [rdx + httpasm_quic_config.window_most]
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_window_told - (C4h) that MAX_STREAM_DATA is in the packet: its value is what the peer may send up to, the window it
; keeps is the stream's, and what the stream grew to the connection's (.window_learned). One that answers half a window consumed
; is what the next is timed from; one written again after a loss is not.
;   In: rbx the connection, r12 the stream, rbp the frame's value (consumed + ha_quic_window_next's window). Clobbers rax, rcx,
;   rdx.
; -----------------------------------------------------------------------------
global ha_quic_window_told:function hidden (ha_quic_window_told.end - ha_quic_window_told)
align 16
ha_quic_window_told:
    mov     rdx, rbp
    sub     rdx, [r12 + ha_quic_stream.recv_limit]      ; what it adds
    mov     [r12 + ha_quic_stream.recv_limit], rbp
    mov     rax, rbp
    sub     rax, [r12 + ha_quic_stream.consumed]        ; the window
    mov     rcx, [r12 + ha_quic_stream.recv_window]
    mov     [r12 + ha_quic_stream.recv_window], rax
    cmp     rax, rcx
    jbe     .kept
    mov     [rbx + ha_quic_conn.window_learned], rax    ; (it grew, and past every other's: a narrower one takes the widest)
.kept:
    shr     rcx, 1
    cmp     rdx, rcx
    jb      .done
    mov     rax, [rbx + ha_quic_conn.now]
    mov     [r12 + ha_quic_stream.credit_at], rax
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_credit_conn - MAX_DATA owed once the caller consumed half the connection's window past
; what we last advertised (RFC 9000 4.2), alike.
;   In: rbx the connection. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
global ha_quic_credit_conn:function hidden (ha_quic_credit_conn.end - ha_quic_credit_conn)
align 16
ha_quic_credit_conn:
    mov     rcx, [rbx + ha_quic_conn.recv_window]
    test    rcx, rcx
    jz      .done
    mov     rax, [rbx + ha_quic_conn.consumed]
    add     rax, rcx
    sub     rax, [rbx + ha_quic_conn.recv_limit]
    jbe     .done
    shr     rcx, 1
    cmp     rax, rcx
    jb      .done
    or      dword [rbx + ha_quic_conn.conn_owed], CO_MAX_DATA
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_give_back - the stream's receiving part will take no more of the caller's consumption
; (the peer reset it, or we stopped it): what arrived of it, up to the final size when known, counts
; consumed at once - so the connection's window does not stay shut on data nobody will read (RFC
; 9000 4.5-3: the final size is the credit the stream used) - and its held chunks go.
;   In: rbx the connection, r12 the stream. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_give_back:
    mov     rax, [r12 + ha_quic_stream.recv_highest]
    test    dword [r12 + ha_quic_stream.state], SS_FINAL
    jz      .counted
    mov     rax, [r12 + ha_quic_stream.recv_final]
.counted:
    mov     rcx, rax
    sub     rcx, [r12 + ha_quic_stream.consumed]
    jbe     .chunks
    add     [rbx + ha_quic_conn.consumed], rcx
    mov     [r12 + ha_quic_stream.consumed], rax
    call    ha_quic_credit_conn
.chunks:
    jmp     ha_quic_chunks_free

; -----------------------------------------------------------------------------
; ha_quic_chunks_free - every chunk the stream holds back to the pool (never told: nothing points
; into them).
;   In: rbx the connection, r12 the stream. Clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
align 16
ha_quic_chunks_free:
    mov     eax, [r12 + ha_quic_stream.held]
    mov     dword [r12 + ha_quic_stream.held], 0
    mov     dword [r12 + ha_quic_stream.held_last], 0   ; (never read again as it stands: such a stream holds nothing more)
    and     byte [r12 + ha_quic_stream.news], ~SN_DATA
.chunk:
    test    eax, eax
    jz      .done
    dec     eax
    mov     ecx, eax
    shl     rcx, HQ_CHUNK_SHIFT
    add     rcx, [rbx + ha_quic_conn.chunks]
    push    qword [rcx + ha_quic_chunk.next]
    call    ha_quic_chunk_put
    pop     rax
    jmp     .chunk
.done:
    ret

; -----------------------------------------------------------------------------
; ha_quic_reclaim - the chunks told during the previous call (their events pointed into them, valid
; until this call) back to the pool; (4c) the IDs of ours whose RETIRED_ID the previous call told
; freed likewise; (C4g) then what config.room gave and nothing needs any more (ha_quic_pool_settle), and
; this call's steps along the held chunks. Called first by httpasm_quic_receive and _expire.
;   In: rbx the connection. Clobbers rax, rcx, rdx, and with memory of config.room's r8-r11 and the
;   vector registers.
; -----------------------------------------------------------------------------
global ha_quic_reclaim:function hidden (ha_quic_reclaim.end - ha_quic_reclaim)
align 16
ha_quic_reclaim:
    call    ha_quic_ids_reclaim
    mov     dword [rbx + ha_quic_conn.pool_walk], HQ_WALK
    mov     eax, [rbx + ha_quic_conn.spent_chunks]
    mov     dword [rbx + ha_quic_conn.spent_chunks], 0
.chunk:
    test    eax, eax
    jz      .done
    dec     eax
    mov     ecx, eax
    shl     rcx, HQ_CHUNK_SHIFT
    add     rcx, [rbx + ha_quic_conn.chunks]
    push    qword [rcx + ha_quic_chunk.next]
    call    ha_quic_chunk_put
    pop     rax
    jmp     .chunk
.done:
    cmp     qword [rbx + ha_quic_conn.pool_grown], 0
    jne     ha_quic_pool_settle             ; (a tail call)
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_hold - octets of a stream copied into the pool (RFC 9000 2.2: data past the delivered
; offset, or in order with no event room), a block per chunk taken lowest first - so octets that follow
; each other lie side by side when the pool's free space allows, and are told as one - each chunk put
; into the stream's list by ascending offset. (C4g) What the list holds already is not copied again, however it
; was cut (a retransmission): no two chunks of a stream hold the same octet. What follows a chunk's octets goes on in
; its block while that has room: small frames in order behind a gap fill the blocks they take, where a block each would
; meet the pool's bound long before flow control's. The place is looked for from the list's last chunk when that starts at
; or before the octets, else from its first, and each block's from the one before it: what comes in order behind a gap
; finds its own at once, however much waits.
;   In: rbx the connection, r12 the stream, rsi the octets, rdx their stream offset, rcx their
;   count, r8d CF_* flags. Out: eax 0, or 1 when the pool ran out, or (C4g) the call's steps along the held
;   chunks (the packet must be dropped; the chunks already made stay, as good as any). Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_hold:
    push    r13
    push    r14
    push    r15
    push    rbp
    sub     rsp, 8
    mov     r13, rsi                        ; the octets
    mov     r14, rdx                        ; their offset
    mov     r15, rcx                        ; their count
    mov     [rsp], r8d
    xor     r9d, r9d                        ; the chunk before the place (+1; 0: the head)
    mov     eax, [r12 + ha_quic_stream.held_last]
    test    eax, eax
    jz      .block                          ; (nothing held)
    lea     ecx, [rax - 1]
    shl     rcx, HQ_CHUNK_SHIFT
    add     rcx, [rbx + ha_quic_conn.chunks]
    cmp     r14, [rcx + ha_quic_chunk.offset]
    jae     .block
    mov     eax, [r12 + ha_quic_stream.held]
.block:
    test    r15, r15
    jz      .held
    ; The place in the list: after every chunk that starts at or before the octets, those of them such a chunk
    ; holds passed over on the way.
.walk:
    mov     rdx, r15                        ; (no chunk after them bounds what goes into a block)
    test    eax, eax
    jz      .place
    dec     dword [rbx + ha_quic_conn.pool_walk]
    js      .full
    lea     ecx, [rax - 1]
    shl     rcx, HQ_CHUNK_SHIFT
    add     rcx, [rbx + ha_quic_conn.chunks]
    mov     rdx, [rcx + ha_quic_chunk.offset]
    sub     rdx, r14
    ja      .place                          ; it starts past them: they go up to it
    mov     r9d, eax
    mov     eax, [rcx + ha_quic_chunk.next]
    movzx   r10d, word [rcx + ha_quic_chunk.length]
    add     rdx, r10                        ; what it holds of them (signed: it may end before them)
    jle     .walk
    cmp     rdx, r15
    jae     .held                           ; all there is left
    add     r13, rdx
    add     r14, rdx
    sub     r15, rdx
    jmp     .walk
.place:
    ; rbp octets for one block: up to the next chunk's (rdx), to a block's end, to theirs.
    mov     ebp, HTTPASM_QUIC_POOL_BLOCK
    cmp     rbp, rdx
    cmova   rbp, rdx
    cmp     rbp, r15
    cmova   rbp, r15
    ; The block of the chunk before them, where they follow its octets and it has room (0-RTT's and 1-RTT's octets
    ; apart: an event says which it tells).
    test    r9d, r9d
    jz      .take
    lea     edi, [r9 - 1]
    mov     r10, rdi
    shl     r10, HQ_CHUNK_SHIFT
    add     r10, [rbx + ha_quic_conn.chunks]
    movzx   ecx, word [r10 + ha_quic_chunk.length]
    mov     rdx, [r10 + ha_quic_chunk.offset]
    add     rdx, rcx
    cmp     rdx, r14
    jne     .take
    mov     edx, [rsp]
    cmp     dx, [r10 + ha_quic_chunk.flags]
    jne     .take
    mov     edx, HTTPASM_QUIC_POOL_BLOCK
    sub     edx, ecx
    jz      .take
    cmp     rbp, rdx
    cmova   rbp, rdx
    add     [r10 + ha_quic_chunk.length], bp
    shl     rdi, HQ_BLOCK_SHIFT
    add     rdi, rcx
    jmp     .copy
.take:
    push    r9
    push    rax                             ; the chunk after the place (+1; 0: none)
    call    ha_quic_chunk_take
    pop     r10
    pop     r9
    jc      .full
    mov     edi, eax                        ; its index: its block's too
    lea     ecx, [rax + 1]
    shl     rax, HQ_CHUNK_SHIFT
    add     rax, [rbx + ha_quic_conn.chunks]
    mov     [rax + ha_quic_chunk.offset], r14
    mov     rdx, r12
    sub     rdx, [rbx + ha_quic_conn.streams]
    shr     rdx, HQ_STREAM_SHIFT
    mov     [rax + ha_quic_chunk.stream], edx
    mov     [rax + ha_quic_chunk.length], bp
    mov     edx, [rsp]
    mov     [rax + ha_quic_chunk.flags], dx
    mov     [rax + ha_quic_chunk.next], r10d
    test    r9d, r9d
    jz      .head
    lea     edx, [r9 - 1]
    shl     rdx, HQ_CHUNK_SHIFT
    add     rdx, [rbx + ha_quic_conn.chunks]
    mov     [rdx + ha_quic_chunk.next], ecx
    jmp     .linked
.head:
    mov     [r12 + ha_quic_stream.held], ecx
.linked:
    test    r10d, r10d
    jnz     .behind
    mov     [r12 + ha_quic_stream.held_last], ecx
.behind:
    mov     r9d, ecx                        ; (the next block's place is looked for from here)
    mov     eax, r10d
    shl     rdi, HQ_BLOCK_SHIFT
.copy:
    ; (rdi: where in the pool; eax the chunk after the place, r9d the one before what is left)
    add     rdi, [rbx + ha_quic_conn.pool]
    mov     rsi, r13
    mov     rcx, rbp
    rep     movsb
    add     r13, rbp
    add     r14, rbp
    sub     r15, rbp
    jmp     .block
.held:
    xor     eax, eax
.out:
    add     rsp, 8
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    ret
.full:
    mov     eax, 1
    jmp     .out

; -----------------------------------------------------------------------------
; ha_quic_flush - the stream's held data that is in order now, told from the pool while the array
; has room (each octet once: a chunk's part below the delivered offset skipped, a chunk wholly
; below it freed untold), then - every octet told and the final size reached - the FIN alone.
; Chunks whose blocks lie side by side and whose octets follow on (what came in order behind a gap: its blocks
; full but the last) are told as one event. A chunk told goes to the spent list (its event points
; into its block until the next call).
;   In: rbx the connection, r12 the stream. Out: eax 0 when nothing in order is left untold, 1 when
;   the array filled first (SN_DATA left set for the report pass). Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
global ha_quic_flush:function hidden (ha_quic_flush.end - ha_quic_flush)
align 16
ha_quic_flush:
    push    r13
    push    r14
    push    r15
    push    rbp
    sub     rsp, 8
.chunk:
    mov     eax, [r12 + ha_quic_stream.held]
    test    eax, eax
    jz      .fin
    lea     r13d, [rax - 1]                 ; its index (its block's)
    mov     r14, r13
    shl     r14, HQ_CHUNK_SHIFT
    add     r14, [rbx + ha_quic_conn.chunks]
    mov     rax, [r14 + ha_quic_chunk.offset]
    cmp     rax, [r12 + ha_quic_stream.recv_next]
    ja      .told                           ; a gap before it: not in order yet
    movzx   ecx, word [r14 + ha_quic_chunk.length]
    add     rcx, rax                        ; its end
    cmp     rcx, [r12 + ha_quic_stream.recv_next]
    ja      .tell
    ; Wholly told already (an overlap of what came before): freed untold.
    mov     eax, [r14 + ha_quic_chunk.next]
    call    .begins
    mov     eax, r13d
    call    ha_quic_chunk_put
    jmp     .chunk
.tell:
    ; The run: this chunk, and the ones after it in the list whose blocks follow its own in the
    ; pool and whose octets follow its - while each before is a full block (r15 the run's end, rbp
    ; its last chunk's list link).
    mov     r15, rcx
    mov     ebp, [r14 + ha_quic_chunk.next]
    mov     r8, r14
    mov     r9d, r13d
.run:
    cmp     word [r8 + ha_quic_chunk.length], HTTPASM_QUIC_POOL_BLOCK
    jne     .run_done                       ; a short block ends its run
    test    ebp, ebp
    jz      .run_done
    lea     r10d, [r9 + 1]
    lea     r11d, [rbp - 1]
    cmp     r11d, r10d
    jne     .run_done                       ; the next one's block is elsewhere
    mov     r10, r11
    shl     r10, HQ_CHUNK_SHIFT
    add     r10, [rbx + ha_quic_conn.chunks]
    cmp     [r10 + ha_quic_chunk.offset], r15
    jne     .run_done                       ; not the octets that follow
    mov     ax, [r10 + ha_quic_chunk.flags]
    cmp     ax, [r14 + ha_quic_chunk.flags]
    jne     .run_done                       ; (0-RTT's and 1-RTT's octets told apart)
    movzx   eax, word [r10 + ha_quic_chunk.length]
    add     r15, rax
    mov     r8, r10
    mov     r9d, r11d
    mov     ebp, [r10 + ha_quic_chunk.next]
    jmp     .run
.run_done:
    ; Told from the delivered offset to the run's end.
    mov     rdx, [r12 + ha_quic_stream.recv_next]
    sub     rdx, [r14 + ha_quic_chunk.offset]   ; the part of the first block already told
    mov     r9, r13
    shl     r9, HQ_BLOCK_SHIFT
    add     r9, [rbx + ha_quic_conn.pool]
    add     r9, rdx                         ; data
    mov     rcx, r15
    sub     rcx, [r12 + ha_quic_stream.recv_next]
    push    rcx                             ; length (the seventh)
    xor     edx, edx
    test    word [r14 + ha_quic_chunk.flags], CF_EARLY
    jz      .early_told
    mov     edx, HTTPASM_QUIC_EF_EARLY
.early_told:
    mov     rax, r15
    call    .flags
    mov     esi, HTTPASM_QUIC_EVENT_STREAM
    mov     rcx, [r12 + ha_quic_stream.id]
    mov     r8, [r12 + ha_quic_stream.recv_next]
    call    ha_quic_event_data
    pop     rcx
    jc      .room
    mov     [r12 + ha_quic_stream.recv_next], r15
    call    .told_flags
    ; Spent, the run's chunks: their blocks are the event's until the next call.
    mov     eax, [r12 + ha_quic_stream.held]
.spend:
    cmp     eax, ebp
    je      .spent                          ; (rbp: the link after the run)
    lea     ecx, [rax - 1]
    shl     rcx, HQ_CHUNK_SHIFT
    add     rcx, [rbx + ha_quic_conn.chunks]
    mov     edx, [rcx + ha_quic_chunk.next]
    mov     r8d, [rbx + ha_quic_conn.spent_chunks]
    mov     [rcx + ha_quic_chunk.next], r8d
    mov     [rbx + ha_quic_conn.spent_chunks], eax
    mov     eax, edx
    jmp     .spend
.spent:
    call    .begins
    jmp     .chunk
.fin:
    ; Every octet told: the FIN by itself when it was not told with the last of them.
    mov     eax, [r12 + ha_quic_stream.state]
    and     eax, SS_FINAL | SS_FIN_TOLD
    cmp     eax, SS_FINAL
    jne     .told
    mov     rax, [r12 + ha_quic_stream.recv_next]
    cmp     rax, [r12 + ha_quic_stream.recv_final]
    jne     .told
    push    0                               ; length
    xor     edx, edx
    call    .flags
    mov     esi, HTTPASM_QUIC_EVENT_STREAM
    mov     rcx, [r12 + ha_quic_stream.id]
    mov     r8, [r12 + ha_quic_stream.recv_next]
    xor     r9d, r9d
    call    ha_quic_event_data
    pop     rcx
    jc      .room
    call    .told_flags
.told:
    and     byte [r12 + ha_quic_stream.news], ~SN_DATA
    xor     eax, eax
.out:
    add     rsp, 8
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    ret
.room:
    mov     al, SN_DATA
    call    ha_quic_news
    mov     eax, 1
    jmp     .out

; .begins: the stream's held chunks begin with eax (+1; 0: none is left, nor a last one).
.begins:
    mov     [r12 + ha_quic_stream.held], eax
    test    eax, eax
    jnz     .begun
    mov     [r12 + ha_quic_stream.held_last], eax
.begun:
    ret

; .flags: edx |= EF_OPENED (a peer's stream not told yet) and EF_FIN (rax, the event's end, is the
; final size). Clobbers nothing else.
.flags:
    test    dword [r12 + ha_quic_stream.state], SS_LOCAL | SS_OPEN_TOLD
    jnz     .flags_fin
    or      edx, HTTPASM_QUIC_EF_OPENED
.flags_fin:
    test    dword [r12 + ha_quic_stream.state], SS_FINAL
    jz      .flags_done
    cmp     rax, [r12 + ha_quic_stream.recv_final]
    jne     .flags_done
    or      edx, HTTPASM_QUIC_EF_FIN
.flags_done:
    ret

; .told_flags: what the event just written told, into the state (edx: its flags).
.told_flags:
    or      dword [r12 + ha_quic_stream.state], SS_OPEN_TOLD
    test    edx, HTTPASM_QUIC_EF_FIN
    jz      .told_done
    or      dword [r12 + ha_quic_stream.state], SS_FIN_TOLD
.told_done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_deliver - octets of a stream at its delivered offset, told in place: a STREAM event into
; the datagram, then whatever held data that makes in order. With no room in the array they are
; held instead (copied: the datagram does not wait) and told by the report pass.
;   In: rbx the connection, r12 the stream, rsi the octets (at .recv_next), rcx their count, r8d
;   CF_EARLY when they came in 0-RTT. Out: eax 0, or 1 when they found neither room nor pool (the
;   packet must be dropped). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_deliver:
    push    r13
    push    r14
    push    r15
    mov     r13, rsi
    mov     r14, rcx
    mov     r15d, r8d
    ; A stream with held data in order but untold (the array filled before) is told in turn: its
    ; held octets come first, so these wait in the pool behind them.
    test    byte [r12 + ha_quic_stream.news], SN_DATA
    jnz     .hold
    xor     edx, edx
    test    r15d, CF_EARLY
    jz      .early_told
    mov     edx, HTTPASM_QUIC_EF_EARLY
.early_told:
    mov     rax, [r12 + ha_quic_stream.recv_next]
    add     rax, r14
    call    ha_quic_flush.flags
    push    r14                             ; length
    mov     esi, HTTPASM_QUIC_EVENT_STREAM
    mov     rcx, [r12 + ha_quic_stream.id]
    mov     r8, [r12 + ha_quic_stream.recv_next]
    mov     r9, r13
    call    ha_quic_event_data
    pop     rcx
    jc      .hold
    add     [r12 + ha_quic_stream.recv_next], r14
    call    ha_quic_flush.told_flags
    call    ha_quic_flush                   ; (held data this made in order; a full array leaves
                                            ; SN_DATA for the report pass)
    xor     eax, eax
    jmp     .out
.hold:
    mov     rsi, r13
    mov     rdx, [r12 + ha_quic_stream.recv_next]
    mov     rcx, r14
    mov     r8d, r15d
    call    ha_quic_hold
    push    rax
    mov     al, SN_DATA
    call    ha_quic_news
    pop     rax
.out:
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; ha_quic_stream_in - a STREAM frame (RFC 9000 19.8, 2.2, 4.1, 4.5): the final size held to (a
; change, data past it, a FIN below what came: FINAL_SIZE_ERROR, 4.5-5), flow control held to (past
; the stream's limit or, summed, the connection's: FLOW_CONTROL_ERROR, 4.1-8, 19.9-6#2, 19.10-8#2),
; then the octets not told yet: from the delivered offset in place, past it held. A stream the peer
; reset or we stopped takes nothing more (its credit given back as it comes).
;   In: rbx the connection, rdx the frame, ecx the level (0-RTT or 1-RTT). Out: eax 0, 1 (drop the
;   packet: no room to hold its data), or -error. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_stream_in:function hidden (ha_quic_stream_in.end - ha_quic_stream_in)
align 16
ha_quic_stream_in:
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    mov     r13, rdx                        ; the frame
    mov     r14d, ecx                       ; the level
    mov     rsi, [r13 + httpasm_quic_frame.v1]
    xor     ecx, ecx
    call    ha_quic_stream_for
    test    rax, rax
    js      .out
    jz      .out                            ; a stream that ended: a retransmission (eax 0)
    mov     r12, rax
    mov     r15, [r13 + httpasm_quic_frame.v2]      ; the offset
    mov     rbp, [r13 + httpasm_quic_frame.length]
    add     rbp, r15                        ; the end (the reader kept it within 2^62 - 1)
    mov     eax, [r12 + ha_quic_stream.state]
    test    eax, SS_FINAL
    jz      .no_final
    cmp     rbp, [r12 + ha_quic_stream.recv_final]
    ja      .final_error                    ; data past the final size (4.5-5#2)
    test    byte [r13 + httpasm_quic_frame.type], 1
    jz      .limits
    cmp     rbp, [r12 + ha_quic_stream.recv_final]
    jne     .final_error                    ; another final size (4.5-5#1)
    jmp     .limits
.no_final:
    test    byte [r13 + httpasm_quic_frame.type], 1
    jz      .limits
    cmp     rbp, [r12 + ha_quic_stream.recv_highest]
    jb      .final_error                    ; a final size below what already came
.limits:
    cmp     rbp, [r12 + ha_quic_stream.recv_limit]
    ja      .flow_error
    mov     rax, rbp
    sub     rax, [r12 + ha_quic_stream.recv_highest]
    jbe     .counted
    add     rax, [rbx + ha_quic_conn.recv_total]
    cmp     rax, [rbx + ha_quic_conn.recv_limit]
    ja      .flow_error
    mov     [rbx + ha_quic_conn.recv_total], rax
    mov     [r12 + ha_quic_stream.recv_highest], rbp
.counted:
    test    byte [r13 + httpasm_quic_frame.type], 1
    jz      .finaled
    test    dword [r12 + ha_quic_stream.state], SS_FINAL
    jnz     .finaled
    or      dword [r12 + ha_quic_stream.state], SS_FINAL
    mov     [r12 + ha_quic_stream.recv_final], rbp
.finaled:
    mov     eax, [r12 + ha_quic_stream.state]
    test    eax, SS_RESET_IN | SS_STOPPED
    jz      .wanted
    ; Reset or stopped: discarded, and a stopped stream's credit given back as it comes; its final
    ; size now known ends its receiving part.
    test    eax, SS_STOPPED
    jz      .taken
    call    ha_quic_give_back
    test    dword [r12 + ha_quic_stream.state], SS_FINAL
    jz      .taken
    or      dword [r12 + ha_quic_stream.state], SS_RECV_DONE
    jmp     .settle
.wanted:
    test    eax, SS_FIN_TOLD
    jnz     .taken                          ; everything told already
    mov     rax, [r12 + ha_quic_stream.recv_next]
    cmp     r15, rax
    ja      .later
    ; From the delivered offset on, in place. (Nothing new and no untold FIN: a duplicate.)
    mov     rcx, rbp
    sub     rcx, rax
    jnz     .new
    mov     eax, [r12 + ha_quic_stream.state]
    and     eax, SS_FINAL | SS_FIN_TOLD
    cmp     eax, SS_FINAL
    jne     .taken
    cmp     rbp, [r12 + ha_quic_stream.recv_final]
    jne     .taken
.new:
    jb      .taken                          ; (ends below the delivered offset: old octets)
    mov     rsi, [r13 + httpasm_quic_frame.data]
    sub     rax, r15
    add     rsi, rax                        ; past the octets told before
    xor     r8d, r8d
    cmp     r14d, HTTPASM_QUIC_EARLY
    jne     .deliver
    mov     r8d, CF_EARLY
.deliver:
    call    ha_quic_deliver
    test    eax, eax
    jnz     .out                            ; (1: drop the packet)
    jmp     .settle
.later:
    ; Past a gap: held until it fills (an empty frame there holds nothing: the final size it may
    ; carry is kept above).
    mov     rsi, [r13 + httpasm_quic_frame.data]
    mov     rdx, r15
    mov     rcx, [r13 + httpasm_quic_frame.length]
    xor     r8d, r8d
    cmp     r14d, HTTPASM_QUIC_EARLY
    jne     .hold
    mov     r8d, CF_EARLY
.hold:
    call    ha_quic_hold
    test    eax, eax
    jnz     .out
.taken:
    xor     eax, eax
    jmp     .out
.settle:
    ; A stream whose FIN was told with nothing left to consume (an empty stream) is over here.
    mov     eax, [r12 + ha_quic_stream.state]
    test    eax, SS_FIN_TOLD
    jz      .settled
    mov     rcx, [r12 + ha_quic_stream.consumed]
    cmp     rcx, [r12 + ha_quic_stream.recv_final]
    jne     .settled
    or      dword [r12 + ha_quic_stream.state], SS_RECV_DONE
.settled:
    call    ha_quic_settle
    xor     eax, eax
.out:
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret
.final_error:
    mov     eax, -HTTPASM_QUIC_FINAL_SIZE_ERROR
    jmp     .out
.flow_error:
    mov     eax, -HTTPASM_QUIC_FLOW_CONTROL_ERROR
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; ha_quic_reset_in - a RESET_STREAM frame (RFC 9000 19.4, 3.2, 4.5): its final size held to as a
; STREAM frame's (FINAL_SIZE_ERROR for a change or a size below what came, FLOW_CONTROL_ERROR past
; the limits); then, unless every octet was told already (the stream's data is read: 3.2's "Data
; Read" ignores it), the stream's held data dropped (3.2-13: delivery may stop), its credit given
; back, and STREAM_RESET told - or nothing told when we had stopped it (its part just ends).
;   In: rbx the connection, rdx the frame (v1 the stream, v2 the error, v3 the final size). Out: eax
;   0 or -error. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_reset_in:function hidden (ha_quic_reset_in.end - ha_quic_reset_in)
align 16
ha_quic_reset_in:
    push    r12
    push    r13
    push    r14
    mov     r13, rdx
    mov     rsi, [r13 + httpasm_quic_frame.v1]
    xor     ecx, ecx
    call    ha_quic_stream_for
    test    rax, rax
    js      .out
    jz      .out
    mov     r12, rax
    mov     r14, [r13 + httpasm_quic_frame.v3]      ; the final size
    test    dword [r12 + ha_quic_stream.state], SS_FINAL
    jz      .size
    cmp     r14, [r12 + ha_quic_stream.recv_final]
    jne     .final_error
.size:
    cmp     r14, [r12 + ha_quic_stream.recv_highest]
    jb      .final_error
    cmp     r14, [r12 + ha_quic_stream.recv_limit]
    ja      .flow_error
    mov     rax, r14
    sub     rax, [r12 + ha_quic_stream.recv_highest]
    jbe     .counted
    add     rax, [rbx + ha_quic_conn.recv_total]
    cmp     rax, [rbx + ha_quic_conn.recv_limit]
    ja      .flow_error
    mov     [rbx + ha_quic_conn.recv_total], rax
    mov     [r12 + ha_quic_stream.recv_highest], r14
.counted:
    or      dword [r12 + ha_quic_stream.state], SS_FINAL
    mov     [r12 + ha_quic_stream.recv_final], r14
    mov     eax, [r12 + ha_quic_stream.state]
    test    eax, SS_RESET_IN | SS_FIN_TOLD
    jnz     .done                           ; told before (a repeat), or the data was all read
    or      dword [r12 + ha_quic_stream.state], SS_RESET_IN
    mov     rax, [r13 + httpasm_quic_frame.v2]
    mov     [r12 + ha_quic_stream.peer_reset], rax
    call    ha_quic_give_back
    test    dword [r12 + ha_quic_stream.state], SS_STOPPED
    jnz     .quiet
    mov     al, SN_RESET
    call    ha_quic_news
    jmp     .done
.quiet:
    or      dword [r12 + ha_quic_stream.state], SS_RECV_DONE
    call    ha_quic_settle
.done:
    xor     eax, eax
.out:
    pop     r14
    pop     r13
    pop     r12
    ret
.final_error:
    mov     eax, -HTTPASM_QUIC_FINAL_SIZE_ERROR
    jmp     .out
.flow_error:
    mov     eax, -HTTPASM_QUIC_FLOW_CONTROL_ERROR
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; ha_quic_reset_out - our side of a stream abandoned (RFC 9000 3.1, 19.4): nothing more of it is
; sent, its final size what was sent; every buffer written to it the caller's again at once (no
; ACKED follows); (5a) nothing of it sent again either - its recovery window emptied (the octets it
; named were the caller's buffers, given back here); RESET_STREAM owed with the error.
;   In: rbx the connection, r12 the stream, rsi the error. Clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
global ha_quic_reset_out:function hidden (ha_quic_reset_out.end - ha_quic_reset_out)
align 16
ha_quic_reset_out:
    or      dword [r12 + ha_quic_stream.state], SS_RESET_OUT
    mov     [r12 + ha_quic_stream.reset_code], rsi
    mov     dword [r12 + ha_quic_stream.seg_count], 0
    mov     rax, [r12 + ha_quic_stream.send_next]
    mov     [r12 + ha_quic_stream.send_end], rax
    mov     [r12 + ha_quic_stream.send_base], rax
    ; (5a) Its recovery window emptied: nothing of a reset stream goes again. Every reader of the window
    ; takes the reset first - .stream_frame and ha_quic_sendable test SS_RESET_OUT before it, and
    ; ha_quic_flow_wants's walk answers yes for a listed reset stream whatever the window says (its send_next
    ; at its send_end) - so mutation testing's ST1, leaving it, sends nothing more: kept for the window's
    ; meaning, owed octets alone.
    mov     [r12 + ha_quic_stream.rec_next], rax
    mov     [r12 + ha_quic_stream.rec_end], rax
    and     byte [r12 + ha_quic_stream.news], ~SN_ACKED
    and     byte [r12 + ha_quic_stream.owed], ~SO_BLOCKED
    mov     al, SO_RESET
    jmp     ha_quic_owe
.end:

; -----------------------------------------------------------------------------
; ha_quic_stop_in - a STOP_SENDING frame (RFC 9000 19.5, 3.5): our side reset with its error
; (3.5-4#1, 3.5-5#1) unless already reset or done, and STOP_SENDING told (the caller's buffers for
; the stream are its own again).
;   In: rbx the connection, rdx the frame (v1 the stream, v2 the error). Out: eax 0 or -error.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_stop_in:function hidden (ha_quic_stop_in.end - ha_quic_stop_in)
align 16
ha_quic_stop_in:
    push    r12
    push    r13
    sub     rsp, 8
    mov     r13, rdx
    mov     rsi, [r13 + httpasm_quic_frame.v1]
    mov     ecx, 1
    call    ha_quic_stream_for
    test    rax, rax
    js      .out
    jz      .out
    mov     r12, rax
    test    dword [r12 + ha_quic_stream.state], SS_RESET_OUT | SS_SEND_DONE
    jnz     .done                           ; nothing left to stop
    mov     rsi, [r13 + httpasm_quic_frame.v2]
    mov     [r12 + ha_quic_stream.peer_stop], rsi
    call    ha_quic_reset_out
    mov     al, SN_STOP
    call    ha_quic_news
.done:
    xor     eax, eax
.out:
    add     rsp, 8
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_shut - for how long octets of a stream of ours have waited at its own limit, all of it together: the peer got what that limit let
; through, and its reader did not ask for more. Nothing of this is time that the connection's credit, the path or another stream took.
;   (For our server's judge, ha_h3_expire, who asks about each answer that is not taken whole.)
;   In: rdi the connection, rsi the stream's ID, rdx now (us, not before the last call's). Out: rax = us; 0 for a stream that ended. Clobbers
;   rcx, rdx, r8, r9.
; -----------------------------------------------------------------------------
global ha_quic_shut:function hidden (ha_quic_shut.end - ha_quic_shut)
align 16
ha_quic_shut:
    push    rbx
    push    rdx
    mov     rbx, rdi
    call    ha_quic_stream_find
    pop     rdx
    pop     rbx
    test    rax, rax
    jz      .out
    mov     rcx, [rax + ha_quic_stream.shut_since]
    mov     rax, [rax + ha_quic_stream.shut_for]
    test    rcx, rcx
    jz      .out
    add     rax, rdx
    sub     rax, rcx
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_clock - what time it is, for whoever is about to write to a stream behind a pause. Writing says no time, and octets that find their stream's window shut wait there from
; the time that the connection knows (HQ_SHUT): without this from its last packet on, which came before the program began to think, and its client would have to answer for that.
;   In: rdi the connection, rsi now (us, not before the last call's). Clobbers nothing.
; -----------------------------------------------------------------------------
global ha_quic_clock:function hidden (ha_quic_clock.end - ha_quic_clock)
align 16
ha_quic_clock:
    mov     [rdi + ha_quic_conn.now], rsi
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_unsent - how many octets were written to a stream of ours and have not left yet, not even once: they wait for the path, or for what its peer allows. And how many writes more the stream
; takes before one is acknowledged.
;   (For our server, whose programs are told how much of an answer in parts waits, and which puts small parts together where there is no room for a write each: h3.asm.)
;   In: rdi the connection, rsi the stream's ID. Out: rax the octets, edx the writes; both 0 for a stream that ended. Clobbers rcx, r8, r9.
; -----------------------------------------------------------------------------
global ha_quic_unsent:function hidden (ha_quic_unsent.end - ha_quic_unsent)
align 16
ha_quic_unsent:
    push    rbx
    mov     rbx, rdi
    call    ha_quic_stream_find
    mov     rcx, rax
    xor     edx, edx
    test    rax, rax
    jz      .out
    mov     rax, [rcx + ha_quic_stream.send_end]
    sub     rax, [rcx + ha_quic_stream.send_next]
    mov     edx, [rbx + ha_quic_conn.segment_slots]
    sub     edx, [rcx + ha_quic_stream.seg_count]
.out:
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_max_stream_data_in - MAX_STREAM_DATA (19.10): the stream's send limit raised; one that
; does not raise it ignored (4.1-9). A stream that waited on it goes back to its send list.
; ha_quic_max_data_in - MAX_DATA (19.9), for the connection alike.
; ha_quic_max_streams_in - MAX_STREAMS (19.11), ecx 0 bidi / 1 uni: our limit raised (4.6-4), the
; caller told (STREAMS).
; ha_quic_blocked_in - STREAM_DATA_BLOCKED (19.13): its stream's rules alone (19.13-2; it opens a
; peer's stream as any frame naming it). DATA_BLOCKED and STREAMS_BLOCKED ask nothing: our credit
; never waits for them (4.2-5, 4.6-6#2).
;   In: rbx the connection, rdx the frame. Out: eax 0 or -error. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
global ha_quic_max_stream_data_in:function hidden (ha_quic_max_stream_data_in.end - ha_quic_max_stream_data_in)
align 16
ha_quic_max_stream_data_in:
    push    r12
    push    r13
    sub     rsp, 8
    mov     r13, rdx
    mov     rsi, [r13 + httpasm_quic_frame.v1]
    mov     ecx, 1
    call    ha_quic_stream_for
    test    rax, rax
    js      .out
    jz      .out
    mov     r12, rax
    mov     rax, [r13 + httpasm_quic_frame.v2]
    cmp     rax, [r12 + ha_quic_stream.send_limit]
    jbe     .done
    mov     [r12 + ha_quic_stream.send_limit], rax
    HQ_OPENED
    call    ha_quic_sendable
.done:
    xor     eax, eax
.out:
    add     rsp, 8
    pop     r13
    pop     r12
    ret
.end:

global ha_quic_max_data_in:function hidden (ha_quic_max_data_in.end - ha_quic_max_data_in)
align 16
ha_quic_max_data_in:
    mov     rax, [rdx + httpasm_quic_frame.v1]
    cmp     rax, [rbx + ha_quic_conn.send_limit]
    jbe     .done
    mov     [rbx + ha_quic_conn.send_limit], rax
.done:
    xor     eax, eax
    ret
.end:

global ha_quic_max_streams_in:function hidden (ha_quic_max_streams_in.end - ha_quic_max_streams_in)
align 16
ha_quic_max_streams_in:
    mov     rax, [rdx + httpasm_quic_frame.v1]
    cmp     rax, [rbx + ha_quic_conn.local_limit + rcx * 8]
    jbe     .done
    mov     [rbx + ha_quic_conn.local_limit + rcx * 8], rax
    or      dword [rbx + ha_quic_conn.conn_news], CN_STREAMS
.done:
    xor     eax, eax
    ret
.end:

global ha_quic_blocked_in:function hidden (ha_quic_blocked_in.end - ha_quic_blocked_in)
align 16
ha_quic_blocked_in:
    sub     rsp, 8
    mov     rsi, [rdx + httpasm_quic_frame.v1]
    xor     ecx, ecx
    call    ha_quic_stream_for
    add     rsp, 8
    test    rax, rax
    js      .out
    xor     eax, eax
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_datagram_in - a DATAGRAM frame (RFC 9221 5): its payload told in place (EF_EARLY from
; 0-RTT); with no room in the array it is dropped (5.3-2: MAY) - the packet is acknowledged all
; the same. (The size and negotiation rules are ha_quic_frames'.)
;   In: rbx the connection, rdx the frame, ecx the level. Out: eax 0. Clobbers rax, rdx, rsi, r8-r11.
; -----------------------------------------------------------------------------
global ha_quic_datagram_in:function hidden (ha_quic_datagram_in.end - ha_quic_datagram_in)
align 16
ha_quic_datagram_in:
    push    qword [rdx + httpasm_quic_frame.length]
    mov     r9, [rdx + httpasm_quic_frame.data]
    xor     edx, edx
    cmp     ecx, HTTPASM_QUIC_EARLY
    jne     .tell
    mov     edx, HTTPASM_QUIC_EF_EARLY
.tell:
    mov     esi, HTTPASM_QUIC_EVENT_DATAGRAM
    xor     ecx, ecx
    xor     r8d, r8d
    call    ha_quic_event_data              ; (no room: dropped)
    add     rsp, 8
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_report - what waits to be told, into the array's free slots (the file's header): STREAMS
; when the peer raised our limits, then the news list in order - each stream's held data now in
; order, its STREAM_RESET, STOP_SENDING and ACKED - every stream fully told leaving the list (and
; perhaps its slot); then (4c) the paths' MIGRATED and PATH_VALIDATED (quic_path.asm) and the IDs'
; RETIRED_ID and NEW_ID, new IDs issued as they are told (quic_cid.asm). Stops at the first event
; that finds no room: the rest waits. Nothing once the connection closes (CLOSED told it all) - but
; (4d) a CLOSED that a httpasm_quic_send's failure owes is told first, closing or not.
;   In: rbx the connection (the call's array set). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_report:function hidden (ha_quic_report.end - ha_quic_report)
align 16
ha_quic_report:
    push    r12
    test    dword [rbx + ha_quic_conn.flags], QF_CLOSED_OWED
    jz      .open
    call    ha_quic_closed_told             ; (quic_conn.asm; rsp 16-aligned: one push after the call)
.open:
    cmp     dword [rbx + ha_quic_conn.state], QC_CLOSING
    jae     .done
    test    dword [rbx + ha_quic_conn.conn_news], CN_STREAMS
    jz      .stream
    mov     rcx, [rbx + ha_quic_conn.local_limit]
    sub     rcx, [rbx + ha_quic_conn.local_opened]
    mov     r8, [rbx + ha_quic_conn.local_limit + 8]
    sub     r8, [rbx + ha_quic_conn.local_opened + 8]
    push    0
    mov     esi, HTTPASM_QUIC_EVENT_STREAMS
    xor     edx, edx
    xor     r9d, r9d
    call    ha_quic_event_data
    pop     rax
    jc      .done
    and     dword [rbx + ha_quic_conn.conn_news], ~CN_STREAMS
.stream:
    mov     eax, [rbx + ha_quic_conn.news_head]
    test    eax, eax
    jz      .more
    dec     eax
    shl     rax, HQ_STREAM_SHIFT
    mov     r12, [rbx + ha_quic_conn.streams]
    add     r12, rax
    test    byte [r12 + ha_quic_stream.news], SN_DATA
    jz      .reset
    call    ha_quic_flush
    test    eax, eax
    jnz     .done                           ; the array filled: the rest waits
.reset:
    test    byte [r12 + ha_quic_stream.news], SN_RESET
    jz      .stop
    xor     edx, edx
    test    dword [r12 + ha_quic_stream.state], SS_OPEN_TOLD
    jnz     .reset_flags
    mov     edx, HTTPASM_QUIC_EF_OPENED     ; (a reset is always about the peer's sending: ours
                                            ; unidirectional take none, so SS_LOCAL needs no test)
    test    dword [r12 + ha_quic_stream.state], SS_LOCAL
    jz      .reset_flags
    xor     edx, edx
.reset_flags:
    push    qword [r12 + ha_quic_stream.recv_final]
    mov     esi, HTTPASM_QUIC_EVENT_STREAM_RESET
    mov     rcx, [r12 + ha_quic_stream.id]
    mov     r8, [r12 + ha_quic_stream.peer_reset]
    xor     r9d, r9d
    call    ha_quic_event_data
    pop     rax
    jc      .done
    and     byte [r12 + ha_quic_stream.news], ~SN_RESET
    or      dword [r12 + ha_quic_stream.state], SS_OPEN_TOLD | SS_RECV_DONE
.stop:
    test    byte [r12 + ha_quic_stream.news], SN_STOP
    jz      .acked
    xor     edx, edx
    test    dword [r12 + ha_quic_stream.state], SS_LOCAL | SS_OPEN_TOLD
    jnz     .stop_flags
    mov     edx, HTTPASM_QUIC_EF_OPENED
.stop_flags:
    push    0
    mov     esi, HTTPASM_QUIC_EVENT_STOP_SENDING
    mov     rcx, [r12 + ha_quic_stream.id]
    mov     r8, [r12 + ha_quic_stream.peer_stop]
    xor     r9d, r9d
    call    ha_quic_event_data
    pop     rax
    jc      .done
    and     byte [r12 + ha_quic_stream.news], ~SN_STOP
    or      dword [r12 + ha_quic_stream.state], SS_OPEN_TOLD
.acked:
    test    byte [r12 + ha_quic_stream.news], SN_ACKED
    jz      .told
    xor     edx, edx
    test    dword [r12 + ha_quic_stream.state], SS_FIN_ACKED
    jz      .acked_flags
    mov     rax, [r12 + ha_quic_stream.send_acked]
    cmp     rax, [r12 + ha_quic_stream.send_end]
    jne     .acked_flags
    mov     edx, HTTPASM_QUIC_EF_FIN
.acked_flags:
    push    0
    mov     esi, HTTPASM_QUIC_EVENT_ACKED
    mov     rcx, [r12 + ha_quic_stream.id]
    mov     r8, [r12 + ha_quic_stream.send_acked]
    xor     r9d, r9d
    call    ha_quic_event_data
    pop     rax
    jc      .done
    and     byte [r12 + ha_quic_stream.news], ~SN_ACKED
    mov     rax, [r12 + ha_quic_stream.send_acked]
    mov     [r12 + ha_quic_stream.told_acked], rax
.told:
    ; Every bit told: off the list, and perhaps out of its slot.
    mov     eax, [r12 + ha_quic_stream.next_news]
    mov     [rbx + ha_quic_conn.news_head], eax
    test    eax, eax
    jnz     .unlisted
    mov     [rbx + ha_quic_conn.news_tail], eax
.unlisted:
    and     dword [r12 + ha_quic_stream.state], ~SS_LISTED_NEWS
    call    ha_quic_settle
    jmp     .stream
.more:
    ; (4c) Every stream told: the paths' and the IDs' news (the IDs last: issuing one draws randomness
    ; and makes a reset token, the costliest of them).
    call    ha_quic_paths_report
    jc      .done
    call    ha_quic_ids_report
.done:
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_pending - whether anything waits to be told (httpasm_quic_deadline answers 0 then): (4d) a
; CLOSED a httpasm_quic_send's failure owes, closing or not; else, while open, the news.
;   In: rdi the connection. Out: eax 1 or 0. Clobbers nothing else.
; -----------------------------------------------------------------------------
global ha_quic_pending:function hidden (ha_quic_pending.end - ha_quic_pending)
align 16
ha_quic_pending:
    xor     eax, eax
    test    dword [rdi + ha_quic_conn.flags], QF_CLOSED_OWED
    jnz     .yes
    cmp     dword [rdi + ha_quic_conn.state], QC_CLOSING
    jae     .done
    cmp     dword [rdi + ha_quic_conn.news_head], 0
    jne     .yes
    test    dword [rdi + ha_quic_conn.conn_news], CN_STREAMS
    jnz     .yes
    ; (4c) Path events, and IDs to tell or to issue.
    push    rcx
    push    rdx
    call    ha_quic_paths_pending
    test    eax, eax
    jnz     .restore
    call    ha_quic_ids_pending
.restore:
    pop     rdx
    pop     rcx
    ret
.yes:
    mov     eax, 1
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_call_stream - the stream calls' common start: the connection open, and the stream with ID
; rsi known.
;   In: rdi the connection, rsi the ID. Out: rbx the connection, r12 the stream, ZF clear; or ZF set
;   (refuse: closing, closed, unknown). Clobbers rax, rcx, rdx, r8, r9.
; -----------------------------------------------------------------------------
align 16
ha_quic_call_stream:
    mov     rbx, rdi
    cmp     dword [rbx + ha_quic_conn.state], QC_CLOSING
    jae     .refused
    call    ha_quic_stream_find
    mov     r12, rax
    test    rax, rax                        ; (ZF set: unknown)
    ret
.refused:
    xor     eax, eax                        ; (sets ZF)
    ret

; -----------------------------------------------------------------------------
; int64_t httpasm_quic_stream_open(httpasm_quic_connection *c, int unidirectional)
;   A stream of ours (httpasm.h): its ID, or -1 - the peer's limit reached (STREAMS_BLOCKED owed
;   once per limit, RFC 9000 4.6-6#1, 19.14-1), no free slot, the connection closing or closed.
; -----------------------------------------------------------------------------
global httpasm_quic_stream_open:function (httpasm_quic_stream_open.end - httpasm_quic_stream_open)
align 16
httpasm_quic_stream_open:
    push    rbx
    push    r12
    push    r13
    mov     rbx, rdi
    xor     r13d, r13d
    test    esi, esi
    setnz   r13b                            ; the kind: 1 unidirectional
    cmp     dword [rbx + ha_quic_conn.state], QC_CLOSING
    jae     .refused
    mov     rax, [rbx + ha_quic_conn.local_opened + r13 * 8]
    cmp     rax, [rbx + ha_quic_conn.local_limit + r13 * 8]
    jae     .blocked
    cmp     dword [rbx + ha_quic_conn.local_free], 0
    je      .refused
    ; Its ID: the sequence, the kind, our role (RFC 9000 2.1).
    shl     rax, 2
    lea     rax, [rax + r13 * 2]
    mov     ecx, [rbx + ha_quic_conn.flags]
    and     ecx, QF_SERVER
    or      rax, rcx
    mov     r12, rax
    mov     rsi, rax
    mov     edx, SP_LOCAL
    call    ha_quic_stream_new
    inc     qword [rbx + ha_quic_conn.local_opened + r13 * 8]
    mov     rax, r12
    jmp     .out
.blocked:
    ; STREAMS_BLOCKED, once per limit value.
    mov     rcx, [rbx + ha_quic_conn.local_limit + r13 * 8]
    inc     rcx
    cmp     rcx, [rbx + ha_quic_conn.blocked_at + r13 * 8]
    je      .refused
    mov     eax, CO_BLOCKED_BIDI
    test    r13d, r13d
    jz      .owed
    mov     eax, CO_BLOCKED_UNI
.owed:
    or      [rbx + ha_quic_conn.conn_owed], eax
.refused:
    mov     rax, -1
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_quic_stream_write(httpasm_quic_connection *c, uint64_t stream, const uint8_t *data,
;                               size_t length, int fin)
;   data referenced in the stream's segment ring, after what was written (httpasm.h). 0 or -1.
;   (M5's client, C4b) Octets that lie in memory right behind the last write's join its segment: a writer that fills
;   one buffer in many small writes holds one segment, however many they are. A segment is no more than where octets
;   lie (offsets alone say what was sent and acknowledged), so growing the last one, sent in part or not, changes
;   nothing for the octets before.
; -----------------------------------------------------------------------------
global httpasm_quic_stream_write:function (httpasm_quic_stream_write.end - httpasm_quic_stream_write)
align 16
httpasm_quic_stream_write:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r13, rdx                        ; data
    mov     r14, rcx                        ; length
    mov     r15d, r8d                       ; fin
    call    ha_quic_call_stream
    jz      .refused
    test    dword [r12 + ha_quic_stream.state], SS_SEND_DONE | SS_FIN_OUT | SS_RESET_OUT
    jnz     .refused                        ; no sending part, or it ended
    test    r14, r14
    jnz     .octets
    test    r15d, r15d
    jz      .refused                        ; nothing at all
    jmp     .fin
.octets:
    mov     rcx, [r12 + ha_quic_stream.send_end]
    add     rcx, r14
    jc      .refused
    mov     rdx, rcx
    shr     rdx, 62
    jnz     .refused                        ; past 2^62 - 1 octets in all (no offset holds it)
    mov     esi, [rbx + ha_quic_conn.segment_slots]
    mov     eax, [r12 + ha_quic_stream.seg_head]
    mov     edi, [r12 + ha_quic_stream.seg_count]
    test    edi, edi
    jz      .segment                        ; every octet before was acknowledged: no segment to join
    lea     edx, [rax + rdi - 1]            ; the last one's place in the ring (below twice its slots)
    cmp     edx, esi
    jb      .last
    sub     edx, esi
.last:
    shl     rdx, 4
    add     rdx, [r12 + ha_quic_stream.segments]
    mov     r8, [rdx]
    add     r8, [rdx + 8]
    cmp     r8, r13
    jne     .segment
    add     [rdx + 8], r14                  ; (C4b) right behind it: it grows
    jmp     .written
.segment:
    cmp     edi, esi
    jae     .refused                        ; every segment in use until ACKED frees one
    lea     edx, [rax + rdi]
    cmp     edx, esi
    jb      .place
    sub     edx, esi
.place:
    shl     rdx, 4
    add     rdx, [r12 + ha_quic_stream.segments]
    mov     [rdx], r13
    mov     [rdx + 8], r14
    inc     dword [r12 + ha_quic_stream.seg_count]
.written:
    mov     [r12 + ha_quic_stream.send_end], rcx
    test    r15d, r15d
    jz      .queued
.fin:
    or      dword [r12 + ha_quic_stream.state], SS_FIN_OUT
.queued:
    call    ha_quic_sendable
    xor     eax, eax
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.refused:
    mov     eax, -1
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; uint64_t httpasm_quic_streams_left(const httpasm_quic_connection *c, int unidirectional)
;   (M5's client, C4a) How many streams of ours of the kind may open now (httpasm.h): what is left of the peer's
;   MAX_STREAMS, or the slots left of config.streams - both kinds share them - when those are fewer; 0 once closing.
;   Reads only: unlike an httpasm_quic_stream_open the limit refuses, it owes no STREAMS_BLOCKED.
;   In: rdi, esi. Out: rax. A leaf: clobbers rcx.
; -----------------------------------------------------------------------------
global httpasm_quic_streams_left:function (httpasm_quic_streams_left.end - httpasm_quic_streams_left)
align 16
httpasm_quic_streams_left:
    xor     eax, eax
    cmp     dword [rdi + ha_quic_conn.state], QC_CLOSING
    jae     .out
    xor     ecx, ecx
    test    esi, esi
    setnz   cl                              ; the kind: 1 unidirectional
    mov     rax, [rdi + ha_quic_conn.local_limit + rcx * 8]
    sub     rax, [rdi + ha_quic_conn.local_opened + rcx * 8]    ; (never negative: an open past the limit is refused,
                                            ; and a limit only grows - a refused 0-RTT's starts over with the count)
    mov     ecx, [rdi + ha_quic_conn.local_free]
    cmp     rax, rcx
    cmova   rax, rcx
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_quic_stream_detach(httpasm_quic_connection *c, uint64_t stream, uint8_t *copy, size_t capacity)
;   (M5's client, C4a) The stream's octets written and not acknowledged yet, copied in order into copy[0..capacity),
;   which the stream reads from now on in place of the buffers they were written from (httpasm.h): every one of those is
;   the caller's again. The kept segments become one - the copy's, from .send_acked on -, so the writes they held back
;   (config.segments) may go on. Octets acknowledged out of order above the prefix are copied with the rest: the
;   recovery window skips them where it reads (.acks), and one contiguous segment is what the offsets need. With copy
;   NULL: the count alone, nothing changed.
;   In: rdi, rsi, rdx, rcx. Out: rax = the octets not acknowledged (0: nothing is kept, copy not used), or -1: an
;   unknown stream, one with no sending part or whose sending ended, a connection closing or closed, copy too small.
; -----------------------------------------------------------------------------
global httpasm_quic_stream_detach:function (httpasm_quic_stream_detach.end - httpasm_quic_stream_detach)
align 16
httpasm_quic_stream_detach:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r13, rdx                        ; copy
    mov     r14, rcx                        ; capacity
    call    ha_quic_call_stream
    jz      .refused
    test    dword [r12 + ha_quic_stream.state], SS_SEND_DONE | SS_RESET_OUT
    jnz     .refused                        ; no sending part, or it ended: no buffer is the stream's
    mov     r15, [r12 + ha_quic_stream.send_end]
    sub     r15, [r12 + ha_quic_stream.send_acked]  ; written and not acknowledged
    jz      .count                          ; (every segment left the ring with its acknowledgment)
    test    r13, r13
    jz      .count
    cmp     r15, r14
    ja      .refused
    ; The segments from the one that holds .send_acked on: the first is copied from inside when part of it was
    ; acknowledged. r9 = the offset into the kept segments, r10 = the segment's index, r8 = what is left.
    mov     rdi, r13
    mov     r8, r15
    mov     r9, [r12 + ha_quic_stream.send_acked]
    sub     r9, [r12 + ha_quic_stream.send_base]
    mov     r10d, [r12 + ha_quic_stream.seg_head]
.segment:
    mov     eax, r10d
    shl     rax, 4
    add     rax, [r12 + ha_quic_stream.segments]
    mov     rsi, [rax]
    add     rsi, r9
    mov     rcx, [rax + 8]
    sub     rcx, r9                         ; (the first is never all acknowledged: such a one left the ring)
    xor     r9d, r9d
    sub     r8, rcx                         ; (the segments end where the stream's written octets do)
    rep     movsb
    inc     r10d
    cmp     r10d, [rbx + ha_quic_conn.segment_slots]
    jb      .copied
    xor     r10d, r10d                      ; the ring's start again
.copied:
    test    r8, r8
    jnz     .segment
    ; One segment: the copy.
    mov     rax, [r12 + ha_quic_stream.send_acked]
    mov     [r12 + ha_quic_stream.send_base], rax
    mov     dword [r12 + ha_quic_stream.seg_head], 0
    mov     dword [r12 + ha_quic_stream.seg_count], 1
    mov     rax, [r12 + ha_quic_stream.segments]
    mov     [rax], r13
    mov     [rax + 8], r15
.count:
    mov     rax, r15
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.refused:
    mov     rax, -1
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; int httpasm_quic_stream_consumed(httpasm_quic_connection *c, uint64_t stream, uint64_t octets)
;   The caller is done with octets more of the stream's data (httpasm.h): the windows move on with
;   it (MAX_STREAM_DATA, MAX_DATA owed at half a window), and a stream finished and consumed to its
;   end ends its receiving part. 0 or -1.
; -----------------------------------------------------------------------------
global httpasm_quic_stream_consumed:function (httpasm_quic_stream_consumed.end - httpasm_quic_stream_consumed)
align 16
httpasm_quic_stream_consumed:
    push    rbx
    push    r12
    push    r13
    mov     r13, rdx
    call    ha_quic_call_stream
    jz      .refused
    mov     eax, [r12 + ha_quic_stream.state]
    and     eax, SS_LOCAL | SS_UNI
    cmp     eax, SS_LOCAL | SS_UNI
    je      .refused                        ; our send-only stream
    ; A receiving part the peer reset or we stopped counts every octet consumed already (ha_quic_give_back
    ; gave its credit back): consumption of octets told before - the receive that told them may have
    ; taken the reset in the same call, before the caller saw any event - changes nothing (httpasm.h).
    ; (Until M4 step 4b's fuzzer this answered -1: "past what was delivered".)
    test    dword [r12 + ha_quic_stream.state], SS_RESET_IN | SS_STOPPED
    jnz     .done
    mov     rax, [r12 + ha_quic_stream.consumed]
    add     rax, r13
    jc      .refused
    cmp     rax, [r12 + ha_quic_stream.recv_next]
    ja      .refused                        ; past what was delivered
    mov     [r12 + ha_quic_stream.consumed], rax
    add     [rbx + ha_quic_conn.consumed], r13
    call    ha_quic_credit_stream
    call    ha_quic_credit_conn
    mov     eax, [r12 + ha_quic_stream.state]
    test    eax, SS_FIN_TOLD
    jz      .done
    mov     rax, [r12 + ha_quic_stream.consumed]
    cmp     rax, [r12 + ha_quic_stream.recv_final]
    jne     .done
    or      dword [r12 + ha_quic_stream.state], SS_RECV_DONE
    call    ha_quic_settle
.done:
    xor     eax, eax
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.refused:
    mov     eax, -1
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; int httpasm_quic_stream_reset(httpasm_quic_connection *c, uint64_t stream, uint64_t error)
;   Our side abandoned with RESET_STREAM (httpasm.h). 0 or -1.
; -----------------------------------------------------------------------------
global httpasm_quic_stream_reset:function (httpasm_quic_stream_reset.end - httpasm_quic_stream_reset)
align 16
httpasm_quic_stream_reset:
    push    rbx
    push    r12
    push    r13
    mov     r13, rdx
    mov     rax, rdx
    shr     rax, 62
    jnz     .refused_early
    call    ha_quic_call_stream
    jz      .refused
    test    dword [r12 + ha_quic_stream.state], SS_SEND_DONE | SS_RESET_OUT
    jnz     .refused                        ; no sending part, or it ended
    mov     rsi, r13
    call    ha_quic_reset_out
    xor     eax, eax
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.refused_early:
.refused:
    mov     eax, -1
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; int httpasm_quic_stream_stop(httpasm_quic_connection *c, uint64_t stream, uint64_t error)
;   STOP_SENDING (httpasm.h): what comes is discarded from now on, its credit given back, no more
;   events; the final size (now or when it comes) ends the receiving part quietly. 0 or -1.
; -----------------------------------------------------------------------------
global httpasm_quic_stream_stop:function (httpasm_quic_stream_stop.end - httpasm_quic_stream_stop)
align 16
httpasm_quic_stream_stop:
    push    rbx
    push    r12
    push    r13
    mov     r13, rdx
    mov     rax, rdx
    shr     rax, 62
    jnz     .refused
    call    ha_quic_call_stream
    jz      .refused
    test    dword [r12 + ha_quic_stream.state], SS_RECV_DONE | SS_STOPPED | SS_RESET_IN | SS_FIN_TOLD
    jnz     .refused                        ; no receiving part, or it ended or is ending
    or      dword [r12 + ha_quic_stream.state], SS_STOPPED
    mov     [r12 + ha_quic_stream.stop_code], r13
    mov     al, SO_STOP
    call    ha_quic_owe
    call    ha_quic_give_back               ; (its held chunks too: nothing more is told)
    test    dword [r12 + ha_quic_stream.state], SS_FINAL
    jz      .done
    or      dword [r12 + ha_quic_stream.state], SS_RECV_DONE
    call    ha_quic_settle                  ; (owes STOP_SENDING still: it stays until sent)
.done:
    xor     eax, eax
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.refused:
    mov     eax, -1
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; int httpasm_quic_stream_priority(httpasm_quic_connection *c, uint64_t stream, uint32_t urgency)
;   A stream's urgency, or the datagrams' (HTTPASM_QUIC_DATAGRAMS) (httpasm.h). A stream in a send
;   list moves to its new urgency's list (at its end). 0 or -1.
; -----------------------------------------------------------------------------
global httpasm_quic_stream_priority:function (httpasm_quic_stream_priority.end - httpasm_quic_stream_priority)
align 16
httpasm_quic_stream_priority:
    push    rbx
    push    r12
    push    r13
    mov     r13d, edx
    cmp     r13d, HA_QUIC_URGENCIES
    jae     .refused
    cmp     rsi, HTTPASM_QUIC_DATAGRAMS
    jne     .stream
    mov     rbx, rdi
    mov     [rbx + ha_quic_conn.dgram_urgency], r13d
    jmp     .done
.stream:
    call    ha_quic_call_stream
    jz      .refused
    test    dword [r12 + ha_quic_stream.state], SS_LISTED_SEND
    jz      .set
    ; Out of its list, into the new one's end. (Without a walk since M5's client: a peer names streams in PRIORITY_UPDATE frames, a
    ; hundred a datagram, and a connection may have thousands waiting in one list.)
    call    ha_quic_unlist
    mov     [r12 + ha_quic_stream.urgency], r13b
    call    ha_quic_sendable
    jmp     .done
.set:
    mov     [r12 + ha_quic_stream.urgency], r13b
.done:
    xor     eax, eax
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.refused:
    mov     eax, -1
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_quic_datagram_send(httpasm_quic_connection *c, const uint8_t *data, size_t length)
;   A DATAGRAM frame's payload copied into the queue (httpasm.h): [length (2)][payload] at the
;   ring's free end, wrapping. Its number, or -1.
; -----------------------------------------------------------------------------
global httpasm_quic_datagram_send:function (httpasm_quic_datagram_send.end - httpasm_quic_datagram_send)
align 16
httpasm_quic_datagram_send:
    push    rbx
    push    r12
    push    r13
    mov     rbx, rdi
    mov     r12, rsi                        ; data
    mov     r13, rdx                        ; length
    cmp     dword [rbx + ha_quic_conn.state], QC_CLOSING
    jae     .refused
    cmp     dword [rbx + ha_quic_conn.dgram_room], 0
    je      .refused
    ; The frame - type, length, data - within the peer's maximum (RFC 9221 3-3#2) and what a 1-RTT
    ; packet of the active path holds whatever the peer's ID (4c: its PLPMTU - 1,159 at 1,200,
    ; HQ_MAX_FRAME_DATAGRAM, and more as DPLPMTUD raises it; one left too large by a move to a
    ; smaller path is dropped unsent: quic_flow.asm).
    movzx   eax, byte [rbx + ha_quic_conn.active]
    imul    eax, eax, HA_QUIC_PATH_SIZE
    mov     r9d, [rbx + ha_quic_conn.paths + rax + ha_quic_pth.mtu]
    sub     r9d, HTTPASM_QUIC_MIN_DATAGRAM - HQ_MAX_FRAME_DATAGRAM
    cmp     r13, r9
    ja      .refused
    ; The frame: its type, its Length (one octet to 63, two past it: no payload under the cap
    ; needs more), the payload.
    mov     eax, 1
    cmp     r13, 63
    jbe     .length_sized
    mov     eax, 2
.length_sized:
    lea     rax, [rax + r13 + 1]
    cmp     rax, [rbx + ha_quic_conn.datagram_max]
    ja      .refused                        ; (0: none from the peer - 3-3#1 - refuses all)
    cmp     rax, r9
    ja      .refused
    mov     eax, [rbx + ha_quic_conn.dgram_used]
    lea     rax, [rax + r13 + 2]
    cmp     eax, [rbx + ha_quic_conn.dgram_room]
    ja      .refused                        ; no room left in the queue
    ; Its length (2 octets, little-endian: ours alone reads it), then the payload, at the free end.
    mov     eax, [rbx + ha_quic_conn.dgram_head]
    add     eax, [rbx + ha_quic_conn.dgram_used]
    mov     ecx, r13d
    call    .put_octet
    mov     ecx, r13d
    shr     ecx, 8
    call    .put_octet
    xor     edx, edx
.payload:
    cmp     rdx, r13
    jae     .queued
    movzx   ecx, byte [r12 + rdx]
    call    .put_octet
    inc     rdx
    jmp     .payload
.queued:
    lea     eax, [r13 + 2]
    add     [rbx + ha_quic_conn.dgram_used], eax
    inc     dword [rbx + ha_quic_conn.dgram_queued]
    mov     rax, [rbx + ha_quic_conn.dgram_next]
    inc     qword [rbx + ha_quic_conn.dgram_next]
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.refused:
    mov     rax, -1
    jmp     .out

; .put_octet: cl at ring offset eax (wrapped), eax past it. Clobbers r8, r9 (keeps rdx).
.put_octet:
    mov     r9d, [rbx + ha_quic_conn.dgram_room]
    cmp     eax, r9d
    jb      .put
    sub     eax, r9d
.put:
    mov     r8, [rbx + ha_quic_conn.dgram]
    mov     [r8 + rax], cl
    inc     eax
    ret
.end:
