; =============================================================================
; fold.asm - an idle HTTP/2 connection's state, folded: what it still is, without the room to be busy in.
;
; HTTP/2 needs a lot of room to serve a connection: a table of its streams, the ring of those that closed lately, and HPACK's two
; tables, 21 KiB in all (HA_H2_STATE_OCTETS, or more where the server's limits say so). A connection between two requests has no stream, and of the tables it needs only the
; entries that are in them, some hundred octets for most clients. So a state that nobody used for HA_BUFFER_REST_MS is folded: a packed
; copy of a kilobyte or less is made (struc h2folded), and the state's block goes back to its worker for the next connection that has something to do
; (ha_h2_state_give, buffers.asm). The first octets that come unfold it (ha_h2_unfold, called by ha_h2_process); to the client, whose own
; tables went on all the time, nothing happened. What needs the connection's own fields alone, and no stream or table, reads and writes them in
; the copy (H2_STATE_KEPT): a goodbye, a graceful stop's notice. So a server that stops tells 100,000 idle clients without a block
; for any of them. (Before 2026-12-27 each connection kept its block from its preface to its close: 100,000 idle ones, 1.3 GB.)
;
; Which states are quiet the worker knows from a list (worker.h2_resting): the end of every drive notes the time in the
; state, and puts it onto the list when no stream is open (ha_h2_rest). Two looks fold them:
;   - once a second, while there is a list (worker.h2_due), ha_h2_look goes through it: one that was used since the last look stays on it, one that
;     was not is folded, and one that cannot be (a stream has been open all that time) leaves it until its next drive ends without
;     a stream. So connections in use cost the worker one look a second, and a worker whose connections are all folded, or wait for an answer
;     that takes long, sleeps without a timer;
;   - at the end of a turn that left more than HA_H2_HOT on it, ha_h2_crowded folds from its front until there are so many. That bounds what a
;     worker needs at any moment: when 100,000 clients come back at once after a restart, 21 MiB and not 1.3 GB. A worker
;     with more connections in use than that folds and unfolds for many of its requests, and pays about as much as the state of a
;     connection unused for thousands of requests costs to fetch from memory, line by line: the copy's few lines are read in one go, and
;     the block that they are unpacked into is the one used last.
;
; What a folded connection forgets: which of its streams ended as they should, in the ring of the 64 closed last. A frame on one of
; those is then answered as one on a stream that closed longer ago (a connection error, PROTOCOL_ERROR instead of STREAM_CLOSED for
; HEADERS: RFC 9113 5.1.1). Those that were reset it still knows: their frames may be late and must be ignored, or refused for the stream alone.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

HA_H2_FOLDS         equ 128     ; states a turn looks at, at the most: some microseconds each, while others wait. The rest are looked at in
                                ; the turns that follow at once
HA_H2_CHANCES       equ 4       ; states in use that ha_h2_crowded passes over for each that it folds, at the most: its work is bounded, whatever
                                ; the connections do

section .text

; -----------------------------------------------------------------------------
; ha_h2_state_made: a block of the worker's becomes an HTTP/2 connection's state with nothing in it: the record zeroed, its own room for streams
;   the one in use and nobody in its lists, HPACK's tables given their places behind it (each still to be made: httpasm_hpack_init, or ha_hpack_unpack).
;   In: rdi = the block (server.h2_state_octets), rsi = its connection. Out: rax = the block. A leaf: clobbers rcx, rdx, rdi.
; -----------------------------------------------------------------------------
global ha_h2_state_made:function hidden (ha_h2_state_made.end - ha_h2_state_made)
align 16
ha_h2_state_made:
    mov     rdx, rdi
    xor     eax, eax
    mov     ecx, h2_size / 8
    rep     stosq
    mov     [rdx + h2.conn], rsi
    lea     rax, [rdx + h2.streams]
    mov     [rdx + h2.streams_at], rax
    mov     dword [rdx + h2.room], HA_H2_SLOTS
    lea     rax, [rdx + h2.held]
    mov     [rax + h2links.next], rax
    mov     [rax + h2links.previous], rax
    lea     rax, [rdx + h2.lent]
    mov     [rax + h2links.next], rax
    mov     [rax + h2links.previous], rax
    lea     rax, [rdx + h2_size + 63]
    and     rax, -64                        ; tables 64-octet aligned
    mov     [rdx + h2.decoder], rax
    mov     rcx, [rsi + conn.worker]
    mov     rcx, [rcx + worker.server]
    mov     ecx, [rcx + server.h2_decoder_octets]
    add     rax, rcx
    mov     [rdx + h2.encoder], rax
    mov     rax, rdx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_h2_rest: an HTTP/2 connection was served for now (ha_conn_rest, the end of every drive): the time is noted, and with no stream
;   open its state goes onto the worker's list of those that may be folded, unless it is on it. The first one there sets the time of the worker's
;   next look.
;   In: rdi = conn (conn.h2 set). Clobbers rax, rcx, rdx, rsi. Keeps rdi and the rest.
; -----------------------------------------------------------------------------
global ha_h2_rest:function hidden (ha_h2_rest.end - ha_h2_rest)
align 16
ha_h2_rest:
    mov     rax, [rdi + conn.h2]
    mov     rsi, [rdi + conn.worker]
    mov     rcx, [rsi + worker.now_ms]
    mov     [rax + h2.used], rcx
    cmp     dword [rax + h2.resting], H2R_NONE
    jne     .again
    cmp     dword [rax + h2.stream_count], 0
    je      h2_listed                       ; (a tail call)
    ret
.again:
    mov     dword [rax + h2.resting], H2R_AGAIN     ; (it stays where it is: to move it would touch two other connections' states)
    ret
.end:

; h2_listed: a state onto the end of its worker's list, and the next look set if there is none.
;   In: rsi = worker, rax = the state (not on the list). Clobbers rcx, rdx.
align 16
h2_listed:
    mov     dword [rax + h2.resting], H2R_LISTED
    inc     dword [rsi + worker.h2_resting_count]
    mov     rdx, [rsi + worker.h2_resting_last]
    mov     [rsi + worker.h2_resting_last], rax
    mov     [rax + h2.previous], rdx
    mov     qword [rax + h2.next], 0
    test    rdx, rdx
    jz      .first
    mov     [rdx + h2.next], rax
    jmp     .due
.first:
    mov     [rsi + worker.h2_resting], rax
.due:
    cmp     qword [rsi + worker.h2_due], 0
    jne     .out
    mov     rcx, [rsi + worker.now_ms]
    add     rcx, HA_BUFFER_REST_MS
    mov     [rsi + worker.h2_due], rcx
.out:
    ret

; h2_unlisted: a state off its worker's list. In: rsi = worker, rax = the state (on it). Clobbers rcx, rdx.
align 16
h2_unlisted:
    mov     dword [rax + h2.resting], H2R_NONE
    dec     dword [rsi + worker.h2_resting_count]
    mov     rcx, [rax + h2.next]
    mov     rdx, [rax + h2.previous]
    test    rdx, rdx
    jz      .was_first
    mov     [rdx + h2.next], rcx
    jmp     .behind
.was_first:
    mov     [rsi + worker.h2_resting], rcx
.behind:
    test    rcx, rcx
    jz      .was_last
    mov     [rcx + h2.previous], rdx
    ret
.was_last:
    mov     [rsi + worker.h2_resting_last], rdx
    ret

; -----------------------------------------------------------------------------
; ha_h2_look: the worker's look through its list of states that may be folded, once HA_BUFFER_REST_MS passed since the last. Each is
;   seen once a look: used since then, it goes to the list's end; quiet, it leaves the list and is folded, if it can be. After
;   HA_H2_FOLDS of them the look goes on in the worker's next turn, which comes at once (worker.h2_due is now). The next look is
;   a second later, or none is set where the list has nobody left.
;   In: rdi = worker (worker.h2_due reached). Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_h2_look:function hidden (ha_h2_look.end - ha_h2_look)
align 16
ha_h2_look:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r13d, HA_H2_FOLDS
    cmp     dword [rbx + worker.h2_look], 0
    jne     .next                           ; the last turn's look goes on
    mov     eax, [rbx + worker.h2_resting_count]
    mov     [rbx + worker.h2_look], eax
.next:
    mov     r12, [rbx + worker.h2_resting]
    test    r12, r12
    jz      .none                           ; (connections that closed meanwhile are off the list)
    cmp     dword [rbx + worker.h2_look], 0
    je      .seen
    dec     r13d
    js      .later
    dec     dword [rbx + worker.h2_look]
    mov     rsi, rbx
    mov     rax, r12
    call    h2_unlisted
    mov     rcx, [rbx + worker.now_ms]
    sub     rcx, [r12 + h2.used]
    cmp     rcx, HA_BUFFER_REST_MS
    jae     .quiet
    mov     rsi, rbx
    mov     rax, r12
    call    h2_listed
    jmp     .next
.quiet:
    mov     rdi, [r12 + h2.conn]
    call    h2_fold
    jmp     .next
.later:
    mov     rax, [rbx + worker.now_ms]
    jmp     .set
.none:
    xor     eax, eax
    mov     [rbx + worker.h2_look], eax
    jmp     .set
.seen:
    mov     rax, [rbx + worker.now_ms]
    add     rax, HA_BUFFER_REST_MS
.set:
    mov     [rbx + worker.h2_due], rax
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_h2_crowded: more states rest than a worker keeps (HA_H2_HOT): those at the list's front are folded, the longest there first, until
;   there are so many. One that was used again since it came to the list goes to its end instead, once: so the connections in constant use stay, as
;   long as others are there that are not, for the price of a mark a drive. Called between two turns alone: a drive that ends
;   may lie inside another connection's, whose state must stay where it is.
;   In: rdi = worker (more than HA_H2_HOT on its list). Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_h2_crowded:function hidden (ha_h2_crowded.end - ha_h2_crowded)
align 16
ha_h2_crowded:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
.next:
    mov     r12d, HA_H2_CHANCES
.front:
    mov     rax, [rbx + worker.h2_resting]
    mov     r13d, [rax + h2.resting]
    mov     rsi, rbx
    call    h2_unlisted                     ; (keeps rax and rsi)
    cmp     r13d, H2R_AGAIN
    jne     .fold
    dec     r12d
    js      .fold                           ; all of them are in use: this one as well as another (each that is passed over loses its mark, so
                                            ; this would end without the count too, after as many as there are)
    call    h2_listed
    jmp     .front
.fold:
    mov     rdi, [rax + h2.conn]
    call    h2_fold
    cmp     dword [rbx + worker.h2_resting_count], HA_H2_HOT
    ja      .next
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; h2_fold: a quiet connection's state folded, its block back to the worker. Nothing happens where something is still going on: a stream open or
;   owed an answer, a field block that waits for its CONTINUATION; nor without memory for the copy. The connection stays as it is then,
;   off the list until its next drive ends (ha_h2_rest). One whose client has not sent all of its preface is folded like any other, and one that has said its
;   last GOAWAY, which waits for its client to close, up to the idle timeout.
;   In: rdi = conn (conn.h2 set, not on the list). Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
h2_fold:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; five pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + conn.h2]
    mov     eax, [rbx + conn.deferred]      ; (also a stream that was reset while a handler holds its request)
    or      eax, [r12 + h2.stream_count]
    or      eax, [r12 + h2.block_stream]
    jnz     .out

    ; How many of the closed streams are remembered: those that were reset, by either side. (No jump: the ring's records are of all kinds.)
    xor     ecx, ecx
    xor     r13d, r13d
.count:
    cmp     dword [r12 + h2.closed + rcx * 8 + 4], H2C_PEER_RESET   ; (0: an empty slot; H2C_NORMAL: ended as it should)
    cmc
    adc     r13d, 0
    inc     ecx
    cmp     ecx, HA_H2_CLOSED_RING
    jb      .count

    mov     rdi, [r12 + h2.decoder]
    call    ha_hpack_packed
    mov     r14d, eax
    mov     rdi, [r12 + h2.encoder]
    call    ha_hpack_packed
    lea     edi, [r14 + rax + h2folded_size]
    lea     edi, [rdi + r13 * 8]
    call    malloc wrt ..plt
    test    rax, rax
    jz      .out
    mov     r15, rax

    mov     rdi, rax
    lea     rsi, [r12 + h2.send_window]
    mov     ecx, H2_KEPT / 8
    rep     movsq
    mov     [rdi], r13                      ; h2folded.remembered
    add     rdi, 8
    xor     ecx, ecx
.remember:
    ; Each record is written, and stays written where it is one of those that were counted. (The last one that does not count lands on
    ; the tables' place, which is written after.)
    mov     rax, [r12 + h2.closed + rcx * 8]
    mov     [rdi], rax
    shr     rax, 32
    xor     edx, edx
    cmp     eax, H2C_PEER_RESET
    setae   dl
    lea     rdi, [rdi + rdx * 8]
    inc     ecx
    cmp     ecx, HA_H2_CLOSED_RING
    jb      .remember
    mov     rsi, rdi
    mov     rdi, [r12 + h2.decoder]
    call    ha_hpack_pack
    mov     rsi, rax
    mov     rdi, [r12 + h2.encoder]
    call    ha_hpack_pack

    mov     [rbx + conn.h2_folded], r15
    mov     qword [rbx + conn.h2], 0
    and     dword [rbx + conn.flags], ~C_H2_LOANS   ; no stream, no lent content: whoever sees the flag finds a state. (The flush behind the last such stream's end takes it off, unless it had to
                                            ; leave before it looked. So it does where the records that the socket did not take fill tlsc.tout to its last octet: a client that takes nothing chooses how long the last of them is, by what it has the server answer.)
    mov     rdi, [r12 + h2.block]           ; an assembled field block's room, kept for the next one
    call    free wrt ..plt
    mov     rdi, [r12 + h2.table]           ; the room that many streams had
    call    free wrt ..plt
    mov     rdi, [rbx + conn.worker]
    mov     rsi, r12
    call    ha_h2_state_give
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; ha_h2_unfold: a folded connection's state in a block of its worker's again, as it was but for the streams that it forgot (this file's header).
;   Whoever wants a stream or a table of a connection that may have idled calls this first, where conn.h2 is 0.
;   In: rdi = conn, a folded one (conn.h2_folded is not looked at: for any other, a copy of nothing would be read at address 0).
;   Out: eax = 0 (conn.h2 is set), or -ENOMEM (still folded: it can only close).
;   Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_h2_unfold:function hidden (ha_h2_unfold.end - ha_h2_unfold)
align 16
ha_h2_unfold:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r13, [rbx + conn.h2_folded]
    mov     rdi, [rbx + conn.worker]
    call    ha_h2_state_take
    test    rax, rax
    jz      .no_memory
    mov     rdi, rax
    mov     rsi, rbx
    call    ha_h2_state_made
    mov     r12, rax
    mov     rsi, r13
    lea     rdi, [r12 + h2.send_window]
    mov     ecx, H2_KEPT / 8
    rep     movsq
    lodsq                                   ; h2folded.remembered
    mov     ecx, eax
    and     eax, HA_H2_CLOSED_RING - 1
    mov     [r12 + h2.closed_next], eax     ; the next one that closes comes behind them
    lea     rdi, [r12 + h2.closed]
    rep     movsq
    mov     rdi, [r12 + h2.decoder]
    call    ha_hpack_unpack
    mov     rsi, rax
    mov     rdi, [r12 + h2.encoder]
    call    ha_hpack_unpack
    mov     [rbx + conn.h2], r12
    mov     qword [rbx + conn.h2_folded], 0
    mov     rdi, r13
    call    free wrt ..plt
    xor     eax, eax
    jmp     .out
.no_memory:
    mov     eax, -ENOMEM
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_h2_state_free: a connection that closes gives up its state, folded or not: the block to the worker, off the list; the copy to the allocator.
;   Its streams are gone already (ha_h2_free).
;   In: rdi = conn. Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_h2_state_free:function hidden (ha_h2_state_free.end - ha_h2_state_free)
align 16
ha_h2_state_free:
    push    rbx
    push    r12
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + conn.h2]
    test    r12, r12
    jz      .folded
    mov     qword [rbx + conn.h2], 0
    cmp     dword [r12 + h2.resting], 0
    je      .unlisted
    mov     rsi, [rbx + conn.worker]
    mov     rax, r12
    call    h2_unlisted
.unlisted:
    mov     rdi, [r12 + h2.block]
    call    free wrt ..plt
    mov     rdi, [r12 + h2.table]
    call    free wrt ..plt
    mov     rdi, [rbx + conn.worker]
    mov     rsi, r12
    call    ha_h2_state_give
.folded:
    mov     rdi, [rbx + conn.h2_folded]     ; (0 unless it was; free(NULL) does nothing)
    mov     qword [rbx + conn.h2_folded], 0
    call    free wrt ..plt
    add     rsp, 8
    pop     r12
    pop     rbx
    ret
.end:
