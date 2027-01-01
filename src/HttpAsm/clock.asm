; =============================================================================
; clock.asm - how long a server waits for its clients over TCP: the clock that runs on each connection, and the wheel that brings each one before its judge in time.
;
; A client can hold a connection, and all that a server keeps for it, by doing nothing, or next to nothing. So each thing that a client is waited for has its
; time (httpasm_server_times): a handshake, the next request, the rest of a head, a content, that it takes an answer. On each connection one clock runs,
; for what its client owes now (conn.clock, CK_*):
;   - what has to come is waited for in the order in which it comes: the handshake, a request's first octet, its head, its content. While the program has the request the
;     client owes nothing, and nobody looks at the clock that stands there;
;   - as long as the socket is full, only that counts, that the client takes what is there for it. Nothing is read from it meanwhile, so it could not do anything else, and what it is waited for
;     next has all of its time once the answer is out;
;   - the next clock starts when a step is done, and no octet starts one again. Octets count where a pace is asked for, and nowhere else.
; Over HTTP/2 requests go side by side. What the connection as a whole is waited for is as above, each stream has a clock of its own beside that (h2stream.moved_since), for its
; content and for its window, and so has the connection's window, for which answers wait together (h2.window_waited). The connection's judge looks at all of them (h2.asm, ha_h2_expire).
;
; The time that counts is the clients' (worker.clients_ms): it stands still while the worker is held up, by a handler of the program's that takes long or by a machine that gives it no processor, for what they send meanwhile
; nobody reads (server.asm, read_clock). A turn of the worker's counts for a tick at the most. A clock that starts in one starts with it, for that is when the worker last read the time, and so by a tick too early at the most.
; Therefore each has a tick more than it was given (server.clock_ms), and no client is cut before its time is over.
;
; What it costs: a clock that starts is three stores. Nobody is told when it ends. The connection stands in its worker's wheel at some tick, and is looked at then; it
; moves there only where that would be too late for the clock that starts, and with an ordinary client it never is. So of a thousand requests none
; touches the wheel, and once in a while the judge (ha_conn_expire) sees that the clock which runs now has time left, and says when to look again. The judge is the only
; one who knows the rules, but for how long so many octets may take (ha_answer_ms, ha_content_ms), which is the same for a stream. Whoever starts a clock has to make sure of one
; thing, that the connection is looked at early enough (ha_due_by); too early costs a look.
;   (Until 2027-01-01 the connections stood in a list, in the order of their ends, and every request moved its own to the list's end, which touched two others' records. A list like that
; stays in order only as long as all of them wait for the same length of time.)
;
; The wheel: HA_WHEEL_SLOTS slots, one for each tick of HA_TICK_MS. A connection that is to be looked at at a tick stands in the slot with that tick's number, counted round and round,
; so to put it there or to take it away touches three records at the most, however many there are, and asks nobody for memory. A tick may be more than a round away: who stands
; in a slot whose turn has come, and has a later tick, stays there for that round. A bit for each slot that has somebody (worker.wheel_marks) says how long the worker may sleep.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

    times -(HA_WHEEL_SLOTS & (HA_WHEEL_SLOTS - 1) != 0) db 0    ; (a tick's slot is its lowest bits)
    times -(HA_WHEEL_SLOTS % 64 != 0) db 0                      ; (and the marks are whole words)
    times -(conn.asked != conn.clock + 4 || conn.clock % 8 != 0) db 0   ; (ha_clock_set writes both at once)

section .text

; -----------------------------------------------------------------------------
; ha_clock_start: from now on the client is waited for something else. Nothing happens where an answer waits for it, while the handshake lasts, nor behind our last word: those three
;   clocks stay as they are, whatever comes and goes beside them (a request that is done with while an earlier answer waits, one in TLS 0-RTT data, an answer that another thread gives
;   to a connection that lingers), and who ends them says what comes next (ha_clock_goes_on).
; ha_clock_set: the same, whatever runs: for those three, and for what follows them.
; ha_due_by: the connection is looked at in so many ms at the latest (ha_conn_expire). Where it stands at a later tick, or nowhere yet, it moves; where it does not, as
;   nearly always, that is all.
;   In: rdi = conn (a server's, over TCP), rsi = CK_* (ha_clock_start, ha_clock_set; its upper half 0, as every write to esi leaves it), or esi = the ms, 1 at the least (ha_due_by).
;   Nothing comes of it for a closed one, whose tick is 0.
;   Clobbers rax, rcx, rdx, rsi and the flags. Keeps rdi and the rest.
;   Footgun: with 0 ms the tick might be this very one, whose slot was looked at already: the connection would wait there for a round.
; -----------------------------------------------------------------------------
global ha_clock_start:function hidden (ha_clock_start.end - ha_clock_start)
align 16
ha_clock_start:
    cmp     dword [rdi + conn.clock], CK_ANSWER
    jae     ha_due_by.out
.end:

global ha_clock_set:function hidden (ha_clock_set.end - ha_clock_set)
ha_clock_set:
    mov     rcx, [rdi + conn.worker]
    mov     [rdi + conn.clock], rsi         ; (and .asked, which is its upper half: 0)
    mov     rax, [rcx + worker.clients_ms]
    mov     [rdi + conn.since], rax
    mov     qword [rdi + conn.moved], 0
    mov     rcx, [rcx + worker.server]
    mov     esi, [rcx + server.look_ms + rsi * 4]
.end:

global ha_due_by:function hidden (ha_due_by.end - ha_due_by)
ha_due_by:
    mov     rcx, [rdi + conn.worker]
    mov     eax, esi                        ; (HTTPASM_NO_LIMIT as well: then it is looked at in 49 days)
    add     rax, [rcx + worker.clients_ms]
    add     rax, HA_TICK_MS - 1
    shr     rax, HA_TICK_BITS               ; the first tick that is not before that moment
    cmp     rax, [rdi + conn.tick]
    jae     .out
    cmp     qword [rdi + conn.wheel_from], 0
    je      .nowhere
    call    wheel_unlink
.nowhere:
    mov     [rdi + conn.tick], rax
    cmp     rax, [rcx + worker.wheel_first]
    jae     .first_known                    ; (-1, nobody, is later than any; and 0, which has to be found out, stays so)
    mov     [rcx + worker.wheel_first], rax
.first_known:
    and     eax, HA_WHEEL_SLOTS - 1
    bts     [rcx + worker.wheel_marks], rax ; (the bit by its number from there on: it finds the word itself)
    lea     rdx, [rcx + worker.wheel + rax * 8]
    call    wheel_link
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; wheel_link: a connection in front of a list: a slot's, or worker.wheel_due. In: rdi = conn (in none), rdx = where the list's first one is named. Clobbers rdx, rsi and the flags.
; -----------------------------------------------------------------------------
align 16
wheel_link:
    mov     rsi, [rdx]
    mov     [rdi + conn.wheel_next], rsi
    mov     [rdi + conn.wheel_from], rdx
    mov     [rdx], rdi
    test    rsi, rsi
    jz      .alone
    lea     rdx, [rdi + conn.wheel_next]
    mov     [rsi + conn.wheel_from], rdx
.alone:
    ret

; -----------------------------------------------------------------------------
; wheel_unlink: a connection out of the list that it is in. In: rcx = its worker, rdi = conn (.wheel_from not 0). Clobbers rdx, rsi and the flags. (.tick stays as it was.)
; -----------------------------------------------------------------------------
align 16
wheel_unlink:
    mov     rdx, [rdi + conn.wheel_from]
    mov     rsi, [rdi + conn.wheel_next]
    mov     [rdx], rsi
    test    rsi, rsi
    jz      .last
    mov     [rsi + conn.wheel_from], rdx
.last:
    mov     qword [rdi + conn.wheel_from], 0
    mov     rdx, [rdi + conn.tick]
    cmp     rdx, [rcx + worker.wheel_first]
    jne     .not_first
    mov     qword [rcx + worker.wheel_first], 0     ; who is first now has to be found out (ha_wheel_wait)
.not_first:
    and     edx, HA_WHEEL_SLOTS - 1
    cmp     qword [rcx + worker.wheel + rdx * 8], 0
    jne     .out
    btr     [rcx + worker.wheel_marks], rdx ; the slot has nobody left (and had none before, where it stood among those that are to be judged)
.out:
    ret

; -----------------------------------------------------------------------------
; wheel_marked: the first tick behind another one whose slot has somebody.
;   In: rdi = worker, rsi = that tick. Out: rax = the tick, a round behind rsi at the most (who stands there may have a later one, by whole rounds), or -1: nobody is in the wheel.
;   Clobbers rcx, rdx, r8, r9 and the flags.
; -----------------------------------------------------------------------------
align 16
wheel_marked:
    lea     rax, [rsi + 1]
    mov     ecx, eax
    and     ecx, HA_WHEEL_SLOTS - 1         ; the first slot that is asked about,
    mov     edx, ecx
    shr     edx, 6                          ; and the word that has its mark
    mov     r8, -1
    shl     r8, cl                          ; (by cl modulo 64: the marks in front of it are the round's last)
    and     r8, [rdi + worker.wheel_marks + rdx * 8]
    mov     r9d, HA_WHEEL_SLOTS / 64        ; the other words, and this one again, whole
.word:
    test    r8, r8
    jnz     .found
    inc     edx
    and     edx, HA_WHEEL_SLOTS / 64 - 1
    mov     r8, [rdi + worker.wheel_marks + rdx * 8]
    dec     r9d
    jns     .word
    mov     rax, -1
    ret
.found:
    bsf     r8, r8
    shl     edx, 6
    add     edx, r8d
    sub     edx, ecx
    and     edx, HA_WHEEL_SLOTS - 1         ; so many slots behind the first
    add     rax, rdx
    ret

; -----------------------------------------------------------------------------
; ha_wheel_leave: a connection closes: it leaves the wheel and never comes back (ha_due_by). An upstream connection was never there.
;   In: rdi = conn. Clobbers rcx, rdx, rsi and the flags.
; -----------------------------------------------------------------------------
global ha_wheel_leave:function hidden (ha_wheel_leave.end - ha_wheel_leave)
align 16
ha_wheel_leave:
    cmp     qword [rdi + conn.wheel_from], 0
    je      .nowhere                        ; (or it is before its judge, who closes it)
    mov     rcx, [rdi + conn.worker]
    call    wheel_unlink
.nowhere:
    mov     qword [rdi + conn.tick], 0
    ret
.end:

; -----------------------------------------------------------------------------
; ha_wheel_turn: the connections whose tick has come go before their judge, each of them once, and back to the tick that it says. Called at the end of a turn, when what came in it was read: who is late only
;   because its worker was busy has what it sent counted.
;   In: rdi = worker. Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_wheel_turn:function hidden (ha_wheel_turn.end - ha_wheel_turn)
align 16
ha_wheel_turn:
    mov     rax, [rdi + worker.clients_ms]
    shr     rax, HA_TICK_BITS
    cmp     rax, [rdi + worker.wheel_first]
    jae     .some                           ; (or nobody knows: 0)
    mov     [rdi + worker.wheel_at], rax
    ret
.some:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, rax                        ; this tick
    mov     r13, [rbx + worker.wheel_at]    ; the last one that was looked at
    ; A process may have been stopped for longer than a round (a debugger, a freezer): one round finds everybody whose time came meanwhile.
    sub     rax, HA_WHEEL_SLOTS             ; (signed: a machine may have been up for less than a round)
    cmp     r13, rax
    cmovl   r13, rax
.slot:
    mov     rdi, rbx
    mov     rsi, r13
    call    wheel_marked
    cmp     rax, r12
    ja      .gathered                       ; (and -1)
    mov     r13, rax
    and     eax, HA_WHEEL_SLOTS - 1
    mov     rdi, [rbx + worker.wheel + rax * 8]     ; (somebody: it has its mark)
.connection:
    mov     r8, [rdi + conn.wheel_next]
    cmp     [rdi + conn.tick], r12
    ja      .stays                          ; for a later round
    mov     rcx, rbx
    call    wheel_unlink
    lea     rdx, [rbx + worker.wheel_due]
    call    wheel_link
.stays:
    mov     rdi, r8
    test    rdi, rdi
    jnz     .connection
    jmp     .slot
.gathered:
    mov     [rbx + worker.wheel_at], r12
    mov     [rbx + worker.wheel_first], rax ; the next slot that has somebody: who stands there may be for a later round, and then the worker wakes for nothing
.judge:
    ; From a list of their own: who is before the judge may close, go back into the wheel, or have others do so, and nothing of that moves those that are still to come.
    mov     rdi, [rbx + worker.wheel_due]
    test    rdi, rdi
    jz      .out
    mov     r13, rdi
    mov     rcx, rbx
    call    wheel_unlink
    mov     qword [r13 + conn.tick], -1
    call    ha_conn_expire                  ; (rdi: the connection still)
    mov     rdi, r13                        ; (closed or not, its memory is there until the turn's reap)
    mov     esi, eax
    call    ha_due_by
    jmp     .judge
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_wheel_wait: how long a worker may sleep before it has to look at a connection of its own. In: rdi = worker. Out: rax = ms, or -1: for as long as it likes.
;   Clobbers rcx, rdx, rsi, r8, r9 and the flags.
; -----------------------------------------------------------------------------
global ha_wheel_wait:function hidden (ha_wheel_wait.end - ha_wheel_wait)
align 16
ha_wheel_wait:
    mov     rax, [rdi + worker.wheel_first]
    test    rax, rax
    jnz     .known
    mov     rsi, [rdi + worker.wheel_at]
    call    wheel_marked
    mov     [rdi + worker.wheel_first], rax
.known:
    cmp     rax, -1
    je      .out
    shl     rax, HA_TICK_BITS
    sub     rax, [rdi + worker.clients_ms]
    jns     .out
    xor     eax, eax                        ; (its tick has come since the last look)
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_wheel_any: some connection of a worker's, whichever: for who closes them all. In: rdi = worker. Out: rax = it, or 0. Clobbers rcx, rdx, rsi, r8, r9 and the flags.
; -----------------------------------------------------------------------------
global ha_wheel_any:function hidden (ha_wheel_any.end - ha_wheel_any)
align 16
ha_wheel_any:
    mov     rsi, [rdi + worker.wheel_at]
    call    wheel_marked
    cmp     rax, -1
    je      .none
    and     eax, HA_WHEEL_SLOTS - 1
    mov     rax, [rdi + worker.wheel + rax * 8]
    ret
.none:
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; ha_answer_ms: how long the client of an answer has in all, where answers have a rate (server.answer_rate): what it took has the time that so many octets take at that rate; and the
;   next piece of what waits, HA_ANSWER_PIECE octets or all that is left, has as long as that takes, and the grace at the least. So who stops taking is cut one piece's time
;   beyond what it earned, however much is left; and nobody is cut who takes all of it at that pace, in lumps of up to a piece.
;   (By all that is left and not by a piece, a client that asks for 100 MB and reads none of them would hold them for five days at Kestrel's 240 octets a second.)
;   In: rdi = server (its .answer_rate neither 0 nor HTTPASM_NO_LIMIT), rsi = the octets that were taken, rax = those that are left. Out: rax = the ms, from when its clock began.
;   Clobbers rcx, rdx, rsi and the flags.
; -----------------------------------------------------------------------------
global ha_answer_ms:function hidden (ha_answer_ms.end - ha_answer_ms)
align 16
ha_answer_ms:
    mov     edx, HA_ANSWER_PIECE
    cmp     rax, rdx
    cmova   rax, rdx
    mov     ecx, [rdi + server.answer_rate]
    imul    rax, rax, 1000
    xor     edx, edx
    div     rcx
    add     rax, HA_TICK_MS                 ; (which the grace has as well: server.clock_ms)
    mov     edx, [rdi + server.clock_ms + CK_ANSWER * 4]
    cmp     rax, rdx
    cmovb   rax, rdx
    xchg    rax, rsi
    imul    rax, rax, 1000                  ; (no connection moves so much that this overflows)
    xor     edx, edx
    div     rcx
    add     rax, rsi
    ret
.end:

; -----------------------------------------------------------------------------
; ha_content_ms: how long a request's content may take so far, where contents have a rate (server.body_rate): as long as what came of it takes at that rate, all of it taken
;   together, and the grace at the least.
;   In: rdi = server (its .body_rate neither 0 nor HTTPASM_NO_LIMIT), rax = the octets that came. Out: rax = the ms, from when its clock began. Clobbers rcx, rdx and the flags.
; -----------------------------------------------------------------------------
global ha_content_ms:function hidden (ha_content_ms.end - ha_content_ms)
align 16
ha_content_ms:
    mov     ecx, [rdi + server.body_rate]
    imul    rax, rax, 1000
    xor     edx, edx
    div     rcx
    add     rax, HA_TICK_MS                 ; (as in ha_answer_ms)
    mov     edx, [rdi + server.clock_ms + CK_BODY * 4]
    cmp     rax, rdx
    cmovb   rax, rdx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_pace: whether so many octets in so long a time are enough, of a content or of an answer, by the server's rate for it or, where it has none, by server.min_rate in each window. (For
;   HTTP/3, whose streams are judged by their own octets and by the connection's. HTTP/1.1 and HTTP/2 ask the two above, and have the windows beside what else they know.)
;   In: rdi = server, esi = CK_BODY or CK_ANSWER (that one's rate not HTTPASM_NO_LIMIT), r9 = the ms that its clock has run, rdx = the octets that came, or were taken, in that time,
;   rax = the octets that are left of an answer (not looked at for a content). Out: rax = the ms after which it may be too slow, or 0: it is; edx = 1: it was fast enough in the window that
;   is over, and its clock and its octets have to begin anew (rax is the whole of that), else 0. Clobbers rcx, rsi, r8 and the flags.
; -----------------------------------------------------------------------------
global ha_pace:function hidden (ha_pace.end - ha_pace)
align 16
ha_pace:
    mov     r8d, [rdi + server.clock_ms + rsi * 4]
    cmp     esi, CK_ANSWER
    je      .answer
    cmp     dword [rdi + server.body_rate], 0
    je      .window
    mov     rax, rdx
    call    ha_content_ms
    jmp     .allowed
.answer:
    cmp     dword [rdi + server.answer_rate], 0
    je      .window
    mov     rsi, rdx
    call    ha_answer_ms
.allowed:
    xor     edx, edx
    sub     rax, r9
    jg      .out
    xor     eax, eax
.out:
    ret
.window:
    ; .min_rate in each window of r8 ms.
    mov     rax, r8
    imul    rsi, rdx, 1000                  ; the octets that there were, in thousandths
    xor     edx, edx
    sub     rax, r9
    jg      .out
    mov     eax, [rdi + server.min_rate]
    imul    rax, r9                         ; and those that the window needed
    cmp     rsi, rax
    mov     eax, 0
    jb      .out
    mov     rax, r8
    inc     edx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_conn_full: a connection's socket takes no more now: its output waits for room (C_WANT_WRITE), and from here on the client has the time of an answer to make some.
;   One whose answer waits already goes on with the clock that it has; a handshake's and a linger's stay. The streams' own time stands still until the output is out (h2.still).
;   In: rdi = conn. Clobbers every caller-saved register but rdi.
; -----------------------------------------------------------------------------
global ha_conn_full:function hidden (ha_conn_full.end - ha_conn_full)
align 16
ha_conn_full:
    or      dword [rdi + conn.flags], C_WANT_WRITE
    mov     rdx, [rdi + conn.h2]            ; (a folded one has no stream)
    test    rdx, rdx
    jz      .clock
    cmp     qword [rdx + h2.still], 0
    jne     .clock
    mov     rax, [rdi + conn.worker]
    mov     rax, [rax + worker.clients_ms]
    mov     [rdx + h2.still], rax
.clock:
    cmp     dword [rdi + conn.clock], CK_ANSWER
    jae     .runs
    mov     esi, CK_ANSWER
    call    ha_clock_set
.runs:
    push    rdi                             ; (aligned for the call)
    call    ha_set_interest
    pop     rdi
    ret
.end:

; -----------------------------------------------------------------------------
; ha_conn_drained: nothing of a connection's output waits any more. Where an answer's clock ran, that of what comes next starts, and the streams' time goes on. (Content that HTTP/2's windows hold
;   back is no output: ha_h2_expire has that.) Every answer comes through here, nearly always with nothing to do.
;   In: rdi = conn. Clobbers rax, rcx, rdx, rsi and the flags. Keeps rdi and the rest.
; ha_clock_goes_on: what runs behind a handshake, or behind an answer: a content's clock in the middle of one, the next request's anywhere else. What came of that content before counts for it, as it does
;   for one that nothing held up.
;   In: rdi = conn. Clobbers the same.
; ha_h2_heard: the silence of an HTTP/2 client begins now: it gave a sign of life, or could give none until here. Where it had been asked for one (h2.ping_at) the next question is due behind this
;   silence, and the connection has to be looked at then: as things stand it will be when the time for that answer is over.
;   In: rdi = conn, rdx = its struct h2 (or what H2_STATE_KEPT gives of it). Clobbers the same.
; -----------------------------------------------------------------------------
global ha_conn_drained:function hidden (ha_conn_drained.end - ha_conn_drained)
align 16
ha_conn_drained:
    and     dword [rdi + conn.flags], ~C_WANT_WRITE
    mov     rdx, [rdi + conn.h2]
    test    rdx, rdx
    jz      .clock
    mov     rcx, [rdx + h2.still]
    test    rcx, rcx
    jz      .clock
    mov     rax, [rdi + conn.worker]
    mov     rax, [rax + worker.clients_ms]
    sub     rax, rcx
    add     [rdx + h2.stood], rax           ; the streams' time goes on from where it stood
    mov     qword [rdx + h2.still], 0
.clock:
    cmp     dword [rdi + conn.clock], CK_ANSWER
    je      ha_clock_goes_on
    ret
.end:

global ha_clock_goes_on:function hidden (ha_clock_goes_on.end - ha_clock_goes_on)
align 16
ha_clock_goes_on:
    mov     eax, [rdi + conn.state]
    sub     eax, CS_BODY_LENGTH
    xor     esi, esi
    times -(CK_IDLE != 0) db 0
    mov     ecx, CK_BODY
    cmp     eax, CS_TRAILERS - CS_BODY_LENGTH
    cmovbe  esi, ecx
    H2_STATE_KEPT rdx, rdi
    jnz     .h2
    call    ha_clock_set
    cmp     dword [rdi + conn.clock], CK_BODY
    jne     .out
    mov     rax, [rdi + conn.rlen]          ; what has come of the content by now counts as well: all of it is in the input still
    sub     rax, [rdi + conn.head_length]
    mov     [rdi + conn.moved], rax
.out:
    ret
.h2:
    ; HTTP/2: nothing was read while the output waited, so nobody knows whether the client is silent.
    push    rsi
    push    qword [rdx + h2.flags]
    and     dword [rdx + h2.flags], ~H2F_UNSEEN
    call    ha_h2_heard
    pop     rax
    pop     rsi
    test    eax, H2F_UNSEEN
    jz      ha_clock_set
    ; The judge came meanwhile, and could say nothing of its streams, nor when a PING is due: it looks again.
    call    ha_clock_set
    mov     esi, 1
    jmp     ha_due_by
.end:

global ha_h2_heard:function hidden (ha_h2_heard.end - ha_h2_heard)
align 16
ha_h2_heard:
    mov     rcx, [rdi + conn.worker]
    mov     rax, [rcx + worker.clients_ms]
    mov     [rdx + h2.heard], rax
    cmp     qword [rdx + h2.ping_at], 0
    je      .out
    mov     qword [rdx + h2.ping_at], 0
    mov     rcx, [rcx + worker.server]
    mov     esi, [rcx + server.h2 + httpasm_h2_limits.ping_delay_ms]
    jmp     ha_due_by                       ; (a tail call)
.out:
    ret
.end:
