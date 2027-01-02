; =============================================================================
; connection.asm - one HTTP/1.1 connection on a worker: the request loop (head, body, trailers,
; the handler), responses into the output buffer, flushing with back-pressure, and closing.
;
; The input buffer always starts with the current message. The sans-I/O codec parses it in
; place (h1/request.asm, h1/chunked.asm); when a message is answered, the bytes after it
; (pipelined requests) move to the front. Responses are appended to the output buffer and leave
; in one send per batch: every request a read brought is answered before the flush, so
; pipelined requests cost one system call, not one each (RFC9112-9.3.2-1#2: responses go out in
; request order). With ring delivery those that may be worked on side by side are handed over together (struc ahead), and
; ha_ahead_answered puts their answers in that order.
;
; Back-pressure: while more than HA_OUTPUT_HIGH octets wait to be sent, the connection is not
; read. A client that sends requests but never reads the responses cannot make the server
; buffer without bound.
;
; Both buffers are the worker's (buffers.asm): the connection has an input while octets of a
; message are in it and an output while octets wait to be sent, and between requests neither, so an idle
; connection costs its record alone (struct conn), whatever it once carried.
;
; A request's pointers (httpasm_request, the field records) point into the input buffer. When
; the buffer must grow (a body larger than it), the input moves into a larger one, and conn_rebase moves every
; such pointer by the same distance.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

section .rodata
s_continue:     db "HTTP/1.1 100 Continue", 13, 10, 13, 10     ; RFC 9110 10.1.1
s_continue_len  equ $ - s_continue
s_content_type: db "Content-Type"                               ; the refusals' explanations are
s_text_plain:   db "text/plain"                                 ; plain text (RFC9110-8.3-5#1)
; A 505 says which versions this server speaks (RFC9110-15.6.6-1), not only that it refused one.
s_505_body:     db "HTTP Version Not Supported: this server speaks HTTP/1.1, and HTTP/2 with prior knowledge", 10
s_505_body_len  equ $ - s_505_body
s_505_h1_body:  db "HTTP Version Not Supported: this server speaks HTTP/1.1", 10    ; (HTTPASM_SERVER_HTTP1_ONLY)
s_505_h1_body_len equ $ - s_505_h1_body
; What a client gets that speaks the version which a server without TLS was told to leave (httpasm.h, HTTPASM_SERVER_HTTP1_ONLY), and what one
; gets that speaks neither: all three are Kestrel's, octet for octet, for whoever searches for the words finds what others found.
s_only_h1:      db 0, 0, 8, 7, 0, 0, 0, 0, 0                    ; a GOAWAY frame, 8 octets, no flags, the connection's
                db 0, 0, 0, 0, 0, 0, 0, 13                      ; no stream was processed; HTTP_1_1_REQUIRED (RFC 9113 7)
s_only_h1_len   equ $ - s_only_h1
s_neither:      db 0, 0, 8, 7, 0, 0, 0, 0, 0                    ; likewise, with PROTOCOL_ERROR: an invalid preface (RFC 9113 3.4)
                db 0, 0, 0, 0, 0, 0, 0, 1
s_neither_len   equ $ - s_neither
s_only_h2:      db "HTTP/1.1 400 Bad Request", 13, 10, "Connection: close", 13, 10, "Content-Type: text/plain", 13, 10
                db "Content-Length: 56", 13, 10, 13, 10
s_only_h2_body: db "An HTTP/1.x request was sent to an HTTP/2 only endpoint."
s_only_h2_len   equ $ - s_only_h2
                times -($ - s_only_h2_body != 56) db 0          ; (what Content-Length says)

section .text

; -----------------------------------------------------------------------------
; ha_interest_mask: the events a connection should wait for, from its flags; the one rule set
; for both backends (epoll's ha_set_interest, io_uring's poll in uring.asm; EPOLL* and POLL*
; share their values). Closed connections and zombies wait for nothing (their descriptor is
; gone). While output waits for the socket: OUT, and nothing else but for an HTTP/2 connection with lent
; content under way (.writing). Once the end of the peer's
; stream was read (C_PEER_DONE): nothing at all (0: only errors and hang-ups, which are always
; reported), since IN and RDHUP both stay raised at the end and nothing more can come; the
; connection still waits for its deferred answers then (an HTTP/2 one does: its deferred
; streams keep it, ha_conn_drive). Otherwise: RDHUP until the peer's FIN was seen (a peer's
; close is noticed even while deferred; once seen, C_FIN_SEEN or C_PEER_DONE, asking again
; would wake the worker in a loop, since it stays raised), and IN unless reading is paused, or
; something came while an exchange was deferred (C_HELD: nothing is read then, and it would wake the
; worker in a loop as well). A deferred connection whose FIN was seen waits for nothing
; until its answer; then IN again, for the requests still ahead of the end.
;   Why not RDHUP while output waits: RDHUP stays raised from the peer's FIN on, and is cleared
;   only by reading the end of the stream (C_PEER_DONE). Output past HA_OUTPUT_HIGH stops the
;   processing, so pipelined requests can fill the input; the FIN behind them then cannot be
;   read, and every wait returned RDHUP at once for a read that could not happen: a client that
;   asked for a large answer, sent 16 KiB more of requests, half-closed and read nothing kept a
;   worker at 100% CPU until the idle timeout (measured 2026-11-26: 0.98 s of CPU a second, on
;   epoll and on io_uring). Nothing is lost: the output is written either way, errors and
;   hang-ups still come, and once it drained the connection asks for IN and RDHUP again and
;   reads the end in order.
;   In: rdi = conn. Out: esi = the events. Clobbers rcx and the flags; keeps the rest.
; -----------------------------------------------------------------------------
global ha_interest_mask:function hidden (ha_interest_mask.end - ha_interest_mask)
align 16
ha_interest_mask:
    xor     esi, esi
    mov     ecx, [rdi + conn.flags]
    test    ecx, C_ZOMBIE | C_CLOSED
    jnz     .out
    test    ecx, C_UPSTREAM
    jnz     .upstream
    test    ecx, C_WANT_WRITE
    jnz     .writing
    test    ecx, C_PEER_DONE
    jnz     .out                            ; the end was read: neither IN nor RDHUP (see above)
    test    ecx, C_FIN_SEEN
    jnz     .rdhup_set                      ; the FIN came: RDHUP no more, IN still
    mov     esi, EPOLLRDHUP
.rdhup_set:
    test    ecx, C_HELD | C_READ_PAUSED
    jnz     .out
    or      esi, EPOLLIN
    jmp     .out
.writing:
    mov     esi, EPOLLOUT                   ; the socket's room alone (see above)
    ; But what is lent keeps an HTTP/2 connection's socket full for as long as its client takes it, and the client has more to say meanwhile: a
    ; request, that it wants no more of an answer, that a window is open. So it is read as well, while the output has room for what comes of that: the
    ; processing takes every whole frame then, so nothing is left lying that would wake the worker in a loop. (What is copied is in the output at once, as far
    ; as the windows go, and comes to an end by itself.)
    test    ecx, C_H2_LOANS
    jz      .out
    test    ecx, C_PEER_DONE
    jnz     .out                            ; (its end was read, and stays raised)
    mov     rcx, [rdi + conn.wlen]
    sub     rcx, [rdi + conn.wsent]
    cmp     rcx, HA_OUTPUT_HIGH
    ja      .out                            ; (ha_h2_process takes no frame then)
    or      esi, EPOLLIN
    jmp     .out
.upstream:
    ; (M5's client, C2) A streamed body paused - a push the caller paused, a pull between reads - waits for
    ; nothing: io_uring arms no poll. (epoll reports errors and hang-ups whatever the set: upstream.asm's
    ; stream_quiet sets such a connection's registration to EPOLLONESHOT alone, and does not come here.)
    test    ecx, C_READ_PAUSED
    jnz     .out
    ; A connection this worker opened to an upstream (upstream.asm): its state alone decides.
    ; OUT while it dials or sends (US_CONNECTING, US_SENDING, and - M5's client, C1 - a TLS
    ; handshake's flight that met a full socket, US_HS_SEND); IN and RDHUP while an answer comes
    ; (C2: or the server's word on a held body, US_EXPECT), the handshake waits for the server's
    ; records (US_HANDSHAKE), or it idles (an idle one that
    ; wakes is done: the upstream closed it, or sent stray octets - over TLS, records that are
    ; not application data are taken and it stays).
    mov     esi, EPOLLOUT
    cmp     dword [rdi + conn.state], US_SENDING
    jbe     .out
    cmp     dword [rdi + conn.state], US_HS_SEND
    je      .out
    mov     esi, EPOLLIN | EPOLLRDHUP
    ; (M5's client, C3a) An HTTP/2 connection (US_H2) reads always - any stream's frames, the server's control
    ; frames - and waits for room too while its output waits (wbuf[wsent..wlen): uh2.asm's frames) - (step 4) or,
    ; over TLS, while sealed records wait in the engine (UH2F_TLS_OUT: its frames may all be sealed by then).
    cmp     dword [rdi + conn.state], US_H2
    jne     .out
    mov     rcx, [rdi + UPX + upx.h2]
    test    dword [rcx + uh2.flags], UH2F_TLS_OUT
    jnz     .h2_out                         ; (the flag first: a full socket sets it while frames wait too)
    mov     rcx, [rdi + conn.wlen]
    cmp     rcx, [rdi + conn.wsent]
    jbe     .out
.h2_out:
    or      esi, EPOLLOUT
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_set_interest: the events a connection waits for follow its flags (ha_interest_mask).
;   epoll: one epoll_ctl, only when the set changes. io_uring: the connection goes on the
;   pending list, and the next submission arms, updates or removes its poll (uring.asm) from
;   its state then; closed connections and zombies included, whose poll must go.
;   In: rdi = conn. Clobbers rax, rcx, rdx, rsi, rdi, r8-r11. Keeps the rest.
; -----------------------------------------------------------------------------
global ha_set_interest:function hidden (ha_set_interest.end - ha_set_interest)
align 16
ha_set_interest:
    mov     rax, [rdi + conn.worker]
    cmp     dword [rax + worker.uring], 0
    jne     ha_uring_pending                ; a tail call: it keeps to this contract
    sub     rsp, 24                         ; struct epoll_event (12) + alignment
    mov     ecx, [rdi + conn.flags]
    test    ecx, C_ZOMBIE | C_CLOSED
    jnz     .done
    call    ha_interest_mask                ; esi = the events (rsp is aligned: 8 + 24)
.events_set:
    cmp     esi, [rdi + conn.pad]           ; conn.pad holds the events epoll has now
    je      .done
    mov     [rdi + conn.pad], esi
    mov     [rsp], esi
    mov     [rsp + 4], rdi                  ; the event's data: the connection
    mov     rax, [rdi + conn.worker]
    mov     edx, [rdi + conn.fd]
    mov     edi, [rax + worker.epfd]
    mov     esi, EPOLL_CTL_MOD
    mov     r10, rsp
    mov     eax, SYS_epoll_ctl
    syscall
.done:
    add     rsp, 24
    ret
.end:

; -----------------------------------------------------------------------------
; ha_conn_expire: the judge of a connection's time: its tick of the wheel has come (clock.asm). What its client owes now, and since when, says the clock that runs:
;   - a handshake has its time as a whole, whoever was waited for in it, the program's word on the client's certificate included (TC_HELD); so has the client's end
;     behind our last word. Then the connection closes;
;   - while the program has the request of an HTTP/1.1 connection its client owes nothing;
;   - the next request. Without one a connection idles, and closes, with no word in HTTP/1.1 and a GOAWAY in HTTP/2 (ha_conn_close). Nothing that is no request is
;     activity, be it an empty line or a PING. But what left last may still be on its way to the client. Our kernel takes an answer in one go that a slow one reads for
;     minutes, and who reads does not idle. So the kernel is asked what the client's has acknowledged since it was last asked (ha_conn_way), once in such a time: one call, which no request
;     pays for. While more is on its way, and the client took enough of it, its time begins again. (Until 2026-12-27 whose answer our kernel had whole passed for idle.);
;   - the rest of a head has its time as a whole, however it trickles in (slowloris). Behind it goes a 408 (RFC 9110 15.5.9), and the connection closes;
;   - a content has to keep a pace (RUDY): server.body_rate octets a second since it began, all of them taken together, once the grace is over; or, where there is no such
;     rate, .min_rate in each window of .idle_ms, judged when it ends. Who keeps it is never cut, however long it takes (RFC9112-9.5-4); who does not gets a 408 as well;
;   - an answer whose socket is full has to be taken at a pace (a slow read holds its memory). With a rate, what was taken of it has the time that it takes at that rate, and
;     the next piece of it a time of its own (ha_answer_ms). Without one, .min_rate has to be kept in each window of .idle_ms. What was taken is what the client's kernel
;     acknowledged, and what left says nothing of that. Ours takes octets in lumps, a third of its buffer at once, up to 1.3 MiB, so whoever needs longer than a window for one of them
;     had moved nothing. (Until 2026-12-27 it was cut: at 500,000 octets a second and a window of a second, 2,000
;     times the pace it must keep. And until 2026-12-31 where nothing was on its way just when the kernel was asked, in the middle of its answer: LoanTests' slow reader, one run in twenty beside
;     busy loops.) And ours takes octets of which the client takes none: 1 MB within a tick as it makes the send buffer larger, which at 240 octets a second would be more than an hour
;     (WhoStopsTakingAnAnswerHasTheTimeThatItEarned), and some more whenever another answer is written behind the one that waits, which was another window for each such lump (until 2027-01-01;
;     WhatTheServersKernelTakesEarnsNoWindow). So what left counts only where the kernel does not say what the client's has.
;     Who is too slow is cut off by a reset: what our kernel still has for it goes at once then, and the client does not take the end for the answer's.
;     Where a rate decides, the first look only asks what the client's kernel has. It comes at the next tick (server.look_ms), and the time counts from there. So nobody is held to octets that it took
;     and nobody counted, even if the worker was busy elsewhere for longer than the grace. (As it was written first, on 2027-01-01, the first look came behind the grace, and judged: a client that took 500,000 octets a
;     second of the 200,000 asked for was cut behind the first of them: TimeLimitsTests.WhoTakesAnAnswerAtThePaceHasAllOfIt.);
;   - over HTTP/2 ha_h2_expire has the rest: its streams, a field block, a PING. While the socket is full the connection is not read, and their time stands
;     still; in a handshake nobody asks for it. They are looked at once that is over (H2F_UNSEEN).
;   In: rdi = conn (open, and nowhere in the wheel: ha_wheel_turn). Out: eax = in how many ms at the latest it has to be looked at again; any number where it is closed now.
;   What this had to say was sent, or is with io_uring: it runs between events, and no other flush of the connection's comes behind it. Clobbers every caller-saved register. Keeps rbx,
;   rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_conn_expire:function hidden (ha_conn_expire.end - ha_conn_expire)
align 16
ha_conn_expire:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; five pushes: aligned for the calls
    mov     rbx, rdi
    mov     rax, [rbx + conn.worker]
    mov     r13, [rax + worker.server]
    mov     r14, [rax + worker.clients_ms]
    sub     r14, [rbx + conn.since]         ; how long its clock has run
    mov     r12d, [rbx + conn.clock]
    mov     r15d, HTTPASM_NO_LIMIT          ; nobody has asked for another look yet
    cmp     r12d, CK_ANSWER
    je      .answer
    ja      .apart
    test    dword [rbx + conn.flags], C_WANT_WRITE | C_SEND_QUEUED
    jnz     .queued
    mov     rax, [rbx + conn.h2]
    or      rax, [rbx + conn.h2_folded]
    jnz     .h2
    cmp     dword [rbx + conn.deferred], 0
    jne     .out                            ; the program has its request
    cmp     r12d, CK_BODY
    je      .content
    jmp     .whole
.apart:
    call    .unseen                         ; a handshake, or the linger
.whole:
    ; One time for all of it.
    mov     eax, [r13 + server.clock_ms + r12 * 4]
    cmp     eax, HTTPASM_NO_LIMIT
    je      .out
    sub     rax, r14
    jg      .again
    cmp     r12d, CK_HEAD
    je      .too_late
    cmp     r12d, CK_IDLE
    jne     .close
    mov     rdi, rbx
    call    ha_conn_way                     ; rax = what the client's kernel has, edx = 1 where that is not all
    mov     rcx, rax
    sub     rcx, [rbx + conn.acked]
    mov     [rbx + conn.acked], rax
    test    edx, edx
    jz      .close
    call    .enough
    jb      .close
    mov     esi, CK_IDLE
.anew:
    mov     rdi, rbx
    call    ha_clock_start                  ; (which has it looked at in time)
    jmp     .out
.again:
    ; In rax ms (more than 0), unless somebody asked for an earlier look. (A rate may leave more of them than a number of 32 bits holds.)
    mov     ecx, r15d
    cmp     rax, rcx
    cmova   rax, rcx
    mov     r15d, eax
.out:
    mov     eax, r15d
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

.queued:
    ; Output waits, and no clock runs for it: io_uring has it, whose completions come with the next wait. One runs from here on, and the completion that finds nothing left
    ; stops it.
    call    .unseen
    mov     esi, CK_ANSWER
    jmp     .anew

.content:
    mov     ecx, [r13 + server.body_rate]
    cmp     ecx, HTTPASM_NO_LIMIT
    je      .out
    test    ecx, ecx
    jz      .content_window
    mov     rax, [rbx + conn.moved]
    mov     rdi, r13
    call    ha_content_ms
    sub     rax, r14
    jg      .again
    jmp     .too_late
.content_window:
    mov     eax, [r13 + server.clock_ms + CK_BODY * 4]
    sub     rax, r14
    jg      .again
    mov     eax, [r13 + server.min_rate]
    imul    rax, r14                        ; what the window needed, in thousandths of octets
    imul    rcx, [rbx + conn.moved], 1000
    cmp     rcx, rax
    jb      .too_late
    mov     esi, CK_BODY
    jmp     .anew                           ; another window

.answer:
    call    .unseen
    mov     ecx, [r13 + server.answer_rate]
    cmp     ecx, HTTPASM_NO_LIMIT
    je      .out
    test    ecx, ecx
    jz      .answer_window
    mov     rdi, rbx
    call    ha_conn_way                     ; rax = what the client's kernel has
    cmp     dword [rbx + conn.asked], 0
    jne     .answer_asked
    ; The first look since the socket was full. What the client took until now nobody knows, so its time begins here, and what it takes is counted from here on.
    mov     dword [rbx + conn.asked], 1
    mov     [rbx + conn.acked], rax
    add     [rbx + conn.since], r14         ; (now)
    xor     r14d, r14d
.answer_asked:
    mov     r9, rax
    sub     r9, [rbx + conn.acked]          ; the octets that were taken
    test    rax, rax
    cmovz   r9, [rbx + conn.moved]          ; (a kernel that does not say: then it is what ours had room for)
    call    ha_conn_waiting                 ; rax = what waits (r9 stays)
    mov     rsi, r9
    mov     rdi, r13
    call    ha_answer_ms
    sub     rax, r14
    jg      .again
    jmp     .too_slow
.answer_window:
    mov     eax, [r13 + server.clock_ms + CK_ANSWER * 4]
    sub     rax, r14
    jg      .again
    mov     rdi, rbx
    call    ha_conn_way                     ; rax = what the client's kernel has
    mov     rcx, rax
    sub     rcx, [rbx + conn.acked]
    mov     [rbx + conn.acked], rax
    test    rax, rax
    cmovz   rcx, [rbx + conn.moved]         ; (as above)
    call    .enough
    jb      .too_slow
    mov     rdi, rbx
    mov     esi, CK_ANSWER
    call    ha_clock_set                    ; another window (which has it looked at in time)
    jmp     .out
.h2:
    mov     rdi, rbx
    call    ha_h2_expire                    ; eax = the ms until it wants to look again, edx = 1 where no request is under way
    cmp     eax, r15d
    cmovb   r15d, eax
    test    edx, edx
    jnz     .whole                          ; (its clock is CK_IDLE: without a request nothing else runs on such a connection)
    jmp     .out

.too_late:
    cmp     dword [rbx + conn.proto], HA_PROTO_H1
    jne     .close                          ; what came may be the beginning of HTTP/2's preface: no word of HTTP/1.1's would reach whoever sent it
    ; (The record is this request's own, even where its head is not whole: a head's clock starts behind the parser, which clears it before it reads. So a HEAD that was answered before it does not take this
    ; answer's content away.)
    mov     rdi, rbx
    mov     esi, 408
    call    error_response
    mov     rdi, rbx
    call    ha_conn_flush                   ; (and behind it the linger, whose clock it starts)
    jmp     .out
.too_slow:
    mov     rdi, rbx
    call    conn_reset
    jmp     .out
.close:
    mov     rdi, rbx
    call    ha_conn_close
    jmp     .out

; .unseen: nobody looks at the streams of an HTTP/2 connection now, nor whether a PING is due: whoever lets their time go on has that done then. A local call. Clobbers rax.
.unseen:
    H2_STATE_KEPT rax, rbx
    jz      .unseen_by_none
    or      dword [rax + h2.flags], H2F_UNSEEN
.unseen_by_none:
    ret

; .enough: whether a client took its answer fast enough, by the octets that it took while its clock ran. A local call.
;   In: rcx = the octets. Out: CF set where they are too few. Clobbers rax, rcx.
.enough:
    mov     eax, [r13 + server.answer_rate]
    test    eax, eax
    jnz     .paced
    mov     eax, [r13 + server.min_rate]
.paced:
    cmp     eax, HTTPASM_NO_LIMIT
    je      .any                            ; (equal: CF is clear)
    imul    rax, r14
    imul    rcx, rcx, 1000
    cmp     rcx, rax
.any:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_conn_waiting: the octets of a connection's answers that wait for its socket: what the output and the TLS layer hold, and the content that was lent behind them, over HTTP/2 as far as the windows let it
;   go. (What they hold back waits for those: ha_h2_expire.)
;   In: rbx = conn. Out: rax = the octets. Clobbers rdx, rsi, rdi, r8 and the flags.
; -----------------------------------------------------------------------------
global ha_conn_waiting:function hidden (ha_conn_waiting.end - ha_conn_waiting)
align 16
ha_conn_waiting:
    mov     rax, [rbx + conn.wlen]
    sub     rax, [rbx + conn.wsent]
    mov     rdx, [rbx + conn.loan]
    test    rdx, rdx
    jz      .not_lent
    add     rax, [rdx + loan.left]
.not_lent:
    mov     rdx, [rbx + conn.tls]
    test    rdx, rdx
    jz      .in_clear
    add     rax, [rdx + tlsc.tout_len]
    sub     rax, [rdx + tlsc.tout_sent]
.in_clear:
    test    dword [rbx + conn.flags], C_H2_LOANS
    jz      .counted
    mov     rsi, [rbx + conn.h2]
    add     rsi, h2.lent
    mov     rdi, [rsi + h2links.next]
.lent:
    cmp     rdi, rsi
    je      .counted
    mov     r8, [rdi + h2stream.loan]
    add     rax, [r8 + loan.left]
    mov     rdi, [rdi + h2stream.waits + h2links.next]
    jmp     .lent
.counted:
    ret
.end:

; -----------------------------------------------------------------------------
; conn_reset: a connection whose client does not take its answer closes with a reset (SO_LINGER, no time). What our kernel still has for it, up to some MiB, goes at once then, where it
;   would be offered for minutes more behind an ordinary close; and the client learns that the answer was cut off, whatever framing that has.
;   Nothing is said before it over TLS: close_notify would tell the client that the end is in order.
;   Also ha_conn_reset, for an answer that its program breaks off at once (parts.asm).
;   In: rdi = conn. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
global ha_conn_reset:function hidden
align 16
ha_conn_reset:
conn_reset:
    mov     rax, [rdi + conn.tls]
    test    rax, rax
    jz      .no_tls
    or      dword [rax + tlsc.flags], TC_CLOSING    ; (ha_tls_goodbye: as if our last word had been said)
.no_tls:
    push    rdi
    push    qword 1                         ; struct linger: on, and 0 s (two pushes of 8 octets: rsp is 8 past a 16-octet boundary for the system call, which does not mind)
    mov     edi, [rdi + conn.fd]
    mov     esi, SOL_SOCKET
    mov     edx, SO_LINGER
    mov     r10, rsp
    mov     r8d, 8
    mov     eax, SYS_setsockopt
    syscall                                 ; (an open TCP socket refuses none of this)
    pop     rax
    pop     rdi
    jmp     ha_conn_close                   ; (a tail call)

; -----------------------------------------------------------------------------
; ha_conn_way: what our kernel knows of a connection's octets on their way to its peer (TCP_INFO). A
;   socket takes them long before the peer does, up to 4 MiB, and makes room again in lumps: only this
;   tells whether a peer that takes them slowly takes them at all. One system call, for the end of a
;   window: no request pays for it.
;   In: rdi = conn (over TCP, its descriptor open). Out: rax = the octets that the peer's kernel has
;   acknowledged since the connection opened; edx = 1 while others have left without that, or wait in
;   the socket for the peer to make room, else 0; ecx = the ms since the peer last let some through: since
;   octets last left for it (a peer whose program reads nothing answers the kernel's probes, but takes
;   none), or, where they are repeated because nothing comes back, since it last acknowledged anything.
;   A kernel that does not say: 0, 0 and 2^32 - 1, longer ago than any window. It refuses the question, or
;   answers it without these fields, as gVisor does, which tells its round trips and its congestion window
;   there and none of this. Its times must not be read then: "0 ms ago", where nobody wrote anything, is just
;   now, and a window that begins just now each time it ends never ends (tests/native/untold.c). What gives
;   it away is that all three counts are 0. Where they are told they are so on no connection of a client's,
;   whose SYN counts as acknowledged. (On an accepted one they may be, before its first answer: ecx is wrong
;   then, which the server does not read.)
;   Clobbers rsi, rdi, r8, r10, r11. Keeps the rest.
; -----------------------------------------------------------------------------
TCP_INFO            equ 11          ; IPPROTO_TCP's option: struct tcp_info, of which these are read:
TCPI_RETRANSMITS    equ 2           ; u8: how often in a row the oldest octets went again without an answer
TCPI_UNACKED        equ 24          ; u32: segments that left and were not acknowledged
TCPI_LAST_DATA_SENT equ 44          ; u32, ms
TCPI_LAST_ACK_RECV  equ 56          ; u32, ms
TCPI_BYTES_ACKED    equ 120         ; u64 (Linux 4.2)
TCPI_NOTSENT_BYTES  equ 144         ; u32 (Linux 4.6): octets that did not leave yet
WAY_LENGTH          equ TCPI_NOTSENT_BYTES + 4      ; the octets asked for: up to there
WAY_ROOM            equ 152 + 16    ; those in whole quadwords, then the length
global ha_conn_way:function hidden (ha_conn_way.end - ha_conn_way)
align 16
ha_conn_way:
    sub     rsp, WAY_ROOM
    mov     r8d, [rdi + conn.fd]
    xor     eax, eax                        ; what a refusal, an older kernel or gVisor leaves untold is 0
    mov     ecx, 152 / 8
    mov     rdi, rsp
    rep     stosq
    mov     edi, r8d
    mov     esi, IPPROTO_TCP
    mov     edx, TCP_INFO
    mov     r10, rsp
    lea     r8, [rsp + 152]
    mov     dword [r8], WAY_LENGTH
    mov     eax, SYS_getsockopt
    syscall
    mov     ecx, [rsp + TCPI_LAST_DATA_SENT]
    cmp     byte [rsp + TCPI_RETRANSMITS], 0
    cmovne  ecx, [rsp + TCPI_LAST_ACK_RECV]
    mov     esi, [rsp + TCPI_UNACKED]
    or      esi, [rsp + TCPI_NOTSENT_BYTES]
    setnz   dl
    movzx   edx, dl
    mov     rax, [rsp + TCPI_BYTES_ACKED]
    or      rsi, rax
    mov     esi, -1                         ; (mov leaves the flags)
    cmovz   ecx, esi                        ; nothing told
    add     rsp, WAY_ROOM
    ret
.end:

; -----------------------------------------------------------------------------
; ha_conn_close: closes a connection's descriptor. Its memory is not freed here:
;   - With an exchange still deferred (conn.deferred above 0), the memory must outlive the
;     descriptor (the handler's code holds the exchange, and another thread reads the request
;     and the connection's worker when it answers): the connection becomes a zombie, released
;     by the worker when the last deferred answer arrives (ha_conn_release).
;   - An HTTP/2 connection says GOAWAY first (ha_h2_goodbye: NO_ERROR and the last stream the
;     peer opened, one best-effort send, unless an error's GOAWAY went out already); then its
;     state is freed here in either case (ha_h2_free); its deferred streams are detached, each
;     freed when its answer arrives.
;   - Otherwise it goes on the worker's closed list, freed by ha_conn_reap once the current
;     event batch is done: an event later in the same batch (epoll_wait's events, io_uring's
;     completions) may still carry this connection's pointer (handle_completions or close_idle
;     can close a connection whose own event comes after theirs), and that event must find
;     valid memory marked closed, not a freed block.
;   - Under epoll the descriptor leaves the interest list by hand (EPOLL_CTL_DEL) before its
;     close. close() takes a registration off only once every descriptor of the socket's open
;     file description is closed (epoll(7)), and a fork of this process holds copies of all of
;     ours: any fork, for as long as it runs before its exec drops them (they are CLOEXEC), and
;     one that never execs for its life. A registration that outlived the close would go on
;     reporting the socket's events (level-triggered: an ended peer's EOF, forever) with this
;     connection's pointer after its memory is freed: the worker spun on them, read freed
;     memory, closed the next connection that got the block by the dead one's events, and freed
;     the block twice (tests/native/forks.c; the .NET suite's h2spec saw "Error: EOF" and the
;     process aborted on "double free or corruption" whenever processes were started beside it;
;     libuv deletes before it closes for the same reason). The cost: one system call per close.
;   Closing twice is harmless (the second call sees C_CLOSED or C_ZOMBIE and returns).
;   In: rdi = conn. Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_conn_close:function hidden (ha_conn_close.end - ha_conn_close)
align 16
ha_conn_close:
    push    rbx
    mov     rbx, rdi
    test    dword [rbx + conn.flags], C_ZOMBIE | C_CLOSED
    jnz     .out                            ; already closed
    mov     rdi, rbx
    call    ha_wheel_leave
    mov     rsi, [rbx + conn.worker]
    dec     qword [rsi + worker.conn_count]
    ; Its place is another's from here on, unless the program still has a request of its, and its memory with it. Before the goodbyes and the close: a client that reads
    ; of them may be back at once, and at another worker.
    cmp     dword [rbx + conn.deferred], 0
    jne     .place_kept
    mov     rdi, rbx
    call    ha_conn_uncount
.place_kept:
    ; HTTP/2: a GOAWAY before the close (RFC 9113 6.8), whoever closes and why: the idle
    ; timeout, a stop, the end of a stop's grace, the peer's own end. A connection error
    ; wrote and flushed its GOAWAY already, and then this sends nothing.
    mov     rdi, rbx
    call    ha_h2_goodbye                   ; nothing for HTTP/1.1
    mov     rdi, rbx
    call    ha_tls_goodbye                  ; HTTPS: sealed, with a close_notify; nothing without TLS
    ; epoll: the registration first, by hand (the header says why); every connection that
    ; reaches here was registered (accept_all frees one whose registration failed without
    ; this), so the call cannot fail and its answer is not looked at
    mov     rax, [rbx + conn.worker]
    cmp     dword [rax + worker.uring], 0
    jne     .unregistered
    mov     edi, [rax + worker.epfd]
    mov     esi, EPOLL_CTL_DEL
    mov     edx, [rbx + conn.fd]
    xor     r10d, r10d                      ; no event (DEL takes NULL since Linux 2.6.9)
    mov     eax, SYS_epoll_ctl
    syscall
.unregistered:
    ; Out of the connection first, then closed: from the close on the number may be another's, and a thread of the program's may be asking about ours
    ; (httpasm_exchange_local, which looks here before its question and behind it).
    mov     edi, [rbx + conn.fd]
    mov     dword [rbx + conn.fd], -1
    mov     eax, SYS_close
    syscall
    ; io_uring: the connection's poll, armed in the kernel, holds the socket and is not ended by
    ; the close: the next submission removes it (uring.asm sees C_CLOSED or C_ZOMBIE by then),
    ; and the memory waits for its last operation's completion (conn.uops, ha_conn_reap).
    mov     rax, [rbx + conn.worker]
    cmp     dword [rax + worker.uring], 0
    je      .no_ring
    mov     rdi, rbx
    call    ha_uring_pending
.no_ring:
    mov     rdi, rbx                        ; what was lent to its last answer is its program's again, read by nobody now (io_uring's SENDs
    call    ha_loan_drop                    ; carry MSG_DONTWAIT: each is over when its submission returns)
    test    dword [rbx + conn.flags], C_DEFERRED
    jz      .nobody_waits
    mov     rdi, rbx                        ; HTTP/1.1: what the program still has of it nobody will have the answers to. Parts of them that wait go nowhere, and whoever
    xor     esi, esi                        ; asked hears of it. (HTTP/2's streams say so themselves, next)
    call    ha_exchanges_gone
.nobody_waits:
    mov     rax, [rbx + conn.h2]
    or      rax, [rbx + conn.h2_folded]
    jz      .state_freed
    mov     rdi, rbx                        ; HTTP/2: its streams go; deferred ones are detached
    call    ha_h2_free                      ; and wait for their answers
.state_freed:
    cmp     dword [rbx + conn.deferred], 0  ; a handler still holds an exchange: the memory stays
    je      .closed
    or      dword [rbx + conn.flags], C_ZOMBIE
    mov     rsi, [rbx + conn.worker]
    inc     qword [rsi + worker.zombies]
    jmp     .out
.closed:
    mov     rdi, rbx
    call    ha_conn_release
.out:
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_conn_release: puts a connection whose descriptor is closed on its worker's closed list
; (C_CLOSED), for ha_conn_reap to free after the event batch. Used by ha_conn_close, and for a
; zombie once its deferred response arrived (nothing else will reference it then).
;   In: rdi = conn (out of the wheel already). Clobbers rax, rsi.
; -----------------------------------------------------------------------------
global ha_conn_release:function hidden (ha_conn_release.end - ha_conn_release)
align 16
ha_conn_release:
    or      dword [rdi + conn.flags], C_CLOSED
    mov     rsi, [rdi + conn.worker]
    mov     rax, [rsi + worker.closed]      ; the list reuses wheel_next: the connection left the
    mov     [rdi + conn.wheel_next], rax    ; wheel when it closed
    mov     [rsi + worker.closed], rdi
    ret
.end:

; -----------------------------------------------------------------------------
; ha_conn_reap: frees every connection on the worker's closed list. Called by the worker
; between event batches only, when no event can name them any more. Under io_uring a
; connection that an operation still names (conn.uops: its poll's removal not completed yet,
; or the pending list) stays on the list for a later reap: that completion arrives in a later
; batch and reads the memory. Counts kept for an earlier ring (the worker stopped and started
; again, or now runs on epoll) mean nothing any more: such a connection is freed.
;   In: rdi = worker. Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_conn_reap:function hidden (ha_conn_reap.end - ha_conn_reap)
align 16
ha_conn_reap:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls below
    mov     r12, rdi
    xor     r13d, r13d                      ; the connections kept for a later reap
.next:
    mov     rbx, [r12 + worker.closed]
    test    rbx, rbx
    jz      .done
    mov     rax, [rbx + conn.wheel_next]
    mov     [r12 + worker.closed], rax
    cmp     dword [r12 + worker.uring], 0
    je      .free
    mov     eax, [rbx + conn.ring_gen]
    cmp     eax, [r12 + worker.ring_gen]
    jne     .free                           ; counted for a ring that is gone
    cmp     dword [rbx + conn.uops], 0
    je      .free
    mov     [rbx + conn.wheel_next], r13    ; still named by the ring: kept
    mov     r13, rbx
    jmp     .next
.free:
    mov     rdi, rbx
    call    ha_conn_free
    jmp     .next
.done:
    mov     [r12 + worker.closed], r13
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_place_take: a client comes to a server that may have only so many at once (options.max_connections): is there a place for it? By compare and swap, and never by adding first and
;   looking behind that: one that is to be refused would be in the count for a moment then, and another worker's client, for whom a place had just become free, would be sent
;   away for it.
;   In: rdi = the server, esi = HA_OPEN_*, ecx = how many places there are of these (0: nobody counts). Out: eax = 1: it has one, and somebody has to give it back; 0: nobody counts; -1: every
;   place is taken. Clobbers rdx.
; -----------------------------------------------------------------------------
global ha_place_take:function hidden (ha_place_take.end - ha_place_take)
align 16
ha_place_take:
    test    ecx, ecx
    jz      .uncounted
    mov     eax, [rdi + server.open + rsi * 4]
.look:
    cmp     eax, ecx
    jae     .none
    lea     edx, [rax + 1]
    lock cmpxchg [rdi + server.open + rsi * 4], edx
    jne     .look                           ; (another worker's came or went meanwhile; eax: how many there are now)
    mov     eax, 1
    ret
.uncounted:
    xor     eax, eax
    ret
.none:
    mov     eax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; ha_place_refused: a client is sent away for want of a place. It is counted, and the program hears of it if it wants to (options.connection_refused), before the client does.
;   In: rdi = the server, rsi = the client's address (httpasm_address), edx = 0 (TCP) or HTTPASM_REFUSED_QUIC. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_place_refused:function hidden (ha_place_refused.end - ha_place_refused)
align 16
ha_place_refused:
    lock inc qword [rdi + server.refused]
    mov     rax, [rdi + server.connection_refused]
    test    rax, rax
    jz      .out
    mov     rdi, [rdi + server.connection_refused_context]
    jmp     rax                             ; (a tail call)
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_conn_uncount: a connection over TCP gives its place back, whichever it has, if it has one: once, however often it is asked.
;   In: rdi = conn. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
global ha_conn_uncount:function hidden (ha_conn_uncount.end - ha_conn_uncount)
align 16
ha_conn_uncount:
    mov     eax, [rdi + conn.flags]
    test    eax, C_COUNTED
    jz      .out
    and     dword [rdi + conn.flags], ~C_COUNTED
    mov     rcx, [rdi + conn.worker]
    mov     rcx, [rcx + worker.server]
    test    eax, C_LINGERS
    jnz     .lingered
    lock dec dword [rcx + server.open + HA_OPEN_TCP * 4]
.out:
    ret
.lingered:
    lock dec dword [rcx + server.open + HA_OPEN_LINGERING * 4]
    ret
.end:

; -----------------------------------------------------------------------------
; ha_conn_lingers: a connection's last answer is with the kernel, and what is still to come of it is its end. The client knows that, by the answer itself (Connection: close) or by what follows it, and
;   may be back before we have heard its part of the end, at another worker. So its place is another's from here on. Until it closes it has one of those that there are for such as it (server.max_lingering):
;   each is a descriptor for as long as HA_LINGER_MS, and somebody who never ends its side would have as many of them as it likes otherwise. Where all of those are taken it keeps the place that it
;   has; and so does one of whose requests the program still has any, for its memory is the program's as well.
;     (Until 2027-01-01, as max_connections was first written, it kept its place until it closed. A client that reads its answer to the end of the connection, and then comes again, as every
;     one does over HTTP/1.0, was sent away where it met another worker before the first one had read its end.)
;   Once, however often it is asked. In: rdi = conn. Clobbers rax, rcx, rdx, rsi. Keeps rdi.
; -----------------------------------------------------------------------------
global ha_conn_lingers:function hidden (ha_conn_lingers.end - ha_conn_lingers)
align 16
ha_conn_lingers:
    mov     eax, [rdi + conn.flags]
    and     eax, C_COUNTED | C_LINGERS
    cmp     eax, C_COUNTED
    jne     .out                            ; nobody counts; or this was asked before
    cmp     dword [rdi + conn.deferred], 0
    jne     .out
    push    rdi
    mov     rdi, [rdi + conn.worker]
    mov     rdi, [rdi + worker.server]
    mov     esi, HA_OPEN_LINGERING
    mov     ecx, [rdi + server.max_lingering]
    call    ha_place_take
    mov     rdx, rdi
    pop     rdi
    test    eax, eax
    js      .out                            ; (never 0: there are some where anybody counts)
    or      dword [rdi + conn.flags], C_LINGERS
    lock dec dword [rdx + server.open + HA_OPEN_TCP * 4]
.out:
    ret
.end:

; ha_conn_free: frees a closed connection's memory - with its TLS layer, whose secrets are wiped
; first (ha_tls_free) - and (M5's client, C3a) an HTTP/2 upstream connection's block (upx.h2: kept
; until here so a routine that closed the connection may still read it until the batch ends), its output wiped
; where requests' credentials still stood in it (C5: uh2.secret). A server's connection gives its worker the buffers back
; that it holds (closed in the middle of a message, or of an answer), rather than free them, its place among the server's connections
; where it has that still (a request of its was under way as it closed, or it never began), and the program what it kept with the
; connection (options.connection_end), last of all: nobody names the connection any more.
; In: rdi = conn. Keeps rbx, rbp, r12-r15.
global ha_conn_free:function hidden (ha_conn_free.end - ha_conn_free)
align 16
ha_conn_free:
    push    rbx
    mov     rbx, rdi
    call    ha_tls_free                     ; (nothing without one)
    test    dword [rbx + conn.flags], C_UPSTREAM
    jnz     .upstream
    mov     rdi, rbx
    call    ha_conn_uncount
    cmp     qword [rbx + conn.rcap], 0
    je      .no_input
    mov     rdi, rbx
    call    ha_input_give
.no_input:
    mov     rdi, rbx
    call    ha_output_give                  ; (nothing without one)
    mov     rdi, rbx
    call    ha_ahead_free                   ; (likewise)
    mov     rdi, [rbx + conn.exchange + exchange.flow]
    call    ha_flow_over                    ; (likewise: a request that was under way as the connection closed)
    mov     rsi, [rbx + conn.kept]
    test    rsi, rsi
    jz      .record
    mov     rax, [rbx + conn.worker]
    mov     rax, [rax + worker.server]
    cmp     qword [rax + server.connection_end], 0
    je      .record
    mov     rdi, [rax + server.connection_end_context]
    call    [rax + server.connection_end]
    jmp     .record
.upstream:
    ; An upstream connection's input past HA_UP_MAP_THRESHOLD is a mapping (upstream.asm's
    ; input_grow), which munmap frees; every other input of one is a heap block.
    mov     rdi, [rbx + UPX + upx.h2]       ; (C3a: 0 for HTTP/1.1's: free takes NULL)
    test    rdi, rdi
    jz      .free_block
    test    dword [rdi + uh2.flags], UH2F_H3
    jz      .free_block
    call    ha_uh3_free                     ; (C4a) its streams' blocks first, then the block
    jmp     .heap_input                     ; (an HTTP/3 connection has no input of its own: never a mapping)
.free_block:
    test    rdi, rdi
    jz      .no_block
    mov     rsi, [rdi + uh2.secret]
    test    rsi, rsi
    jz      .no_block
    mov     rdi, [rbx + conn.wbuf]
    call    ha_up_wipe
    mov     rdi, [rbx + UPX + upx.h2]
.no_block:
    call    free wrt ..plt
    cmp     dword [rbx + UPX + upx.mapped], 0
    je      .heap_input
    mov     rdi, [rbx + conn.rbuf]
    mov     rsi, [rbx + conn.rcap]
    mov     eax, 11                         ; SYS_munmap
    syscall
    jmp     .input_freed
.heap_input:
    mov     rdi, [rbx + conn.rbuf]
    call    free wrt ..plt
.input_freed:
    mov     rdi, [rbx + conn.wbuf]
    call    free wrt ..plt
    mov     rdi, [rbx + conn.fields]
    call    free wrt ..plt
.record:
    mov     rdi, rbx
    call    free wrt ..plt
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_conn_flush: sends what the output buffer holds, until done or the socket is full.
;   Under io_uring it only hands the output to the next submission (C_SEND_QUEUED; see .queue)
;   and returns 0; with nothing left to send it does the same work under both backends.
;   In: rdi = conn. Out: eax = 0 (still open), 1 (closed: a send failed, or the last answer
;   went out after the peer's end).
;   When everything is sent, the output goes back to the worker (ha_output_give): what it grew to for
;   one large answer is no longer this connection's.
;   When everything is sent after a closing response, the connection half-closes (FIN) and
;   reads and discards until the peer closes or the linger ends (RFC 9112 9.6: closing at once
;   could turn the unread request bytes into a reset that destroys the response in flight). Its place is another client's by then (ha_conn_lingers).
;   When the peer's end was already read (C_PEER_DONE), no request byte can be left unread, so
;   it closes at once instead.
;   HTTPS (conn.tls): ha_tls_flush does all of it instead (its tail call): the output's
;   plaintext sealed into records, close_notify before the FIN (tls.asm).
;   Lent content leaves behind the output, from where it lies: over HTTP/1.1 (C_LOAN) by loan_flush, over HTTP/2 (C_H2_LOANS) by
;   h2.asm's ha_h2_loans_send, which makes DATA frames of it.
;   Here the clocks change that wait for the client (clock.asm): while the socket is full an answer's runs (ha_conn_full), and once all is out that of what comes next (ha_conn_drained).
;   While an answer over HTTP/1.1 comes in parts (C_PARTS) whoever gives them hears behind each flush how much of it has left (parts.asm, ha_parts_left).
;   Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_conn_flush:function hidden (ha_conn_flush.end - ha_conn_flush)
align 16
ha_conn_flush:
    test    dword [rdi + conn.flags], C_PARTS
    jnz     .in_parts
.as_ever:
    cmp     qword [rdi + conn.tls], 0
    jne     ha_tls_flush                    ; a tail call: it keeps to this contract
    push    rbx
    mov     rbx, rdi
.send:
    test    dword [rbx + conn.flags], C_LOAN | C_H2_LOANS
    jnz     .lent
    mov     rdx, [rbx + conn.wlen]
    mov     rsi, [rbx + conn.wsent]
    sub     rdx, rsi
    jz      .sent
    mov     rax, [rbx + conn.worker]
    cmp     dword [rax + worker.uring], 0
    jne     .queue
    add     rsi, [rbx + conn.wbuf]
    mov     edi, [rbx + conn.fd]
    mov     r10d, MSG_NOSIGNAL              ; a closed peer is an error code, not a SIGPIPE
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_sendto
    syscall
    test    rax, rax
    js      .send_error
    add     [rbx + conn.wsent], rax
    add     [rbx + conn.moved], rax         ; octets that left: an answer's progress
    jmp     .send
.send_error:
    cmp     rax, -EINTR
    je      .send
    cmp     rax, -EAGAIN
    jne     .failed
.full:
    mov     rdi, rbx
    call    ha_conn_full
    xor     eax, eax
    jmp     .out
.sent:
    mov     rdi, rbx
    call    ha_output_give
    mov     rdi, rbx
    call    ha_conn_drained
    test    dword [rbx + conn.flags], C_CLOSE_AFTER
    jz      .interest
    test    dword [rbx + conn.flags], C_PEER_DONE
    jnz     .failed                         ; nothing left to drain: close now
    and     dword [rbx + conn.flags], ~(C_CLOSE_AFTER | C_HELD)     ; (what was held back is discarded as well, a request still out or not)
    or      dword [rbx + conn.flags], C_DRAINING
    mov     rdi, rbx
    call    ha_conn_lingers
    mov     edi, [rbx + conn.fd]
    mov     esi, SHUT_WR
    mov     eax, SYS_shutdown
    syscall
    ; The linger: HA_LINGER_MS for the peer's close, which usually comes first.
    mov     rdi, rbx
    mov     esi, CK_LINGER
    call    ha_clock_set
.interest:
    mov     rdi, rbx
    call    ha_set_interest
    xor     eax, eax
    jmp     .out
.lent:
    test    dword [rbx + conn.flags], C_H2_LOANS
    jz      .loan
    test    dword [rbx + conn.flags], C_SEND_QUEUED
    jnz     .queued                         ; the ring has the output, which goes first: its completion flushes again
    call    ha_h2_loans_send
    cmp     eax, 2
    jne     .lent_sent
    ; Its share of the turn went. The socket may well have room, which epoll reports at the next wait. io_uring's poll may not (uring_conn_work, who alone reads this).
    or      dword [rbx + conn.uflags], U_GO_ON
    jmp     .full
.loan:
    mov     rax, [rbx + conn.worker]
    cmp     dword [rax + worker.uring], 0
    jne     .queue
    call    loan_flush
.lent_sent:
    test    eax, eax
    jz      .send                           ; as much as may go now has left: what waited behind it, if anything, and the flush's end
    js      .failed
    jmp     .full
.queue:
    ; io_uring: the output goes with the next submission, one SEND for all of it then; its
    ; completion (uring.asm, ha_uring_conn) does the rest of this function's work, calling it
    ; again once nothing is left. Until then the connection counts as writing (C_SEND_QUEUED).
    or      dword [rbx + conn.flags], C_SEND_QUEUED
    mov     rdi, rbx
    call    ha_uring_pending
.queued:
    xor     eax, eax
    jmp     .out
.failed:
    mov     rdi, rbx
    call    ha_conn_close
    mov     eax, 1
.out:
    pop     rbx
    ret
.in_parts:
    push    rdi                             ; (aligned for the calls)
    call    .as_ever
    mov     rdi, [rsp]
    mov     [rsp], rax
    test    eax, eax
    jnz     .told                           ; closed, and its programs were told that
    call    ha_parts_left
.told:
    pop     rax
    ret
.end:

; -----------------------------------------------------------------------------
; ha_conn_go_on: a connection's output is sent, as far as the socket has room, and where all of it left what had waited behind it goes on: requests
;   that back-pressure held up, or lent content. For an event that says that there is room, and for whoever flushes between a connection's events (the end of
;   its window, a stop's notice). Such a flush may well empty the output, for a socket takes octets long before it counts as writable, which is with a third of its
;   buffer free; and then no event comes for what waited: the socket has room, and the client may have nothing to say before it has the rest. (Until 2026-12-30 those
;   two only flushed, and pipelined HTTP/2 requests of a client that read slowly could stay unanswered until their connection was cut.)
;   In: rdi = conn. Out: eax = 0, or 1 where the flush closed it. Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_conn_go_on:function hidden (ha_conn_go_on.end - ha_conn_go_on)
align 16
ha_conn_go_on:
    push    rbx                             ; (aligned for the calls)
    mov     rbx, rdi
    call    ha_conn_flush
    test    eax, eax
    jnz     .out                            ; closed
    test    dword [rbx + conn.flags], C_WANT_WRITE | C_SEND_QUEUED
    jnz     .waits                          ; the socket is full, or the output is with io_uring: what comes of that goes on with the rest
    mov     rdi, rbx
    call    ha_conn_drive
.waits:
    xor     eax, eax
.out:
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; loan_flush: (epoll) sends what is left of a connection's output and, behind it, of the content that was lent to its last answer, in one sendmsg
;   as far as the kernel takes them, again and again until both have left or the socket is full. A client on a fast network may take them as fast as
;   they come, and content that lies in the program's memory may be large (a mapped file): after HA_LOAN_TURN octets this connection waits as if its
;   socket were full, and the next wait finds it writable at once, beside what the others have.
;   In: rbx = conn (C_LOAN, no TLS). Out: eax = 0: the loan is over; 1: the rest waits for the socket; negative: the send failed. Clobbers every
;   caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
loan_flush:
    push    r12                             ; (aligned for the calls)
    mov     r12d, HA_LOAN_TURN
.send:
    call    ha_loan_message                 ; rsi = the message
    mov     edi, [rbx + conn.fd]
    mov     edx, MSG_NOSIGNAL               ; as ha_conn_flush's
    mov     eax, SYS_sendmsg
    syscall
    test    rax, rax
    js      .refused
    add     [rbx + conn.moved], rax
    sub     r12, rax
    call    ha_loan_sent
    test    eax, eax
    jnz     .over
    test    r12, r12
    jg      .send
.waits:
    mov     eax, 1
.out:
    pop     r12
    ret
.over:
    xor     eax, eax
    jmp     .out
.refused:
    cmp     rax, -EINTR
    je      .send
    cmp     rax, -EAGAIN
    je      .waits
    jmp     .out                            ; (eax: -errno)

; -----------------------------------------------------------------------------
; output_reserve: makes room for rsi more octets after the output's end; a server's connection without an output
;   gets one here.
;   In: rdi = conn, rsi = octets. Out: eax = 0, or -ENOMEM (the output is what it was). Sent octets at the front are
;   dropped first; the buffer doubles (or more) only when that is not enough: a server's into a larger one of its
;   worker's, which has the old one back at once.
;   Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
;   Also ha_output_reserve, for h2.asm. Any pointer into the output is stale afterwards (the
;   octets may move, or the buffer): callers reserve a whole frame first, then write it.
;   (C5) An upstream connection's output that holds requests' credentials (uh2.secret) is not
;   realloc's to move: realloc would free the block it leaves as it is.
; -----------------------------------------------------------------------------
global ha_output_reserve:function hidden
align 16
ha_output_reserve:
output_reserve:
    push    rbx
    push    r12
    push    r13
    mov     rbx, rdi
    mov     r12, rsi
    mov     rax, [rbx + conn.wcap]
    sub     rax, [rbx + conn.wlen]
    cmp     rax, r12
    jae     .ok
    mov     rdx, [rbx + conn.wsent]         ; drop what was sent
    test    rdx, rdx
    jz      .grow
    mov     rdi, [rbx + conn.wbuf]
    lea     rsi, [rdi + rdx]
    mov     rcx, [rbx + conn.wlen]
    sub     rcx, rdx
    rep     movsb
    mov     rax, [rbx + conn.wlen]
    sub     rax, [rbx + conn.wsent]
    mov     [rbx + conn.wlen], rax
    mov     qword [rbx + conn.wsent], 0
    mov     rax, [rbx + conn.wcap]
    sub     rax, [rbx + conn.wlen]
    cmp     rax, r12
    jae     .ok
.grow:
    mov     r13, [rbx + conn.wcap]
    shl     r13, 1
    mov     rax, [rbx + conn.wlen]
    add     rax, r12
    cmp     r13, rax
    cmovb   r13, rax                        ; at least what is needed
    test    dword [rbx + conn.flags], C_UPSTREAM
    jnz     .upstream
    mov     rdi, [rbx + conn.worker]
    mov     rsi, r13
    call    ha_buffer_take
    test    rax, rax
    jz      .no_memory
    mov     r12, rax                        ; the larger one (the octets asked for were counted into r13),
    mov     r13, rdx                        ; and all that it has
    mov     rdx, [rbx + conn.wcap]
    test    rdx, rdx
    jz      .taken                          ; the first: nothing to move
    mov     rdi, r12
    mov     rsi, [rbx + conn.wbuf]
    mov     rcx, [rbx + conn.wlen]          ; (.wsent is 0: what was sent left above)
    rep     movsb
    mov     rdi, [rbx + conn.worker]
    mov     rsi, [rbx + conn.wbuf]
    call    ha_buffer_give                  ; (rdx: its octets)
.taken:
    mov     rax, r12
    jmp     .grown
.plain:
    mov     rdi, [rbx + conn.wbuf]
    mov     rsi, r13
    call    realloc wrt ..plt
    test    rax, rax
    jz      .no_memory
.grown:
    mov     [rbx + conn.wbuf], rax
    mov     [rbx + conn.wcap], r13
.ok:
    xor     eax, eax
    jmp     .out
.no_memory:
    mov     eax, -ENOMEM
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.upstream:
    mov     rax, [rbx + UPX + upx.h2]       ; (HTTP/2's: no other upstream connection writes into an output)
    cmp     qword [rax + uh2.secret], 0
    je      .plain
    mov     rdi, r13
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     r12, rax                        ; (the octets asked for were counted into r13)
    mov     rdi, rax
    mov     rsi, [rbx + conn.wbuf]
    mov     rcx, [rbx + conn.wlen]
    rep     movsb
    mov     rax, [rbx + UPX + upx.h2]
    mov     rdi, [rbx + conn.wbuf]
    mov     rsi, [rax + uh2.secret]         ; (the mark stays: they stand in the new block now)
    call    ha_up_wipe                      ; (rdi kept)
    call    free wrt ..plt
    mov     rax, r12
    jmp     .grown

; -----------------------------------------------------------------------------
; input_reserve: makes the input buffer hold at least rsi octets in all: what it holds moves into a larger one of the
; worker's, and the request's pointers with it. Its fields' records stay where they are, in the connection's first buffer; one
; that the input had grown into before goes back at once.
;   In: rdi = conn (a server's, its input borrowed), rsi = the capacity needed. Out: eax = 0, or -ENOMEM (nothing moved).
;   Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
;   Also ha_input_reserve, for h2.asm (whose frames keep no pointer into the input: the
;   rebase finds nothing to move for an HTTP/2 connection, whose conn.state stays CS_HEAD).
; -----------------------------------------------------------------------------
global ha_input_reserve:function hidden
align 16
ha_input_reserve:
input_reserve:
    push    rbx
    push    r12
    push    r13
    mov     rbx, rdi
    mov     r12, rsi
    cmp     r12, [rbx + conn.rcap]
    jbe     .ok
    mov     rsi, [rbx + conn.rcap]
    shl     rsi, 1
    cmp     rsi, r12
    cmovb   rsi, r12
    mov     rdi, [rbx + conn.worker]
    call    ha_buffer_take
    test    rax, rax
    jz      .no_memory
    mov     r12, rax                        ; the larger one,
    mov     r13, rdx                        ; and all that it has
    mov     rdi, rax
    mov     rsi, [rbx + conn.rbuf]
    mov     rcx, [rbx + conn.rlen]
    rep     movsb
    mov     rdi, rbx
    mov     rsi, r12
    sub     rsi, [rbx + conn.rbuf]          ; how far the input moved
    call    conn_rebase
    mov     rsi, [rbx + conn.rbuf]
    mov     rdx, [rbx + conn.rcap]
    mov     [rbx + conn.rbuf], r12
    mov     [rbx + conn.rcap], r13
    cmp     rdx, HA_BUFFER_INITIAL
    je      .ok                             ; it lay behind the records, whose buffer the connection keeps
    mov     rdi, [rbx + conn.worker]
    call    ha_buffer_give
.ok:
    xor     eax, eax
    jmp     .out
.no_memory:
    mov     eax, -ENOMEM
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; conn_rebase: moves every pointer of the current request into the input buffer by rsi octets:
; the request's method, target, authority and scheme, and each header and trailer field's name
; and value. Only a parsed head has such pointers (state past CS_HEAD).
;   In: rdi = conn, rsi = the distance. Clobbers rax, rcx, rdx, r8.
; -----------------------------------------------------------------------------
align 16
conn_rebase:
    cmp     dword [rdi + conn.state], CS_HEAD
    je      .done
    lea     r8, [rdi + conn.request]
%macro REBASE 1
    cmp     qword [r8 + %1], 0
    je      %%skip
    add     [r8 + %1], rsi
%%skip:
%endmacro
    REBASE  httpasm_request.method
    REBASE  httpasm_request.target
    REBASE  httpasm_request.authority
    REBASE  httpasm_request.scheme
    mov     ecx, [r8 + httpasm_request.field_count]
    add     ecx, [rdi + conn.exchange + exchange.trailer_count]
    mov     rdx, [rdi + conn.fields]
.field:
    test    ecx, ecx
    jz      .done
    add     [rdx + httpasm_field.name], rsi
    add     [rdx + httpasm_field.value], rsi
    add     rdx, httpasm_field_size
    dec     ecx
    jmp     .field
.done:
    ret

; -----------------------------------------------------------------------------
; ha_conn_respond: appends a response to the connection's output.
;   In: rdi = conn, esi = status, rdx = fields, ecx = count, r8 = body, r9 = its length,
;   [rsp + 8] = 1 to close the connection after this response, 0 otherwise; or the body's loan (struc loan): it is not copied then but goes behind the
;   output from where it lies, and the connection answers nothing more before it has left (C_LOAN).
;   The request's version and method (the current one, or HTTP/1.1 GET when the head could not
;   be parsed) decide the framing. Date is the worker's cached value. A connection that does not
;   persist (RFC 9112 9.3) is closed after the response, which says so.
;   Out: eax = 0, -(HTTPASM_ERROR_RULE + the rule's HTTPASM_ERROR_*) (the writer refused the
;   status or a field; nothing was written), or -ENOMEM - apart: the rule alone was errno's
;   number too (FIELD_VALUE 12, ENOMEM's), and httpasm_exchange_respond hands this to the
;   application as it is. After either the output is what it was and the connection unmarked, so
;   the exchange can be answered again: an answer goes whole or not at all. (Until 2026-12-26 a
;   content that found no memory left its head behind in the output, and the next answer - the
;   handler's second, or the 500 for one that gave up - went out as that head's content.)
;   Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_conn_respond:function hidden (ha_conn_respond.end - ha_conn_respond)
align 16
ha_conn_respond:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, httpasm_response_size + 8  ; the response record; 6 pushes + 56 keep alignment
    mov     rbx, rdi
    mov     r12, r8                         ; body
    mov     r13, r9                         ; its length
    mov     r14, [rsp + httpasm_response_size + 8 + 6 * 8 + 8]    ; the close argument, or the loan
    mov     [rsp + httpasm_response.fields], rdx
    mov     [rsp + httpasm_response.field_count], ecx
    mov     [rsp + httpasm_response.status], si
    mov     [rsp + httpasm_response.content_length], r9
    mov     rax, [rbx + conn.worker]
    lea     rax, [rax + worker.date]
    mov     [rsp + httpasm_response.date], rax
    ; (M4 step 7d) The server's HTTP/3 advertisement on an HTTPS connection's first final answer (its length 0 when
    ; the server makes none: the writer adds nothing then); a cleartext connection's answers - an http origin's -
    ; carry none. Once per connection: a client caches it for the origin (ma), and every answer carrying it measured
    ; about 0.03 us more each over TLS (docs/DESIGN.md, 7d) - the answers after the first go without it.
    xor     eax, eax
    mov     [rsp + httpasm_response.alt_svc_length], eax
    mov     [rsp + httpasm_response.alt_svc], rax
    cmp     qword [rbx + conn.tls], 0
    je      .advertised
    cmp     dword [rbx + conn.advertised], 0
    jne     .advertised
    mov     rax, [rbx + conn.worker]
    mov     rax, [rax + worker.server]
    mov     ecx, [rax + server.alt_svc_length]
    mov     [rsp + httpasm_response.alt_svc_length], ecx
    lea     rax, [rax + server.alt_svc]
    mov     [rsp + httpasm_response.alt_svc], rax
.advertised:
    ; The request's version and method; an unparsed head answers as HTTP/1.1.
    movzx   eax, byte [rbx + conn.request + httpasm_request.version]
    mov     ecx, 11
    test    eax, eax
    cmovz   eax, ecx
    mov     [rsp + httpasm_response.request_version], al
    movzx   eax, word [rbx + conn.request + httpasm_request.method_id]
    mov     [rsp + httpasm_response.request_method], al
    xor     eax, eax
    cmp     r13, HTTPASM_LENGTH_UNKNOWN     ; (a HEAD's alone: httpasm_exchange_respond refuses it for others)
    setne   al                              ; HTTPASM_RESPONSE_LENGTH
    cmp     r14, 1
    je      .closing
    test    dword [rbx + conn.request + httpasm_request.flags], HTTPASM_REQUEST_KEEP_ALIVE
    jnz     .flags_set
.closing:
    or      eax, HTTPASM_RESPONSE_CLOSE
.flags_set:
    mov     [rsp + httpasm_response.flags], eax

    ; The head, into the output; on 0 (no room), make room and try again.
    mov     r15d, 512
.write_head:
    mov     rdi, rbx
    mov     rsi, r15
    call    output_reserve
    test    eax, eax
    jnz     .out
    mov     rdi, [rbx + conn.wbuf]
    add     rdi, [rbx + conn.wlen]
    mov     rsi, [rbx + conn.wcap]
    sub     rsi, [rbx + conn.wlen]
    mov     rdx, rsp
    call    httpasm_h1_write_response
    test    rax, rax
    js      .writer_refused                 ; refused: eax = -HTTPASM_ERROR_*
    jnz     .head_written
    shl     r15, 1                          ; the head did not fit: twice the room
    jmp     .write_head
.head_written:
    add     [rbx + conn.wlen], rax
    ; The content before any mark: the two are one answer, and what the marks say is true of one that went.
    test    dword [rsp + httpasm_response.flags], HTTPASM_RESPONSE_NO_BODY
    jnz     .whole
    test    r13, r13
    jz      .whole
    cmp     r14, 1
    ja      .lent
    mov     r15, rax                        ; the head's octets, for .take_back
    mov     rdi, rbx
    mov     rsi, r13
    call    output_reserve
    test    eax, eax
    jnz     .take_back
    mov     rdi, [rbx + conn.wbuf]
    add     rdi, [rbx + conn.wlen]
    mov     rsi, r12
    mov     rcx, r13
    rep     movsb
    add     [rbx + conn.wlen], r13
.whole:
    ; (M4 step 7d) A final answer offered the advertisement: it went - the server's, or the handler's own Alt-Svc in
    ; its place (the writer chose) - so the connection's next answers go without it. Marked only once written: a head
    ; the writer refused never left, nor did one taken back, and the next answer offers it again. A 1xx takes no
    ; Alt-Svc, so it marks none: a handler's 103 reaches here (HTTP/1.1's exchange lets a 1xx through; 100 Continue
    ; goes by send_continue alone).
    cmp     dword [rsp + httpasm_response.alt_svc_length], 0
    je      .marked
    cmp     word [rsp + httpasm_response.status], 200
    jb      .marked
    mov     dword [rbx + conn.advertised], 1
.marked:
    xor     eax, eax
    test    dword [rsp + httpasm_response.flags], HTTPASM_RESPONSE_CLOSE
    jz      .out
    or      dword [rbx + conn.flags], C_CLOSE_AFTER
    jmp     .out
.lent:
    mov     [rbx + conn.loan], r14          ; (there is none before it: nothing is answered while there is)
    or      dword [rbx + conn.flags], C_LOAN
    jmp     .whole
.take_back:
    ; No memory for the content: its head leaves the output, whose last octets it still is (output_reserve may have
    ; dropped what was sent before it). Left there, it would take the next answer's octets for its content.
    sub     [rbx + conn.wlen], r15
    jmp     .out                            ; (eax: -ENOMEM)
.writer_refused:
    sub     eax, HTTPASM_ERROR_RULE         ; the rule's code, -(HTTPASM_ERROR_RULE + rule)
.out:
    add     rsp, httpasm_response_size + 8
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_conn_append: a response that another thread serialized for a deferred exchange goes behind the connection's output, and
; its content behind that where it was lent (C_LOAN, as ha_conn_respond has it). One of several that were handed over together is copied now where it is shorter than HA_LOAN_PIPED_FAR, so that
; it leaves with the others (driver.inc says what that saves, and loan.asm has the same for a handler's own answers); or lent all the same where there is no memory for that. (Any other deferred
; answer leaves by itself, whatever the client has sent behind its request.) The loan is the connection's from here on, or over, as it is where there is no memory for the answer.
;   In: rdi = conn (no loan of an earlier answer's on it), rsi = the completion, which stays the caller's. Out: eax = 0, or -ENOMEM.
;   Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_conn_append:function hidden (ha_conn_append.end - ha_conn_append)
align 16
ha_conn_append:
    push    rbx
    push    r12
    push    r13
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, [r12 + completion.length]
    mov     rsi, r13
    call    output_reserve
    test    eax, eax
    jnz     .no_memory
    mov     rdi, [rbx + conn.wbuf]
    add     rdi, [rbx + conn.wlen]
    lea     rsi, [r12 + completion_size]
    mov     rcx, r13
    rep     movsb
    add     [rbx + conn.wlen], r13
    mov     rcx, [r12 + completion.loan]
    test    rcx, rcx
    jnz     .lent                           ; (eax: 0)
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.lent:
    cmp     qword [rbx + conn.ahead], 0
    je      .lend
    mov     r13, [rcx + loan.left]
    cmp     r13, HA_LOAN_PIPED_FAR
    jae     .lend
    mov     rdi, rbx
    mov     rsi, r13
    call    output_reserve
    mov     rcx, [r12 + completion.loan]
    test    eax, eax
    jnz     .lend
    mov     rdi, [rbx + conn.wbuf]
    add     rdi, [rbx + conn.wlen]
    mov     rsi, [rcx + loan.body]
    mov     rcx, r13
    rep     movsb
    add     [rbx + conn.wlen], r13
    mov     rdi, [r12 + completion.loan]
    mov     rsi, [rbx + conn.worker]
    call    ha_loan_over
    xor     eax, eax
    jmp     .out
.lend:
    mov     [rbx + conn.loan], rcx
    or      dword [rbx + conn.flags], C_LOAN
    xor     eax, eax
    jmp     .out
.no_memory:
    mov     rdi, [r12 + completion.loan]
    mov     rsi, [rbx + conn.worker]
    call    ha_loan_over
    mov     eax, -ENOMEM
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; error_response: answers the server's own refusal (400, 413, 414, 417, 431, 501, 505, the
; 500 for a handler that did not answer) with status esi, and closes after it. Its body is a
; one-line explanation as text/plain (RFC9110-15.5-1#1, 15.6-1#1: a 4xx or 5xx explains
; itself): the status's reason phrase, or for 505 the versions this server speaks
; (RFC9110-15.6.6-1), HTTP/1.1 alone where it was told so. A HEAD request's answer drops the body, as the writer does for every
; HEAD; a status with no registered phrase goes out empty.
;   Without memory for it the connection closes all the same, nothing said: left open, its client
; would wait for an answer that never comes, and take the next request's answer for this one's
; (until 2026-12-26 it stayed open: only a head that was written marked the close).
;   In: rdi = conn, esi = status. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
E_CLOSE     equ 0       ; the close argument (the 7th), at [rsp] when ha_conn_respond is called
E_FIELD     equ 8       ; httpasm_field: Content-Type: text/plain (32)
E_CONN      equ 40
E_STATUS    equ 48
E_FRAME     equ 56      ; entered at 8 past 16: 56 more leaves rsp aligned for the calls

align 16
error_response:
    sub     rsp, E_FRAME
    mov     [rsp + E_CONN], rdi
    mov     [rsp + E_STATUS], esi
    cmp     esi, 505
    je      .version
    mov     edi, esi
    call    ha_status_reason                ; rax = the phrase, edx = its length (0: none)
    mov     r8, rax
    mov     r9d, edx                        ; zero-extended into r9
    xor     ecx, ecx                        ; no Content-Type without content
    test    edx, edx
    jz      .respond
    jmp     .typed
.version:
    lea     r8, [rel s_505_body]
    mov     r9d, s_505_body_len
    mov     rax, [rdi + conn.worker]
    mov     rax, [rax + worker.server]
    test    dword [rax + server.flags], HTTPASM_SERVER_HTTP1_ONLY
    jz      .typed
    lea     r8, [rel s_505_h1_body]
    mov     r9d, s_505_h1_body_len
.typed:
    lea     rax, [rel s_content_type]
    mov     [rsp + E_FIELD + httpasm_field.name], rax
    lea     rax, [rel s_text_plain]
    mov     [rsp + E_FIELD + httpasm_field.value], rax
    mov     dword [rsp + E_FIELD + httpasm_field.name_length], 12
    mov     dword [rsp + E_FIELD + httpasm_field.value_length], 10
    mov     dword [rsp + E_FIELD + httpasm_field.id], 0     ; id and flags: none
    mov     dword [rsp + E_FIELD + httpasm_field.reserved], 0
    mov     ecx, 1
.respond:
    lea     rdx, [rsp + E_FIELD]
    mov     rdi, [rsp + E_CONN]
    mov     esi, [rsp + E_STATUS]
    mov     qword [rsp + E_CLOSE], 1
    call    ha_conn_respond
    test    eax, eax
    jz      .out
    mov     rax, [rsp + E_CONN]
    or      dword [rax + conn.flags], C_CLOSE_AFTER     ; unsaid: the close is all the client gets
.out:
    add     rsp, E_FRAME
    ret

; -----------------------------------------------------------------------------
; send_continue: 100 Continue, once per request, when the client expects it and its body has
; not all arrived (RFC 9110 10.1.1; HTTP/1.0 never gets a 1xx: RFC9110-15.2-1). In: rdi = conn.
; Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
send_continue:
    push    rbx
    mov     rbx, rdi
    test    dword [rbx + conn.request + httpasm_request.flags], HTTPASM_REQUEST_EXPECT_CONTINUE
    jz      .out
    test    dword [rbx + conn.flags], C_CONTINUE_SENT
    jnz     .out
    cmp     byte [rbx + conn.request + httpasm_request.version], 11
    jb      .out
    or      dword [rbx + conn.flags], C_CONTINUE_SENT
    mov     rdi, rbx
    mov     esi, s_continue_len
    call    output_reserve
    test    eax, eax
    jnz     .out
    mov     rdi, [rbx + conn.wbuf]
    add     rdi, [rbx + conn.wlen]
    lea     rsi, [rel s_continue]
    mov     ecx, s_continue_len
    rep     movsb
    add     qword [rbx + conn.wlen], s_continue_len
.out:
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; ha_conn_drive: answers what the input holds and sends it. Process, flush, and again while
; the processing stopped only for back-pressure and the flush emptied the output: pipelined
; requests held back that way are already read, so no event would ever bring them back. Once
; the end of the peer's stream was read (C_PEER_DONE) and no complete request is left, nothing
; more can come: the connection closes after its last answer (an incomplete message is dropped,
; RFC9112-6.3-2.6), its deferred ones included: an HTTP/1.1 exchange (C_DEFERRED) or an HTTP/2
; stream (conn.deferred) still owed an answer keeps it open, and the answer's completion drives
; it again. A FIN only seen (C_FIN_SEEN) closes nothing: requests may still wait ahead of it.
; HTTPS (conn.tls, tls.asm): each round first takes what the records in tlsc.tin hold into the
; input (ha_tls_read: as a recv would, up to the input's room), and goes round again while that
; moved something - the answers may have made room for the rest; the peer's close_notify, its
; plaintext all in, ends the input as a FIN does (C_PEER_DONE); a TLS failure sends its alert
; (the engine queued it) and closes after it, with a closing response's linger. So every caller
; - a read's completion, a send's, a deferred answer - moves the records too.
; At the end the input goes back to the worker unless a message is still in it (ha_conn_rest): this is the one
; place that every octet read passes through before the worker's turn ends.
;   In: rdi = conn (open: neither closed nor a zombie). Clobbers every caller-saved register.
;   Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_conn_drive:function hidden (ha_conn_drive.end - ha_conn_drive)
align 16
ha_conn_drive:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls below
    mov     rbx, rdi
.again:
    xor     r13d, r13d                      ; 1: the TLS layer moved something this round
    cmp     qword [rbx + conn.tls], 0
    je      .process
    mov     rdi, rbx
    call    ha_tls_read
    mov     r13d, eax
    mov     rax, [rbx + conn.tls]
    mov     ecx, [rax + tlsc.flags]
    test    ecx, TC_FAILED
    jnz     .tls_failed
    test    ecx, TC_PEER_CLOSED
    jz      .process
    cmp     qword [rax + tlsc.pt_len], 0
    jne     .process                        ; its last plaintext is not all in the input yet
    or      dword [rbx + conn.flags], C_PEER_DONE
.process:
    mov     rdi, rbx
    call    ha_conn_process
    mov     r12d, eax                       ; 1: stopped for back-pressure, requests wait
    test    r12d, r12d
    jnz     .flush
    mov     eax, [rbx + conn.flags]
    test    eax, C_PEER_DONE
    jz      .flush
    test    eax, C_DRAINING
    jnz     .flush                          ; draining closes anyway
    test    eax, C_DEFERRED
    jnz     .owed                           ; the deferred answer comes first
    cmp     dword [rbx + conn.deferred], 0
    jne     .streams_owed                   ; HTTP/2: its deferred streams' answers come first too
    or      dword [rbx + conn.flags], C_CLOSE_AFTER
.flush:
    mov     rdi, rbx
    call    ha_conn_flush
    test    eax, eax
    jnz     .out                            ; closed
    test    r12d, r12d
    jz      .tls_more                       ; it needs input, waits for an answer, or closes
    test    dword [rbx + conn.flags], C_WANT_WRITE | C_SEND_QUEUED
    jnz     .out                            ; the socket is full (EPOLLOUT resumes it), or the
                                            ; output is with io_uring (its SEND's completion does)
    jmp     .again
.tls_more:
    test    r13d, r13d
    jnz     .again                          ; records moved: the rest may fit now
    jmp     .out
.owed:
    mov     rdi, rbx                        ; and whoever works on it may want to know that its client asks for nothing more (again, and for nothing, with each drive until then)
    call    ha_exchanges_left
    jmp     .flush
.streams_owed:
    mov     rdi, rbx
    call    ha_h2_left                      ; (likewise)
    jmp     .flush
.tls_failed:
    or      dword [rbx + conn.flags], C_CLOSE_AFTER
    mov     rdi, rbx
    call    ha_conn_flush                   ; the alert, then FIN and the linger (or the close)
.out:
    mov     rdi, rbx                        ; (closed by its flush or not: its memory is there until the reap)
    pop     r13
    pop     r12
    pop     rbx
    jmp     ha_conn_rest                    ; (a tail call: it keeps to this contract)
.end:

; -----------------------------------------------------------------------------
; ha_conn_serve: a drive's first half, for a connection that a read has just brought something for: its records are opened (HTTPS), and
; what the input holds is answered into the output. What it was read into goes back to the worker with that, for the next one's answer.
; Nothing is sent, and nothing is concluded: a TLS failure, the peer's end, back-pressure and what more there may be to do are
; ha_conn_drive's, which has to follow before the turn ends (serve_read).
;   In: rdi = conn (open: neither closed nor a zombie). Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_conn_serve:function hidden (ha_conn_serve.end - ha_conn_serve)
align 16
ha_conn_serve:
    push    rbx                             ; (aligned for the calls)
    mov     rbx, rdi
    cmp     qword [rbx + conn.tls], 0
    je      .process
    call    ha_tls_read
    mov     rax, [rbx + conn.tls]
    test    dword [rax + tlsc.flags], TC_FAILED
    jnz     .rest                           ; nothing of a broken stream is answered (RFC 9846 6.2): the drive sends the alert
.process:
    mov     rdi, rbx
    call    ha_conn_process
.rest:
    mov     rdi, rbx
    pop     rbx
    jmp     ha_read_rest                    ; (a tail call: it keeps to this contract)
.end:

%ifndef HTTPASM_H1_ONLY
; -----------------------------------------------------------------------------
; ha_head_judge: (2027-01-01) a request head of HTTP/2's or HTTP/3's, decoded and in order, held to the limits that say more than the room it was
; decoded into does (max_head, max_fields): the line's, for what HTTP/1.1 has in its request-line - the method, the scheme, the authority and the path -;
; the section's, for every name and value, without the 32 octets that RFC 9113 6.5.2 adds for each; and a single name's or value's. The parser of HTTP/1.1
; holds its heads to the first two itself.
;   In: rdi = the decoder's output (httpasm_hpack_output, every field in it), rsi = the request (httpasm_request), rdx = the server, r9d = the last limit,
;   which is the version's own (max_h2_field, max_h3_field). A trailer section is judged in the same way, by itself, beside the request that it belongs
;   to: that one's line is within its limit, or the request is answered by now and nobody asks for a second status.
;   Out: eax = 0, or the status that refuses it: 414, 431. A leaf: clobbers rcx, rdi, r8 and the flags.
; -----------------------------------------------------------------------------
global ha_head_judge:function hidden (ha_head_judge.end - ha_head_judge)
align 16
ha_head_judge:
    mov     ecx, [rdx + server.limits + httpasm_h1_limits.max_line]
    test    ecx, ecx
    jz      .section
    mov     eax, [rsi + httpasm_request.method_length]
    mov     r8d, [rsi + httpasm_request.scheme_length]
    add     rax, r8
    mov     r8d, [rsi + httpasm_request.authority_length]
    add     rax, r8
    mov     r8d, [rsi + httpasm_request.target_length]
    add     rax, r8
    cmp     rax, rcx
    ja      .line_too_long
.section:
    mov     eax, [rdi + httpasm_hpack_output.count]
    mov     r8, rax
    shl     r8, 5
    neg     r8
    add     r8, [rdi + httpasm_hpack_output.list_size]      ; the names' and the values' octets
    mov     ecx, [rdx + server.limits + httpasm_h1_limits.max_section]
    test    ecx, ecx
    jz      .fields
    cmp     r8, rcx
    ja      .too_large
.fields:
    ; One by one only where all of them together pass what one may have: hardly ever.
    test    r9d, r9d
    jz      .good
    cmp     r8, r9                          ; (a 32-bit move has cleared the upper half)
    jbe     .good
    mov     rdi, [rdi + httpasm_hpack_output.fields]        ; (rax: how many; one at the least, for they have octets)
.field:
    cmp     [rdi + httpasm_field.name_length], r9d
    ja      .too_large
    cmp     [rdi + httpasm_field.value_length], r9d
    ja      .too_large
    add     rdi, httpasm_field_size
    dec     eax
    jnz     .field
.good:
    xor     eax, eax
    ret
.line_too_long:
    mov     eax, 414
    ret
.too_large:
    mov     eax, 431
    ret
.end:
%endif

; -----------------------------------------------------------------------------
; ha_conn_process: everything the input holds, until it needs more bytes, waits for a deferred
; exchange, must close, or has more output waiting than HA_OUTPUT_HIGH.
;   In: rdi = conn (not a zombie). Out: eax = 1 when it stopped for back-pressure (complete
;   requests may wait in the input: process again once the output drained), 0 otherwise.
;   Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15. May close the connection
;   only through a closing response (C_CLOSE_AFTER): the caller flushes, and the flush closes.
;   Callers use ha_conn_drive, which handles both; ha_conn_serve leaves them to the drive behind it.
; -----------------------------------------------------------------------------
; The frame: [rsp] the chunked decoder's produced count, [rsp + 8] the trailer count, [rsp + 16]
; a limits record (P_LIMITS, 32), then:
P_LIMITS        equ 16
P_NO_ROOM       equ P_LIMITS + httpasm_h1_limits_size   ; 1 while the trailers parse into P_SPARE_FIELD (the array is full)
P_MORE          equ P_NO_ROOM   ; (once the message is complete) how many more requests may be handed over with it
P_SPARE_FIELD   equ P_NO_ROOM + 8   ; one httpasm_field (32): a trailer section's destination when the
                            ; array has no room left (.trailers says why)
P_FRAME         equ P_SPARE_FIELD + 32  ; six pushes, this and the return address: rsp 16-byte aligned for calls
    times -((P_FRAME & 15) != 8) db 0
; The methods that are safe (RFC 9110 9.2.1), a bit for each method_id.
P_SAFE_METHODS  equ (1 << HTTPASM_METHOD_GET) | (1 << HTTPASM_METHOD_HEAD) | (1 << HTTPASM_METHOD_OPTIONS) | (1 << HTTPASM_METHOD_TRACE)

global ha_conn_process:function hidden (ha_conn_process.end - ha_conn_process)
align 16
ha_conn_process:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, P_FRAME
    mov     rbx, rdi
    mov     r12, [rbx + conn.worker]
    mov     r13, [r12 + worker.server]

.loop:
    test    dword [rbx + conn.flags], C_DEFERRED | C_CLOSE_AFTER | C_DRAINING | C_ZOMBIE | C_LOAN
    jnz     .stopped
    mov     rax, [rbx + conn.wlen]
    sub     rax, [rbx + conn.wsent]
    cmp     rax, HA_OUTPUT_HIGH
    ja      .pressure                       ; back-pressure: answer more only after a flush
%ifndef HTTPASM_H1_ONLY                     ; the isolation measurement's control assembles HTTP/2 out
    cmp     dword [rbx + conn.proto], HA_PROTO_H2
    je      .h2
%endif
    mov     eax, [rbx + conn.state]
    cmp     eax, CS_HEAD
    je      .head
    cmp     eax, CS_BODY_LENGTH
    je      .body_length
    cmp     eax, CS_BODY_CHUNKED
    je      .body_chunked
    cmp     eax, CS_TRAILERS
    je      .trailers
    jmp     .ready

.head:
    cmp     qword [rbx + conn.rlen], 0
    je      .out
%ifdef HTTPASM_H1_ONLY
    mov     dword [rbx + conn.proto], HA_PROTO_H1
    jmp     .parse_head
%endif
    cmp     dword [rbx + conn.proto], HA_PROTO_UNKNOWN
    jne     .parse_head
    ; The connection's first octets decide its protocol, once: HTTP/2's preface (h2c with prior
    ; knowledge, RFC 9113 3.3), or anything else as HTTP/1.1. A preface whose first line came
    ; whole but whose end is wrong is an HTTP/2 client's connection error (RFC9113-3.4-9): the
    ; connection closes without a GOAWAY (allowed: the peer is not speaking HTTP/2 after all)
    ; rather than get HTTP/1.1's 505 for a request it never meant to send.
    mov     rdi, rbx
    call    ha_h2_detect
    test    eax, eax
    js      .need_more                      ; a prefix of the preface: wait for more
    jz      .is_h1
    test    dword [r13 + server.flags], HTTPASM_SERVER_HTTP1_ONLY
    jnz     .only_h1                        ; an HTTP/2 client, whatever stands behind the preface's first line
    cmp     eax, 2
    je      .bad_preface
    mov     rdi, rbx
    call    ha_h2_start
    test    eax, eax
    jnz     .not_http                       ; no memory for its state: closed, nothing said (HTTP/1.1's 503,
                                            ; which went until 2026-12-26, is no answer to this client)
    mov     dword [rbx + conn.proto], HA_PROTO_H2
    jmp     .h2
.is_h1:
    ; HTTPS: only ALPN's "h2" leaves the protocol to the preface (tls.asm's tls_choose makes
    ; every other connection HTTP/1.1 at the handshake), and then it must be HTTP/2's
    ; (RFC 9113 3.4: a connection error otherwise; nothing can be said in HTTP/2 yet): close
    cmp     qword [rbx + conn.tls], 0
    jne     .not_http
    test    dword [r13 + server.flags], HTTPASM_SERVER_HTTP2_ONLY
    jnz     .only_h2
    mov     dword [rbx + conn.proto], HA_PROTO_H1
.parse_head:
    mov     rdi, [rbx + conn.rbuf]
    mov     rsi, [rbx + conn.rlen]
    lea     rdx, [rbx + conn.scan_from]
    lea     rcx, [r13 + server.limits]
    lea     r8, [rbx + conn.request]
    mov     r9, [rbx + conn.fields]
    call    httpasm_h1_parse_request
    test    rax, rax
    jz      .need_more
    js      .head_refused
    or      dword [rbx + conn.flags], C_SPOKE
    mov     [rbx + conn.head_length], rax
    ; HTTPS: a head that began in 0-RTT data (it starts at the input's offset 0) is flagged for
    ; the handler (RFC 8470: replayable)
    cmp     qword [rbx + conn.tls], 0
    je      .not_early
    push    rax
    sub     rsp, 8
    mov     rdi, rbx
    xor     esi, esi
    call    ha_tls_early
    add     rsp, 8
    test    eax, eax
    pop     rax
    jz      .not_early
    or      dword [rbx + conn.request + httpasm_request.flags], HTTPASM_REQUEST_EARLY_DATA
.not_early:
    xor     ecx, ecx
    mov     [rbx + conn.exchange + exchange.state], ecx
    mov     [rbx + conn.exchange + exchange.trailer_count], ecx
    and     dword [rbx + conn.flags], ~C_CONTINUE_SENT
    mov     edx, [rbx + conn.request + httpasm_request.flags]
    test    edx, HTTPASM_REQUEST_CHUNKED
    jnz     .start_chunked
    test    edx, HTTPASM_REQUEST_CONTENT_LENGTH
    jnz     .start_length
    mov     [rbx + conn.body_end], rax      ; no body
    mov     [rbx + conn.message_end], rax
    mov     dword [rbx + conn.state], CS_READY
    jmp     .loop
.start_length:
    mov     rcx, [rbx + conn.request + httpasm_request.content_length]
    cmp     rcx, [r13 + server.max_body]
    ja      .too_large
    add     rcx, rax
    mov     [rbx + conn.body_end], rcx
    mov     dword [rbx + conn.state], CS_BODY_LENGTH
    jmp     .loop
.start_chunked:
    mov     [rbx + conn.body_end], rax
    pxor    xmm0, xmm0
    movdqu  [rbx + conn.chunked], xmm0
    movdqu  [rbx + conn.chunked + 16], xmm0
    mov     dword [rbx + conn.state], CS_BODY_CHUNKED
    jmp     .loop
.head_refused:
    neg     rax                             ; the status to answer
    ; A connection's first message whose request-line is broken and carries no HTTP-version is
    ; not an HTTP/1.x request at all (an HTTP/2 client's invalid preface, another protocol).
    ; RFC 9112 2.2's 400 is for what "appears from the start-line to be an HTTP request
    ; message" (RFC9112-2.2-9); with no protocol to answer in, the connection just closes
    ; (h2spec 3.5/2 expects exactly that of an HTTP/2 server).
    test    dword [rbx + conn.flags], C_SPOKE
    jnz     .answer_refusal
    movzx   ecx, word [rbx + conn.request + httpasm_request.error]
    cmp     ecx, HTTPASM_ERROR_METHOD
    je      .is_it_http
    cmp     ecx, HTTPASM_ERROR_REQUEST_LINE
    je      .is_it_http
    cmp     ecx, HTTPASM_ERROR_TARGET
    je      .is_it_http
    cmp     ecx, HTTPASM_ERROR_TARGET_FORM
    je      .is_it_http
    cmp     ecx, HTTPASM_ERROR_VERSION
    jne     .answer_refusal
.is_it_http:
    ; "HTTP/" before the first line's end (or the first 8 KiB) says it is.
    mov     rsi, [rbx + conn.rbuf]
    mov     rcx, [rbx + conn.rlen]
    mov     edx, 8192
    cmp     rcx, rdx
    cmova   rcx, rdx
    sub     rcx, 4                          ; the last place "HTTP/" can start
    jbe     .not_http
    xor     edx, edx
.empty_line:
    cmp     rdx, rcx                        ; the empty lines the parser skips (RFC 9112 2.2)
    jae     .not_http
    cmp     word [rsi + rdx], 0x0A0D
    jne     .scan
    add     rdx, 2
    jmp     .empty_line
.scan:
    cmp     byte [rsi + rdx], 10
    je      .not_http
    cmp     dword [rsi + rdx], 'HTTP'
    jne     .scan_next
    cmp     byte [rsi + rdx + 4], '/'
    je      .answer_refusal
.scan_next:
    inc     rdx
    cmp     rdx, rcx
    jb      .scan
.not_http:
    or      dword [rbx + conn.flags], C_CLOSE_AFTER
    jmp     .out

.bad_preface:
    ; It begins as the preface does and goes on otherwise. Where HTTP/2 is all that is spoken, its client hears so; elsewhere the connection
    ; closes, nothing said (RFC 9113 3.4: "A GOAWAY frame MAY be omitted in this case")
    test    dword [r13 + server.flags], HTTPASM_SERVER_HTTP2_ONLY
    jz      .not_http
.neither:
    lea     r14, [rel s_neither]
    mov     r15d, s_neither_len
    jmp     .last_words

    ; A version that the server was told to leave (httpasm.h): its client is told, and the connection closes behind that.
.only_h2:
    ; HTTP/2 alone, and this is not its preface. An HTTP/1.x request says so at the end of its first line, which is waited for; what has
    ; none, or another one, is an invalid preface, and hears that.
    mov     rsi, [rbx + conn.rbuf]
    mov     rcx, [rbx + conn.rlen]
    mov     eax, 8192                       ; (as long as a target may be by itself; HTTP/1.x goes on no longer without an end of line)
    cmp     rcx, rax
    cmova   rcx, rax
    xor     edx, edx
.only_h2_line:
    cmp     byte [rsi + rdx], 10
    je      .only_h2_end
    inc     rdx
    cmp     rdx, rcx
    jb      .only_h2_line
    cmp     rcx, rax
    je      .neither
    jmp     .need_more
.only_h2_end:
    cmp     rdx, 11                         ; "X HTTP/1.1" and its CR at the least
    jb      .neither
    cmp     byte [rsi + rdx - 1], 13
    jne     .neither
    mov     rax, [rsi + rdx - 9]            ; what stands before them: the version
    btr     rax, 56                         ; (1.1 becomes 1.0)
    mov     rcx, 'HTTP/1.0'
    cmp     rax, rcx
    jne     .neither
    lea     r14, [rel s_only_h2]
    mov     r15d, s_only_h2_len
    jmp     .last_words
.only_h1:
    lea     r14, [rel s_only_h1]
    mov     r15d, s_only_h1_len
.last_words:
    mov     rdi, rbx
    mov     esi, r15d
    call    output_reserve
    test    eax, eax
    jnz     .not_http                       ; no memory: the close is all that it gets
    mov     rdi, [rbx + conn.wbuf]
    add     rdi, [rbx + conn.wlen]
    mov     rsi, r14
    mov     ecx, r15d
    rep     movsb
    add     [rbx + conn.wlen], r15
    jmp     .not_http
.answer_refusal:
    mov     rdi, rbx
    mov     esi, eax
    call    error_response
    jmp     .out

.body_length:
    mov     rax, [rbx + conn.body_end]
    cmp     [rbx + conn.rlen], rax
    jb      .length_short
    mov     [rbx + conn.message_end], rax
    mov     dword [rbx + conn.state], CS_READY
    jmp     .loop
.length_short:
    call    .owed
    mov     rdi, rbx
    call    send_continue
    mov     rdi, rbx
    mov     rsi, [rbx + conn.body_end]
    call    input_reserve                   ; room for the whole body
    test    eax, eax
    jnz     .no_memory
    jmp     .out

.body_chunked:
    mov     rdx, [rbx + conn.rlen]
    sub     rdx, [rbx + conn.body_end]
    jz      .chunked_short
    lea     rdi, [rbx + conn.chunked]
    mov     rsi, [rbx + conn.rbuf]
    add     rsi, [rbx + conn.body_end]
    lea     rcx, [rsp]                      ; produced
    call    httpasm_h1_chunked_decode
    test    rax, rax
    js      .bad_request
    ; Decoded data now sits at [body_end, body_end + produced); the octets not consumed yet are
    ; at [body_end + consumed, rlen). Close the gap so the input stays contiguous.
    mov     r14, rax                        ; consumed
    mov     r15, [rsp]                      ; produced
    mov     rcx, [rbx + conn.rlen]
    sub     rcx, [rbx + conn.body_end]
    sub     rcx, r14                        ; the octets after the consumed ones
    cmp     r14, r15
    je      .chunked_moved
    test    rcx, rcx
    jz      .chunked_moved
    mov     rdi, [rbx + conn.rbuf]
    add     rdi, [rbx + conn.body_end]
    lea     rsi, [rdi + r14]
    add     rdi, r15
    rep     movsb
.chunked_moved:
    mov     rax, r14
    sub     rax, r15
    sub     [rbx + conn.rlen], rax
    add     [rbx + conn.body_end], r15
    mov     rax, [rbx + conn.chunked + httpasm_h1_chunked.total]
    cmp     rax, [r13 + server.max_body]
    ja      .too_large
    cmp     dword [rbx + conn.chunked + httpasm_h1_chunked.state], HTTPASM_CHUNKED_TRAILERS
    jne     .chunked_short
    mov     qword [rbx + conn.scan_from], 0
    mov     dword [rbx + conn.state], CS_TRAILERS
    jmp     .loop
.chunked_short:
    mov     rdi, rbx
    call    send_continue
    jmp     .need_more

.trailers:
    ; Trailer fields go after the header fields, in the room the array has left. With none
    ; left they go to the frame's one record instead (P_SPARE_FIELD), and a section that holds
    ; a field is refused with 431 once parsed. The limit cannot say "no field" (0 asks for the
    ; default), and the limit 1 with the array's end as the destination - what this did until
    ; 2026-11-26 - wrote a record 32 octets past the array's allocation: a request with
    ; max_fields header fields, a chunked body and one trailer corrupted the heap ("free():
    ; invalid next size", an abort; found by the coverage gate's walk of the unrun markers).
    mov     eax, [r13 + server.limits + httpasm_h1_limits.max_head]
    ; Where the field lines have a limit of their own the trailers share it with those of the head, and have what these left, and the two octets of the empty
    ; line, which is in every trailer section. (The first field line begins with its name, which is where the first record says. A chunked
    ; request has one, at the least; and what it has is within the limit, or it would not have come this far: nothing here is below two.)
    mov     ecx, [r13 + server.limits + httpasm_h1_limits.max_section]
    test    ecx, ecx
    jz      .section_known
    mov     rdx, [rbx + conn.fields]
    mov     rdx, [rdx + httpasm_field.name]
    sub     rdx, [rbx + conn.rbuf]
    add     rdx, rcx
    sub     rdx, [rbx + conn.head_length]   ; the limit, less the head's field lines and the empty line behind them,
    lea     eax, [rdx + 4]                  ; which is not theirs
.section_known:
    mov     [rsp + P_LIMITS + httpasm_h1_limits.max_head], eax
    mov     dword [rsp + P_LIMITS + httpasm_h1_limits.flags], 0
    mov     eax, [r13 + server.limits + httpasm_h1_limits.max_fields]
    test    eax, eax
    jnz     .capacity
    mov     eax, HA_H1_DEFAULT_MAX_FIELDS
.capacity:
    mov     r8d, [rbx + conn.request + httpasm_request.field_count]
    shl     r8, 5
    add     r8, [rbx + conn.fields]         ; the records after the header's
    mov     dword [rsp + P_NO_ROOM], 0
    sub     eax, [rbx + conn.request + httpasm_request.field_count]
    jnz     .room
    lea     r8, [rsp + P_SPARE_FIELD]       ; none left: the frame's record, never the array's end
    mov     dword [rsp + P_NO_ROOM], 1
    mov     eax, 1
.room:
    mov     [rsp + P_LIMITS + httpasm_h1_limits.max_fields], eax
    mov     rdi, [rbx + conn.rbuf]
    add     rdi, [rbx + conn.body_end]
    mov     rsi, [rbx + conn.rlen]
    sub     rsi, [rbx + conn.body_end]
    lea     rdx, [rbx + conn.scan_from]
    lea     rcx, [rsp + P_LIMITS]
    lea     r9, [rsp + 8]                   ; count
    call    httpasm_h1_parse_trailers
    test    rax, rax
    jz      .need_more
    js      .head_refused
    mov     ecx, [rsp + 8]
    test    ecx, ecx
    jz      .trailers_fit                   ; an empty section fits whatever the room
    cmp     dword [rsp + P_NO_ROOM], 0
    je      .trailers_fit
    mov     rax, -431                       ; a field the array has no room for (RFC 6585 5)
    jmp     .head_refused
.trailers_fit:
    mov     [rbx + conn.exchange + exchange.trailer_count], ecx
    add     rax, [rbx + conn.body_end]
    mov     [rbx + conn.message_end], rax
    mov     dword [rbx + conn.state], CS_READY
    jmp     .loop

.ready:
    ; The exchange the handler sees.
    lea     r14, [rbx + conn.exchange]
    mov     [r14 + exchange.conn], rbx
    mov     rax, [rbx + conn.rbuf]
    add     rax, [rbx + conn.head_length]
    mov     [r14 + exchange.body], rax
    mov     rax, [rbx + conn.body_end]
    sub     rax, [rbx + conn.head_length]
    mov     [r14 + exchange.body_length], rax
    mov     eax, [rbx + conn.request + httpasm_request.field_count]
    shl     rax, 5
    add     rax, [rbx + conn.fields]
    mov     [r14 + exchange.trailers], rax
    ; What the records leave of their area, 3 KiB and more behind nearly every request, is the room of an answer that another thread gives.
    mov     ecx, [r14 + exchange.trailer_count]
    shl     rcx, 5
    add     rcx, rax
    mov     [r14 + exchange.room], rcx
    mov     rax, [rbx + conn.fields]
    add     rax, [r12 + worker.buffer_extra]
    sub     rax, rcx
    mov     [r14 + exchange.room_octets], eax
    lea     rax, [rbx + conn.request]
    mov     [r14 + exchange.request], rax
    mov     qword [r14 + exchange.stream], 0
    ; That its client asks for nothing more is known already where its end was read behind this request, or seen while the one before was worked on.
    xor     eax, eax
    test    dword [rbx + conn.flags], C_FIN_SEEN | C_PEER_DONE
    setnz   al
    shl     eax, 2
    times -(HTTPASM_EVENT_LEFT != 1 << 2) db 0
    mov     [r14 + exchange.client], eax
    cmp     dword [r13 + server.delivery], HA_DELIVER_HANDLER
    jne     .collect
    mov     dword [r14 + exchange.state], X_IN_HANDLER
    mov     rdi, [r13 + server.context]
    mov     rsi, r14
    call    [r13 + server.handler]
    mov     eax, [r14 + exchange.state]
    cmp     eax, X_DEFERRED
    je      .deferred
    ; Deferred and already answered: another thread responded before the handler returned. The
    ; response waits on the worker's queue (its eventfd rang), so this is still a deferral.
    cmp     eax, X_POSTED
    je      .deferred
    cmp     eax, X_ANSWERING
    je      .deferred                       ; likewise, in parts, and not to its end yet
    ; Sent to an upstream (httpasm_exchange_send): this worker answers it later, in done().
    cmp     eax, X_UPSTREAM
    je      .deferred
    cmp     eax, X_RESPONDED
    je      .answered
    ; The handler returned without answering: 500, and the connection closes (its state after
    ; a broken handler is not to be trusted).
    mov     rdi, rbx
    mov     esi, 500
    call    error_response
    mov     dword [r14 + exchange.state], X_RESPONDED
.answered:
    mov     rdi, rbx
    call    ha_conn_finish
    jmp     .loop
.deferred:
    or      dword [rbx + conn.flags], C_DEFERRED        ; nothing is read until the response comes (C_HELD)
    inc     dword [rbx + conn.deferred]
    jmp     .out
.collect:
    ; Ring delivery (server.asm's header): the worker defers the exchange itself, as a handler's
    ; httpasm_exchange_defer would, and the turn's end publishes it with the turn's others. The
    ; connection counts the deferral before ha_collect, whose full list is published at once: an
    ; answer given then (a full ring's refusal) is only posted, and taken by the turn's end, when
    ; the connection already waits for it.
    mov     dword [r14 + exchange.state], X_DEFERRED
    or      dword [rbx + conn.flags], C_DEFERRED        ; nothing is read until the response comes (C_HELD)
    inc     dword [rbx + conn.deferred]
    mov     rdi, r12
    mov     rsi, r14
    call    ha_collect

    ; What the client sent behind it without waiting goes with it (struc ahead), as far as RFC 9112 9.3.2 lets a server work on
    ; requests side by side - "if they all have safe methods" -, as each is whole, a head alone, and the connection goes on
    ; behind it. What stops this - a head of which a part came, one to refuse, a content, a method that changes something, no more
    ; room - is the connection's next message once these are answered, and is looked at then as any other.
    mov     rax, [rbx + conn.message_end]
    cmp     rax, [rbx + conn.rlen]
    jae     .out                            ; nothing: as with nearly every client
    lea     rdx, [rbx + conn.request]
    call    .may_be_followed
    jnc     .out
    mov     rdi, r12
    xor     esi, esi
    call    ha_buffer_take
    test    rax, rax
    jz      .out                            ; no memory: one at a time, then
    mov     rbp, rax
    mov     [rbx + conn.ahead], rbp
    mov     [rbp + ahead.octets], rdx
    mov     [rbp + ahead.turn], r14         ; the first answer to leave is this one's
    mov     qword [rbp + ahead.first], 0
    mov     rax, [rbx + conn.message_end]
    mov     [rbp + ahead.end], rax
    lea     r14, [rbp + ahead.first]        ; where the next one's address goes
    lea     r15, [rbp + ahead.requests]     ; the next one
    mov     dword [rsp + P_MORE], HA_AHEAD_MAX - 1
    movdqu  xmm0, [r13 + server.limits]     ; all of them, but for how many records there is room for (below)
    movdqu  [rsp + P_LIMITS], xmm0
    movdqu  xmm0, [r13 + server.limits + 16]
    movdqu  [rsp + P_LIMITS + 16], xmm0
.ahead:
    ; Its records: as many as the server allows a request, or as fit in what is left of the buffer (one with more is refused here,
    ; and has the connection's whole array when its turn comes).
    mov     rdi, [rbx + conn.rbuf]
    mov     rsi, [rbx + conn.rlen]
    add     rdi, [rbp + ahead.end]
    sub     rsi, [rbp + ahead.end]
    jz      .ahead_over                     ; all that came is with the program
    lea     r9, [r15 + aheadreq.fields]
    mov     rax, rbp
    add     rax, [rbp + ahead.octets]
    sub     rax, r9
    sar     rax, 5
    jle     .ahead_over                     ; the buffer is full
    mov     ecx, [r13 + server.limits + httpasm_h1_limits.max_fields]
    mov     edx, HA_H1_DEFAULT_MAX_FIELDS
    test    ecx, ecx
    cmovz   ecx, edx
    cmp     eax, ecx
    cmova   eax, ecx
    mov     [rsp + P_LIMITS + httpasm_h1_limits.max_fields], eax
    mov     qword [rsp], 0                  ; the parser's resume point: each is read from its start
    lea     rdx, [rsp]
    lea     rcx, [rsp + P_LIMITS]
    lea     r8, [r15 + aheadreq.request]
    call    httpasm_h1_parse_request
    test    rax, rax
    jle     .ahead_over                     ; not whole yet, or refused
    lea     rdx, [r15 + aheadreq.request]
    call    .may_be_followed
    jnc     .ahead_over
    test    dword [r15 + aheadreq.request + httpasm_request.flags], HTTPASM_REQUEST_CONTENT_LENGTH | HTTPASM_REQUEST_CHUNKED
    jnz     .ahead_over
    ; It goes along: its exchange is what .ready makes of the connection's own, without a content.
    mov     rsi, [rbp + ahead.end]
    add     [rbp + ahead.end], rax
    mov     rdi, rbx
    call    ha_tls_early                    ; HTTPS: a head that began in 0-RTT data, as .parse_head says
    test    eax, eax
    jz      .ahead_not_early
    or      dword [r15 + aheadreq.request + httpasm_request.flags], HTTPASM_REQUEST_EARLY_DATA
.ahead_not_early:
    xor     eax, eax
    mov     [r15 + aheadreq.answer], rax
    mov     [r15 + aheadreq.next], rax
    mov     [r15 + exchange.flow], rax
    mov     ecx, [rbx + conn.exchange + exchange.client]
    mov     [r15 + exchange.client], ecx    ; (one connection, one client)
    mov     [r15 + exchange.conn], rbx
    mov     dword [r15 + exchange.state], X_DEFERRED
    mov     [r15 + exchange.trailer_count], eax
    mov     [r15 + exchange.body_length], rax
    mov     [r15 + exchange.stream], rax
    mov     dword [r15 + exchange.kind], EK_TCP
    mov     rcx, [rbx + conn.rbuf]
    add     rcx, [rbp + ahead.end]
    mov     [r15 + exchange.body], rcx      ; (a valid pointer all the same: httpasm_exchange_body)
    lea     rcx, [r15 + aheadreq.request]
    mov     [r15 + exchange.request], rcx
    mov     ecx, [rcx + httpasm_request.field_count]
    shl     rcx, 5
    lea     rcx, [r15 + rcx + aheadreq.fields]
    mov     [r15 + exchange.trailers], rcx
    mov     [r14], r15
    lea     r14, [r15 + aheadreq.next]
    mov     r15, rcx                        ; the next one: behind its records
    dec     dword [rsp + P_MORE]
    jnz     .ahead
.ahead_over:
    mov     r14, [rbp + ahead.first]
    test    r14, r14
    jz      .ahead_none
    ; How many there are says how much each one's answer may have of what they leave of the buffer (exchange.room).
    mov     eax, [rbp + ahead.octets]
    add     eax, ebp
    sub     eax, r15d                       ; (what is left: no buffer is as large as 4 GiB, so the low halves tell)
    mov     ecx, HA_AHEAD_MAX - 1
    sub     ecx, [rsp + P_MORE]
    xor     edx, edx
    div     ecx
    and     eax, -16
    mov     ecx, HA_AHEAD_ROOM
    cmp     eax, ecx
    cmova   eax, ecx
    xor     ecx, ecx
    cmp     eax, HA_AHEAD_ROOM_LEAST
    cmovb   eax, ecx
    mov     ebp, eax
.ahead_next:
    mov     [r14 + exchange.room], r15
    mov     [r14 + exchange.room_octets], ebp
    add     r15, rbp
    mov     rsi, r14
    mov     r14, [r14 + aheadreq.next]
    inc     dword [rbx + conn.deferred]     ; (counted before ha_collect, as above)
    mov     rdi, r12
    call    ha_collect
    test    r14, r14
    jnz     .ahead_next
    jmp     .out
.ahead_none:
    mov     rdi, rbx                        ; none went along
    call    ha_ahead_free
    jmp     .out
; .may_be_followed: whether what comes behind a request may be handed over beside it: its method is safe (RFC 9110 9.2.1), and the
; connection goes on behind its answer. A local call. In: rdx = the request. Out: CF set when it may. Clobbers rcx, r8.
.may_be_followed:
    test    dword [rdx + httpasm_request.flags], HTTPASM_REQUEST_KEEP_ALIVE
    jz      .not_followed                   ; (a test leaves CF clear)
    movzx   ecx, word [rdx + httpasm_request.method_id]     ; (0 to 9; 0, a method the parser does not know, is not safe)
    mov     r8d, P_SAFE_METHODS
    bt      r8d, ecx
.not_followed:
    ret
; .owed: the message is not whole, so its client owes the rest: the clock for that runs from here on, unless it does already. What comes whole in one read, as nearly every request does, starts
; none. A content that is behind a head begins as that ends, however late in the head's time that is, and has the octets that came with it counted. Nothing of this while an earlier answer waits for the
; client, or the handshake lasts: what runs then is not to be touched, and what follows it knows that a content has begun (ha_clock_goes_on). A local call. Clobbers every caller-saved register.
.owed:
    cmp     dword [rbx + conn.clock], CK_ANSWER
    jae     .owed_runs
    mov     esi, CK_BODY
    cmp     dword [rbx + conn.state], CS_HEAD
    jne     .owed_known
    ; A head begins with its first octet. The empty lines that may stand in front of it (RFC 9112 2.2) are no part of it: a client that sends nothing else idles.
    mov     rax, [rbx + conn.rbuf]
    mov     rcx, [rbx + conn.rlen]
.owed_line:
    cmp     byte [rax], 13
    je      .owed_empty
    cmp     byte [rax], 10
    jne     .owed_head
.owed_empty:
    inc     rax
    dec     rcx
    jnz     .owed_line
    ret
.owed_head:
    mov     esi, CK_HEAD
.owed_known:
    cmp     [rbx + conn.clock], esi
    je      .owed_runs
    mov     rdi, rbx
    call    ha_clock_start
    cmp     dword [rbx + conn.state], CS_HEAD
    je      .owed_runs
    mov     rax, [rbx + conn.rlen]
    sub     rax, [rbx + conn.head_length]
    mov     [rbx + conn.moved], rax
.owed_runs:
    ret

.h2:
    ; An HTTP/2 connection: the engine takes the input (h2.asm), with the same contract.
    mov     rdi, rbx
    call    ha_h2_process
    jmp     .return

.need_more:
    call    .owed
    ; The input is full and the message is not complete: grow it (the parsers refuse heads over
    ; their limit with 431 before this grows without end).
    mov     rax, [rbx + conn.rlen]
    cmp     rax, [rbx + conn.rcap]
    jb      .out
    mov     rdi, rbx
    lea     rsi, [rax + rax]
    call    input_reserve
    test    eax, eax
    jnz     .no_memory
    jmp     .out
.too_large:
    mov     rdi, rbx
    mov     esi, 413
    call    error_response
    jmp     .out
.bad_request:
    mov     rdi, rbx
    mov     esi, 400
    call    error_response
    jmp     .out
.no_memory:
    mov     rdi, rbx
    mov     esi, 503
    call    error_response
    jmp     .out
.stopped:
    test    dword [rbx + conn.flags], C_LOAN
    jnz     .pressure                       ; lent content is to leave before anything is answered behind it
.out:
    xor     eax, eax
    jmp     .return
.pressure:
    mov     eax, 1
.return:
    add     rsp, P_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_ahead_answered: an answer for a connection whose requests were handed over together (conn.ahead). It goes into the output when
; its request's turn has come, and those that came before it and are next follow; one whose turn has not come waits in its
; request's place. Behind the last one the connection goes on with what its input holds then, as behind any answer.
;   An answer that closes the connection, or that there is no memory for, is the last one that leaves: nothing may follow it, so
; those behind it are let go of as they come. The connection ends at once, as behind any such answer (RFC 9112 9.6), and keeps its
; input until they all came: their requests lie in it, and are the program's until then.
;   Behind one whose content was lent none follows before that has left: the turn stays its own until then, and goes on in ha_ahead_goes_on.
;   Nor does any behind one that comes in parts before the last of these is there (parts.asm): then ha_ahead_written goes on.
;   In: rdi = conn (open: no zombie; conn.deferred counted down), rsi = the completion (never in the worker's spare room: a ring's exchange is
;   never an upstream's). Out: eax = 0: the completion is the caller's, as every other; 1: it waits, and is the connection's
;   (ha_ahead_free). Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_ahead_answered:function hidden (ha_ahead_answered.end - ha_ahead_answered)
align 16
ha_ahead_answered:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, 8                          ; four pushes + 8: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + conn.ahead]
    mov     r13, rsi
    xor     r14d, r14d                      ; 1: r13 is one that had waited, a block of malloc's, and ours to free
    test    dword [rbx + conn.flags], C_CLOSE_AFTER | C_DRAINING
    jnz     .unwanted                       ; behind the last one that leaves. (Without this look it would wait for its turn, which does
                                            ; not come any more, and be freed with the connection, two seconds later at the most.)
    mov     rax, [r13 + completion.exchange]
    cmp     rax, [r12 + ahead.turn]
    je      .write
    mov     [rax + aheadreq.answer], r13    ; (never the connection's own exchange, whose turn was the first)
    mov     eax, 1
    jmp     .out
.write:
    mov     rdi, rbx
    mov     rsi, r13
    call    ha_conn_append
    or      eax, [r13 + completion.close]
    mov     [rsp], eax                      ; not 0: no answer leaves behind this one
    test    r14d, r14d
    jz      .written
    mov     rdi, r13
    call    free wrt ..plt
.written:
    cmp     dword [rsp], 0
    jne     .last
    test    dword [rbx + conn.flags], C_LOAN
    jnz     .taken                          ; its content is still to leave
.turn:
    ; Whose turn is it now? The first of the others' behind the connection's own.
    mov     rax, [r12 + ahead.turn]
    mov     rdx, [r12 + ahead.first]
    lea     rcx, [rbx + conn.exchange]
    cmp     rax, rcx
    je      .next
    mov     rdx, [rax + aheadreq.next]
.next:
    test    rdx, rdx
    jz      .over
    mov     [r12 + ahead.turn], rdx
    mov     r13, [rdx + aheadreq.answer]
    test    r13, r13
    jz      .not_whole
    mov     qword [rdx + aheadreq.answer], 0
    mov     r14d, [r13 + completion.lent]
    xor     r14d, 1
    jmp     .write
.not_whole:
    ; Still with the program, which may have given parts of it by now.
    mov     rdi, rbx
    mov     rsi, rdx
    call    ha_parts_write
    dec     eax
    js      .taken                          ; (more is to come)
    mov     [rsp], eax
    jmp     .written
.unwanted:
    mov     rdi, [r13 + completion.loan]
    mov     rsi, [rbx + conn.worker]
    call    ha_loan_over
    jmp     .dropped
.last:
    or      dword [rbx + conn.flags], C_CLOSE_AFTER
    mov     rdi, rbx                        ; the programs that still work on those behind it hear that nobody will have their answers
    mov     esi, 1
    call    ha_exchanges_gone
.dropped:
    cmp     dword [rbx + conn.deferred], 0
    jne     .taken                          ; (those that came and waited are freed with the buffer)
.over:
    ; The program has none of them any more: they leave the input together.
    mov     rax, [r12 + ahead.end]
    mov     [rbx + conn.message_end], rax
    mov     rdi, rbx
    call    ha_ahead_free
    and     dword [rbx + conn.flags], ~(C_DEFERRED | C_HELD)
    mov     rdi, rbx
    call    ha_conn_finish
    mov     rdi, rbx
    call    ha_set_interest                 ; reading resumes
.taken:
    xor     eax, eax
.out:
    add     rsp, 8
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_ahead_goes_on: the content that was lent to one of those answers has left (ha_loan_left): the next one's turn has come, and it follows if it
; is there, as far as any do.
;   In: rdi = conn (conn.ahead; no C_CLOSE_AFTER, C_LOAN taken off). Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_ahead_goes_on:function hidden (ha_ahead_goes_on.end - ha_ahead_goes_on)
align 16
ha_ahead_goes_on:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, 8                          ; ha_ahead_answered's frame, whose end this has
    mov     rbx, rdi
    mov     r12, [rbx + conn.ahead]
    jmp     ha_ahead_answered.turn
.end:

; -----------------------------------------------------------------------------
; ha_ahead_written: one of those answers that came in parts is in the output, all of it (parts.asm, ha_parts_go): the next one's turn has come, unless its content is still to leave, or none may follow it.
; ha_ahead_dropped: the last word of one came behind the last answer that leaves: once all of them are there the connection is done with them.
;   In: rdi = conn (conn.ahead); ha_ahead_written: esi = 1: no answer leaves behind this one, else 0. Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_ahead_written:function hidden (ha_ahead_written.end - ha_ahead_written)
align 16
ha_ahead_written:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, 8                          ; ha_ahead_answered's frame, whose end these have
    mov     rbx, rdi
    mov     r12, [rbx + conn.ahead]
    mov     [rsp], esi
    jmp     ha_ahead_answered.written
.end:

global ha_ahead_dropped:function hidden (ha_ahead_dropped.end - ha_ahead_dropped)
align 16
ha_ahead_dropped:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, 8
    mov     rbx, rdi
    mov     r12, [rbx + conn.ahead]
    jmp     ha_ahead_answered.dropped
.end:

; -----------------------------------------------------------------------------
; ha_ahead_free: the buffer of the requests that were handed over together goes back to the worker, and the answers that waited in it for
; a turn that never came with it, or to the allocator where they had no room there. What was lent to them is over, and so is what they had beside
; that (exchange.flow), with the parts that wait in it.
;   In: rdi = conn (the program has none of those requests any more). Nothing without such a buffer. Clobbers every caller-saved
;   register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_ahead_free:function hidden (ha_ahead_free.end - ha_ahead_free)
align 16
ha_ahead_free:
    cmp     qword [rdi + conn.ahead], 0
    je      .none
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     r13, [rdi + conn.worker]
    mov     r12, [rdi + conn.ahead]
    mov     qword [rdi + conn.ahead], 0
    mov     rbx, [r12 + ahead.first]
.request:
    test    rbx, rbx
    jz      .give
    cmp     qword [rbx + exchange.flow], 0
    jne     .in_parts
.in_one:
    mov     rdx, [rbx + aheadreq.answer]
    mov     rbx, [rbx + aheadreq.next]
    test    rdx, rdx
    jz      .request                        ; as nearly always
    mov     rdi, [rdx + completion.loan]
    mov     rsi, r13
    call    ha_loan_over                    ; (keeps rdx)
    mov     rdi, rdx
    cmp     dword [rdi + completion.lent], 0
    jne     .request
    call    free wrt ..plt
    jmp     .request
.in_parts:
    mov     rdi, rbx
    mov     rsi, r13
    call    ha_parts_drop
    mov     rdi, [rbx + exchange.flow]
    call    ha_flow_over
    jmp     .in_one
.give:
    mov     rdi, r13
    mov     rsi, r12
    mov     rdx, [r12 + ahead.octets]
    call    ha_buffer_give
    pop     r13
    pop     r12
    pop     rbx
.none:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_conn_finish: the current message is answered. Its octets leave the input (what follows
; moves to the front), the head parser starts over, and so does the clock of the next
; request. A request that does not persist the connection was answered with a
; closing response (C_CLOSE_AFTER), so nothing more is parsed; where the connection lingers behind one
; already (C_DRAINING: ha_ahead_answered), its clock is the linger's, and stays. HTTPS: the 0-RTT mark moves down
; with the octets that left (ha_tls_consumed), so a later request is judged by its own start. What the exchange had beside its
; request and a whole answer is over (exchange.flow).
;   In: rdi = conn. Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_conn_finish:function hidden (ha_conn_finish.end - ha_conn_finish)
align 16
ha_conn_finish:
    push    rbx
    mov     rbx, rdi
    mov     rsi, [rbx + conn.message_end]
    call    ha_tls_consumed                 ; HTTPS: the 0-RTT mark moves down with the message
    mov     rdx, [rbx + conn.message_end]
    mov     rcx, [rbx + conn.rlen]
    sub     rcx, rdx                        ; the octets after the message
    mov     [rbx + conn.rlen], rcx
    jz      .moved
    mov     rdi, [rbx + conn.rbuf]
    lea     rsi, [rdi + rdx]
    rep     movsb
.moved:
    xor     eax, eax
    mov     [rbx + conn.scan_from], rax
    mov     [rbx + conn.head_length], rax
    mov     [rbx + conn.body_end], rax
    mov     [rbx + conn.message_end], rax
    mov     dword [rbx + conn.state], CS_HEAD
    mov     dword [rbx + conn.exchange + exchange.state], X_IDLE
    mov     dword [rbx + conn.exchange + exchange.trailer_count], 0
    mov     rdi, [rbx + conn.exchange + exchange.flow]
    test    rdi, rdi
    jnz     .flow
.next:
    mov     rdi, rbx
    mov     esi, CK_IDLE
    pop     rbx
    jmp     ha_clock_start                  ; (a tail call)
.flow:
    mov     [rbx + conn.exchange + exchange.flow], rax
    call    ha_flow_over
    jmp     .next
.end:
