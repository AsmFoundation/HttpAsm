; =============================================================================
; tls.asm - HTTPS on the driver (M2 step 5): each connection's TLS layer between its socket and
; the HTTP layers, on both backends, when the server's options carry a TLS configuration - TLS
; 1.3, or (M3 step 9) TLS 1.2 when the peer speaks no more: the engine negotiates the version, and
; this layer is the same for both but for a TLS 1.2 record's larger overhead and bound
; (driver.inc's TLS_RECORD_MAX and TLS_IN_SIZE) and a TLS 1.2 key's end (tls_fill).
;
; The HTTP layers do not change: they parse plaintext in rbuf and write plaintext into wbuf, as on
; cleartext. Only the socket's side of the buffers changes (driver.inc's struc tlsc):
;   - reading: the socket's octets land in tlsc.tin; ha_tls_read takes the records from it
;     (httpasm_tls13_receive opens each in place) and copies their plaintext into rbuf's room,
;     keeping the rest of a record (tlsc.pt) for the next call. It reads like a recv: a full
;     input stops it, so the HTTP layers' limits (431, 413) and back-pressure hold as they do on
;     cleartext, and no record's plaintext can make the input grow by itself;
;   - writing: ha_tls_flush copies what the engine's output queued (its flights, alerts,
;     KeyUpdates, tickets) into tlsc.tout, and seals wbuf's plaintext straight into tout behind
;     it, whole records of up to 2^14 octets (httpasm_tls13_send_to: no copy, and records not
;     cut to the output span the engine's memory leaves; M2 step 6g); the socket sends from
;     tout: io_uring's SEND reads it in place, and the engine's own output span is compacted by
;     httpasm_tls13_output_done, so it is never what a SEND in flight reads. While a large
;     answer waits, tout is a buffer of four records (TLS_OUT_BULK, tls_out), so a send takes
;     64 KiB.
; Both are the worker's (buffers.asm): tin from a read until its records were taken in, tout from
; the first octet for the socket until the last one left. So an idle connection has neither.
; The protocol is the handshake's: ALPN "h2" makes HTTP/2 (the connection must open with its
; preface: RFC 9113 3.4), "http/1.1" or none HTTP/1.1 (RFC 9113 3.3: no HTTP/2 over TLS without
; ALPN), where the configuration has it. 0-RTT data, when the configuration takes it, reaches the HTTP layers before the
; handshake ends, and the requests whose heads began in it carry HTTPASM_REQUEST_EARLY_DATA
; (RFC 8470): tlsc.early_end marks the input's octets that came early, moved down as messages
; leave the input (ha_tls_consumed). A closing response sends close_notify before the FIN; the
; peer's close_notify ends the input as a FIN does; a failure sends its alert and closes.
; (2026-12-31) A client's certificate may be judged by the program (options.tls_judge: tls_ask). The connection waits for its word as for a
; deferred exchange's answer - nothing is read, nothing is handled, a close keeps its memory -, but within its handshake's window.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

extern httpasm_tls13_alpn                ; (the rest of the engine's: httpasm.inc)
extern ha_tls_forget_chain               ; engine.asm: (rdi = a connected server's connection), clobbers nothing
extern ha_notify_worker
extern ha_tls_alpn_find                  ; names.asm: (rdi, edx = a well-formed ALPN list, rsi = an entry) -> rax its place, or 0

section .rodata
s_http11:       db 8, "http/1.1"            ; as an ALPN list has it (RFC 7301 6)

section .text

; -----------------------------------------------------------------------------
; ha_tls_open: an accepted connection's TLS layer, under the server's configuration - or, with
;   the options' tls_select (phase G), the one it chose by the client's address (conn.peer_*,
;   which accept_all filled first; its NULL keeps the server's): one allocation (TLSC_SIZE and
;   TLS_ROOM; TLS_ALIGN-aligned), and for the handshake the memory that the chosen configuration asks for, a buffer of the
;   worker's (tlsc.memory: ha_tls_rest gives it back); the engine started on it (httpasm_tls13_server_init), conn.tls set. No buffer for
;   records yet (tin, tout and tout_capacity 0), and nothing goes out: the server waits for the ClientHello.
;   In: rdi = conn (its worker's server has .tls). Out: eax = 0; -ENOMEM; or -EINVAL when the
;   engine refused the configuration (edited since httpasm_server_create checked it, or one
;   tls_select returned that init never filled: the connection must close, nothing said).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_tls_open:function hidden (ha_tls_open.end - ha_tls_open)
align 16
ha_tls_open:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 16                         ; five pushes + 16: aligned; [rsp] the allocation
    mov     rbx, rdi
    mov     rax, [rbx + conn.worker]
    mov     rax, [rax + worker.server]
    mov     r12, [rax + server.tls]         ; the configuration
    ; (Phase G) The program's choice by the client's address, before anything is allocated: the
    ; chosen configuration's memory sizes the block. A call into the program's code on the
    ; worker: it is documented to be quick and thread-safe (httpasm_tls_select_fn).
    mov     rcx, [rax + server.tls_select]
    test    rcx, rcx
    jz      .chosen
    ; (2026-12-18, one address type everywhere) Every client is asked, either family, with its
    ; address as httpasm_exchange_peer reports it later (the connection's own, valid during the
    ; call); an IPv6 client went unasked before, served by the server's own configuration.
    mov     rdi, [rax + server.tls_select_context]
    lea     rsi, [rbx + conn.peer]
    call    rcx
    test    rax, rax
    cmovnz  r12, rax                        ; NULL: the server's own
.chosen:
    mov     rdi, [rbx + conn.worker]
    mov     rsi, [r12 + httpasm_tls13_server_config.memory]
    call    ha_buffer_take
    test    rax, rax
    jz      .no_memory
    mov     r14, rax                        ; the engine's memory,
    mov     r15, rdx                        ; and what the worker has to be told of it
    mov     edx, TLSC_SIZE + TLS_ROOM
    mov     rdi, rsp
    mov     esi, TLS_ALIGN
    call    posix_memalign wrt ..plt        ; (rdi = &block, rsi = alignment, rdx = octets)
    test    eax, eax
    jnz     .no_block
    mov     r13, [rsp]                      ; the block
    ; the header past the engine's connection zeroed (server_init zeroes the connection itself)
    lea     rdi, [r13 + httpasm_tls13_connection_size]
    xor     eax, eax
    mov     ecx, (tlsc_size - httpasm_tls13_connection_size) / 8
    rep     stosq
    mov     rdi, r13                        ; the engine's connection: the block's start
    mov     rsi, r12
    mov     rdx, r14                        ; its memory: so much of the buffer as it asks for, for what it has is wiped when it
    mov     rcx, [r12 + httpasm_tls13_server_config.memory] ; settles
    call    httpasm_tls13_server_init
    test    eax, eax
    jnz     .refused
    mov     [r13 + tlsc.memory], r14
    mov     [r13 + tlsc.memory_octets], r15
    mov     [rbx + conn.tls], r13
    mov     rax, [rbx + conn.worker]
    mov     rax, [rax + worker.server]
    cmp     qword [rax + server.tls_judge], 0
    je      .opened
    mov     rdi, r13                        ; who judges certificates also says who gets a ticket for the next time: a client that is refused
    call    httpasm_tls13_hold_tickets      ; must not have one (tls_ask)
.opened:
    xor     eax, eax
    jmp     .out
.refused:
    mov     rdi, r13
    call    free wrt ..plt
    mov     r13d, -EINVAL
    jmp     .give
.no_block:
    mov     r13d, -ENOMEM
.give:
    mov     rdi, [rbx + conn.worker]        ; (nothing was written into it)
    mov     rsi, r14
    mov     rdx, r15
    call    ha_buffer_give
    mov     eax, r13d
    jmp     .out
.no_memory:
    mov     eax, -ENOMEM
.out:
    add     rsp, 16
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_free: the connection's TLS layer gone: the engine's secrets wiped
;   (httpasm_tls13_wipe: its keys and secrets), the buffers given back that the connection still
;   holds (closed with records half read, or half sent; its engine's memory, when the handshake was not over or
;   the connection never settled), the block freed, conn.tls 0. Nothing when the connection has none - as an
;   upstream's, whose layers are upx.tls and go in ha_up_tls_free. Called as the connection's memory goes (ha_conn_free:
;   no event or io_uring operation names it any more, so no SEND still reads tout).
;   In: rdi = conn. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_tls_free:function hidden (ha_tls_free.end - ha_tls_free)
align 16
ha_tls_free:
    push    rbx
    push    r12
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    mov     rbx, [rdi + conn.tls]
    test    rbx, rbx
    jz      .out
    mov     qword [rdi + conn.tls], 0
    mov     r12, [rdi + conn.worker]
    mov     rdi, r12
    mov     rsi, [rbx + tlsc.tin]
    test    rsi, rsi
    jz      .no_tin
    mov     rdx, [rdi + worker.buffer_extra]
    add     rdx, HA_BUFFER_INITIAL
    call    ha_buffer_give                  ; (rdi kept)
.no_tin:
    mov     rdx, [rbx + tlsc.tout_capacity]
    test    rdx, rdx
    jz      .wipe
    mov     rsi, [rbx + tlsc.tout]
    call    ha_buffer_give
.wipe:
    mov     rdi, rbx
    call    httpasm_tls13_wipe              ; (its memory with it, wherever that is)
    mov     rsi, [rbx + tlsc.memory]
    test    rsi, rsi
    jz      .settled
    mov     rdi, r12
    mov     rdx, [rbx + tlsc.memory_octets]
    call    ha_buffer_give
.settled:
    mov     rdi, rbx
    call    free wrt ..plt
.out:
    add     rsp, 8
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_borrow: a server's connection gets a buffer for the records that its socket brings, if it has none (ha_read_borrow).
;   In: rdi = conn (with its TLS layer). Out: eax = 0, or -ENOMEM (it has none still). Clobbers the caller-saved registers. Keeps rbx,
;   rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_tls_borrow:function hidden (ha_tls_borrow.end - ha_tls_borrow)
align 16
ha_tls_borrow:
    mov     rax, [rdi + conn.tls]
    cmp     qword [rax + tlsc.tin], 0
    jne     .there
    push    rbx                             ; (aligned for the call)
    mov     rbx, rax
    mov     rdi, [rdi + conn.worker]
    mov     esi, TLS_IN_SIZE                ; (one of the first class: driver.inc sees to it)
    call    ha_buffer_take
    mov     [rbx + tlsc.tin], rax           ; (0 without memory, as it was)
    pop     rbx
    test    rax, rax
    jz      .no_memory
.there:
    xor     eax, eax
    ret
.no_memory:
    mov     eax, -ENOMEM
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_rest: the records' buffer back to the worker unless a record is in it: a part of one, or one whose plaintext the input had
;   no room for yet (tlsc.pt points into it then, and tin_len counts it). ha_conn_rest's part for HTTPS. Once the handshake is over the
;   engine's memory goes back as well: the engine moves what it still needs into the room behind the record (ha_tls_settle),
;   as soon as its last flight was taken for the socket. (One that cannot settle is asked at each of its drives: a few compares.)
;   In: rdi = conn (a server's, with its TLS layer). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_tls_rest:function hidden (ha_tls_rest.end - ha_tls_rest)
align 16
ha_tls_rest:
    mov     rax, [rdi + conn.tls]
    cmp     qword [rax + tlsc.memory], 0
    jne     .handshake
.records:
    cmp     qword [rax + tlsc.tin_len], 0
    jne     .out
    mov     rsi, [rax + tlsc.tin]
    test    rsi, rsi
    jz      .out
    mov     qword [rax + tlsc.tin], 0
    mov     rdi, [rdi + conn.worker]
    mov     rdx, [rdi + worker.buffer_extra]
    add     rdx, HA_BUFFER_INITIAL
    jmp     ha_buffer_give                  ; (a tail call)
.out:
    ret
.handshake:
    push    rdi                             ; (aligned for the calls)
    mov     rdi, rax                        ; the engine's connection: the block's start
    lea     rsi, [rax + TLSC_SIZE]
    mov     edx, TLS_ROOM
    call    ha_tls_settle
    mov     rdi, [rsp]
    test    eax, eax
    mov     rax, [rdi + conn.tls]
    jnz     .unsettled
    mov     rsi, [rax + tlsc.memory]
    mov     rdx, [rax + tlsc.memory_octets]
    mov     qword [rax + tlsc.memory], 0
    mov     rdi, [rdi + conn.worker]
    call    ha_buffer_give                  ; (wiped)
    mov     rdi, [rsp]
    mov     rax, [rdi + conn.tls]
.unsettled:
    add     rsp, 8
    jmp     .records
.end:

; -----------------------------------------------------------------------------
; tls_choose: the protocol, chosen once - at the handshake's end, or at the first early data
;   (0-RTT: the session's protocol, which the server took again) - from what ALPN chose: "h2"
;   sets TC_H2 (the connection stays HA_PROTO_UNKNOWN, so the HTTP layer requires HTTP/2's
;   preface: ha_conn_process), anything else or nothing makes it HTTP/1.1 at once (no h2c
;   prior knowledge over TLS: RFC 9113 3.3). TC_OPEN set: plaintext may reach the HTTP layers.
;   A client that offers no protocols speaks HTTP/1.1, and where the configuration has others and not that one it is not served: the
;   connection closes (C_CLOSE_AFTER) behind what the engine still has to say, with a close_notify.
;   In: rbx = conn, r12 = its tlsc. Called from a frame aligned at 16. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
tls_choose:
    sub     rsp, 24                         ; [rsp] the protocol's name (aligned: 8 + 24)
    or      dword [r12 + tlsc.flags], TC_OPEN
    ; A name without HTTP/3, on a server that has it: no answer of this connection offers it, as if one of them had before. (Known here and not
    ; before: the configuration is the one that serves the name which the client gave.)
    mov     rax, [r12 + httpasm_tls13_connection.config]
    test    dword [rax + httpasm_tls13_server_config.flags], HTTPASM_TLS_NO_ALT_SVC
    jz      .offers
    mov     dword [rbx + conn.advertised], 1
.offers:
    mov     rdi, r12
    mov     rsi, rsp
    call    httpasm_tls13_alpn              ; rax = the name's octets (0: none chosen)
    cmp     rax, 2
    jne     .h1
    mov     rcx, [rsp]
    cmp     word [rcx], 'h2'
    jne     .h1
    or      dword [r12 + tlsc.flags], TC_H2
    jmp     .out
.h1:
    mov     dword [rbx + conn.proto], HA_PROTO_H1
    test    rax, rax
    jnz     .out                            ; chosen, so the configuration has it
    mov     rax, [r12 + httpasm_tls13_connection.config]    ; (the one that serves the name which the client gave: the SNI callback's choice)
    mov     edx, [rax + httpasm_tls13_server_config.alpn_length]
    test    edx, edx
    jz      .out                            ; it has none: HTTP/1.1 is all that such a server speaks
    mov     rdi, [rax + httpasm_tls13_server_config.alpn]
    lea     rsi, [rel s_http11]
    call    ha_tls_alpn_find
    test    rax, rax
    jnz     .out
    or      dword [rbx + conn.flags], C_CLOSE_AFTER
.out:
    add     rsp, 24
    ret

; -----------------------------------------------------------------------------
; tls_ask: a client showed a certificate, and proved that it holds its key: the program is asked what it thinks of it (options.tls_judge), once, before
;   anything more of the client's is read. Over TLS 1.2 that is inside the handshake, whose last messages are not taken yet (the engine's
;   AUTHENTICATED); over TLS 1.3 right behind it (CONNECTED), for the certificate comes with the client's last flight.
;   Nobody is asked where the server has nobody to ask, about a client that showed none, and about a session that goes on: a client gets the ticket
;   for one by the program's word alone (HTTPASM_TLS_TICKETS), so where the call itself says yes there is none.
;   The connection waits before the program hears of the question: it may answer from another thread before this one is back. Its answer comes
;   through the worker's queue in any case (httpasm_tls_answer; ha_tls_answered), unless the call itself says it.
;   Without memory for the question the client is refused: nobody could judge it.
;   In: rbx = conn, r12 = its tlsc. Called from a frame aligned at 16. Out: eax = 0: go on; 1: take nothing more, for the word is still to come
;   (TC_HELD), or the client was refused (TC_FAILED). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
tls_ask:
    mov     rax, [rbx + conn.worker]
    mov     rax, [rax + worker.server]
    cmp     qword [rax + server.tls_judge], 0
    je      .nobody
    test    dword [r12 + tlsc.flags], TC_ASKED
    jnz     .nobody                         ; (inside a TLS 1.2 handshake, which is over now)
    push    r13                             ; (aligned for the calls)
    mov     rdi, r12
    xor     esi, esi
    xor     edx, edx
    call    httpasm_tls13_peer_certificates
    test    eax, eax
    jle     .accepted                       ; none asked for, or none shown
    or      dword [r12 + tlsc.flags], TC_ASKED
    mov     edi, 1
    mov     esi, tlsq_size
    call    calloc wrt ..plt
    mov     esi, HTTPASM_TLS_ALERT_INTERNAL_ERROR
    test    rax, rax
    jz      .refused
    mov     r13, rax
    mov     dword [r13 + tlsq.posted + completion.kind], EK_TLS
    mov     [r13 + tlsq.posted + completion.conn], rbx
    or      dword [rbx + conn.flags], C_DEFERRED
    inc     dword [rbx + conn.deferred]
    or      dword [r12 + tlsc.flags], TC_HELD
    mov     rax, [rbx + conn.worker]
    mov     rax, [rax + worker.server]
    mov     rdi, [rax + server.tls_judge_context]
    mov     rsi, r13
    mov     rdx, r12
    mov     rcx, [r12 + httpasm_tls13_connection.config]
    call    [rax + server.tls_judge]
    test    eax, eax
    js      .waits
    ; It said so at once, and nobody else has the question.
    and     dword [rbx + conn.flags], ~C_DEFERRED
    dec     dword [rbx + conn.deferred]
    and     dword [r12 + tlsc.flags], ~TC_HELD
    mov     rdi, r13
    mov     r13d, eax
    call    free wrt ..plt
    test    r13d, r13d
    jz      .accepted
    mov     esi, r13d
.refused:
    mov     rdi, r12
    call    tls_refuse
.waits:
    pop     r13
    mov     eax, 1
    ret
.accepted:
    pop     r13
.nobody:
    xor     eax, eax
    ret

; tls_refuse: the connection fails with an alert of the program's (TC_FAILED: the drive sends it and closes). A number that is no alert is internal_error's: a
; client that was refused does not come in because the program misspoke. In: rdi = the tlsc, esi = the alert. Called from a frame aligned at 16.
; Clobbers the caller-saved registers.
align 16
tls_refuse:
    push    rdi                             ; (aligned for the call)
    or      dword [rdi + tlsc.flags], TC_FAILED
    call    httpasm_tls13_abort
    test    eax, eax
    jz      .out
    mov     rdi, [rsp]
    mov     esi, HTTPASM_TLS_ALERT_INTERNAL_ERROR
    call    httpasm_tls13_abort
.out:
    pop     rdi
    ret

; -----------------------------------------------------------------------------
; ha_tls_answered: what the program said of a client's certificate came to its connection's worker (handle_completions, which drives the connection
;   behind this and frees the question). What the program keeps with the connection is the connection's from here on, whatever became of its client,
;   so that connection_end gives it back in any case. A client that went meanwhile left a zombie, which goes now. A refused one's alert waits for the
;   drive. One that may go on has all of its time for what it says next: the program's is not its own. Over TLS 1.2 that is the handshake's last flight. Over TLS 1.3 its handshake is
;   over, so its protocol is chosen here, and an HTTP/2 client gets our SETTINGS with the drive: until now it has heard nothing of HTTP's.
;   In: rdi = the question (struc tlsq). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_tls_answered:function hidden (ha_tls_answered.end - ha_tls_answered)
align 16
ha_tls_answered:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     r13, rdi
    mov     rbx, [r13 + tlsq.posted + completion.conn]
    mov     rax, [r13 + tlsq.kept]
    mov     [rbx + conn.kept], rax
    dec     dword [rbx + conn.deferred]
    test    dword [rbx + conn.flags], C_ZOMBIE
    jnz     .gone
    mov     r12, [rbx + conn.tls]
    and     dword [rbx + conn.flags], ~(C_DEFERRED | C_HELD)
    and     dword [r12 + tlsc.flags], ~TC_HELD
    mov     esi, [r13 + tlsq.alert]
    test    esi, esi
    jnz     .refused
    test    dword [r13 + tlsq.flags], HTTPASM_TLS_TICKETS
    jz      .tickets_done
    mov     rdi, r12
    call    httpasm_tls13_give_tickets
    test    eax, eax
    jnz     .failed                         ; (the random source: the connection failed with it)
.tickets_done:
    mov     rdi, r12
    call    httpasm_tls13_version
    cmp     eax, 0x0303
    je      .handshake                      ; TLS 1.2, whose handshake is not over: its ticket needs the certificates still, and such a connection never settles
    test    dword [r13 + tlsq.flags], HTTPASM_TLS_FORGET
    jz      .open
    mov     rdi, r12
    call    ha_tls_forget_chain
.open:
    call    tls_choose
    mov     rdi, rbx
    call    ha_clock_goes_on
    jmp     .out
.handshake:
    mov     rdi, rbx
    mov     esi, CK_HANDSHAKE
    call    ha_clock_set
    jmp     .out
.refused:
    mov     rdi, r12
    call    tls_refuse
    jmp     .out
.failed:
    or      dword [r12 + tlsc.flags], TC_FAILED
    jmp     .out
.gone:
    mov     rsi, [rbx + conn.worker]
    dec     qword [rsi + worker.zombies]
    mov     rdi, rbx
    call    ha_conn_release                 ; (the only answer that was owed on it: no request came before this one)
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_tls_answer(httpasm_tls_question *question, uint32_t alert, uint32_t flags, void *state)
;   What the program thinks of a client's certificate (httpasm.h), from any thread, once: posted to the connection's worker as an exchange's answer is, in the
;   question's own memory. (The worker of a connection over QUIC as well: EK_TLS_QUIC.) Returns 0; -EINVAL for an alert above 255 or an unknown flag, the question
;   open as before. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_tls_answer:function (httpasm_tls_answer.end - httpasm_tls_answer)
align 16
httpasm_tls_answer:
    cmp     esi, 255
    ja      .invalid
    test    edx, ~(HTTPASM_TLS_FORGET | HTTPASM_TLS_TICKETS)
    jnz     .invalid
    mov     [rdi + tlsq.alert], esi
    mov     [rdi + tlsq.flags], edx
    mov     [rdi + tlsq.kept], rcx
    mov     rdx, rdi                        ; the completion: the question's start
    mov     rcx, [rdi + tlsq.posted + completion.conn]
    mov     rax, [rcx + qconn.worker]       ; (a qconn's first member; of a conn it is something else, and not used)
    mov     rdi, [rcx + conn.worker]
    cmp     dword [rdx + tlsq.posted + completion.kind], EK_TLS_QUIC
    cmove   rdi, rax
.push:
    mov     rax, [rdi + worker.queue]
    mov     [rdx + completion.next], rax
    lock cmpxchg [rdi + worker.queue], rdx
    jnz     .push
    sub     rsp, 8                          ; (aligned for the call)
    call    ha_notify_worker
    add     rsp, 8
    xor     eax, eax
    ret
.invalid:
    mov     eax, -EINVAL
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_read: plaintext into the input's room, as a recv would put it there: first the rest of
;   the last record (tlsc.pt), then the records tin holds, one at a time (httpasm_tls13_receive,
;   opened in place), until the input is full, tin holds no whole record (the partial one moves
;   to tin's start), or the engine reports the peer's close_notify or a failure (TC_PEER_CLOSED,
;   TC_FAILED: the alert is in its output), or (M3 step 9d) a refused renegotiation on an HTTP/2
;   connection (ha_h2_renegotiation: RFC 9113 9.2.1's connection error, C_CLOSE_AFTER). The
;   handshake's records go to the engine, its
;   flights to its output (ha_tls_flush sends them); CONNECTED, or early data first, chooses the
;   protocol (tls_choose), and CONNECTED begins a new window. Plaintext that came in 0-RTT data moves tlsc.early_end to the input's
;   end. A record whose plaintext would pass the input's room is taken whole all the same: its
;   rest waits in tlsc.pt (in tin, which is not compacted while it does). The input is borrowed for the first plaintext
;   there is (a handshake's records bring none); without memory for it the connection ends, since
;   what its peer said can never be read: C_CLOSE_AFTER, its close_notify first. A client's certificate stops it until the program has judged it
;   (tls_ask): the records behind it stay where they are.
;   In: rdi = conn (with its TLS layer). Out: eax = 1 when something moved (octets copied, the
;   protocol chosen, the peer's end, a failure, a renegotiation's connection error), 0 when
;   nothing could. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
R_EVENT         equ 0                       ; httpasm_tls13_event (32)
R_MOVED         equ 32
R_FRAME         equ 40                      ; four pushes + 40 + the return address: aligned

global ha_tls_read:function hidden (ha_tls_read.end - ha_tls_read)
align 16
ha_tls_read:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, R_FRAME
    mov     rbx, rdi
    mov     r12, [rbx + conn.tls]
    mov     dword [rsp + R_MOVED], 0
.plaintext:
    mov     r13, [r12 + tlsc.pt_len]
    test    r13, r13
    jz      .record
    mov     rdi, rbx
    call    ha_input_borrow                 ; (nothing with one)
    test    eax, eax
    jnz     .no_memory
    mov     rcx, [rbx + conn.rcap]
    sub     rcx, [rbx + conn.rlen]          ; the input's room
    jz      .done                           ; full: the HTTP layers make room (or refuse) first
    cmp     r13, rcx
    cmova   r13, rcx                        ; what fits
    mov     rdi, [rbx + conn.rbuf]
    add     rdi, [rbx + conn.rlen]
    mov     rsi, [r12 + tlsc.pt]
    mov     rcx, r13
    rep     movsb
    mov     [r12 + tlsc.pt], rsi
    sub     [r12 + tlsc.pt_len], r13
    add     [rbx + conn.rlen], r13
    INPUT_PROGRESS rbx, r13                 ; (counted here, where it is known how many octets the records hold)
    mov     dword [rsp + R_MOVED], 1
    test    dword [r12 + tlsc.flags], TC_EARLY
    jz      .plaintext
    mov     rax, [rbx + conn.rlen]
    mov     [r12 + tlsc.early_end], rax     ; the input up to here came in 0-RTT data
    cmp     qword [r12 + tlsc.pt_len], 0
    jne     .plaintext
    and     dword [r12 + tlsc.flags], ~TC_EARLY
    jmp     .plaintext
.record:
    test    dword [r12 + tlsc.flags], TC_FAILED | TC_PEER_CLOSED | TC_HELD
    jnz     .done                           ; nothing more is taken (after close_notify, records
                                            ; are not read: RFC 9846 6.1)
    mov     rsi, [r12 + tlsc.tin]
    mov     rax, [r12 + tlsc.tin_off]
    mov     rdx, [r12 + tlsc.tin_len]
    sub     rdx, rax                        ; the ciphertext not taken yet
    jz      .empty
    add     rsi, rax
    mov     rdi, r12                        ; the engine's connection: the block's start
    lea     rcx, [rsp + R_EVENT]
    call    httpasm_tls13_receive
    test    rax, rax
    jz      .partial                        ; no whole record yet
    js      .failed
    add     [r12 + tlsc.tin_off], rax
    mov     eax, [rsp + R_EVENT + httpasm_tls13_event.kind]
    cmp     eax, HTTPASM_TLS_EVENT_DATA
    je      .data
    cmp     eax, HTTPASM_TLS_EVENT_EARLY_DATA
    je      .early
    cmp     eax, HTTPASM_TLS_EVENT_CONNECTED
    je      .connected
    cmp     eax, HTTPASM_TLS_EVENT_CLOSED
    je      .closed
    cmp     eax, HTTPASM_TLS_EVENT_AUTHENTICATED
    je      .authenticated
    ; NONE: a handshake message, a KeyUpdate, .... (M3
    ; step 9d) A renegotiation the engine refused (a TLS 1.2 ClientHello after the handshake: its
    ; warning no_renegotiation queued) is HTTP/2's connection error (RFC 9113 9.2.1: PROTOCOL_ERROR):
    ; the GOAWAY, or a silent close before HTTP/2 began, and no record after it is read. Under
    ; HTTP/1.1 the warning was all (RFC 5746 4.4: the connection goes on)
    test    dword [rsp + R_EVENT + httpasm_tls13_event.flags], HTTPASM_TLS_EVENT_RENEGOTIATION
    jz      .record
    test    dword [r12 + tlsc.flags], TC_H2
    jz      .record
    mov     rdi, rbx
    call    ha_h2_renegotiation             ; (C_CLOSE_AFTER either way: ha_conn_process answers
    mov     dword [rsp + R_MOVED], 1        ;  nothing more, the flush closes)
    jmp     .done
.early:
    or      dword [r12 + tlsc.flags], TC_EARLY
.data:
    test    dword [r12 + tlsc.flags], TC_OPEN
    jnz     .data_open
    call    tls_choose                      ; 0-RTT before CONNECTED: the session's protocol
    mov     dword [rsp + R_MOVED], 1
.data_open:
    mov     rax, [rsp + R_EVENT + httpasm_tls13_event.data]
    mov     [r12 + tlsc.pt], rax
    mov     rax, [rsp + R_EVENT + httpasm_tls13_event.length]
    mov     [r12 + tlsc.pt_len], rax
    jmp     .plaintext
.authenticated:
    ; TLS 1.2's client proved its certificate, inside the handshake. (After one nobody asks for a certificate here.)
    call    tls_ask
    test    eax, eax
    jz      .record
    jmp     .judged
.connected:
    test    dword [r12 + tlsc.flags], TC_OPEN
    jnz     .shaken                         ; chosen at the early data already
    mov     dword [rsp + R_MOVED], 1
    call    tls_ask                         ; TLS 1.3: the certificate came in the flight that ended the handshake
    test    eax, eax
    jnz     .judged                         ; (chosen once the program lets the client in: ha_tls_answered, which has the time go on as well)
    call    tls_choose
.shaken:
    ; The handshake has a time of its own, and so has what follows it: the client's first request, or what it began in 0-RTT data. (Until 2026-12-31 that had what the handshake
    ; left of the one window, and a client that had needed most of it was closed as idle right behind its Finished.)
    mov     rdi, rbx
    call    ha_clock_goes_on
    jmp     .record
.judged:
    ; Held, or refused. Where nothing is behind the record that was taken last, the buffer goes back meanwhile (ha_tls_rest).
    mov     rax, [r12 + tlsc.tin_off]
    cmp     rax, [r12 + tlsc.tin_len]
    je      .empty
    jmp     .done
.closed:
    or      dword [r12 + tlsc.flags], TC_PEER_CLOSED
    mov     dword [rsp + R_MOVED], 1
    ; (M3 step 9d) TLS 1.2's close_notify is answered at once: "The other party MUST respond
    ; with a close_notify alert of its own and close down the connection immediately, discarding
    ; any pending writes" (RFC 5246 7.2.1). Ours queued now, TC_CLOSING drops the plaintext not
    ; sealed yet (ha_tls_flush's .plain_done: answers to requests read before the close_notify
    ; included) and C_CLOSE_AFTER stops ha_conn_process and closes once ours went. TLS 1.3
    ; keeps its half-close: a close_notify ends the peer's direction alone (RFC 9846 6.1, which
    ; names this change from TLS 1.2), so the requests read before it are still answered
    mov     rdi, r12
    call    httpasm_tls13_version
    cmp     eax, 0x0303
    jne     .done
    mov     rdi, r12
    call    httpasm_tls13_close             ; (-1 when ours went already: nothing more goes)
    or      dword [r12 + tlsc.flags], TC_CLOSING
    or      dword [rbx + conn.flags], C_CLOSE_AFTER
    jmp     .done
.failed:
    or      dword [r12 + tlsc.flags], TC_FAILED
    mov     dword [rsp + R_MOVED], 1
    jmp     .done
.no_memory:
    or      dword [rbx + conn.flags], C_CLOSE_AFTER     ; (nothing moved: ha_conn_drive must not come back for more)
    jmp     .done
.partial:
    ; the next record is not whole: the records taken before it leave tin (their plaintext was
    ; all copied: .record runs only with tlsc.pt empty), and its octets move to tin's start
    mov     rdi, [r12 + tlsc.tin]
    mov     rax, [r12 + tlsc.tin_off]
    mov     rcx, [r12 + tlsc.tin_len]
    sub     rcx, rax
    mov     [r12 + tlsc.tin_len], rcx
    mov     qword [r12 + tlsc.tin_off], 0
    test    rax, rax
    jz      .done                           ; at the start already
    lea     rsi, [rdi + rax]
    rep     movsb                           ; (forward: the destination is below the source)
    jmp     .done
.empty:
    mov     qword [r12 + tlsc.tin_off], 0   ; everything taken: tin is empty
    mov     qword [r12 + tlsc.tin_len], 0
.done:
    mov     eax, [rsp + R_MOVED]
    add     rsp, R_FRAME
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; tls_fill: tout filled for the socket - the engine's output copied in (as much as fits; the
;   rest stays in the engine), and, while the engine's output is empty, wbuf's plaintext sealed
;   straight into tout behind it (httpasm_tls13_send_to, M2 step 6g: no copy out of the engine,
;   and whole records - one of up to 2^14 octets a call, sealed only when it fits whole, as a
;   record cut to tout's last octets would be a small one: tout goes to the socket first and the
;   next fill seals it whole) - until tout is full, both are empty, or the engine takes no more
;   plaintext (before our Finished, after our close_notify, after a failure: then the plaintext
;   waits, or is dropped by ha_tls_flush). Content that was lent goes behind it, sealed from where it lies: HTTP/1.1's a record at a
;   time, HTTP/2's in records of whole DATA frames. Without a tout, which means that nothing waits (tls_out), it does nothing.
;   (M3 step 9) A connected
;   connection whose engine takes no more for good - TLS 1.2's write key at AES-GCM's record
;   bound - is closed here: its close_notify queued, TC_CLOSING and C_CLOSE_AFTER set, so the
;   plaintext left is dropped and the connection ends instead of waiting forever.
;   In: rbx = conn, r12 = its tlsc; called from a frame aligned at 16. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
tls_fill:
    push    r13
    sub     rsp, 16                         ; one push + 16: aligned; [rsp] the output's address,
                                            ; then send_to's written
.move:
    mov     r13, [r12 + tlsc.tout_capacity]
    sub     r13, [r12 + tlsc.tout_len]      ; tout's room
    jz      .done
    mov     rdi, r12
    mov     rsi, rsp
    call    httpasm_tls13_output            ; rax = its octets, [rsp] where
    test    rax, rax
    jz      .seal
    cmp     rax, r13
    cmova   rax, r13                        ; what fits
    mov     r13, rax
    mov     rdi, [r12 + tlsc.tout]
    add     rdi, [r12 + tlsc.tout_len]
    mov     rsi, [rsp]
    mov     rcx, rax
    rep     movsb
    add     [r12 + tlsc.tout_len], r13
    mov     rdi, r12
    mov     rsi, r13
    call    httpasm_tls13_output_done
    jmp     .move
.seal:
    mov     rdx, [rbx + conn.wlen]
    sub     rdx, [rbx + conn.wsent]         ; the plaintext waiting
    test    dword [rbx + conn.flags], C_H2_LOANS
    jnz     .frames
.output:
    mov     rsi, [rbx + conn.wsent]
    mov     rdx, [rbx + conn.wlen]
    sub     rdx, rsi
    jz      .lent                           ; (none of the output's)
    add     rsi, [rbx + conn.wbuf]
.plaintext:                                 ; rsi[0..rdx)
    test    dword [r12 + tlsc.flags], TC_FAILED | TC_CLOSING
    jnz     .done
    ; one whole record (2^14 octets of data at most), sealed only when it fits whole - measured
    ; with either version's overhead at its larger (TLS_RECORD_MAX's: TLS 1.2's explicit nonce
    ; outweighs TLS 1.3's type octet), so a TLS 1.2 record is never cut short by 7 octets into
    ; one of 2^14 - 7 and one of 7; TLS 1.3's leaves those 7 unused
    mov     ecx, 16384
    cmp     rdx, rcx
    cmovb   rcx, rdx
    add     rcx, TLS_RECORD_MAX - 16384     ; the record's octets
    mov     r8, [r12 + tlsc.tout_capacity]
    sub     r8, [r12 + tlsc.tout_len]       ; tout's room
    cmp     r8, rcx
    jb      .done                           ; tout goes first; the next fill seals it whole
    mov     r8, rcx                         ; capacity: that record (a lower record_size_limit
                                            ; makes it several, as many as fit)
    mov     rcx, [r12 + tlsc.tout]
    add     rcx, [r12 + tlsc.tout_len]      ; out: after what tout holds
    mov     rdi, r12
    mov     r9, rsp                         ; written
    call    httpasm_tls13_send_to           ; rax = the plaintext it took, [rsp] the records' octets
    test    rax, rax
    jle     .sealed_none
    mov     rcx, [rsp]
    add     [r12 + tlsc.tout_len], rcx
    mov     rcx, [rbx + conn.wlen]
    cmp     rcx, [rbx + conn.wsent]
    je      .lent_sealed
    add     [rbx + conn.wsent], rax
    jmp     .move
.frames:
    ; HTTP/2's lent content, behind what is left of the output (rdx octets): as many whole frames as a record has room for, put together at the place that the record has
    ; for them and sealed there (ha_tls_place): so that content is copied once, as HTTP/1.1's is, and a client can use whatever it opens. An output that
    ; leaves a record no room worth having goes by itself.
    test    dword [r12 + tlsc.flags], TC_FAILED | TC_CLOSING
    jnz     .done
    mov     r13, rdx
    mov     rdi, r12
    call    ha_tls_place                    ; eax = the place, edx = the most that it has
    test    r13, r13
    jz      .together
    lea     rcx, [r13 + HA_GATHER_LEAST]
    cmp     rcx, rdx
    ja      .output
.together:
    mov     r13, [r12 + tlsc.tout]
    add     r13, [r12 + tlsc.tout_len]      ; the record
    lea     rdi, [r13 + rax]
    mov     [rsp + 8], rdi
    mov     esi, edx
    mov     rdx, [r12 + tlsc.tout_capacity]
    sub     rdx, [r12 + tlsc.tout_len]
    sub     rdx, TLS_RECORD_MAX - 16384     ; the room that a record leaves its content
    call    ha_h2_loans_record              ; rax = the octets
    test    rax, rax
    jz      .frames_none
    mov     rdi, r12
    mov     rsi, [rsp + 8]
    mov     rdx, rax
    mov     rcx, r13
    mov     r8, [r12 + tlsc.tout_capacity]
    sub     r8, [r12 + tlsc.tout_len]
    mov     r9, rsp                         ; written
    call    httpasm_tls13_send_to           ; rax = all of it, or none
    test    rax, rax
    jle     .not_sealed
    mov     rcx, [rsp]
    add     [r12 + tlsc.tout_len], rcx
    mov     rcx, [rbx + conn.wlen]
    mov     [rbx + conn.wsent], rcx         ; (what the output held is in that record. Before the answers that end with it write more)
    mov     edi, 1
    call    ha_h2_loans_sealed
    jmp     .move
.not_sealed:
    mov     r13, rax
    xor     edi, edi
    call    ha_h2_loans_sealed
    mov     rax, r13
    jmp     .sealed_none
.frames_none:
    test    dword [rbx + conn.flags], C_H2_LOANS
    jnz     .done                           ; they go into the next fill
    jmp     .seal                           ; none may go: the output by itself
.lent:
    ; Behind all of the output the content that was lent to the last answer over HTTP/1.1, if one was (conn.loan), sealed where it lies. (The answer's head goes in a
    ; record of its own then: nothing of the content is copied to fill that one up.)
    test    dword [rbx + conn.flags], C_LOAN
    jz      .done
    mov     rcx, [rbx + conn.loan]
    mov     rsi, [rcx + loan.body]
    mov     rdx, [rcx + loan.left]
    jmp     .plaintext
.lent_sealed:
    mov     rcx, [rbx + conn.loan]
    add     [rcx + loan.body], rax
    sub     [rcx + loan.left], rax
    jnz     .move
    mov     rdi, rbx
    call    ha_loan_left                    ; its last record is made. (What waited behind it may be in the output now, and go into this very fill)
    jmp     .move
.sealed_none:
    ; nothing sealed. (M3 step 9) -1 from a connected connection is for good: TLS 1.2's write key
    ; at its last record but one (AES-GCM's 2^24.5 records, RFC 9325 4.4 - TLS 1.2 changes keys by
    ; renegotiation alone, which the engine refuses). The connection closes: its close_notify
    ; queued (the key's last record), TC_CLOSING drops the plaintext that can no longer go
    ; (ha_tls_flush's .plain_done) and C_CLOSE_AFTER ends the connection once it went. Before the
    ; handshake completes -1 means not yet (a TLS 1.2 client's request waits for the server's
    ; Finished): the plaintext waits, as below
    test    rax, rax
    jz      .sealed_room
    mov     rdi, r12
    xor     esi, esi
    xor     edx, edx
    xor     ecx, ecx
    call    httpasm_tls13_negotiated        ; (the progress alone: 2 once connected)
    cmp     eax, 2
    jne     .sealed_room
    mov     rdi, r12
    call    httpasm_tls13_close             ; (-1 only when it cannot: nothing goes either way)
    or      dword [r12 + tlsc.flags], TC_CLOSING
    or      dword [rbx + conn.flags], C_CLOSE_AFTER
    jmp     .move
.sealed_room:
    ; A KeyUpdate the call queued in the engine's output (one owed to the peer, or due at
    ; AES-GCM's record limit: RFC 9846 4.7.3, 5.5) goes before the records - .move
    ; copies it, then the plaintext is sealed under the new key; left there, the plaintext would
    ; wait behind it with nothing to flush either (the connection stalled). With the output empty:
    ; not one octet fits, or the engine takes no more (failed, closed: the flags caught that
    ; before the call) - done.
    mov     rdi, r12
    mov     rsi, rsp
    call    httpasm_tls13_output
    test    rax, rax
    jnz     .move
.done:
    add     rsp, 16
    pop     r13
    ret

; -----------------------------------------------------------------------------
; tls_out: an empty tout is chosen anew, by what waits for it: none when nothing does - so the last octet's leaving gives the
;   buffer back -, one of TLS_OUT_BULK octets for more plaintext than TLS_OUT_SIZE (four whole records: a send
;   takes 64 KiB at a time), else one of TLS_OUT_SIZE. The larger refused (no memory), the smaller does: slower, never wrong. Plaintext
;   that the engine will never take (after a failure or our close_notify) waits for nothing.
;   In: rbx = conn, r12 = its tlsc, tout empty (tout_len 0: a send that takes all of it starts it over at 0, on either
;   backend), so no SEND reads it; called from a frame aligned at 16. Out: eax = 0, or -ENOMEM (no tout, and something waits).
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
tls_out:
    push    r13
    sub     rsp, 16                         ; one push + 16: aligned; [rsp] the output's address (unread here)
    mov     r13, [rbx + conn.wlen]
    sub     r13, [rbx + conn.wsent]         ; the plaintext waiting
    test    dword [rbx + conn.flags], C_LOAN | C_H2_LOANS
    jz      .waiting
    test    dword [rbx + conn.flags], C_H2_LOANS
    jnz     .frames
    mov     rax, [rbx + conn.loan]
    add     r13, [rax + loan.left]          ; and the lent content behind it
    jmp     .waiting
.frames:
    mov     edi, TLS_OUT_SIZE               ; (more than that asks for the larger one)
    call    ha_h2_loans_ready               ; HTTP/2's, as far as the windows let it go
    add     r13, rax
.waiting:
    xor     eax, eax
    test    dword [r12 + tlsc.flags], TC_FAILED | TC_CLOSING
    cmovnz  r13, rax
    mov     rsi, [r12 + tlsc.tout]
    mov     rdx, [r12 + tlsc.tout_capacity]
    mov     [r12 + tlsc.tout], rax
    mov     [r12 + tlsc.tout_capacity], rax
    test    rdx, rdx
    jz      .given
    mov     rdi, [rbx + conn.worker]
    call    ha_buffer_give                  ; the one it was: on top of its stack, should the same be taken again
.given:
    mov     rdi, r12
    mov     rsi, rsp
    call    httpasm_tls13_output
    or      rax, r13
    jz      .out                            ; nothing waits (eax: 0)
    cmp     r13, TLS_OUT_SIZE
    jbe     .small
    mov     rdi, [rbx + conn.worker]
    mov     esi, TLS_OUT_BULK
    call    ha_buffer_take
    test    rax, rax
    jnz     .taken
.small:
    mov     rdi, [rbx + conn.worker]
    mov     esi, TLS_OUT_SIZE
    call    ha_buffer_take
    test    rax, rax
    jz      .no_memory
.taken:
    mov     [r12 + tlsc.tout], rax
    mov     [r12 + tlsc.tout_capacity], rdx ; all that it has: the records' overhead has room besides
    xor     eax, eax
.out:
    add     rsp, 16
    pop     r13
    ret
.no_memory:
    mov     eax, -ENOMEM
    jmp     .out

; -----------------------------------------------------------------------------
; ha_tls_flush: ha_conn_flush for a connection with a TLS layer (its tail call): tout chosen while it
;   is empty (tls_out; without memory for one the connection closes: it cannot say anything any more), filled
;   (tls_fill) and sent - epoll: sendto until it is empty and nothing more fills it, or the
;   socket is full (C_WANT_WRITE, the interest updated); io_uring: handed to the next submission
;   (C_SEND_QUEUED), whose completion calls ha_conn_flush again. With nothing left to send:
;   ha_conn_flush's end, for TLS - plaintext the engine will never take (after a failure or our
;   close_notify) dropped; the output given back; a closing
;   response's (C_CLOSE_AFTER) close_notify queued and sent
;   first (RFC 9846 6.1), HTTP/2's GOAWAY before it, then FIN and the linger, or the close at once when the peer's end was
;   read; a failed connection's alert counts as that close_notify. Plaintext the engine does
;   not take yet (before our Finished) waits for the next flush.
;   A client that takes lent content as fast as it is sealed holds up the worker's other connections no longer than for HA_LOAN_TURN octets of it: then this
;   one waits as if its socket were full (connection.asm's loan_flush has the same).
;   In: rdi = conn. Out: eax = 0 (still open), 1 (closed). Clobbers every caller-saved register.
;   Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_tls_flush:function hidden (ha_tls_flush.end - ha_tls_flush)
align 16
ha_tls_flush:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + conn.tls]
    xor     r13d, r13d                      ; the octets that this call sent
.send:
    cmp     qword [r12 + tlsc.tout_len], 0
    jne     .fill                           ; records wait in it: more go behind them
    call    tls_out
    test    eax, eax
    jnz     .failed
.fill:
    call    tls_fill
    mov     rdx, [r12 + tlsc.tout_len]
    mov     rsi, [r12 + tlsc.tout_sent]
    sub     rdx, rsi
    jz      .sent
    mov     rax, [rbx + conn.worker]
    cmp     dword [rax + worker.uring], 0
    jne     .queue
    add     rsi, [r12 + tlsc.tout]
    mov     edi, [rbx + conn.fd]
    mov     r10d, MSG_NOSIGNAL              ; a closed peer is an error code, not a SIGPIPE
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_sendto
    syscall
    test    rax, rax
    js      .send_error
    add     [r12 + tlsc.tout_sent], rax
    add     [rbx + conn.moved], rax         ; octets that left: an answer's progress
    add     r13, rax
    mov     rax, [r12 + tlsc.tout_sent]
    cmp     rax, [r12 + tlsc.tout_len]
    jne     .send
    xor     eax, eax                        ; all of tout went: it starts over
    mov     [r12 + tlsc.tout_sent], rax
    mov     [r12 + tlsc.tout_len], rax
    cmp     r13, HA_LOAN_TURN
    jb      .send
    test    dword [rbx + conn.flags], C_LOAN | C_H2_LOANS
    jz      .send
    jmp     .full                           ; its share of the turn went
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
    mov     rax, [rbx + conn.wlen]
    cmp     rax, [rbx + conn.wsent]
    jne     .left
    test    dword [rbx + conn.flags], C_LOAN | C_H2_LOANS
    jz      .plain_done
.left:
    test    dword [r12 + tlsc.flags], TC_FAILED | TC_CLOSING
    jz      .waiting                        ; plaintext the engine does not take yet
    and     dword [rbx + conn.flags], ~C_H2_LOANS   ; it never will: what was lent is its program's again (HTTP/2's with its streams)
    mov     rdi, rbx
    call    ha_loan_drop
.plain_done:
    mov     rdi, rbx
    call    ha_output_give                  ; sent (or never to be: dropped)
    mov     rdi, rbx
    call    ha_conn_drained
    test    dword [rbx + conn.flags], C_CLOSE_AFTER
    jz      .interest
    mov     rdi, rbx
    call    ha_conn_lingers                 ; its place is another's before any of what follows is said
    test    dword [r12 + tlsc.flags], TC_FAILED | TC_CLOSING
    jnz     .closing_sent
    ; HTTP/2's own last word comes before TLS's (RFC 9113 6.8): a GOAWAY, where nothing has said it yet. That is so where the peer's end closes the connection, behind the last answer (ha_conn_drive); the close
    ; itself, which has a GOAWAY for the others, comes too late for it here. (Until 2026-12-30 such a client got none over HTTPS.)
    mov     rdi, rbx
    call    ha_h2_goodbye
    mov     rax, [rbx + conn.wlen]
    cmp     rax, [rbx + conn.wsent]
    jne     .send
    call    tls_last_word
    jmp     .send
.closing_sent:
    test    dword [rbx + conn.flags], C_PEER_DONE
    jnz     .failed                         ; nothing left to drain: close now
    and     dword [rbx + conn.flags], ~(C_CLOSE_AFTER | C_HELD)     ; (as ha_conn_flush's)
    or      dword [rbx + conn.flags], C_DRAINING
    mov     edi, [rbx + conn.fd]
    mov     esi, SHUT_WR
    mov     eax, SYS_shutdown
    syscall
    ; the linger, as ha_conn_flush's: read and discard until the peer closes or it ends
    mov     rdi, rbx
    mov     esi, CK_LINGER
    call    ha_clock_set
    jmp     .interest
.waiting:
    mov     rdi, rbx                        ; the socket has all that there is for it: the rest waits for the engine, that is for the client's part of the handshake, whose clock runs
    call    ha_conn_drained
.interest:
    mov     rdi, rbx
    call    ha_set_interest
    xor     eax, eax
    jmp     .out
.queue:
    ; io_uring: tout goes with the next submission (uring.asm sends tlsc.tout for a TLS
    ; connection); its completion does the rest of this function's work
    or      dword [rbx + conn.flags], C_SEND_QUEUED
    mov     rdi, rbx
    call    ha_uring_pending
    xor     eax, eax
    jmp     .out
.failed:
    mov     rdi, rbx
    call    ha_conn_close
    mov     eax, 1
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; tls_last_word: what this side says last over TLS, into the engine's output: close_notify, which tells the client that the end is in order (RFC 9846 6.1). Or the alert of an error, where
;   it is not: what the connection sent last ends where the connection does, and not all of it came (C_CUT). Behind close_notify the client would take that for the whole (RFC 9112 9.8).
;   In: rbx = conn, r12 = its TLS layer. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
tls_last_word:
    or      dword [r12 + tlsc.flags], TC_CLOSING    ; (also where the engine takes neither any more: nothing goes either way)
    mov     rdi, r12
    test    dword [rbx + conn.flags], C_CUT
    jz      httpasm_tls13_close             ; (a tail call)
    mov     esi, HTTPASM_TLS_ALERT_INTERNAL_ERROR
    jmp     httpasm_tls13_abort             ; (likewise)

; -----------------------------------------------------------------------------
; ha_tls_goodbye: a connection over TLS is about to close (ha_conn_close), its descriptor still open: what waits in its output leaves as records, as
;   far as one buffer and one send take it, HTTP/2's GOAWAY the last of it (ha_h2_goodbye wrote it there), and close_notify behind it, which tells
;   the client that nothing was cut off (RFC 9846 6.1: before a side stops writing). Where the output does not all go, neither does close_notify: an
;   answer is cut there, and its client must be able to tell. Best effort, as HTTP/2's goodbye in the clear: the descriptor
;   closes next, whatever the send did.
;   Nothing happens on a connection without TLS; once the engine said its last word (close_notify, or an alert); before the handshake let
;   plaintext through; and on io_uring while a SEND is under way, for what it sent is counted as unsent and would go twice.
;   (Until 2026-12-27 ha_h2_goodbye sent the plaintext itself, on any connection: a client that was reading an answer over HTTPS when a stop's
;   grace ended got up to a megabyte of it unencrypted, and an idle one a GOAWAY that broke its TLS. HTTP/1.1's were closed without a word.)
;   In: rdi = conn. Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_tls_goodbye:function hidden (ha_tls_goodbye.end - ha_tls_goodbye)
align 16
ha_tls_goodbye:
    push    rbx
    push    r12
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + conn.tls]
    test    r12, r12
    jz      .out
    mov     eax, [r12 + tlsc.flags]
    and     eax, TC_OPEN | TC_FAILED | TC_CLOSING
    cmp     eax, TC_OPEN
    jne     .out
    test    dword [rbx + conn.uflags], U_SEND
    jnz     .out
    cmp     qword [r12 + tlsc.tout_len], 0
    jne     .fill                           ; records wait in it: more go behind them
    call    tls_out
    test    eax, eax
    jnz     .out                            ; no memory: nothing is said
.fill:
    call    tls_fill
    mov     rax, [rbx + conn.wlen]
    cmp     rax, [rbx + conn.wsent]
    jne     .send                           ; an answer is cut
    test    dword [rbx + conn.flags], C_LOAN
    jnz     .send                           ; and so where lent content is left
    call    tls_last_word
    cmp     qword [r12 + tlsc.tout_len], 0
    jne     .last
    call    tls_out                         ; nothing had waited (HTTP/1.1): a buffer for the alert alone
    test    eax, eax
    jnz     .out
.last:
    call    tls_fill
.send:
    mov     rsi, [r12 + tlsc.tout_sent]
    mov     rdx, [r12 + tlsc.tout_len]
    sub     rdx, rsi
    add     rsi, [r12 + tlsc.tout]
    mov     edi, [rbx + conn.fd]
    mov     r10d, MSG_NOSIGNAL              ; a gone peer is an error code, not a SIGPIPE
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_sendto                 ; the socket is non-blocking: a full one returns at once
    syscall                                 ; whatever it returns: the descriptor closes next
.out:
    add     rsp, 8
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_consumed: octets left the input's front (a message answered, HTTP/2 frames consumed):
;   the 0-RTT mark moves down with them (0 once all of it left). Nothing without a TLS layer.
;   In: rdi = conn, rsi = the octets. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
global ha_tls_consumed:function hidden (ha_tls_consumed.end - ha_tls_consumed)
align 16
ha_tls_consumed:
    mov     rax, [rdi + conn.tls]
    test    rax, rax
    jz      .out
    mov     rcx, [rax + tlsc.early_end]
    sub     rcx, rsi
    jnc     .kept
    xor     ecx, ecx                        ; all of it left
.kept:
    mov     [rax + tlsc.early_end], rcx
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_early: whether the input's octet at an offset came in 0-RTT data (offset <
;   tlsc.early_end): a request whose head starts there is flagged HTTPASM_REQUEST_EARLY_DATA.
;   In: rdi = conn, rsi = the offset. Out: eax = 1 or 0 (0 without a TLS layer). Clobbers rcx.
; -----------------------------------------------------------------------------
global ha_tls_early:function hidden (ha_tls_early.end - ha_tls_early)
align 16
ha_tls_early:
    xor     eax, eax
    mov     rcx, [rdi + conn.tls]
    test    rcx, rcx
    jz      .out
    cmp     rsi, [rcx + tlsc.early_end]
    setb    al
.out:
    ret
.end:
