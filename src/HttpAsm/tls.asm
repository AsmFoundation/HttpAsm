; =============================================================================
; tls.asm - HTTPS on the driver (M2 step 5): each connection's TLS 1.3 layer between its socket
; and the HTTP layers, on both backends, when the server's options carry a TLS configuration.
;
; The HTTP layers do not change: they parse plaintext in rbuf and write plaintext into wbuf, as on
; cleartext. Only the socket's side of the buffers changes (driver.inc's struc tlsc):
;   - reading: the socket's octets land in tlsc.tin; ha_tls_read takes the records from it
;     (httpasm_tls13_receive opens each in place) and copies their plaintext into rbuf's room,
;     keeping the rest of a record (tlsc.pt) for the next call. It reads like a recv: a full
;     input stops it, so the HTTP layers' limits (431, 413) and back-pressure hold as they do on
;     cleartext, and no record's plaintext can make the input grow by itself;
;   - writing: ha_tls_flush seals wbuf's plaintext into records as the engine's output takes it
;     (httpasm_tls13_send) and copies the output into tlsc.tout, from which the socket sends:
;     io_uring's SEND reads tout in place, and the engine's own output span is compacted by
;     httpasm_tls13_output_done, so it is never what a SEND in flight reads.
; The protocol is the handshake's: ALPN "h2" makes HTTP/2 (the connection must open with its
; preface: RFC 9113 3.4), "http/1.1" or none HTTP/1.1 (RFC 9113 3.3: no HTTP/2 over TLS without
; ALPN). 0-RTT data, when the configuration takes it, reaches the HTTP layers before the
; handshake ends, and the requests whose heads began in it carry HTTPASM_REQUEST_EARLY_DATA
; (RFC 8470): tlsc.early_end marks the input's octets that came early, moved down as messages
; leave the input (ha_tls_consumed). A closing response sends close_notify before the FIN; the
; peer's close_notify ends the input as a FIN does; a failure sends its alert and closes.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

extern httpasm_tls13_alpn                ; (the rest of the engine's: httpasm.inc)

section .text

; -----------------------------------------------------------------------------
; ha_tls_open: an accepted connection's TLS layer, under the server's configuration: one
;   allocation (TLSC_SIZE, the configuration's memory, TLS_IN_SIZE, TLS_OUT_SIZE; TLS_ALIGN-
;   aligned), the engine started on it (httpasm_tls13_server_init), conn.tls set. Nothing goes
;   out yet: the server waits for the ClientHello.
;   In: rdi = conn (its worker's server has .tls). Out: eax = 0; -ENOMEM; or -EINVAL when the
;   engine refused the configuration (edited since httpasm_server_create checked it: the
;   connection must close, nothing said). Clobbers the caller-saved registers. Keeps rbx, rbp,
;   r12-r15.
; -----------------------------------------------------------------------------
global ha_tls_open:function hidden (ha_tls_open.end - ha_tls_open)
align 16
ha_tls_open:
    push    rbx
    push    r12
    push    r13
    sub     rsp, 16                         ; three pushes + 16: aligned; [rsp] the allocation
    mov     rbx, rdi
    mov     rax, [rbx + conn.worker]
    mov     rax, [rax + worker.server]
    mov     r12, [rax + server.tls]         ; the configuration
    mov     rdx, [r12 + httpasm_tls13_server_config.memory]
    add     rdx, TLSC_SIZE + TLS_IN_SIZE + TLS_OUT_SIZE
    mov     rdi, rsp
    mov     esi, TLS_ALIGN
    call    posix_memalign wrt ..plt        ; (rdi = &block, rsi = alignment, rdx = octets)
    test    eax, eax
    jnz     .no_memory
    mov     r13, [rsp]                      ; the block
    ; the header past the engine's connection zeroed (server_init zeroes the connection itself)
    lea     rdi, [r13 + httpasm_tls13_connection_size]
    xor     eax, eax
    mov     ecx, (tlsc_size - httpasm_tls13_connection_size) / 8
    rep     stosq
    mov     rdx, [r12 + httpasm_tls13_server_config.memory]
    lea     rax, [r13 + TLSC_SIZE + rdx]    ; tin after the engine's memory, tout after tin
    mov     [r13 + tlsc.tin], rax
    add     rax, TLS_IN_SIZE
    mov     [r13 + tlsc.tout], rax
    mov     rdi, r13                        ; the engine's connection: the block's start
    mov     rsi, r12
    lea     rdx, [r13 + TLSC_SIZE]          ; its memory
    mov     rcx, [r12 + httpasm_tls13_server_config.memory]
    call    httpasm_tls13_server_init
    test    eax, eax
    jnz     .refused
    mov     [rbx + conn.tls], r13
    xor     eax, eax
    jmp     .out
.refused:
    mov     rdi, r13
    call    free wrt ..plt
    mov     eax, -EINVAL
    jmp     .out
.no_memory:
    mov     eax, -ENOMEM
.out:
    add     rsp, 16
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_free: the connection's TLS layer gone: the engine's secrets wiped
;   (httpasm_tls13_wipe: its keys and secrets), the block freed, conn.tls 0. Nothing when the
;   connection has none. Called as the connection's memory goes (ha_conn_free: no event or
;   io_uring operation names it any more, so no SEND still reads tout).
;   In: rdi = conn. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_tls_free:function hidden (ha_tls_free.end - ha_tls_free)
align 16
ha_tls_free:
    push    rbx                             ; one push: aligned for the calls
    mov     rbx, [rdi + conn.tls]
    test    rbx, rbx
    jz      .out
    mov     qword [rdi + conn.tls], 0
    mov     rdi, rbx
    call    httpasm_tls13_wipe
    mov     rdi, rbx
    call    free wrt ..plt
.out:
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; tls_choose: the protocol, chosen once - at the handshake's end, or at the first early data
;   (0-RTT: the session's protocol, which the server took again) - from what ALPN chose: "h2"
;   sets TC_H2 (the connection stays HA_PROTO_UNKNOWN, so the HTTP layer requires HTTP/2's
;   preface: ha_conn_process), anything else or nothing makes it HTTP/1.1 at once (no h2c
;   prior knowledge over TLS: RFC 9113 3.3). TC_OPEN set: plaintext may reach the HTTP layers.
;   In: rbx = conn, r12 = its tlsc. Called from a frame aligned at 16. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
tls_choose:
    sub     rsp, 24                         ; [rsp] the protocol's name (aligned: 8 + 24)
    or      dword [r12 + tlsc.flags], TC_OPEN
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
.out:
    add     rsp, 24
    ret

; -----------------------------------------------------------------------------
; ha_tls_read: plaintext into the input's room, as a recv would put it there: first the rest of
;   the last record (tlsc.pt), then the records tin holds, one at a time (httpasm_tls13_receive,
;   opened in place), until the input is full, tin holds no whole record (the partial one moves
;   to tin's start), or the engine reports the peer's close_notify or a failure (TC_PEER_CLOSED,
;   TC_FAILED: the alert is in its output). The handshake's records go to the engine, its
;   flights to its output (ha_tls_flush sends them); CONNECTED, or early data first, chooses the
;   protocol (tls_choose). Plaintext that came in 0-RTT data moves tlsc.early_end to the input's
;   end. A record whose plaintext would pass the input's room is taken whole all the same: its
;   rest waits in tlsc.pt (in tin, which is not compacted while it does).
;   In: rdi = conn (with its TLS layer). Out: eax = 1 when something moved (octets copied, the
;   protocol chosen, the peer's end, a failure), 0 when nothing could. Clobbers the caller-saved
;   registers. Keeps rbx, rbp, r12-r15.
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
    test    dword [r12 + tlsc.flags], TC_FAILED | TC_PEER_CLOSED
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
    jmp     .record                         ; NONE: a handshake message, a KeyUpdate, ...;
                                            ; AUTHENTICATED (no request is made here)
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
.connected:
    test    dword [r12 + tlsc.flags], TC_OPEN
    jnz     .record                         ; chosen at the early data already
    call    tls_choose
    mov     dword [rsp + R_MOVED], 1
    jmp     .record
.closed:
    or      dword [r12 + tlsc.flags], TC_PEER_CLOSED
    mov     dword [rsp + R_MOVED], 1
    jmp     .done
.failed:
    or      dword [r12 + tlsc.flags], TC_FAILED
    mov     dword [rsp + R_MOVED], 1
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
;   into it (httpasm_tls13_send takes what fits) - until tout is full, both are empty, or the
;   engine takes no more plaintext (before our Finished, after our close_notify, after a
;   failure: then the plaintext waits, or is dropped by ha_tls_flush).
;   In: rbx = conn, r12 = its tlsc; called from a frame aligned at 16. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
tls_fill:
    push    r13
    sub     rsp, 16                         ; one push + 16: aligned; [rsp] the output's address
.move:
    mov     r13, TLS_OUT_SIZE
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
    mov     rsi, [rbx + conn.wsent]
    sub     rdx, rsi                        ; the plaintext waiting
    jz      .done
    test    dword [r12 + tlsc.flags], TC_FAILED | TC_CLOSING
    jnz     .done
    add     rsi, [rbx + conn.wbuf]
    mov     rdi, r12
    call    httpasm_tls13_send              ; rax = the plaintext it took
    test    rax, rax
    jle     .done                           ; none: not yet, or never (failed, closed)
    add     [rbx + conn.wsent], rax
    jmp     .move
.done:
    add     rsp, 16
    pop     r13
    ret

; -----------------------------------------------------------------------------
; ha_tls_flush: ha_conn_flush for a connection with a TLS layer (its tail call): tout filled
;   (tls_fill) and sent - epoll: sendto until it is empty and nothing more fills it, or the
;   socket is full (C_WANT_WRITE, the interest updated); io_uring: handed to the next submission
;   (C_SEND_QUEUED), whose completion calls ha_conn_flush again. With nothing left to send:
;   ha_conn_flush's end, for TLS - plaintext the engine will never take (after a failure or our
;   close_notify) dropped; a closing response's (C_CLOSE_AFTER) close_notify queued and sent
;   first (RFC 9846 6.1), then FIN and the linger, or the close at once when the peer's end was
;   read; a failed connection's alert counts as that close_notify. Plaintext the engine does
;   not take yet (before our Finished) waits for the next flush.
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
.send:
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
    add     [rbx + conn.progress], rax      ; octets that left: a transfer's progress
    mov     rax, [r12 + tlsc.tout_sent]
    cmp     rax, [r12 + tlsc.tout_len]
    jne     .send
    xor     eax, eax                        ; all of tout went: it starts over
    mov     [r12 + tlsc.tout_sent], rax
    mov     [r12 + tlsc.tout_len], rax
    jmp     .send
.send_error:
    cmp     rax, -EINTR
    je      .send
    cmp     rax, -EAGAIN
    jne     .failed
    or      dword [rbx + conn.flags], C_WANT_WRITE
    mov     rdi, rbx
    call    ha_set_interest
    xor     eax, eax
    jmp     .out
.sent:
    mov     rax, [rbx + conn.wlen]
    cmp     rax, [rbx + conn.wsent]
    je      .plain_done
    test    dword [r12 + tlsc.flags], TC_FAILED | TC_CLOSING
    jz      .waiting                        ; plaintext the engine does not take yet
.plain_done:
    xor     eax, eax                        ; sent (or never to be: dropped)
    mov     [rbx + conn.wlen], rax
    mov     [rbx + conn.wsent], rax
    and     dword [rbx + conn.flags], ~C_WANT_WRITE
    test    dword [rbx + conn.flags], C_CLOSE_AFTER
    jz      .interest
    test    dword [r12 + tlsc.flags], TC_FAILED | TC_CLOSING
    jnz     .closing_sent
    mov     rdi, r12
    call    httpasm_tls13_close             ; close_notify into the output (-1 only when it
    or      dword [r12 + tlsc.flags], TC_CLOSING    ; cannot: nothing more goes either way)
    jmp     .send
.closing_sent:
    test    dword [rbx + conn.flags], C_PEER_DONE
    jnz     .failed                         ; nothing left to drain: close now
    and     dword [rbx + conn.flags], ~C_CLOSE_AFTER
    or      dword [rbx + conn.flags], C_DRAINING
    mov     edi, [rbx + conn.fd]
    mov     esi, SHUT_WR
    mov     eax, SYS_shutdown
    syscall
    ; the linger, as ha_conn_flush's: read and discard until the peer closes or it ends
    mov     rsi, [rbx + conn.worker]
    mov     rax, [rsi + worker.now_ms]
    add     rax, HA_LINGER_MS
    mov     [rbx + conn.deadline], rax
    jmp     .interest
.waiting:
    and     dword [rbx + conn.flags], ~C_WANT_WRITE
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
