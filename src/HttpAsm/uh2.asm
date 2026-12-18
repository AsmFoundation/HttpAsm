; =============================================================================
; uh2.asm - (M5's client, C3a: the owner's picks of 2026-12-18, "C3, HTTP/2" and "Measure both") HTTP/2 in the
; upstream client, to members marked HTTPASM_UPSTREAM_MEMBER_H2C: HTTP/2 in the clear by prior knowledge (RFC 9113
; 3.3). docs/DESIGN.md section 7, "C3a's design", is the plan; this is its first step - the connection, its settings
; and windows, requests multiplexed as streams with HPACK both ways, answers delivered whole, PING, GOAWAY and
; RST_STREAM - and cancels, which a stream makes cheap (its RST_STREAM, the connection kept).
;
; How it sits beside HTTP/1.1 (upstream.asm), which is unchanged:
;   - each worker keeps one HTTP/2 connection per H2C member (upool.h2[member], "the slot"): up_dispatch hands such a
;     member's requests to ha_uh2_take, which queues them on that connection, or dials one for them;
;   - the connection's state is a block of its own (struc uh2, driver.inc; upx.h2), and a request is a stream on it:
;     its record (usend) carries the stream's fields (usend.h2_*), and the block's lists hold it - the queue until a
;     stream is free, then the open streams until its answer;
;   - every request is still prepared as HTTP/1.1 (up_prepare), so no post changes: a stream's HEADERS are made on
;     the worker from that head, parsed back (uh2_start) - HPACK's state is the connection's, so encoding happens
;     where the connection lives (the design's choice; C3e measures it against keeping the fields);
;   - frames are read into the connection's input (UH2_INPUT octets: a whole frame of our largest size, and more) and
;     taken whole as they come (uh2_frames); frames are written into its output (conn.wbuf, as the server's are) and
;     sent with the same non-blocking calls under both backends (io_uring only polls an upstream connection);
;   - the connection has one timer, as every upstream connection does (ha_up_free finds them all on the heap): the
;     dial's, then the response window while streams are open or waiting (progress on any stream sets it again), the
;     keep-alive while none.
; Re-entry: done() runs inside the connection's own turn (an answer, a failure) and may send another request to the
; same member - an exchange's done() sending on (httpasm_exchange_send), a failure's retry. While the connection is
; inside its turn (UH2F_BUSY) such a request only joins its queue, and the turn's end (uh2_settle) starts it; a
; connection that fails or closes leaves its slot before any done() runs, so a request taken then dials a new one
; and nothing is ever queued on a closed connection.
; =============================================================================
default rel
%include "httpasm.inc"
%include "h2/h2.inc"
%include "internal/driver.inc"

; Errors answered here that driver.inc does not define (upstream.asm defines them for itself the same way)
ETIMEDOUT           equ 110
ECONNRESET          equ 104
EPROTO              equ 71
EOPNOTSUPP          equ 95
; up_fail's kinds (upstream.asm's UF_*), as ha_uh2_fail takes them; driver.inc's UH2_TIMEOUT and UH2_ABORT add two
UF_NONE             equ 0
UF_DIAL             equ 1
UF_UNSENT           equ 2

; Sizes - each a first choice that C3e's measurement may move
UH2_TABLE           equ 4096        ; HPACK's tables both ways: SETTINGS_HEADER_TABLE_SIZE's initial value (not sent)
UH2_STREAM_WINDOW   equ 1048576     ; our SETTINGS_INITIAL_WINDOW_SIZE: a stream's answer may run 1 MiB ahead of us
UH2_CONN_WINDOW     equ 16777216    ; the connection's receive window (its one WINDOW_UPDATE goes in the preface)
UH2_LIST_SIZE       equ 65536       ; our SETTINGS_MAX_HEADER_LIST_SIZE: .NET's MaxResponseHeadersLength, 64 KiB
UH2_SPACE           equ 65536       ; the decoder's strings: a list within UH2_LIST_SIZE fits
UH2_FIELDS          equ HTTPASM_CLIENT_FIELDS       ; a section's records (conn.fields' room)
UH2_REQUEST_FIELDS  equ HTTPASM_CLIENT_FIELDS - 4   ; a request head's fields parsed back: room for 4 pseudo-fields
UH2_FRAME_MAX       equ H2_MIN_FRAME_SIZE   ; our SETTINGS_MAX_FRAME_SIZE, never raised: the largest payload we take
UH2_INPUT           equ 65536       ; the input: a whole frame and its header, with room for the next ones
UH2_OUTPUT_HIGH     equ 1048576     ; content stops going into the output while this much waits for the socket
UH2_BLOCK_MAX       equ 262144      ; a field block gathered across CONTINUATION frames: past it, ENHANCE_YOUR_CALM
UH2_BODY_FIRST      equ 16384       ; an answer's body's first room (its content-length when it gave one)
UH2_HEAD_ROOM       equ (uh2_size + 63) & ~63   ; the block's structure; the tables follow, 64-aligned
UH2_FIXED           equ UH2_HEAD_ROOM + UH2_REQUEST_FIELDS * httpasm_field_size + UH2_SPACE

section .rodata
align 16
; The connection preface (RFC 9113 3.4), our SETTINGS (6.5) and the connection window's raise (6.9.2), the same for
; every connection: no push (8.4), a stream's window and the header list's limit. HEADER_TABLE_SIZE,
; MAX_CONCURRENT_STREAMS and MAX_FRAME_SIZE keep their initial values.
uh2_preface:
    db      "PRI * HTTP/2.0", 13, 10, 13, 10, "SM", 13, 10, 13, 10
    db      0, 0, 18, H2_SETTINGS, 0, 0, 0, 0, 0
    db      0, H2_SETTINGS_ENABLE_PUSH, 0, 0, 0, 0
    db      0, H2_SETTINGS_INITIAL_WINDOW_SIZE
    db      (UH2_STREAM_WINDOW >> 24) & 0xFF, (UH2_STREAM_WINDOW >> 16) & 0xFF
    db      (UH2_STREAM_WINDOW >> 8) & 0xFF, UH2_STREAM_WINDOW & 0xFF
    db      0, H2_SETTINGS_MAX_HEADER_LIST_SIZE
    db      (UH2_LIST_SIZE >> 24) & 0xFF, (UH2_LIST_SIZE >> 16) & 0xFF, (UH2_LIST_SIZE >> 8) & 0xFF, UH2_LIST_SIZE & 0xFF
    db      0, 0, 4, H2_WINDOW_UPDATE, 0, 0, 0, 0, 0
    db      ((UH2_CONN_WINDOW - H2_DEFAULT_WINDOW) >> 24) & 0xFF, ((UH2_CONN_WINDOW - H2_DEFAULT_WINDOW) >> 16) & 0xFF
    db      ((UH2_CONN_WINDOW - H2_DEFAULT_WINDOW) >> 8) & 0xFF, (UH2_CONN_WINDOW - H2_DEFAULT_WINDOW) & 0xFF
UH2_PREFACE_LENGTH  equ $ - uh2_preface
s_method:       db ":method"
s_scheme:       db ":scheme"
s_authority:    db ":authority"
s_path:         db ":path"
s_http:         db "http"
uh2_empty:      db 0                ; the body of an answer that has none: a valid pointer all the same

section .text

; =============================================================================
; Taking requests and opening connections
; =============================================================================

; -----------------------------------------------------------------------------
; ha_uh2_take: a request for an H2C member (up_dispatch, once member_pick chose it). The member's HTTP/2 connection on
;   this worker takes it - queued for a stream, and started at once when the connection is open and not inside its
;   own turn (else that turn's end, or the dial's, starts it) - or, with none, a new connection is dialled for it
;   (ha_up_open) with its block (uh2_create), and the request waits on that connection's queue for the dial.
;   A connection past its lifetime (httpasm_upstream_options.lifetime_ms) takes no new request: it leaves its slot,
;   closed at once when it carries nothing (else when its streams end), and a new one is dialled.
;   In: rdi = pool, esi = member, rdx = usend (on no list).
;   Out: eax = 0 (the request is a connection's now), or -errno with edx = 1 when the member is at fault (the dial was
;   refused at once: it rests, unless the upstream fails fast) or 0 when this side is (no memory, no descriptor) - as
;   ha_up_open answers, the request the caller's again (up_dispatch waits it for a tick, or tries another member).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_take:function hidden (ha_uh2_take.end - ha_uh2_take)
align 16
ha_uh2_take:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; five pushes: aligned for the calls
    mov     rbx, rdi                        ; pool
    mov     r14d, esi                       ; member
    mov     r13, rdx                        ; usend
    mov     rax, [rbx + upool.h2]
    mov     r15, [rax + r14 * 8]            ; the member's connection, or 0
    test    r15, r15
    jz      .dial
    ; Past its lifetime: out of the slot (a new one is dialled below); closed now when it carries nothing and is not
    ; inside its own turn - inside it, that turn's end closes it (uh2_settle: CLOSING and empty).
    mov     rcx, [rbx + upool.upstream]
    mov     ecx, [rcx + upstream.lifetime_ms]
    test    ecx, ecx
    jz      .attach
    mov     rax, [rbx + upool.worker]
    mov     rax, [rax + worker.now_ms]
    sub     rax, [r15 + UPX + upx.born_ms]
    cmp     rax, rcx
    jb      .attach
    mov     rdi, r15
    call    uh2_retire
    jmp     .dial
.attach:
    mov     r12, [r15 + UPX + upx.h2]
    mov     rdi, r12
    mov     rsi, r13
    call    uh2_enqueue
    cmp     dword [r15 + conn.state], US_H2
    jne     .taken                          ; still dialling: the dial's end starts the queue
    test    dword [r12 + uh2.flags], UH2F_BUSY
    jnz     .taken                          ; inside its own turn: the turn's end starts it
    mov     rbx, r15                        ; (uh2_settle's registers: rbx = conn, r12 = uh2)
    call    uh2_settle                      ; started now, the output sent (a failure there is the request's done())
.taken:
    xor     eax, eax
    jmp     .out
.dial:
    mov     rdi, rbx
    mov     esi, r14d
    mov     rdx, r13
    call    ha_up_open                      ; eax = 0 with rcx = the connection, or -errno with edx
    test    eax, eax
    jnz     .out
    mov     r15, rcx
    mov     rdi, r15
    call    uh2_create                      ; eax = 0, or -ENOMEM
    test    eax, eax
    jnz     .no_block
    ; The request waits on the block's queue, not in upx.send: an HTTP/2 connection never has a request of its own.
    mov     qword [r15 + UPX + upx.send], 0
    mov     rax, [rbx + upool.h2]
    mov     [rax + r14 * 8], r15            ; the member's connection from here on
    mov     rdi, [r15 + UPX + upx.h2]
    mov     rsi, r13
    call    uh2_enqueue
    xor     eax, eax
    jmp     .out
.no_block:
    ; No memory for the block: the connection goes before it was used (its block, if made, with its memory: not in
    ; the slot, so nothing else finds it), and the request is the caller's again - a local failure, so it waits for a
    ; tick, as one of ha_up_open's own would.
    mov     qword [r15 + UPX + upx.send], 0
    mov     rdi, r15
    call    ha_up_close
    mov     eax, -ENOMEM
    xor     edx, edx
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; uh2_create: a new connection's HTTP/2 block - one calloc holding the structure, HPACK's two tables (each
;   httpasm_hpack_size(UH2_TABLE), 64-aligned), the request head's records and the decoder's strings - with the
;   protocol's initial values: odd ids from 1, no GOAWAY, no stream limit, the peer's windows and frame size at their
;   initial values (RFC 9113 6.5.2, 6.9.2) until its SETTINGS say otherwise. The connection's input grows to
;   UH2_INPUT, so a frame of our largest size and its header always fit.
;   In: rdi = conn (dialling, its input HA_BUFFER_INITIAL octets). Out: eax = 0, or -ENOMEM: the block, when it was
;   made, is the connection's (upx.h2) and goes with its memory (ha_conn_free).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_create:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     edi, UH2_TABLE
    call    httpasm_hpack_size
    add     rax, 63
    and     rax, -64
    mov     r13, rax                        ; one table's room
    lea     rsi, [rax * 2 + UH2_FIXED]
    mov     edi, 1
    call    calloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     r12, rax
    mov     [rbx + UPX + upx.h2], r12
    mov     [r12 + uh2.conn], rbx
    lea     rdi, [r12 + UH2_HEAD_ROOM]
    mov     [r12 + uh2.decoder], rdi
    lea     rax, [rdi + r13]
    mov     [r12 + uh2.encoder], rax
    add     rax, r13
    mov     [r12 + uh2.rfields], rax
    add     rax, UH2_REQUEST_FIELDS * httpasm_field_size
    mov     [r12 + uh2.space], rax
    mov     rsi, r13
    mov     edx, UH2_TABLE
    xor     ecx, ecx
    call    httpasm_hpack_init              ; the decoder: size updates up to our (initial) 4096
    mov     rdi, [r12 + uh2.encoder]
    mov     rsi, r13
    mov     edx, UH2_TABLE
    xor     ecx, ecx                        ; raw strings, as the server's encoder (h2.asm): cheaper to make and read
    call    httpasm_hpack_init              ; than Huffman, loopback bandwidth not scarce (C3e may measure Huffman)
    mov     dword [r12 + uh2.next_id], 1
    mov     dword [r12 + uh2.last_id], H2_MAX_WINDOW    ; (2^31 - 1: no GOAWAY yet)
    mov     dword [r12 + uh2.max_streams], 0xFFFFFFFF   ; no limit until the server sets one (6.5.2)
    mov     dword [r12 + uh2.peer_window], H2_DEFAULT_WINDOW
    mov     dword [r12 + uh2.peer_frame], H2_MIN_FRAME_SIZE
    mov     dword [r12 + uh2.peer_list], 0xFFFFFFFF
    mov     qword [r12 + uh2.send_window], H2_DEFAULT_WINDOW
    mov     qword [r12 + uh2.recv_window], H2_DEFAULT_WINDOW
    mov     rdi, [rbx + conn.rbuf]
    mov     esi, UH2_INPUT
    call    realloc wrt ..plt
    test    rax, rax
    jz      .no_memory                      ; (the old input stays the connection's, freed with it)
    mov     [rbx + conn.rbuf], rax
    mov     qword [rbx + conn.rcap], UH2_INPUT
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
; uh2_enqueue: a request joins a connection's queue, last, waiting for a stream.
;   In: rdi = uh2, rsi = usend. Clobbers rax.
; -----------------------------------------------------------------------------
align 16
uh2_enqueue:
    mov     qword [rsi + usend.h2_next], 0
    mov     rax, [rdi + uh2.conn]
    mov     [rsi + usend.h2_conn], rax
    mov     rax, [rdi + uh2.queue_tail]
    test    rax, rax
    jz      .first
    mov     [rax + usend.h2_next], rsi
    jmp     .tail
.first:
    mov     [rdi + uh2.queue], rsi
.tail:
    mov     [rdi + uh2.queue_tail], rsi
    ret

; -----------------------------------------------------------------------------
; uh2_leave_slot: the connection is no longer its member's - a request for the member then dials anew - when it was.
;   In: rdi = conn. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
align 16
uh2_leave_slot:
    mov     rax, [rdi + UPX + upx.pool]
    mov     rax, [rax + upool.h2]
    mov     ecx, [rdi + UPX + upx.member]
    cmp     [rax + rcx * 8], rdi
    jne     .out
    mov     qword [rax + rcx * 8], 0
.out:
    ret

; -----------------------------------------------------------------------------
; uh2_retire: a connection that should take no new request (its lifetime passed) leaves its slot and is CLOSING: what
;   it carries finishes there (its queue still starts), and it closes once it carries nothing (uh2_settle) - at once
;   here when it carries nothing already and is not inside its own turn.
;   In: rdi = conn. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_retire:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.h2]
    call    uh2_leave_slot
    or      dword [r12 + uh2.flags], UH2F_CLOSING
    test    dword [r12 + uh2.flags], UH2F_BUSY
    jnz     .out
    cmp     dword [r12 + uh2.active], 0
    jne     .out
    cmp     qword [r12 + uh2.queue], 0
    jne     .out
    mov     rdi, rbx
    call    ha_up_close
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; ha_uh2_connected: an H2C member's dial ended well (ha_up_event). The connection preface goes out - the magic, our
;   SETTINGS, the connection window's WINDOW_UPDATE (uh2_preface) - and the queued requests' streams behind it at
;   once: a client need not wait for the server's preface (RFC 9113 3.4). The connection is US_H2 from here, its timer
;   the response window (uh2_settle).
;   In: rdi = conn (US_CONNECTING, with its block). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_connected:function hidden (ha_uh2_connected.end - ha_uh2_connected)
align 16
ha_uh2_connected:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.h2]
    mov     dword [rbx + conn.state], US_H2
    mov     rdi, rbx
    mov     esi, UH2_PREFACE_LENGTH
    call    ha_output_reserve
    test    eax, eax
    jnz     .failed
    mov     rdi, [rbx + conn.wbuf]
    add     rdi, [rbx + conn.wlen]
    lea     rsi, [rel uh2_preface]
    mov     ecx, UH2_PREFACE_LENGTH
    rep     movsb
    add     qword [rbx + conn.wlen], UH2_PREFACE_LENGTH
    mov     qword [r12 + uh2.recv_window], UH2_CONN_WINDOW  ; what the preface's WINDOW_UPDATE grants
    call    uh2_settle                      ; the queued streams, the output, the timer, the events
    jmp     .out
.failed:
    ; No room for the preface: the connection fails before anything went, and its queue goes elsewhere.
    mov     rdi, rbx
    mov     esi, eax
    mov     edx, UF_UNSENT
    call    ha_uh2_fail
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; =============================================================================
; A turn's end: what may go goes, the output to the socket, the timer and the events
; =============================================================================

; -----------------------------------------------------------------------------
; uh2_settle: the end of every turn of the connection (its event, its dial's end, a request taken or cancelled outside
;   one). The bodies and the queued requests go as far as the windows and the server's stream limit let them
;   (uh2_pump), the output to the socket (uh2_flush) - again and again while the socket takes all of it and content the
;   output's 1 MiB mark held back waits (UH2F_MORE): nothing else would wake the connection for it, since OUT is asked
;   for only while output waits and the server may send nothing -; then a connection that may take no new stream (GOAWAY, CLOSING,
;   the worker stopping) and carries nothing closes - a request waiting on the pool may take its room - and any other
;   gets its timer (uh2_timer) and the events its state waits for (ha_set_interest). A failure on the way - no memory
;   for output, a send that failed - fails the connection (ha_uh2_fail, UF_NONE).
;   In: rbx = conn (open: every caller settles one - ha_uh2_take's from its slot, which a closed one has left; the
;   dial's end; an event whose read did not close it; a cancel, whose done() cannot close it), r12 = uh2.
;   Out: eax = 0 (open), 1 (closed: done, or failed).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_settle:
    push    r13                             ; one push: aligned for the calls
.pump:
    ; The pump may fail a request (uh2_start refused it), whose done() may send to this member: inside the pump the
    ; request only joins the queue, which the same pump goes on starting.
    or      dword [r12 + uh2.flags], UH2F_BUSY
    call    uh2_pump
    and     dword [r12 + uh2.flags], ~UH2F_BUSY
    test    eax, eax
    jnz     .fail
    mov     rdi, rbx
    call    uh2_flush
    test    eax, eax
    jnz     .fail
    ; Content the output's mark held back goes now if the socket took everything (no event would bring it: OUT comes
    ; only while output waits, and the server may send nothing); while output waits, OUT brings the next turn.
    test    dword [r12 + uh2.flags], UH2F_MORE
    jz      .placed
    cmp     qword [rbx + conn.wlen], 0
    je      .pump
.placed:
    cmp     dword [r12 + uh2.active], 0
    jne     .timer
    cmp     qword [r12 + uh2.queue], 0
    jne     .timer
    test    dword [r12 + uh2.flags], UH2F_GOAWAY | UH2F_CLOSING
    jnz     .finish
    mov     rax, [rbx + conn.worker]
    cmp     dword [rax + worker.stopping], 0
    jne     .finish
.timer:
    call    uh2_timer
    mov     rdi, rbx
    call    ha_set_interest
    xor     eax, eax
    jmp     .out
.finish:
    ; Nothing on it, and nothing more may come: it closes (out of its slot already, or now), and a request waiting for
    ; room takes its place.
    mov     r13, [rbx + UPX + upx.pool]
    mov     rdi, rbx
    call    ha_up_close
    mov     rdi, r13
    call    ha_up_pool_kick
    jmp     .closed
.fail:
    mov     rdi, rbx
    mov     esi, eax
    mov     edx, UF_NONE
    call    ha_uh2_fail
.closed:
    mov     eax, 1
.out:
    pop     r13
    ret

; -----------------------------------------------------------------------------
; uh2_timer: the connection's one timer follows what it carries. Requests open or waiting for a stream: the response
;   window (response_ms) - set when it was not the one running, and again after any progress on one of its streams
;   (UH2F_PROGRESS: a head or DATA of ours came), so it ends only once the server sent nothing for any stream for that
;   long (a stream stalled while others move is C3a step 3's). None: the keep-alive (keepalive_ms, ending no later
;   than the connection's lifetime - at once when that passed while it carried streams), set once when the last ends.
;   In: rbx = conn, r12 = uh2. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_timer:
    mov     rax, [rbx + UPX + upx.pool]
    mov     r8, [rax + upool.upstream]
    mov     rax, [rbx + conn.worker]
    mov     r9, [rax + worker.now_ms]
    mov     eax, [r12 + uh2.flags]
    cmp     dword [r12 + uh2.active], 0
    jne     .response
    cmp     qword [r12 + uh2.queue], 0
    jne     .response
    test    eax, UH2F_IDLE_TIMER
    jnz     .out                            ; the keep-alive runs already
    and     eax, ~(UH2F_RESPONSE_TIMER | UH2F_PROGRESS)
    or      eax, UH2F_IDLE_TIMER
    mov     [r12 + uh2.flags], eax
    mov     esi, [r8 + upstream.keepalive_ms]
    mov     ecx, [r8 + upstream.lifetime_ms]
    test    ecx, ecx
    jz      .set
    mov     rdx, r9
    sub     rdx, [rbx + UPX + upx.born_ms]
    sub     rcx, rdx                        ; what is left of its lifetime (signed: it may have passed)
    jle     .now
    cmp     rsi, rcx
    cmova   rsi, rcx
    jmp     .set
.now:
    xor     esi, esi
.set:
    add     rsi, r9
    mov     rdi, rbx
    jmp     ha_up_heap_set                  ; (a tail call)
.response:
    test    eax, UH2F_RESPONSE_TIMER
    jz      .respond
    test    eax, UH2F_PROGRESS
    jz      .out                            ; the window runs, and nothing moved since it was set
.respond:
    and     eax, ~(UH2F_IDLE_TIMER | UH2F_PROGRESS)
    or      eax, UH2F_RESPONSE_TIMER
    mov     [r12 + uh2.flags], eax
    mov     esi, [r8 + upstream.response_ms]
    add     rsi, r9
    mov     rdi, rbx
    jmp     ha_up_heap_set                  ; (a tail call)
.out:
    ret

; -----------------------------------------------------------------------------
; uh2_flush: the output to the socket, as much as it takes now (sendto, MSG_NOSIGNAL | MSG_DONTWAIT; EINTR tried
;   again). A full socket leaves the rest for its OUT (ha_interest_mask asks for it while output waits); all sent, the
;   output is empty again (wlen and wsent 0).
;   In: rdi = conn. Out: eax = 0, or -errno (the send failed: the connection is to fail).
;   Clobbers rax, rcx, rdx, rsi, rdi, r8-r11. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_flush:
    push    rbx
    mov     rbx, rdi
.again:
    mov     rdx, [rbx + conn.wlen]
    mov     rsi, [rbx + conn.wsent]
    sub     rdx, rsi
    jz      .empty
    add     rsi, [rbx + conn.wbuf]
    mov     edi, [rbx + conn.fd]
    mov     r10d, MSG_NOSIGNAL | MSG_DONTWAIT
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_sendto
    syscall
    test    rax, rax
    js      .error
    add     [rbx + conn.wsent], rax
    jmp     .again
.error:
    cmp     rax, -EINTR
    je      .again
    cmp     rax, -EAGAIN
    jne     .out                            ; eax = -errno
    xor     eax, eax                        ; full: the rest waits for OUT
    jmp     .out
.empty:
    xor     eax, eax
    mov     [rbx + conn.wlen], rax
    mov     [rbx + conn.wsent], rax
.out:
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; uh2_pump: what may go now goes into the output - first the content of open streams (uh2_send_data: within each
;   stream's and the connection's send windows, while the output waiting stays under UH2_OUTPUT_HIGH), then queued
;   requests become streams (uh2_start) while the server's MAX_CONCURRENT_STREAMS has room. None starts once GOAWAY
;   came; past the last id a client may use (2^31 - 1, RFC 9113 5.1.1) the connection takes no new stream (GOAWAY's
;   mark) and its queue goes elsewhere. A request uh2_start refuses (an upload, CONNECT, a head it cannot carry)
;   fails alone: its done() hears why.
;   In: rbx = conn, r12 = uh2. Out: eax = 0, or -ENOMEM (no room for content: the caller fails the connection).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_pump:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the calls
    and     dword [r12 + uh2.flags], ~UH2F_MORE ; (set again by a stream's content the output's mark holds back)
    mov     r13, [r12 + uh2.streams]
.content:
    test    r13, r13
    jz      .queued
    mov     r14, [r13 + usend.h2_next]      ; (uh2_send_data unlinks nothing)
    cmp     qword [r13 + usend.h2_data_left], 0
    je      .next_content
    mov     rdi, r13
    call    uh2_send_data
    test    eax, eax
    jnz     .out
.next_content:
    mov     r13, r14
    jmp     .content
.queued:
    test    dword [r12 + uh2.flags], UH2F_GOAWAY
    jnz     .done
    mov     r13, [r12 + uh2.queue]
    test    r13, r13
    jz      .done
    mov     eax, [r12 + uh2.active]
    cmp     eax, [r12 + uh2.max_streams]
    jae     .done                           ; the server's limit: the rest wait for a stream to end
    cmp     dword [r12 + uh2.next_id], H2_MAX_WINDOW
    ja      .exhausted
    mov     rax, [r13 + usend.h2_next]      ; off the queue
    mov     [r12 + uh2.queue], rax
    test    rax, rax
    jnz     .dequeued
    mov     qword [r12 + uh2.queue_tail], 0
.dequeued:
    mov     qword [r13 + usend.h2_next], 0
    mov     rdi, r13
    call    uh2_start                       ; eax = 0: a stream; or -errno, nothing sent
    test    eax, eax
    jz      .queued
    mov     rdi, r13
    mov     esi, eax
    call    uh2_fail_request
    jmp     .queued
.exhausted:
    ; 2^30 streams on one connection: it takes no new one, and its queue goes to a new connection.
    or      dword [r12 + uh2.flags], UH2F_GOAWAY
    mov     rdi, rbx
    call    uh2_leave_slot
    call    uh2_requeue
.done:
    xor     eax, eax
.out:
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; uh2_requeue: the requests waiting for a stream go elsewhere (uh2_retry: ha_up_dispatch places each again, counted
;   as an attempt so its try window bounds it): no new stream may start on this connection.
;   In: rbx = conn, r12 = uh2. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_requeue:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the calls
    mov     r13, [r12 + uh2.queue]
    xor     eax, eax
    mov     [r12 + uh2.queue], rax
    mov     [r12 + uh2.queue_tail], rax
    mov     r14, [rbx + UPX + upx.pool]
.each:
    test    r13, r13
    jz      .out
    mov     rsi, r13
    mov     r13, [r13 + usend.h2_next]
    mov     rdi, r14
    mov     edx, -ECONNRESET
    call    uh2_retry
    jmp     .each
.out:
    pop     r15
    pop     r14
    pop     r13
    ret

; =============================================================================
; Streams out: HEADERS from the request's HTTP/1.1 head, DATA within the windows
; =============================================================================

; -----------------------------------------------------------------------------
; uh2_start: a queued request becomes a stream. Refused here when HTTP/2's path cannot carry it yet: an upload (C3b),
;   CONNECT (RFC 9113 8.5: no tunnels here), a target other than origin-form or "*". Its HTTP/1.1 head (up_prepare's,
;   in .bytes) is parsed back (httpasm_h1_parse_request: our own writer's octets) and turned into HTTP/2's field list
;   in conn.fields: :method, :scheme (http), :authority from Host, :path from the target (8.3.1), then every field but
;   Host and the one connection-specific field the head can hold (the writer's Connection: 8.2.2 - the writer refuses
;   the others from a caller), names lower-cased (8.2.1) into the block's space. The connection's encoder makes
;   the block - into HEADERS, and CONTINUATION frames past the server's frame size (uh2_headers_out) - with
;   END_STREAM when no content follows. The stream gets the next odd id, the server's initial window to send in and
;   ours to receive in, joins the open list (counted in active), and its content starts (uh2_send_data).
;   In: rbx = conn, r12 = uh2, rdi = usend (off every list).
;   Out: eax = 0 (a stream), or -errno with nothing sent and the encoder's table untouched (every refusal comes before
;   the encoding): -EOPNOTSUPP, -(HTTPASM_ERROR_RULE + the rule) when the head did not parse back, or one of its
;   names did not fit the space (HEAD_TOO_LARGE), -ENOMEM (no room for the block) - the request the caller's to fail.
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
ST_REQUEST  equ 0                                   ; httpasm_request: the head parsed back
ST_LIMITS   equ httpasm_request_size                ; httpasm_h1_limits: the parser's (ours: anything our writer makes)
ST_SCAN     equ ST_LIMITS + httpasm_h1_limits_size  ; the parser's resume point
ST_HEAD     equ ST_SCAN + 8                         ; the head's octets
ST_COUNT    equ ST_HEAD + 8                         ; the list's records
ST_FRAME    equ ((ST_COUNT + 8 + 15) & ~15) + 8     ; four pushes + this: aligned for the calls
    times -((32 + 8 + ST_FRAME) % 16 != 0) db 0     ; (an assembly-time check: emits nothing)
align 16
uh2_start:
    push    rbp
    push    r13
    push    r14
    push    r15
    sub     rsp, ST_FRAME
    mov     r13, rdi
    mov     eax, -EOPNOTSUPP
    test    dword [r13 + usend.stream], UST_UPLOAD
    jnz     .out                            ; an upload's pieces within the windows: C3b's
    cmp     dword [r13 + usend.method], HTTPASM_METHOD_CONNECT
    je      .out
    ; The head, parsed back: no limit but the records' room (our writer made it; the server's own limit is the
    ; server's to apply).
    xor     eax, eax
    mov     [rsp + ST_SCAN], rax
    mov     dword [rsp + ST_LIMITS + httpasm_h1_limits.max_head], 0xFFFFFFFF
    mov     dword [rsp + ST_LIMITS + httpasm_h1_limits.max_target], 0xFFFFFFFF
    mov     dword [rsp + ST_LIMITS + httpasm_h1_limits.max_fields], UH2_REQUEST_FIELDS
    mov     dword [rsp + ST_LIMITS + httpasm_h1_limits.reserved], 0
    mov     rdi, [r13 + usend.bytes]
    mov     rsi, [r13 + usend.length]
    lea     rdx, [rsp + ST_SCAN]
    lea     rcx, [rsp + ST_LIMITS]
    lea     r8, [rsp + ST_REQUEST]
    mov     r9, [r12 + uh2.rfields]
    call    httpasm_h1_parse_request
    test    rax, rax
    jle     .unparsed
    mov     [rsp + ST_HEAD], rax
    movzx   eax, byte [rsp + ST_REQUEST + httpasm_request.target_form]
    cmp     eax, HTTPASM_TARGET_ORIGIN
    je      .form_ok
    cmp     eax, HTTPASM_TARGET_ASTERISK
    mov     eax, -EOPNOTSUPP
    jne     .out                            ; absolute- or authority-form: not as :path (8.3.1)
.form_ok:
    ; The pseudo-fields first (8.3).
    mov     r14, [rbx + conn.fields]        ; the list's next record
    mov     r15, [r12 + uh2.space]          ; the lower-cased names' next octet
    lea     rax, [rel s_method]
    mov     rcx, [rsp + ST_REQUEST + httpasm_request.method]
    mov     edx, 7
    mov     r8d, [rsp + ST_REQUEST + httpasm_request.method_length]
    call    uh2_pseudo
    lea     rax, [rel s_scheme]
    lea     rcx, [rel s_http]               ; (C3a step 4: "https" over TLS)
    mov     edx, 7
    mov     r8d, 4
    call    uh2_pseudo
    ; :authority, Host's value. Host is always there (the parser refuses an HTTP/1.1 head without it), but empty when the
    ; request named no authority (the writer's "Host:", RFC 9112 3.2): then there is no authority to convey, and no
    ; :authority goes (RFC 9113 8.3.1: a client MUST NOT generate it then).
    cmp     dword [rsp + ST_REQUEST + httpasm_request.authority_length], 0
    je      .path
    lea     rax, [rel s_authority]
    mov     rcx, [rsp + ST_REQUEST + httpasm_request.authority]
    mov     edx, 10
    mov     r8d, [rsp + ST_REQUEST + httpasm_request.authority_length]
    call    uh2_pseudo
.path:
    lea     rax, [rel s_path]
    mov     rcx, [rsp + ST_REQUEST + httpasm_request.target]
    mov     edx, 5
    mov     r8d, [rsp + ST_REQUEST + httpasm_request.target_length]
    call    uh2_pseudo
    ; The regular fields, Host and the connection-specific ones left out. Of 8.2.2's list only one can be in the head:
    ; the writer's own Connection (close, for HTTPASM_REQUEST_CLOSE). The writer refuses a request's Connection,
    ; Keep-Alive, Proxy-Connection, TE, Transfer-Encoding and Upgrade from its caller (HTTPASM_ERROR_FRAMING_FIELD), and
    ; writes Transfer-Encoding itself only for a chunked upload, which uh2_start refused above - none can come here.
    mov     rbp, [r12 + uh2.rfields]
    mov     ecx, [rsp + ST_REQUEST + httpasm_request.field_count]
.field:
    test    ecx, ecx
    jz      .listed
    movzx   eax, word [rbp + httpasm_field.id]
    cmp     eax, HA_FIELD_HOST
    je      .skip                           ; :authority carries it
    cmp     eax, HA_FIELD_CONNECTION
    je      .skip
.keep:
    ; Room for its lower-cased name in the space; a head whose names pass it is not sent.
    mov     edx, [rbp + httpasm_field.name_length]
    mov     rax, [r12 + uh2.space]
    add     rax, UH2_SPACE
    sub     rax, r15
    cmp     rdx, rax
    ja      .too_large
    mov     [r14 + httpasm_field.name], r15
    mov     [r14 + httpasm_field.name_length], edx
    mov     rax, [rbp + httpasm_field.value]
    mov     [r14 + httpasm_field.value], rax
    mov     eax, [rbp + httpasm_field.value_length]
    mov     [r14 + httpasm_field.value_length], eax
    mov     qword [r14 + httpasm_field.id], 0   ; (id, flags, reserved: the encoder reads none of them)
    mov     rsi, [rbp + httpasm_field.name]
.lower:
    test    edx, edx
    jz      .lowered
    movzx   eax, byte [rsi]
    lea     r8d, [rax - 'A']
    cmp     r8d, 'Z' - 'A'
    ja      .as_is
    add     eax, 'a' - 'A'
.as_is:
    mov     [r15], al
    inc     rsi
    inc     r15
    dec     edx
    jmp     .lower
.lowered:
    add     r14, httpasm_field_size
.skip:
    add     rbp, httpasm_field_size
    dec     ecx
    jmp     .field
.listed:
    sub     r14, [rbx + conn.fields]
    shr     r14, 5
    mov     [rsp + ST_COUNT], r14
    ; The content: lent (.body), or after the head in .bytes.
    mov     rax, [r13 + usend.body]
    mov     rcx, [r13 + usend.body_length]
    test    rax, rax
    jnz     .content
    mov     rax, [r13 + usend.bytes]
    add     rax, [rsp + ST_HEAD]
    mov     rcx, [r13 + usend.length]
    sub     rcx, [rsp + ST_HEAD]
.content:
    mov     [r13 + usend.h2_data], rax
    mov     [r13 + usend.h2_data_left], rcx
    ; The block, into HEADERS (and CONTINUATION): END_STREAM when no content follows.
    xor     r8d, r8d
    test    rcx, rcx
    jnz     .with_content
    mov     r8d, H2_FLAG_END_STREAM
.with_content:
    mov     rdi, r13
    mov     esi, [rsp + ST_COUNT]
    call    uh2_headers_out                 ; eax = 0 (the id taken), or -ENOMEM
    test    eax, eax
    jnz     .out
    cmp     qword [r13 + usend.h2_data_left], 0
    jne     .windows
    or      dword [r13 + usend.h2_flags], UH2S_ENDED_LOCAL  ; the HEADERS ended the stream: nothing more of ours
.windows:
    mov     eax, [r12 + uh2.peer_window]
    mov     [r13 + usend.h2_send_window], rax
    mov     dword [r13 + usend.h2_recv_window], UH2_STREAM_WINDOW
    mov     dword [r13 + usend.h2_unacked], 0
    ; On the open list, last (the list stays in id order), counted.
    mov     qword [r13 + usend.h2_next], 0
    lea     rax, [r12 + uh2.streams]
.tail:
    mov     rcx, [rax]
    test    rcx, rcx
    jz      .append
    lea     rax, [rcx + usend.h2_next]
    jmp     .tail
.append:
    mov     [rax], r13
    inc     dword [r12 + uh2.active]
    ; Its content, as far as the windows let it go now; the rest from the next pumps (a failure to make room recurs
    ; there and fails the connection: the stream is open already).
    cmp     qword [r13 + usend.h2_data_left], 0
    je      .started
    mov     rdi, r13
    call    uh2_send_data
.started:
    xor     eax, eax
    jmp     .out
.too_large:
    mov     eax, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_HEAD_TOO_LARGE)
    jmp     .out
.unparsed:
    ; Our own writer's head, refused when parsed back (or too many fields for the records): the parser's rule, else
    ; EPROTO (0, an incomplete head, cannot come from a whole one).
    movzx   ecx, word [rsp + ST_REQUEST + httpasm_request.error]
    mov     eax, -EPROTO
    test    ecx, ecx
    jz      .out
    lea     eax, [rcx + HTTPASM_ERROR_RULE]
    neg     eax
.out:
    add     rsp, ST_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     rbp
    ret

; -----------------------------------------------------------------------------
; uh2_pseudo: one pseudo-field's record in the list being built (uh2_start's).
;   In: r14 = the record, rax = its name, edx = the name's length, rcx = its value, r8d = the value's length.
;   Out: r14 = the next record. Clobbers nothing else.
; -----------------------------------------------------------------------------
align 16
uh2_pseudo:
    mov     [r14 + httpasm_field.name], rax
    mov     [r14 + httpasm_field.value], rcx
    mov     [r14 + httpasm_field.name_length], edx
    mov     [r14 + httpasm_field.value_length], r8d
    mov     qword [r14 + httpasm_field.id], 0   ; id, flags and reserved
    add     r14, httpasm_field_size
    ret

; -----------------------------------------------------------------------------
; uh2_headers_out: a request's field list (conn.fields) encoded into the output as its stream's HEADERS - and, past the
;   server's SETTINGS_MAX_FRAME_SIZE, CONTINUATION frames after it in a row, END_HEADERS on the last (RFC 9113 4.3,
;   6.10) - under the next stream id, which the request takes. Room is reserved before the encoder runs (its bound,
;   and a frame header for each piece), so the encoder's table changes only when the block goes out.
;   The block is encoded where the first frame's payload starts; split, its pieces move to their places from the last
;   back (each moves 9 octets further per piece before it), so no octet is overwritten before it moved.
;   In: rbx = conn, r12 = uh2, rdi = usend, esi = the list's records, r8d = H2_FLAG_END_STREAM or 0.
;   Out: eax = 0, or -ENOMEM (nothing written, no id taken). Clobbers the caller-saved registers. Keeps rbx, rbp,
;   r12-r15.
; -----------------------------------------------------------------------------
HO_COUNT    equ 0       ; the list's records
HO_FLAGS    equ 4       ; the HEADERS' END_STREAM
HO_BOUND    equ 8       ; the encoder's bound
HO_FRAME    equ 24      ; four pushes + 24: aligned for the calls
align 16
uh2_headers_out:
    push    rbp
    push    r13
    push    r14
    push    r15
    sub     rsp, HO_FRAME
    mov     r13, rdi
    mov     [rsp + HO_COUNT], esi
    mov     [rsp + HO_FLAGS], r8d
    mov     rdi, [rbx + conn.fields]
    call    httpasm_hpack_encode_bound
    mov     [rsp + HO_BOUND], rax
    xor     edx, edx
    mov     ecx, [r12 + uh2.peer_frame]
    div     rcx
    inc     rax                             ; the pieces it may take at most
    imul    rax, rax, H2_FRAME_HEADER
    add     rax, [rsp + HO_BOUND]
    mov     rdi, rbx
    mov     rsi, rax
    call    ha_output_reserve
    test    eax, eax
    jnz     .out
    mov     rdi, [r12 + uh2.encoder]
    mov     rsi, [rbx + conn.fields]
    mov     edx, [rsp + HO_COUNT]
    mov     rcx, [rbx + conn.wbuf]
    add     rcx, [rbx + conn.wlen]
    add     rcx, H2_FRAME_HEADER
    mov     r8, [rsp + HO_BOUND]
    call    httpasm_hpack_encode            ; rax = the block's octets (never 0: the cap is the bound)
    mov     rbp, rax                        ; L
    mov     r14d, [r12 + uh2.next_id]
    mov     [r13 + usend.h2_id], r14d
    add     dword [r12 + uh2.next_id], 2
    mov     r9, [rbx + conn.wbuf]
    add     r9, [rbx + conn.wlen]           ; P: the first frame's header
    mov     ecx, [r12 + uh2.peer_frame]     ; F
    cmp     rbp, rcx
    ja      .split
    ; One HEADERS frame.
    mov     rdi, r9
    mov     esi, ebp
    mov     edx, H2_HEADERS
    mov     ecx, [rsp + HO_FLAGS]
    or      ecx, H2_FLAG_END_HEADERS
    mov     r8d, r14d
    call    uh2_header
    lea     rax, [rbp + H2_FRAME_HEADER]
    add     [rbx + conn.wlen], rax
    xor     eax, eax
    jmp     .out
.split:
    ; k = ceil(L / F) pieces; piece i (from 0) is at P + 9 + i*F now, and goes to P + 9 + i*(9 + F).
    lea     rax, [rbp - 1]
    xor     edx, edx
    div     rcx
    mov     r15, rax                        ; k - 1: the last piece's index
    mov     r10, rax
.move:
    test    r10, r10
    jz      .frames                         ; piece 0 is in place
    mov     rax, r10
    imul    rax, rcx                        ; i*F
    mov     rdx, rbp
    sub     rdx, rax                        ; what is left from piece i on
    cmp     rdx, rcx
    cmova   rdx, rcx                        ; the piece's octets
    lea     rsi, [r9 + rax + H2_FRAME_HEADER + 1 - 1]
    lea     r11, [r10 * 8 + r10]            ; 9i: how much further it goes
    lea     rdi, [rsi + r11]
    lea     rsi, [rsi + rdx - 1]
    lea     rdi, [rdi + rdx - 1]
    mov     r8, rcx
    mov     rcx, rdx
    std                                     ; backwards: the destination overlaps the source's end
    rep     movsb
    cld
    mov     rcx, r8
    dec     r10
    jmp     .move
.frames:
    ; The headers: HEADERS first (its END_STREAM), CONTINUATION after; END_HEADERS on the last.
    xor     r10d, r10d                      ; i
    mov     rdi, r9
.frame:
    mov     rax, r10
    imul    rax, rcx
    mov     rdx, rbp
    sub     rdx, rax
    cmp     rdx, rcx
    cmova   rdx, rcx                        ; the piece's octets
    mov     esi, edx
    mov     edx, H2_CONTINUATION
    xor     eax, eax                        ; its flags
    test    r10, r10
    jnz     .not_first
    mov     edx, H2_HEADERS
    mov     eax, [rsp + HO_FLAGS]
.not_first:
    cmp     r10, r15
    jne     .not_last
    or      eax, H2_FLAG_END_HEADERS
.not_last:
    mov     r11, rcx                        ; (F, kept across the header's write)
    mov     ecx, eax
    mov     r8d, r14d
    push    rsi
    call    uh2_header                      ; (it clobbers eax alone: rsp's alignment does not matter to it)
    pop     rsi
    add     rdi, rsi                        ; past its payload: the next header
    mov     rcx, r11
    inc     r10
    cmp     r10, r15
    jbe     .frame
    lea     rax, [r15 + 1]
    imul    rax, rax, H2_FRAME_HEADER
    add     rax, rbp
    add     [rbx + conn.wlen], rax
    xor     eax, eax
.out:
    add     rsp, HO_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     rbp
    ret

; -----------------------------------------------------------------------------
; uh2_header: a frame's 9-octet header (RFC 9113 4.1): the payload's length (24 bits), type, flags, the stream id.
;   In: rdi = where, esi = the length, edx = the type, ecx = the flags, r8d = the stream.
;   Out: rdi = past it (the payload's place). Clobbers eax.
; -----------------------------------------------------------------------------
align 16
uh2_header:
    mov     eax, esi
    shl     eax, 8
    or      al, dl
    bswap   eax                             ; length's three octets, then the type
    mov     [rdi], eax
    mov     [rdi + 4], cl
    mov     eax, r8d
    bswap   eax
    mov     [rdi + 5], eax
    add     rdi, H2_FRAME_HEADER
    ret

; -----------------------------------------------------------------------------
; uh2_send_data: a stream's content into the output as DATA frames - each at most the server's frame size, the
;   stream's send window and the connection's (6.9.1), END_STREAM on the last - while the output waiting stays under
;   UH2_OUTPUT_HIGH. What the windows hold back goes when WINDOW_UPDATE or SETTINGS open them (the next pump).
;   In: rbx = conn, r12 = uh2, rdi = usend (open, with content left). Out: eax = 0, or -ENOMEM.
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_send_data:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the calls
    mov     r13, rdi
.frame:
    mov     r14, [r13 + usend.h2_data_left]
    test    r14, r14
    jz      .done
    mov     rax, [rbx + conn.wlen]
    sub     rax, [rbx + conn.wsent]
    cmp     rax, UH2_OUTPUT_HIGH
    jae     .held                           ; the socket's turn first
    mov     eax, [r12 + uh2.peer_frame]
    cmp     r14, rax
    cmova   r14, rax
    mov     rax, [r13 + usend.h2_send_window]
    test    rax, rax
    jle     .done                           ; the stream's window is shut
    cmp     r14, rax
    cmova   r14, rax
    mov     rax, [r12 + uh2.send_window]
    test    rax, rax
    jle     .done                           ; the connection's is
    cmp     r14, rax
    cmova   r14, rax
    lea     rsi, [r14 + H2_FRAME_HEADER]
    mov     rdi, rbx
    call    ha_output_reserve
    test    eax, eax
    jnz     .out
    xor     r15d, r15d                      ; its flags
    cmp     r14, [r13 + usend.h2_data_left]
    jne     .not_last
    mov     r15d, H2_FLAG_END_STREAM
    or      dword [r13 + usend.h2_flags], UH2S_ENDED_LOCAL
.not_last:
    mov     rdi, [rbx + conn.wbuf]
    add     rdi, [rbx + conn.wlen]
    mov     esi, r14d
    mov     edx, H2_DATA
    mov     ecx, r15d
    mov     r8d, [r13 + usend.h2_id]
    call    uh2_header
    mov     rsi, [r13 + usend.h2_data]
    mov     rcx, r14
    rep     movsb
    add     [r13 + usend.h2_data], r14
    sub     [r13 + usend.h2_data_left], r14
    sub     [r13 + usend.h2_send_window], r14
    sub     [r12 + uh2.send_window], r14
    lea     rax, [r14 + H2_FRAME_HEADER]
    add     [rbx + conn.wlen], rax
    jmp     .frame
.held:
    ; Held back by the output's mark, not by a window: the turn's end pumps again once the socket took the output
    ; (uh2_settle) - no frame of the server's may come to wake the connection.
    or      dword [r12 + uh2.flags], UH2F_MORE
.done:
    xor     eax, eax
.out:
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; uh2_control: a control frame with a 4-octet payload into the output - RST_STREAM's error code or WINDOW_UPDATE's
;   increment, big-endian.
;   In: rbx = conn, edi = the type, esi = the stream, edx = the payload's value.
;   Out: eax = 0, or -ENOMEM (nothing written). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_control:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the call
    mov     r13d, edi
    mov     r14d, esi
    mov     r15d, edx
    mov     rdi, rbx
    mov     esi, H2_FRAME_HEADER + 4
    call    ha_output_reserve
    test    eax, eax
    jnz     .out
    mov     rdi, [rbx + conn.wbuf]
    add     rdi, [rbx + conn.wlen]
    mov     esi, 4
    mov     edx, r13d
    xor     ecx, ecx
    mov     r8d, r14d
    call    uh2_header
    mov     eax, r15d
    bswap   eax
    mov     [rdi], eax
    add     qword [rbx + conn.wlen], H2_FRAME_HEADER + 4
    xor     eax, eax
.out:
    pop     r15
    pop     r14
    pop     r13
    ret

; =============================================================================
; Frames in
; =============================================================================

; -----------------------------------------------------------------------------
; ha_uh2_event: an HTTP/2 connection's readiness. Anything but room alone (IN, RDHUP, ERR, HUP) is read - every frame
;   that came, in order (uh2_read) -; then the turn settles (uh2_settle: room in the socket sends what waits). Inside
;   the turn the connection is BUSY: a request a done() sends to this member only joins the queue.
;   In: rdi = conn (US_H2, open), esi = the events. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_event:function hidden (ha_uh2_event.end - ha_uh2_event)
align 16
ha_uh2_event:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.h2]
    mov     r13d, esi
    or      dword [r12 + uh2.flags], UH2F_BUSY
    test    r13d, EPOLLIN | EPOLLRDHUP | EPOLLERR | EPOLLHUP
    jz      .settle
    call    uh2_read                        ; eax = 1: the connection closed (failed)
    test    eax, eax
    jnz     .out
.settle:
    call    uh2_settle                      ; (BUSY clears there)
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; uh2_read: the socket's octets into the input until it is empty (recvfrom, MSG_DONTWAIT; EINTR tried again), the
;   frames taken whole as they come (uh2_frames). The end of the stream - the server closed - or a socket error fails
;   the connection (ha_uh2_fail, UF_NONE: what it carried fails, or goes again where it may).
;   In: rbx = conn, r12 = uh2. Out: eax = 0 (read to EAGAIN), 1 (closed).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_read:
    sub     rsp, 8                          ; aligned for the calls
.recv:
    mov     rdx, [rbx + conn.rcap]
    mov     rsi, [rbx + conn.rlen]
    sub     rdx, rsi                        ; the room (never 0: a frame is at most UH2_FRAME_MAX + 9 octets, and the
                                            ; input keeps at most one partial frame between reads)
    add     rsi, [rbx + conn.rbuf]
    mov     edi, [rbx + conn.fd]
    mov     r10d, MSG_DONTWAIT
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_recvfrom
    syscall
    test    rax, rax
    jg      .octets
    jz      .ended
    cmp     rax, -EINTR
    je      .recv
    cmp     rax, -EAGAIN
    je      .drained
    mov     esi, eax                        ; a socket error (ECONNRESET, ...)
    jmp     .fail
.ended:
    mov     esi, -ECONNRESET                ; the server closed it: what it carried ends
.fail:
    mov     rdi, rbx
    mov     edx, UF_NONE
    call    ha_uh2_fail
    mov     eax, 1
    jmp     .out
.octets:
    add     [rbx + conn.rlen], rax
    call    uh2_frames                      ; eax = 1: closed
    test    eax, eax
    jz      .recv
    jmp     .out
.drained:
    xor     eax, eax
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; uh2_frames: every whole frame in the input, in order (uh2_frame); a frame larger than our SETTINGS_MAX_FRAME_SIZE is
;   a FRAME_SIZE_ERROR (RFC 9113 4.2) as soon as its header is read. The partial frame left moves to the input's
;   start; then the connection's window is granted again once half of it was taken (uh2_grant).
;   In: rbx = conn, r12 = uh2. Out: eax = 0, 1 (closed). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_frames:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the calls
    xor     r13d, r13d                      ; the next frame's offset
.frame:
    mov     rax, [rbx + conn.rlen]
    sub     rax, r13
    cmp     rax, H2_FRAME_HEADER
    jb      .compact
    mov     rsi, [rbx + conn.rbuf]
    add     rsi, r13
    mov     ecx, [rsi]
    bswap   ecx                             ; the length's three octets, then the type
    mov     r14d, ecx
    shr     r14d, 8                         ; the payload's length
    cmp     r14d, UH2_FRAME_MAX
    ja      .too_large
    lea     rdx, [r14 + H2_FRAME_HEADER]
    cmp     rax, rdx
    jb      .compact                        ; not whole yet
    movzx   edi, cl                         ; the type
    movzx   r15d, byte [rsi + 4]            ; the flags
    mov     edx, [rsi + 5]
    bswap   edx
    and     edx, H2_MAX_WINDOW              ; the stream (the reserved bit ignored: 4.1)
    lea     rcx, [rsi + H2_FRAME_HEADER]    ; the payload
    mov     r8d, r14d
    mov     esi, r15d
    lea     r13, [r13 + r14 + H2_FRAME_HEADER]  ; past it: the handlers never move the input
    call    uh2_frame
    test    eax, eax
    jz      .frame
    jmp     .out                            ; closed: the input is no longer the connection's concern
.too_large:
    mov     edi, H2_FRAME_SIZE_ERROR
    call    uh2_conn_error
    jmp     .out
.compact:
    mov     rcx, [rbx + conn.rlen]
    sub     rcx, r13
    mov     [rbx + conn.rlen], rcx
    test    r13, r13
    jz      .granted
    mov     rdi, [rbx + conn.rbuf]
    lea     rsi, [rdi + r13]
    rep     movsb
.granted:
    call    uh2_grant
.out:
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; uh2_grant: the connection's receive window is granted again once half of it was taken - a WINDOW_UPDATE on stream 0
;   for every octet taken since the last (6.9) -, so the server never waits on it while answers are taken whole.
;   In: rbx = conn, r12 = uh2. Out: eax = 0, or 1 (no room for the frame: the connection failed).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_grant:
    sub     rsp, 8                          ; aligned for the calls
    xor     eax, eax
    cmp     qword [r12 + uh2.recv_unacked], UH2_CONN_WINDOW / 2
    jb      .out
    mov     edi, H2_WINDOW_UPDATE
    xor     esi, esi
    mov     edx, [r12 + uh2.recv_unacked]
    call    uh2_control
    test    eax, eax
    jnz     .no_memory
    mov     rax, [r12 + uh2.recv_unacked]
    add     [r12 + uh2.recv_window], rax
    mov     qword [r12 + uh2.recv_unacked], 0
    xor     eax, eax
    jmp     .out
.no_memory:
    mov     edi, H2_INTERNAL_ERROR
    call    uh2_conn_error
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; uh2_frame: one frame, by its type. While a field block is being gathered only its CONTINUATION frames may come, in a
;   row on its stream (6.10); the server's first frame is its SETTINGS (3.4); a PUSH_PROMISE answers our ENABLE_PUSH 0
;   (8.4) and a CONTINUATION with no block gathered (6.10) are PROTOCOL_ERROR; an extension's frame is ignored (4.1).
;   The handlers' contract - In: rbx = conn, r12 = uh2, r13 = the payload, r14d = its length, r15d = the stream, esi =
;   the flags; called with rsp 16-aligned. Out: eax = 0 (go on), 1 (the connection closed). Clobbers the caller-saved
;   registers and r13-r15 (this saves them); keeps rbx, rbp, r12.
;   In: rbx = conn, r12 = uh2, edi = the type, esi = the flags, edx = the stream, rcx = the payload, r8d = its length.
;   Out: eax = 0, or 1 (closed). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_frame:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the calls
    mov     r13, rcx
    mov     r14d, r8d
    mov     r15d, edx
    cmp     dword [r12 + uh2.block_stream], 0
    jne     .gathering
    test    dword [r12 + uh2.flags], UH2F_SETTINGS_SEEN
    jnz     .dispatch
    cmp     edi, H2_SETTINGS
    jne     .protocol                       ; the server's preface is a SETTINGS frame (3.4)
    test    esi, H2_FLAG_ACK
    jnz     .protocol
.dispatch:
    cmp     edi, H2_DATA
    je      .data
    cmp     edi, H2_HEADERS
    je      .headers
    cmp     edi, H2_PRIORITY
    je      .priority
    cmp     edi, H2_RST_STREAM
    je      .rst
    cmp     edi, H2_SETTINGS
    je      .settings
    cmp     edi, H2_PUSH_PROMISE
    je      .protocol
    cmp     edi, H2_PING
    je      .ping
    cmp     edi, H2_GOAWAY
    je      .goaway
    cmp     edi, H2_WINDOW_UPDATE
    je      .window
    cmp     edi, H2_CONTINUATION
    je      .protocol
    xor     eax, eax                        ; an extension's: ignored
    jmp     .out
.data:
    call    uh2_data
    jmp     .out
.headers:
    call    uh2_headers
    jmp     .out
.priority:
    call    uh2_priority
    jmp     .out
.rst:
    call    uh2_rst
    jmp     .out
.settings:
    call    uh2_settings
    jmp     .out
.ping:
    call    uh2_ping
    jmp     .out
.goaway:
    call    uh2_goaway
    jmp     .out
.window:
    call    uh2_window
    jmp     .out
.gathering:
    cmp     edi, H2_CONTINUATION
    jne     .protocol
    cmp     r15d, [r12 + uh2.block_stream]
    jne     .protocol
    call    uh2_continuation
    jmp     .out
.protocol:
    mov     edi, H2_PROTOCOL_ERROR
    call    uh2_conn_error
.out:
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; uh2_data: DATA (RFC 9113 6.1) - uh2_frame's handler contract. The whole payload, padding included, counts against
;   the connection's window and the stream's (6.9.1: past either, FLOW_CONTROL_ERROR, a connection's or the stream's).
;   Its data goes to the stream's body: none where the answer has none (HEAD, 204, 304), never past its content-length
;   (8.1.1: either malformed, the request -(HTTPASM_ERROR_RULE + CONTENT_LENGTH), the stream PROTOCOL_ERROR), nor past
;   max_response (the stream CANCEL, -EMSGSIZE); DATA before the final head is malformed too (8.1). The stream's
;   window is granted again once half of it was taken; END_STREAM delivers the answer (uh2_answer). DATA of a stream
;   that is gone (answered, failed, cancelled) is dropped - its octets granted again with the connection's.
; -----------------------------------------------------------------------------
DA_FLAGS    equ 0
DA_LENGTH   equ 4
align 16
uh2_data:
    sub     rsp, 8                          ; aligned for the calls
    mov     [rsp + DA_FLAGS], esi
    mov     [rsp + DA_LENGTH], r14d
    test    r15d, r15d
    jz      .protocol                       ; DATA on stream 0 (6.1)
    mov     eax, r14d
    cmp     rax, [r12 + uh2.recv_window]
    ja      .flow
    sub     [r12 + uh2.recv_window], rax
    add     [r12 + uh2.recv_unacked], rax
    test    esi, H2_FLAG_PADDED
    jz      .unpadded
    test    r14d, r14d
    jz      .protocol                       ; no room for the pad length
    movzx   eax, byte [r13]
    inc     r13
    dec     r14d
    cmp     eax, r14d
    ja      .protocol                       ; padding as long as the payload or longer (6.1)
    sub     r14d, eax
.unpadded:
    test    r15d, 1
    jz      .protocol                       ; an even stream: never one of ours (5.1.1)
    cmp     r15d, [r12 + uh2.next_id]
    jae     .protocol                       ; idle: never opened (5.1)
    mov     edi, r15d
    call    uh2_find
    test    rax, rax
    jz      .done                           ; gone: dropped
    mov     r15, rax                        ; the stream, from here
    test    dword [r15 + usend.h2_flags], UH2S_FINAL
    jz      .malformed                      ; before the final head (8.1)
    mov     eax, [rsp + DA_LENGTH]
    cmp     eax, [r15 + usend.h2_recv_window]
    ja      .stream_flow
    sub     [r15 + usend.h2_recv_window], eax
    add     [r15 + usend.h2_unacked], eax
    or      dword [r12 + uh2.flags], UH2F_PROGRESS
    test    r14d, r14d
    jz      .appended
    mov     ecx, [r15 + usend.h2_response + httpasm_client_response.head + httpasm_response_head.flags]
    test    ecx, HTTPASM_RESPONSE_HEAD_NO_BODY
    jnz     .content_length                 ; content where none may come (8.1.1)
    mov     eax, r14d
    add     rax, [r15 + usend.h2_body_length]
    test    ecx, HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH
    jz      .within
    cmp     rax, [r15 + usend.h2_response + httpasm_client_response.head + httpasm_response_head.content_length]
    ja      .content_length                 ; past its content-length (8.1.1)
.within:
    mov     rcx, [rbx + UPX + upx.pool]
    mov     rcx, [rcx + upool.upstream]
    cmp     rax, [rcx + upstream.max_response]
    ja      .too_large
    mov     rdi, r15
    mov     rsi, r13
    mov     ecx, r14d
    call    uh2_body_append
    test    eax, eax
    jnz     .no_memory
.appended:
    test    dword [rsp + DA_FLAGS], H2_FLAG_END_STREAM
    jnz     .ended
    cmp     dword [r15 + usend.h2_unacked], UH2_STREAM_WINDOW / 2
    jb      .done
    mov     edi, H2_WINDOW_UPDATE
    mov     esi, [r15 + usend.h2_id]
    mov     edx, [r15 + usend.h2_unacked]
    call    uh2_control
    test    eax, eax
    jnz     .no_memory
    mov     eax, [r15 + usend.h2_unacked]
    add     [r15 + usend.h2_recv_window], eax
    mov     dword [r15 + usend.h2_unacked], 0
.done:
    xor     eax, eax
    jmp     .out
.ended:
    mov     rdi, r15
    call    uh2_answer
    jmp     .out
.malformed:
    mov     rdi, r15
    mov     esi, H2_PROTOCOL_ERROR
    mov     edx, -EPROTO
    call    uh2_stream_error
    jmp     .out
.content_length:
    mov     rdi, r15
    mov     esi, H2_PROTOCOL_ERROR
    mov     edx, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_CONTENT_LENGTH)
    call    uh2_stream_error
    jmp     .out
.too_large:
    mov     rdi, r15
    mov     esi, H2_CANCEL
    mov     edx, -EMSGSIZE
    call    uh2_stream_error
    jmp     .out
.no_memory:
    mov     rdi, r15
    mov     esi, H2_INTERNAL_ERROR
    mov     edx, -ENOMEM
    call    uh2_stream_error
    jmp     .out
.stream_flow:
    mov     rdi, r15
    mov     esi, H2_FLOW_CONTROL_ERROR
    mov     edx, -EPROTO
    call    uh2_stream_error
    jmp     .out
.flow:
    mov     edi, H2_FLOW_CONTROL_ERROR
    call    uh2_conn_error
    jmp     .out
.protocol:
    mov     edi, H2_PROTOCOL_ERROR
    call    uh2_conn_error
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; uh2_body_append: DATA's octets appended to the stream's body, whose room grows to twice its size or what they need -
;   at first UH2_BODY_FIRST, or the head's content-length when it gave one (checked within max_response when the head
;   came: uh2_section), so an answer of known length is one allocation.
;   In: rdi = usend, rsi = the octets, ecx = their count (> 0). Out: eax = 0, or -ENOMEM (nothing appended).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_body_append:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the call
    mov     r15, rdi
    mov     r13, rsi
    mov     r14d, ecx
    mov     rax, [r15 + usend.h2_body_length]
    add     rax, r14                        ; the room needed
    cmp     rax, [r15 + usend.h2_body_capacity]
    jbe     .copy
    mov     rsi, [r15 + usend.h2_body_capacity]
    shl     rsi, 1
    mov     ecx, UH2_BODY_FIRST
    cmp     rsi, rcx
    cmovb   rsi, rcx
    cmp     qword [r15 + usend.h2_body_capacity], 0
    jne     .needed
    test    dword [r15 + usend.h2_response + httpasm_client_response.head + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH
    jz      .needed
    mov     rcx, [r15 + usend.h2_response + httpasm_client_response.head + httpasm_response_head.content_length]
    cmp     rsi, rcx
    cmovb   rsi, rcx                        ; the whole of it at once
.needed:
    cmp     rsi, rax
    cmovb   rsi, rax
    push    rsi
    push    rsi                             ; (two: the call stays aligned; the room kept across it)
    mov     rdi, [r15 + usend.h2_body]
    call    realloc wrt ..plt               ; (realloc(NULL, n) allocates)
    pop     rsi
    pop     rsi
    test    rax, rax
    jz      .no_memory                      ; (the old room stays the stream's)
    mov     [r15 + usend.h2_body], rax
    mov     [r15 + usend.h2_body_capacity], rsi
.copy:
    mov     rdi, [r15 + usend.h2_body]
    add     rdi, [r15 + usend.h2_body_length]
    mov     rsi, r13
    mov     ecx, r14d
    rep     movsb
    add     [r15 + usend.h2_body_length], r14
    xor     eax, eax
    jmp     .out
.no_memory:
    mov     eax, -ENOMEM
.out:
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; uh2_headers: HEADERS (6.2) - uh2_frame's handler contract. Only on an odd stream we opened (an even one would be the
;   server's, which it may not open, and push was refused: 5.1.1, 8.4; an idle one never opened: 5.1). Padding and the
;   (deprecated: 5.3) priority fields come off; a fragment with END_HEADERS is a whole section (uh2_section), else it
;   starts a block gathered across CONTINUATION frames (uh2_gather).
; -----------------------------------------------------------------------------
HE_FLAGS    equ 0
HE_PAD      equ 4
align 16
uh2_headers:
    sub     rsp, 8                          ; aligned for the calls
    mov     [rsp + HE_FLAGS], esi
    mov     dword [rsp + HE_PAD], 0
    test    r15d, 1
    jz      .protocol                       ; stream 0, or even
    cmp     r15d, [r12 + uh2.next_id]
    jae     .protocol                       ; idle
    test    esi, H2_FLAG_PADDED
    jz      .priority
    test    r14d, r14d
    jz      .protocol
    movzx   eax, byte [r13]
    mov     [rsp + HE_PAD], eax
    inc     r13
    dec     r14d
.priority:
    test    dword [rsp + HE_FLAGS], H2_FLAG_PRIORITY
    jz      .padding
    cmp     r14d, 5
    jb      .protocol
    add     r13, 5
    sub     r14d, 5
.padding:
    mov     eax, [rsp + HE_PAD]
    cmp     eax, r14d
    ja      .protocol                       ; padding past the fragment's room (6.2)
    sub     r14d, eax
    test    dword [rsp + HE_FLAGS], H2_FLAG_END_HEADERS
    jz      .gather
    mov     edi, r15d
    mov     esi, [rsp + HE_FLAGS]
    mov     rdx, r13
    mov     ecx, r14d
    call    uh2_section
    jmp     .out
.gather:
    mov     [r12 + uh2.block_stream], r15d
    mov     eax, [rsp + HE_FLAGS]
    mov     [r12 + uh2.block_flags], eax
    mov     qword [r12 + uh2.block_length], 0
    call    uh2_gather
    jmp     .out
.protocol:
    mov     edi, H2_PROTOCOL_ERROR
    call    uh2_conn_error
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; uh2_continuation: CONTINUATION (6.10) on the stream whose block is gathered - uh2_frame's handler contract, called
;   only then. Its fragment is gathered; with END_HEADERS the block is a whole section (uh2_section), and gathering
;   ends.
; -----------------------------------------------------------------------------
align 16
uh2_continuation:
    sub     rsp, 8                          ; aligned for the calls
    mov     [rsp], esi
    call    uh2_gather
    test    eax, eax
    jnz     .out
    test    dword [rsp], H2_FLAG_END_HEADERS
    jz      .out                            ; more to come (eax 0)
    mov     edi, [r12 + uh2.block_stream]
    mov     esi, [r12 + uh2.block_flags]
    mov     rdx, [r12 + uh2.block]
    mov     rcx, [r12 + uh2.block_length]
    mov     dword [r12 + uh2.block_stream], 0
    call    uh2_section
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; uh2_gather: a fragment appended to the field block being gathered (the block's room grows to twice or what it needs,
;   16 KiB at first). A block past UH2_BLOCK_MAX - far beyond our SETTINGS_MAX_HEADER_LIST_SIZE - is
;   ENHANCE_YOUR_CALM, no memory INTERNAL_ERROR, both the connection's (the decoder could not stay in step).
;   In: rbx = conn, r12 = uh2, r13 = the fragment, r14d = its octets. Out: eax = 0, or 1 (closed).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_gather:
    push    r15                             ; one push: aligned for the calls
    mov     eax, r14d
    add     rax, [r12 + uh2.block_length]
    cmp     rax, UH2_BLOCK_MAX
    ja      .calm
    cmp     rax, [r12 + uh2.block_capacity]
    jbe     .copy
    mov     r15, [r12 + uh2.block_capacity]
    shl     r15, 1
    mov     ecx, 16384
    cmp     r15, rcx
    cmovb   r15, rcx
    cmp     r15, rax
    cmovb   r15, rax
    mov     rdi, [r12 + uh2.block]
    mov     rsi, r15
    call    realloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [r12 + uh2.block], rax
    mov     [r12 + uh2.block_capacity], r15
.copy:
    mov     rdi, [r12 + uh2.block]
    add     rdi, [r12 + uh2.block_length]
    mov     rsi, r13
    mov     ecx, r14d
    rep     movsb
    mov     eax, r14d
    add     [r12 + uh2.block_length], rax
    xor     eax, eax
    jmp     .out
.calm:
    mov     edi, H2_ENHANCE_YOUR_CALM
    call    uh2_conn_error
    jmp     .out
.no_memory:
    mov     edi, H2_INTERNAL_ERROR
    call    uh2_conn_error
.out:
    pop     r15
    ret

; -----------------------------------------------------------------------------
; uh2_section: a whole field section of a stream - its HEADERS' block, gathered or not. It is always decoded: the
;   decoder's table must follow the server's encoder whatever becomes of the stream (malformed: COMPRESSION_ERROR,
;   4.3). A stream that is gone only kept the table in step. A section past what we take (the records, the strings,
;   our SETTINGS_MAX_HEADER_LIST_SIZE) fails its request - -(HTTPASM_ERROR_RULE + TOO_MANY_FIELDS or HEAD_TOO_LARGE)
;   - and cancels the stream. Otherwise it is kept in a block of its own (uh2_keep) and checked:
;   - a head (httpasm_h2_response: 8.3.2 and 8.2's rules): 1xx is interim and dropped (8.1), unless it is 101 (no
;     Upgrade in HTTP/2: 8.6) or ends the stream - malformed, -(HTTPASM_ERROR_RULE + STATUS); a final one is kept,
;     HEAD's answer gets NO_BODY whatever it says (RFC 9110 9.3.2), and a content-length past max_response cancels the
;     stream now (-EMSGSIZE), before its octets come; with END_STREAM the answer is whole (uh2_answer);
;   - after the final head, trailers (httpasm_h2_trailers), which must end the stream (8.1: else malformed, -EPROTO);
;     then the answer is whole.
;   A malformed section fails the request with its rule and resets the stream (PROTOCOL_ERROR: 8.1.1).
;   In: rbx = conn, r12 = uh2, edi = the stream, esi = the HEADERS' flags, rdx = the block, rcx = its octets.
;   Out: eax = 0, or 1 (closed). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
SE_FLAGS    equ 0
SE_STREAM   equ 4
align 16
uh2_section:
    push    r13
    push    r14
    push    r15
    sub     rsp, 16                         ; three pushes + 16: aligned for the calls
    mov     [rsp + SE_STREAM], edi
    mov     [rsp + SE_FLAGS], esi
    lea     r8, [r12 + uh2.output]
    mov     rax, [rbx + conn.fields]
    mov     [r8 + httpasm_hpack_output.fields], rax
    mov     rax, [r12 + uh2.space]
    mov     [r8 + httpasm_hpack_output.space], rax
    mov     qword [r8 + httpasm_hpack_output.space_size], UH2_SPACE
    xor     eax, eax
    mov     [r8 + httpasm_hpack_output.space_used], rax
    mov     [r8 + httpasm_hpack_output.list_size], rax
    mov     [r8 + httpasm_hpack_output.count], eax
    mov     dword [r8 + httpasm_hpack_output.max_fields], UH2_FIELDS
    mov     rdi, [r12 + uh2.decoder]
    mov     rsi, rdx
    mov     rdx, rcx
    mov     rcx, r8
    call    httpasm_hpack_decode
    test    rax, rax
    js      .compression
    mov     r14, rax                        ; 1: records or strings ran out
    mov     edi, [rsp + SE_STREAM]
    call    uh2_find
    test    rax, rax
    jz      .done                           ; gone: the table is in step, nothing else to do
    mov     r13, rax
    test    r14, r14
    jnz     .excessive
    cmp     qword [r12 + uh2.output + httpasm_hpack_output.list_size], UH2_LIST_SIZE
    ja      .excessive
    call    uh2_keep
    test    rax, rax
    jz      .no_memory
    mov     r14, rax                        ; the kept section: its records first
    mov     r15d, [r12 + uh2.output + httpasm_hpack_output.count]
    test    dword [r13 + usend.h2_flags], UH2S_FINAL
    jnz     .trailers
    mov     rdi, r14
    mov     esi, r15d
    lea     rdx, [r13 + usend.h2_response + httpasm_client_response.head]
    call    httpasm_h2_response
    test    eax, eax
    jnz     .malformed_block
    movzx   ecx, word [r13 + usend.h2_response + httpasm_client_response.head + httpasm_response_head.status]
    cmp     ecx, 200
    jae     .final
    mov     r15d, ecx                       ; (the status, kept across the free)
    mov     rdi, r14
    call    free wrt ..plt                  ; an interim answer's section goes with it
    cmp     r15d, 101
    je      .malformed_status
    test    dword [rsp + SE_FLAGS], H2_FLAG_END_STREAM
    jnz     .malformed_status
    jmp     .done
.final:
    mov     [r13 + usend.h2_head], r14
    or      dword [r13 + usend.h2_flags], UH2S_FINAL
    or      dword [r12 + uh2.flags], UH2F_PROGRESS
    lea     rax, [r13 + usend.h2_response + httpasm_client_response.head]
    cmp     dword [r13 + usend.method], HTTPASM_METHOD_HEAD
    jne     .bodied
    or      dword [rax + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_NO_BODY
.bodied:
    test    dword [rax + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_NO_BODY
    jnz     .whole
    test    dword [rax + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH
    jz      .whole
    mov     rcx, [rbx + UPX + upx.pool]
    mov     rcx, [rcx + upool.upstream]
    mov     rdx, [rax + httpasm_response_head.content_length]
    cmp     rdx, [rcx + upstream.max_response]
    ja      .too_large
.whole:
    test    dword [rsp + SE_FLAGS], H2_FLAG_END_STREAM
    jz      .done
    mov     rdi, r13
    call    uh2_answer
    jmp     .out
.trailers:
    test    dword [rsp + SE_FLAGS], H2_FLAG_END_STREAM
    jz      .open_trailers
    mov     rdi, r14
    mov     esi, r15d
    call    httpasm_h2_trailers
    test    eax, eax
    jnz     .malformed_block
    mov     [r13 + usend.h2_trailers], r14
    mov     [r13 + usend.h2_trailer_count], r15d
    mov     rdi, r13
    call    uh2_answer
    jmp     .out
.open_trailers:
    mov     rdi, r14
    call    free wrt ..plt
    mov     edx, -EPROTO                    ; a second HEADERS that does not end the stream
    jmp     .stream_protocol
.malformed_block:
    ; eax = -rule: the request answers -(HTTPASM_ERROR_RULE + rule)
    mov     r15d, eax
    mov     rdi, r14
    call    free wrt ..plt
    lea     edx, [r15 - HTTPASM_ERROR_RULE]
    jmp     .stream_protocol
.malformed_status:
    mov     edx, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_STATUS)
.stream_protocol:
    mov     rdi, r13
    mov     esi, H2_PROTOCOL_ERROR
    call    uh2_stream_error
    jmp     .out
.too_large:
    mov     rdi, r13
    mov     esi, H2_CANCEL
    mov     edx, -EMSGSIZE
    call    uh2_stream_error
    jmp     .out
.excessive:
    ; The records ran out (TOO_MANY_FIELDS), or the strings or our list's limit did (HEAD_TOO_LARGE).
    mov     edx, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_HEAD_TOO_LARGE)
    mov     ecx, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_TOO_MANY_FIELDS)
    cmp     dword [r12 + uh2.output + httpasm_hpack_output.count], UH2_FIELDS
    cmovae  edx, ecx
    mov     rdi, r13
    mov     esi, H2_CANCEL
    call    uh2_stream_error
    jmp     .out
.no_memory:
    mov     rdi, r13
    mov     esi, H2_INTERNAL_ERROR
    mov     edx, -ENOMEM
    call    uh2_stream_error
    jmp     .out
.compression:
    mov     edi, H2_COMPRESSION_ERROR
    call    uh2_conn_error
    jmp     .out
.done:
    xor     eax, eax
.out:
    add     rsp, 16
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; uh2_keep: the section just decoded into the scratch (uh2.output: count records in conn.fields, space_used octets of
;   strings in uh2.space) copied into a block of its own - the records, then the strings - and every name and value
;   that pointed into the scratch moved to the copy. One unsigned comparison tells a pointer into the scratch (its end
;   included: an empty string written last points there, and moves to the copy's end, the block's spare octet) from
;   the static table's text on either side of it, as keep.inc's REBASE_TAIL does, so every process runs the same
;   branches whatever its address layout.
;   In: rbx = conn, r12 = uh2. Out: rax = the block (malloc'd), or 0 (no memory).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_keep:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the call
    mov     r14d, [r12 + uh2.output + httpasm_hpack_output.count]
    shl     r14, 5                          ; the records' octets
    mov     r15, [r12 + uh2.output + httpasm_hpack_output.space_used]
    lea     rdi, [r14 + r15 + 1]            ; (+1: never malloc(0), and the strings' end stays inside)
    call    malloc wrt ..plt
    test    rax, rax
    jz      .out
    mov     r13, rax
    mov     rdi, r13
    mov     rsi, [rbx + conn.fields]
    mov     rcx, r14
    rep     movsb                           ; the records
    lea     rdi, [r13 + r14]
    mov     rsi, [r12 + uh2.space]
    mov     rcx, r15
    rep     movsb                           ; the strings
    lea     r8, [r13 + r14]                 ; the copy's strings
    mov     r9, [r12 + uh2.space]
    mov     rdi, r13
    mov     ecx, [r12 + uh2.output + httpasm_hpack_output.count]
.record:
    test    ecx, ecx
    jz      .kept
    mov     rax, [rdi + httpasm_field.name]
    sub     rax, r9
    cmp     rax, r15
    ja      .name_kept                      ; outside the scratch, on either side: the static table's
    add     rax, r8
    mov     [rdi + httpasm_field.name], rax
.name_kept:
    mov     rax, [rdi + httpasm_field.value]
    sub     rax, r9
    cmp     rax, r15
    ja      .value_kept
    add     rax, r8
    mov     [rdi + httpasm_field.value], rax
.value_kept:
    add     rdi, httpasm_field_size
    dec     ecx
    jmp     .record
.kept:
    mov     rax, r13
.out:
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; uh2_answer: a stream's END_STREAM: its answer is whole. A body short of its content-length is malformed (8.1.1:
;   -(HTTPASM_ERROR_RULE + CONTENT_LENGTH)). Otherwise the answer is built in the record (the body, or an empty one;
;   the trailers) and goes to done() whole (ha_up_deliver: never inside a send - answers come only from frames - so
;   never queued, and done() has returned when it returns), after which the blocks it pointed into are freed and a
;   client connection done() answered is driven. A request whose content had not all gone is cut short with
;   RST_STREAM(CANCEL): its answer is final. The stream leaves the connection, which is ANSWERED from now on.
;   In: rbx = conn, r12 = uh2, rdi = usend (open). Out: eax = 0.
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
AN_HEAD     equ 0       ; the blocks freed after done()
AN_BODY     equ 8
align 16
uh2_answer:
    push    r13
    push    r14
    push    r15
    sub     rsp, 16                         ; three pushes + 16: aligned for the calls
    mov     r13, rdi
    call    uh2_unlink
    or      dword [r12 + uh2.flags], UH2F_ANSWERED | UH2F_PROGRESS
    lea     r14, [r13 + usend.h2_response]
    mov     eax, [r14 + httpasm_client_response.head + httpasm_response_head.flags]
    test    eax, HTTPASM_RESPONSE_HEAD_NO_BODY
    jnz     .complete
    test    eax, HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH
    jz      .complete
    mov     rax, [r13 + usend.h2_body_length]
    cmp     rax, [r14 + httpasm_client_response.head + httpasm_response_head.content_length]
    jne     .short
.complete:
    test    dword [r13 + usend.h2_flags], UH2S_ENDED_LOCAL
    jnz     .built
    mov     edi, H2_RST_STREAM
    mov     esi, [r13 + usend.h2_id]
    mov     edx, H2_CANCEL
    call    uh2_control                     ; (no room: the server learns from the connection's end; the answer stands)
.built:
    mov     rax, [r13 + usend.h2_body]
    test    rax, rax
    jnz     .bodied
    lea     rax, [rel uh2_empty]
.bodied:
    mov     [r14 + httpasm_client_response.body], rax
    mov     rax, [r13 + usend.h2_body_length]
    mov     [r14 + httpasm_client_response.body_length], rax
    mov     rax, [r13 + usend.h2_trailers]
    mov     [r14 + httpasm_client_response.trailers], rax
    mov     eax, [r13 + usend.h2_trailer_count]
    mov     [r14 + httpasm_client_response.trailer_count], eax
    mov     dword [r14 + httpasm_client_response.result], 0
    mov     rax, [r13 + usend.h2_head]
    mov     [rsp + AN_HEAD], rax
    mov     rax, [r13 + usend.h2_body]
    mov     [rsp + AN_BODY], rax
    mov     r15, [r13 + usend.h2_trailers]
    mov     rdi, r13
    mov     rsi, r14
    xor     edx, edx
    call    ha_up_deliver                   ; done(); the record and its octets are freed; rax = a client to drive
    mov     r13, rax
    mov     rdi, [rsp + AN_HEAD]
    call    free wrt ..plt
    mov     rdi, [rsp + AN_BODY]
    call    free wrt ..plt
    mov     rdi, r15
    call    free wrt ..plt
    mov     rdi, r13
    call    ha_up_drive_client
    jmp     .done
.short:
    test    dword [r13 + usend.h2_flags], UH2S_ENDED_LOCAL
    jnz     .failed
    mov     edi, H2_RST_STREAM              ; our content still going: the stream ends here
    mov     esi, [r13 + usend.h2_id]
    mov     edx, H2_PROTOCOL_ERROR
    call    uh2_control
.failed:
    mov     rdi, r13
    mov     esi, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_CONTENT_LENGTH)
    call    uh2_fail_request
.done:
    xor     eax, eax
    add     rsp, 16
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; uh2_priority: PRIORITY (6.3; deprecated, 5.3.2) - uh2_frame's handler contract: ignored, but on stream 0 a
;   PROTOCOL_ERROR, and a length other than 5 its stream's FRAME_SIZE_ERROR (the request -EPROTO).
; -----------------------------------------------------------------------------
align 16
uh2_priority:
    sub     rsp, 8                          ; aligned for the calls
    test    r15d, r15d
    jz      .protocol
    xor     eax, eax
    cmp     r14d, 5
    je      .out
    mov     edi, r15d
    call    uh2_find
    test    rax, rax
    jz      .out                            ; (eax 0: not a stream of ours open)
    mov     rdi, rax
    mov     esi, H2_FRAME_SIZE_ERROR
    mov     edx, -EPROTO
    call    uh2_stream_error
    jmp     .out
.protocol:
    mov     edi, H2_PROTOCOL_ERROR
    call    uh2_conn_error
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; uh2_rst: RST_STREAM (6.4) - uh2_frame's handler contract. On stream 0, or an idle one, PROTOCOL_ERROR; a length other
;   than 4, FRAME_SIZE_ERROR. A stream that is gone: ignored. REFUSED_STREAM says the server did not process it (8.7):
;   it goes again (uh2_retry); any other code ends its request with -ECONNRESET (no RST of ours: 5.4.2).
; -----------------------------------------------------------------------------
align 16
uh2_rst:
    sub     rsp, 8                          ; aligned for the calls
    test    r15d, 1
    jz      .protocol                       ; stream 0, or even: never one of ours
    cmp     r15d, [r12 + uh2.next_id]
    jae     .protocol                       ; idle
    cmp     r14d, 4
    jne     .frame_size
    mov     edi, r15d
    call    uh2_find
    test    rax, rax
    jz      .done
    mov     r15, rax
    mov     rdi, r15
    call    uh2_unlink
    mov     eax, [r13]
    bswap   eax
    cmp     eax, H2_REFUSED_STREAM
    jne     .reset
    mov     rdi, [rbx + UPX + upx.pool]
    mov     rsi, r15
    mov     edx, -ECONNRESET
    call    uh2_retry
    jmp     .done
.reset:
    mov     rdi, r15
    mov     esi, -ECONNRESET
    call    uh2_fail_request
.done:
    xor     eax, eax
    jmp     .out
.frame_size:
    mov     edi, H2_FRAME_SIZE_ERROR
    call    uh2_conn_error
    jmp     .out
.protocol:
    mov     edi, H2_PROTOCOL_ERROR
    call    uh2_conn_error
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; uh2_settings: SETTINGS (6.5) - uh2_frame's handler contract. On a stream, PROTOCOL_ERROR; an ACK with a payload or a
;   payload that is not whole settings, FRAME_SIZE_ERROR. Each setting applies in order (6.5.2): HEADER_TABLE_SIZE caps
;   our encoder's table from its next block on; ENABLE_PUSH other than 0 is a PROTOCOL_ERROR from a server;
;   MAX_CONCURRENT_STREAMS limits the streams we open; INITIAL_WINDOW_SIZE moves every open stream's send window by the
;   change (6.9.2: below 0 allowed; past 2^31 - 1, like the value itself, FLOW_CONTROL_ERROR); MAX_FRAME_SIZE outside
;   2^14 .. 2^24 - 1 is a PROTOCOL_ERROR, else our frames' largest payload; MAX_HEADER_LIST_SIZE is recorded; others
;   are ignored. Then the ACK (6.5.3). The pump at the turn's end uses what opened.
; -----------------------------------------------------------------------------
align 16
uh2_settings:
    sub     rsp, 8                          ; aligned for the calls
    test    r15d, r15d
    jnz     .protocol
    test    esi, H2_FLAG_ACK
    jnz     .ack
    mov     eax, r14d
    xor     edx, edx
    mov     ecx, 6
    div     ecx
    test    edx, edx
    jnz     .frame_size
    or      dword [r12 + uh2.flags], UH2F_SETTINGS_SEEN
.setting:
    cmp     r14d, 6
    jb      .applied
    movzx   eax, word [r13]
    xchg    al, ah                          ; the identifier, big-endian
    mov     edx, [r13 + 2]
    bswap   edx                             ; the value
    add     r13, 6
    sub     r14d, 6
    cmp     eax, H2_SETTINGS_HEADER_TABLE_SIZE
    je      .table
    cmp     eax, H2_SETTINGS_ENABLE_PUSH
    je      .push
    cmp     eax, H2_SETTINGS_MAX_CONCURRENT_STREAMS
    je      .streams
    cmp     eax, H2_SETTINGS_INITIAL_WINDOW_SIZE
    je      .window
    cmp     eax, H2_SETTINGS_MAX_FRAME_SIZE
    je      .frame
    cmp     eax, H2_SETTINGS_MAX_HEADER_LIST_SIZE
    jne     .setting                        ; unknown: ignored
    mov     [r12 + uh2.peer_list], edx
    jmp     .setting
.table:
    mov     rdi, [r12 + uh2.encoder]
    mov     esi, edx
    call    httpasm_hpack_encoder_limit
    jmp     .setting
.push:
    test    edx, edx
    jnz     .protocol                       ; a server's is 0 or absent
    jmp     .setting
.streams:
    mov     [r12 + uh2.max_streams], edx
    jmp     .setting
.window:
    cmp     edx, H2_MAX_WINDOW
    ja      .flow
    mov     eax, [r12 + uh2.peer_window]
    mov     [r12 + uh2.peer_window], edx
    sub     rdx, rax                        ; the change, signed (both zero-extended 32-bit values)
    mov     rax, [r12 + uh2.streams]
.each:
    test    rax, rax
    jz      .setting
    add     [rax + usend.h2_send_window], rdx
    cmp     qword [rax + usend.h2_send_window], H2_MAX_WINDOW
    jg      .flow
    mov     rax, [rax + usend.h2_next]
    jmp     .each
.frame:
    cmp     edx, H2_MIN_FRAME_SIZE
    jb      .protocol
    cmp     edx, H2_MAX_FRAME_SIZE
    ja      .protocol
    mov     [r12 + uh2.peer_frame], edx
    jmp     .setting
.applied:
    mov     rdi, rbx
    mov     esi, H2_FRAME_HEADER
    call    ha_output_reserve
    test    eax, eax
    jnz     .no_memory
    mov     rdi, [rbx + conn.wbuf]
    add     rdi, [rbx + conn.wlen]
    xor     esi, esi
    mov     edx, H2_SETTINGS
    mov     ecx, H2_FLAG_ACK
    xor     r8d, r8d
    call    uh2_header
    add     qword [rbx + conn.wlen], H2_FRAME_HEADER
.done:
    xor     eax, eax
    jmp     .out
.ack:
    test    r14d, r14d
    jz      .done                           ; our SETTINGS taken (nothing waits on it in this step)
.frame_size:
    mov     edi, H2_FRAME_SIZE_ERROR
    jmp     .error
.flow:
    mov     edi, H2_FLOW_CONTROL_ERROR
    jmp     .error
.no_memory:
    mov     edi, H2_INTERNAL_ERROR
    jmp     .error
.protocol:
    mov     edi, H2_PROTOCOL_ERROR
.error:
    call    uh2_conn_error
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; uh2_ping: PING (6.7) - uh2_frame's handler contract. On a stream, PROTOCOL_ERROR; a length other than 8,
;   FRAME_SIZE_ERROR. Answered with the same octets and ACK; an ACK answers a PING of ours (none sent in this step:
;   ignored).
; -----------------------------------------------------------------------------
align 16
uh2_ping:
    sub     rsp, 8                          ; aligned for the calls
    test    r15d, r15d
    jnz     .protocol
    cmp     r14d, 8
    jne     .frame_size
    xor     eax, eax
    test    esi, H2_FLAG_ACK
    jnz     .out
    mov     rdi, rbx
    mov     esi, H2_FRAME_HEADER + 8
    call    ha_output_reserve
    test    eax, eax
    jnz     .no_memory
    mov     rdi, [rbx + conn.wbuf]
    add     rdi, [rbx + conn.wlen]
    mov     esi, 8
    mov     edx, H2_PING
    mov     ecx, H2_FLAG_ACK
    xor     r8d, r8d
    call    uh2_header
    mov     rax, [r13]
    mov     [rdi], rax
    add     qword [rbx + conn.wlen], H2_FRAME_HEADER + 8
    xor     eax, eax
    jmp     .out
.no_memory:
    mov     edi, H2_INTERNAL_ERROR
    jmp     .error
.frame_size:
    mov     edi, H2_FRAME_SIZE_ERROR
    jmp     .error
.protocol:
    mov     edi, H2_PROTOCOL_ERROR
.error:
    call    uh2_conn_error
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; uh2_goaway: GOAWAY (6.8) - uh2_frame's handler contract. On a stream, PROTOCOL_ERROR; shorter than 8 octets,
;   FRAME_SIZE_ERROR. No new stream starts here from now on, and the connection leaves its slot (a request for the
;   member dials anew); the streams past its last stream id were not processed, so they go again elsewhere, as the
;   queue does (uh2_retry, uh2_requeue); those at or below it finish here, and the connection closes when none is left
;   (uh2_settle). A later GOAWAY may only lower the last id.
; -----------------------------------------------------------------------------
align 16
uh2_goaway:
    sub     rsp, 8                          ; aligned for the calls
    test    r15d, r15d
    jnz     .protocol
    cmp     r14d, 8
    jb      .frame_size
    mov     eax, [r13]
    bswap   eax
    and     eax, H2_MAX_WINDOW              ; the last stream id (its reserved bit ignored)
    cmp     eax, [r12 + uh2.last_id]
    jae     .marked
    mov     [r12 + uh2.last_id], eax
.marked:
    or      dword [r12 + uh2.flags], UH2F_GOAWAY
    mov     rdi, rbx
    call    uh2_leave_slot
    mov     r14, [rbx + UPX + upx.pool]
    mov     r13, [r12 + uh2.streams]
.stream:
    test    r13, r13
    jz      .queue
    mov     r15, [r13 + usend.h2_next]
    mov     eax, [r13 + usend.h2_id]
    cmp     eax, [r12 + uh2.last_id]
    jbe     .next
    mov     rdi, r13
    call    uh2_unlink
    mov     rdi, r14
    mov     rsi, r13
    mov     edx, -ECONNRESET
    call    uh2_retry
.next:
    mov     r13, r15
    jmp     .stream
.queue:
    call    uh2_requeue
    xor     eax, eax
    jmp     .out
.frame_size:
    mov     edi, H2_FRAME_SIZE_ERROR
    call    uh2_conn_error
    jmp     .out
.protocol:
    mov     edi, H2_PROTOCOL_ERROR
    call    uh2_conn_error
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; uh2_window: WINDOW_UPDATE (6.9) - uh2_frame's handler contract. A length other than 4 is a FRAME_SIZE_ERROR. On
;   stream 0 the connection's send window grows (an increment of 0 a PROTOCOL_ERROR; past 2^31 - 1, FLOW_CONTROL_ERROR);
;   on a stream of ours, that stream's (0: its PROTOCOL_ERROR; past the maximum: its FLOW_CONTROL_ERROR - both the
;   stream's errors, the request -EPROTO); an idle stream's is a PROTOCOL_ERROR, a stream that is gone ignored. The
;   pump at the turn's end sends what opened.
; -----------------------------------------------------------------------------
align 16
uh2_window:
    sub     rsp, 8                          ; aligned for the calls
    cmp     r14d, 4
    jne     .frame_size
    mov     eax, [r13]
    bswap   eax
    and     eax, H2_MAX_WINDOW              ; the increment (its reserved bit ignored)
    test    r15d, r15d
    jnz     .stream
    test    eax, eax
    jz      .protocol
    add     [r12 + uh2.send_window], rax
    cmp     qword [r12 + uh2.send_window], H2_MAX_WINDOW
    jg      .flow
    jmp     .done
.stream:
    test    r15d, 1
    jz      .protocol
    cmp     r15d, [r12 + uh2.next_id]
    jae     .protocol
    mov     r14d, eax                       ; (the increment, kept across the find)
    mov     edi, r15d
    call    uh2_find
    test    rax, rax
    jz      .done
    test    r14d, r14d
    jz      .stream_protocol
    mov     ecx, r14d
    add     [rax + usend.h2_send_window], rcx
    cmp     qword [rax + usend.h2_send_window], H2_MAX_WINDOW
    jg      .stream_flow
.done:
    xor     eax, eax
    jmp     .out
.stream_protocol:
    mov     rdi, rax
    mov     esi, H2_PROTOCOL_ERROR
    mov     edx, -EPROTO
    call    uh2_stream_error
    jmp     .out
.stream_flow:
    mov     rdi, rax
    mov     esi, H2_FLOW_CONTROL_ERROR
    mov     edx, -EPROTO
    call    uh2_stream_error
    jmp     .out
.frame_size:
    mov     edi, H2_FRAME_SIZE_ERROR
    call    uh2_conn_error
    jmp     .out
.flow:
    mov     edi, H2_FLOW_CONTROL_ERROR
    call    uh2_conn_error
    jmp     .out
.protocol:
    mov     edi, H2_PROTOCOL_ERROR
    call    uh2_conn_error
.out:
    add     rsp, 8
    ret

; =============================================================================
; Streams: finding, ending, failing, sending again
; =============================================================================

; -----------------------------------------------------------------------------
; uh2_find: the open stream with this id, or 0 (never opened, or gone). A walk of the open list: its length is the
;   streams at once, which the server's MAX_CONCURRENT_STREAMS bounds (C3e measures whether a table pays).
;   In: r12 = uh2, edi = the id. Out: rax = the usend, or 0. Clobbers nothing else.
; -----------------------------------------------------------------------------
align 16
uh2_find:
    mov     rax, [r12 + uh2.streams]
.next:
    test    rax, rax
    jz      .out
    cmp     [rax + usend.h2_id], edi
    je      .out
    mov     rax, [rax + usend.h2_next]
    jmp     .next
.out:
    ret

; -----------------------------------------------------------------------------
; uh2_unlink: an open stream leaves the open list, one fewer active. One that is not on it is left alone.
;   In: r12 = uh2, rdi = usend. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
align 16
uh2_unlink:
    lea     rax, [r12 + uh2.streams]
.scan:
    mov     rcx, [rax]
    test    rcx, rcx
    jz      .out
    cmp     rcx, rdi
    je      .found
    lea     rax, [rcx + usend.h2_next]
    jmp     .scan
.found:
    mov     rcx, [rdi + usend.h2_next]
    mov     [rax], rcx
    mov     qword [rdi + usend.h2_next], 0
    dec     dword [r12 + uh2.active]
.out:
    ret

; -----------------------------------------------------------------------------
; uh2_release: a request's HTTP/2 state goes - the answer's blocks it gathered freed, every h2_* field back to 0 - before
;   it fails or goes again on another stream (whose start sets them afresh).
;   In: rdi = usend. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_release:
    push    rbx                             ; one push: aligned for the calls
    mov     rbx, rdi
    mov     rdi, [rbx + usend.h2_head]
    call    free wrt ..plt
    mov     rdi, [rbx + usend.h2_trailers]
    call    free wrt ..plt
    mov     rdi, [rbx + usend.h2_body]
    call    free wrt ..plt
    lea     rdi, [rbx + usend.h2_next]
    mov     ecx, usend_size - usend.h2_next
    xor     eax, eax
    rep     stosb
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; uh2_fail_request: a request off every list of this connection fails: its HTTP/2 state goes (uh2_release), then done()
;   hears the error (ha_up_fail_request: an upload's way too).
;   In: rdi = usend, esi = the error. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_fail_request:
    push    rbx
    push    r12
    sub     rsp, 8                          ; two pushes + 8: aligned for the call
    mov     rbx, rdi
    mov     r12d, esi
    call    uh2_release
    mov     rdi, rbx
    mov     esi, r12d
    add     rsp, 8
    pop     r12
    pop     rbx
    jmp     ha_up_fail_request              ; (a tail call)

; -----------------------------------------------------------------------------
; uh2_retry: a request off every list of this connection goes again: its HTTP/2 state goes, it counts an attempt (so
;   up_dispatch's try window bounds it, failing it with this error once passed), and it is placed anew
;   (ha_up_dispatch: this member's next connection, or another member).
;   In: rdi = pool, rsi = usend, edx = the error it reports if its window closed.
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_retry:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the call
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13d, edx
    mov     rdi, r12
    call    uh2_release
    inc     dword [r12 + usend.attempts]
    mov     [r12 + usend.error], r13d
    mov     rdi, rbx
    mov     rsi, r12
    pop     r13
    pop     r12
    pop     rbx
    jmp     ha_up_dispatch                  ; (a tail call)

; -----------------------------------------------------------------------------
; uh2_repeatable: whether a request may be sent again after its connection broke under it: its method is idempotent
;   (RFC 9110 9.2.2: GET, HEAD, PUT, DELETE, OPTIONS, TRACE), as upstream.asm's may_repeat judges an HTTP/1.1 one, and it
;   is no upload (whose pieces that left are its caller's again).
;   In: rdi = usend. Out: eax = 1 or 0. Clobbers rcx; keeps rdi.
; -----------------------------------------------------------------------------
align 16
uh2_repeatable:
    xor     eax, eax
    test    dword [rdi + usend.stream], UST_UPLOAD
    jnz     .out
    mov     ecx, [rdi + usend.method]
    cmp     ecx, 31
    ja      .out
    mov     eax, (1 << HTTPASM_METHOD_GET) | (1 << HTTPASM_METHOD_HEAD) | (1 << HTTPASM_METHOD_PUT) | (1 << HTTPASM_METHOD_DELETE) | (1 << HTTPASM_METHOD_OPTIONS) | (1 << HTTPASM_METHOD_TRACE)
    shr     eax, cl
    and     eax, 1
.out:
    ret

; -----------------------------------------------------------------------------
; uh2_stream_error: a stream error of ours (RFC 9113 5.4.2): RST_STREAM with the code (no room for it: the stream ends
;   all the same, and frames the server sends for it are dropped), the stream off the open list, and its request fails
;   with the error.
;   In: rbx = conn, r12 = uh2, rdi = usend (open), esi = the code, edx = the error. Out: eax = 0.
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_stream_error:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the calls
    mov     r13, rdi
    mov     r14d, esi
    mov     r15d, edx
    mov     edi, H2_RST_STREAM
    mov     esi, [r13 + usend.h2_id]
    mov     edx, r14d
    call    uh2_control
    mov     rdi, r13
    call    uh2_unlink
    mov     rdi, r13
    mov     esi, r15d
    call    uh2_fail_request
    xor     eax, eax
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; uh2_conn_error: a connection error of ours (5.4.1): GOAWAY with the code - its last stream id 0: no stream of the
;   server's was processed - sent as far as the socket takes it now, then the connection fails (ha_uh2_fail, UF_NONE:
;   its requests -EPROTO, or again elsewhere where they may be).
;   In: rbx = conn, r12 = uh2, edi = the code. Out: eax = 1 (closed).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_conn_error:
    push    r13                             ; one push: aligned for the calls
    mov     r13d, edi
    mov     rdi, rbx
    mov     esi, H2_FRAME_HEADER + 8
    call    ha_output_reserve
    test    eax, eax
    jnz     .fail
    mov     rdi, [rbx + conn.wbuf]
    add     rdi, [rbx + conn.wlen]
    mov     esi, 8
    mov     edx, H2_GOAWAY
    xor     ecx, ecx
    xor     r8d, r8d
    call    uh2_header
    mov     dword [rdi], 0
    mov     eax, r13d
    bswap   eax
    mov     [rdi + 4], eax
    add     qword [rbx + conn.wlen], H2_FRAME_HEADER + 8
    mov     rdi, rbx
    call    uh2_flush                       ; (what does not go now never will: the connection closes)
.fail:
    mov     rdi, rbx
    mov     esi, -EPROTO
    mov     edx, UF_NONE
    call    ha_uh2_fail
    mov     eax, 1
    pop     r13
    ret

; =============================================================================
; The connection's end: failures, timers, stops, closes, cancels
; =============================================================================

; -----------------------------------------------------------------------------
; ha_uh2_fail: up_fail's work for an HTTP/2 connection - a dial that failed or timed out (UF_DIAL), a socket error, the
;   server's close, a send that failed, a connection error of ours (UF_NONE, UF_UNSENT), its response window
;   (UH2_TIMEOUT), the worker's end (UH2_ABORT). Every request on it is taken off first - the open streams, the queue -
;   and it closes (out of its slot: ha_uh2_closing), so a done() below that sends to the member dials anew. Then:
;   - a dial: the member rests (unless the upstream fails fast: then every request fails with the dial's error, none
;     goes again, no member rests - up_fail's rule);
;   - the open streams fail with the error - or, under UF_NONE and UF_UNSENT, on a connection that answered before (it
;     was good: a close under a request, as with a kept-alive HTTP/1.1 connection), a stream with no head of its
;     answer whose method may be repeated goes again (uh2_retry, bounded by its try window);
;   - the queue (never sent) goes again elsewhere, unless UH2_ABORT: it fails too;
;   - a request waiting on the pool may take the closed connection's room (not under UH2_ABORT).
;   In: rdi = conn (with its block), esi = the error, edx = the kind. Clobbers the caller-saved registers. Keeps rbx,
;   rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_fail:function hidden (ha_uh2_fail.end - ha_uh2_fail)
align 16
ha_uh2_fail:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 8                          ; six pushes + 8: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.h2]
    mov     ebp, esi                        ; the error
    mov     r15d, edx                       ; the kind
    mov     r14, [rbx + UPX + upx.pool]
    cmp     r15d, UF_DIAL
    jne     .detach
    mov     rax, [r14 + upool.upstream]
    test    dword [rax + upstream.flags], HTTPASM_UPSTREAM_FAIL_FAST
    jz      .rest
    mov     r15d, UH2_ABORT                 ; fail fast: every request fails with the dial's error
    jmp     .detach
.rest:
    mov     rdi, r14
    mov     esi, [rbx + UPX + upx.member]
    call    ha_up_member_rest
.detach:
    mov     r13, [r12 + uh2.streams]
    mov     rax, [r12 + uh2.queue]
    mov     [rsp], rax
    xor     eax, eax
    mov     [r12 + uh2.streams], rax
    mov     [r12 + uh2.queue], rax
    mov     [r12 + uh2.queue_tail], rax
    mov     [r12 + uh2.active], eax
    mov     rdi, rbx
    call    ha_up_close                     ; (out of its slot: ha_uh2_closing)
.open:
    test    r13, r13
    jz      .queued
    mov     rdi, r13
    mov     r13, [r13 + usend.h2_next]
    cmp     r15d, UF_UNSENT
    ja      .open_fails                     ; UH2_TIMEOUT, UH2_ABORT
    test    dword [r12 + uh2.flags], UH2F_ANSWERED
    jz      .open_fails
    test    dword [rdi + usend.h2_flags], UH2S_FINAL
    jnz     .open_fails
    call    uh2_repeatable
    test    eax, eax
    jz      .open_fails
    mov     rsi, rdi
    mov     rdi, r14
    mov     edx, ebp
    call    uh2_retry
    jmp     .open
.open_fails:
    mov     esi, ebp
    call    uh2_fail_request
    jmp     .open
.queued:
    mov     r13, [rsp]
.queue:
    test    r13, r13
    jz      .kick
    mov     rsi, r13
    mov     r13, [r13 + usend.h2_next]
    cmp     r15d, UH2_ABORT
    je      .queue_fails
    mov     rdi, r14
    mov     edx, ebp
    call    uh2_retry
    jmp     .queue
.queue_fails:
    mov     rdi, rsi
    mov     esi, ebp
    call    uh2_fail_request
    jmp     .queue
.kick:
    cmp     r15d, UH2_ABORT
    je      .out
    mov     rdi, r14
    call    ha_up_pool_kick
.out:
    add     rsp, 8
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_uh2_expire: an HTTP/2 connection's timer came (ha_up_expire took it off the heap). The keep-alive: it closes, and a
;   request waiting for room takes its place. The response window: the server sent nothing for any of its streams for
;   response_ms - they fail -ETIMEDOUT, its queue goes elsewhere (ha_uh2_fail, UH2_TIMEOUT).
;   In: rdi = conn (US_H2). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_expire:function hidden (ha_uh2_expire.end - ha_uh2_expire)
align 16
ha_uh2_expire:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.h2]
    test    dword [r12 + uh2.flags], UH2F_IDLE_TIMER
    jz      .window
    mov     r13, [rbx + UPX + upx.pool]
    mov     rdi, rbx
    call    ha_up_close
    mov     rdi, r13
    call    ha_up_pool_kick
    jmp     .out
.window:
    mov     rdi, rbx
    mov     esi, -ETIMEDOUT
    mov     edx, UH2_TIMEOUT
    call    ha_uh2_fail
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_uh2_closing: up_close's part for an HTTP/2 connection: it leaves its member's slot (a request for the member then
;   dials anew), takes no new request (CLOSING), and the field block it was gathering goes. Its block (upx.h2) lives
;   as long as its memory (ha_conn_free), so a routine that closed it may still read it in this batch; its requests
;   are its closer's - every path that closes one carrying requests took them first.
;   In: rdi = conn. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_closing:function hidden (ha_uh2_closing.end - ha_uh2_closing)
align 16
ha_uh2_closing:
    push    rbx                             ; one push: aligned for the call
    mov     rbx, rdi
    call    uh2_leave_slot
    mov     rax, [rbx + UPX + upx.h2]
    or      dword [rax + uh2.flags], UH2F_CLOSING
    mov     rdi, [rax + uh2.block]
    xor     ecx, ecx
    mov     [rax + uh2.block], rcx
    mov     [rax + uh2.block_capacity], rcx
    mov     [rax + uh2.block_length], rcx
    call    free wrt ..plt
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_uh2_stop: the worker stops (ha_up_stop), or the connection's upstream lost its last owner (ha_up_expire's orphaned
;   pool): it leaves its slot and takes no new request; carrying nothing, it closes now, else once what it carries
;   ended (uh2_settle: CLOSING and empty) - its queue still starts, within the stop's grace.
;   In: rdi = conn. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_stop:function hidden (ha_uh2_stop.end - ha_uh2_stop)
align 16
ha_uh2_stop:
    jmp     uh2_retire                      ; (a tail call: the same work as a lifetime's end)
.end:

; -----------------------------------------------------------------------------
; ha_uh2_cancel: (up_cancel) the posted request whose done() would get this context, when this connection carries it:
;   waiting for a stream, it leaves the queue; open, its stream is reset (RST_STREAM CANCEL: RFC 9113 8.7) - the
;   connection and its other streams go on. Either way done() hears -ECANCELED now, and an open connection's turn settles
;   (the reset sent, a queued request taking the stream's room); one still dialling sends nothing before its preface.
;   An exchange's request (usend.exchange set) is never a post's.
;   In: rdi = conn, rsi = context. Out: eax = 1 (it carried the request), 0.
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_cancel:function hidden (ha_uh2_cancel.end - ha_uh2_cancel)
align 16
ha_uh2_cancel:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.h2]
    lea     rax, [r12 + uh2.queue]          ; the link to the record looked at
    xor     ecx, ecx                        ; the record before it (0: none)
.queued:
    mov     r13, [rax]
    test    r13, r13
    jz      .streams
    cmp     qword [r13 + usend.exchange], 0
    jne     .next_queued
    cmp     [r13 + usend.context], rsi
    je      .unqueue
.next_queued:
    mov     rcx, r13
    lea     rax, [r13 + usend.h2_next]
    jmp     .queued
.unqueue:
    mov     rdx, [r13 + usend.h2_next]
    mov     [rax], rdx
    cmp     [r12 + uh2.queue_tail], r13
    jne     .cancel
    mov     [r12 + uh2.queue_tail], rcx     ; the one before is the tail now (0: the queue is empty)
    jmp     .cancel
.streams:
    mov     r13, [r12 + uh2.streams]
.stream:
    test    r13, r13
    jz      .none
    cmp     qword [r13 + usend.exchange], 0
    jne     .next_stream
    cmp     [r13 + usend.context], rsi
    je      .reset
.next_stream:
    mov     r13, [r13 + usend.h2_next]
    jmp     .stream
.reset:
    mov     edi, H2_RST_STREAM
    mov     esi, [r13 + usend.h2_id]
    mov     edx, H2_CANCEL
    call    uh2_control                     ; (no room: the stream ends here all the same)
    mov     rdi, r13
    call    uh2_unlink
.cancel:
    mov     rdi, r13
    mov     esi, -ECANCELED
    call    uh2_fail_request
    ; Open: the turn settles (rbx, r12: the reset out, the queue's next started). Still dialling: nothing may go before
    ; the preface - the dial's end starts what is left on the queue (ha_uh2_connected).
    cmp     dword [rbx + conn.state], US_H2
    jne     .cancelled
    call    uh2_settle
.cancelled:
    mov     eax, 1
    jmp     .out
.none:
    xor     eax, eax
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:
