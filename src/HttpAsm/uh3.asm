; =============================================================================
; uh3.asm - (M5's client, C4a: the owner's "go" of 2026-12-22; docs/DESIGN.md section 7, "C4's plan" and "C4a's design")
; HTTP/3 (RFC 9114) over QUIC in the upstream client, to members marked HTTPASM_UPSTREAM_MEMBER_H3: the protocol's own half
; of a connection whose other half - the queue, the open streams, their windows, their readers, retries, cancels, stops - is
; uh2.asm's engine, one for both multiplexed protocols (UH2F_H3 in the block sends each piece of protocol work here).
;
; The connection (struc uh3, driver.inc): one connected UDP socket, registered with the worker's wait as every upstream
; connection is (io_uring only polls it), the core's QUIC connection (httpasm_quic_*) and HTTP/3's client side, which the
; blocking client shares (struc h3c: our control stream, the server's unidirectional streams; client_quic.asm's ha_h3c_*).
; Its QUIC handshake is the dial: until it completed the state is US_HANDSHAKE, the dial's timer runs and requests wait on
; the engine's queue (ha_uh2_take); then US_H2, the engine's state, and each queued request becomes a stream.
;
; Datagrams: a read takes a whole GRO batch into the worker's one receive room (uqw.in), each datagram decrypted in place
; and its events handled before the next, so an answer's octets go to their reader from where they lie; a turn's end sends
; what QUIC may send now as trains of equal datagrams (UDP_SEGMENT), one system call each. The octets of a train the socket
; had no room for are kept for OUT (uh3.held) - dropped, they would cost an upload its congestion window.
;
; Time: QUIC's timers are microseconds (the pacer, acknowledgment delays, loss), the upstream's millisecond heap's too coarse
; for them: each connection sits in a second heap of its worker by its next QUIC deadline (uqw.heap, timers.asm), which the
; wait looks at (ha_uh3_timeout) and each turn runs (ha_uh3_expire). The millisecond timer stays the engine's: the dial's,
; the streams' windows', the keep-alive's.
;
; A request's octets are lent to QUIC, never copied on the way: it reads them where they lie until the server acknowledged
; them, sending again what was lost. Its head goes from a block of the connection's pool (struc uh3s, the stream's state),
; its body from the caller's memory or the record's. What an answer's end finds unacknowledged (uh3_finish, ha_uh3_own):
; octets the library owns stay with the block, which lingers on the connection until the acknowledgment; a lent body's rest
; is copied and the stream reads the copy (httpasm_quic_stream_detach), for done() gives the body back; past UH3_KEEP octets
; the rest is cancelled, as HTTP/2 cancels what its output had not taken. Each datagram's acknowledgments are handled before
; its streams' octets, so the usual answer - the request acknowledged in the datagram that answers it - keeps nothing.
;
; (C4b) An upload's pieces (httpasm_upstream_send) are lent the same way: each goes back to its caller once the server
; acknowledged its octets. A small one (UH3_COPY_PIECE) with none lent before it is copied into a block of the stream's
; instead, and goes back at once: its caller may have few pieces, and a flush of a few octets should not cost it one for a
; round trip. A known length is one DATA frame from the start, its pieces the frame's octets; an unknown one is a DATA frame
; a piece, its head in the piece's own words. A content held for the server's 100 (Continue) holds its frame's head too.
;
; An answer: each stream's octets go through a reader of its own (httpasm_h3_read). A section whole in its datagram is
; decoded where it lies, one cut between datagrams gathered first (uh3s.section); heads, trailers and bodies then follow
; uh2.asm's rules through its routines. What a reader took is told to QUIC as consumed, which moves the stream's window
; (ha_uh3_grant); a reader that waits holds the server back at the window's width.
;
; Errors (RFC 9114 8): a frame out of place or broken, a section QPACK cannot decode, a critical stream's end close the
; connection with their code (uh3_conn_error), which its requests hear; a malformed answer ends alone
; (H3_MESSAGE_ERROR); the server's reset ends its request with the reset's code, but H3_REQUEST_REJECTED goes again, as what GOAWAY
; left untaken does (ha_uh2_goaway).
;
; Registers: rbx = the connection, r12 = its block, r13 = the worker's HTTP/3 side (struc uqw) in the routines below the
; entries; an event's handlers take it in r15.
; =============================================================================
default rel
%include "httpasm.inc"
%include "h2/h2.inc"
%include "internal/driver.inc"

extern ha_tls_random                        ; random.asm: httpasm_tls_random, hidden - its address taken PC-relatively
extern ha_quic_room                         ; and httpasm_quic_room
extern ha_uh2_piece_done                    ; uh2.asm (C4b): an upload's first piece back to its caller
extern ha_uh2_untime                        ;   a stream that waits on its caller has no window running
extern ha_uh2_time                          ;   one that waits on the server has, from now
extern ha_heap_set                          ; timers.asm: (rdi = heap, rsi = item, rdx = us, -1 none)
extern ha_heap_remove                       ;   (rdi = heap, rsi = item)
extern ha_heap_top                          ;   (rdi = heap) -> rax the earliest item, or 0

SYS_connect         equ 42
MH_NAME             equ 0               ; struct msghdr's members (x86-64)
MH_NAMELEN          equ 8
MH_IOV              equ 16
MH_IOVLEN           equ 24
MH_CONTROL          equ 32
MH_CONTROLLEN       equ 40
MH_FLAGS            equ 48
MSGHDR_SIZE         equ 56
CMSG_LEVEL          equ 8               ; struct cmsghdr: cmsg_len (8), cmsg_level, cmsg_type, then the data
CMSG_TYPE           equ 12
CMSG_DATA           equ 16
ETIMEDOUT           equ 110
ECONNREFUSED        equ 111             ; an ICMP port unreachable for a datagram of ours: nothing listens there
ECONNRESET          equ 104
EPROTO              equ 71
UF_NONE             equ 0               ; up_fail's kinds (upstream.asm's), as ha_uh2_fail takes them
UF_DIAL             equ 1
QPACK_DECOMPRESSION_FAILED  equ 0x200   ; RFC 9204 6
QUIC_CONNECTION_REFUSED     equ 0x02    ; RFC 9000 20.1
QUIC_NO_APPLICATION_PROTOCOL equ HTTPASM_QUIC_CRYPTO_ERROR + 120    ; CRYPTO_ERROR + TLS's no_application_protocol

; Sizes and shares - each a first choice that C4g's measurement may move
UH3_SEND_ROOM       equ 65535           ; a burst's room: UDP's largest payload, GSO's whole train
UH3_CLOCK_BURST     equ 8192            ; the clock is read again after a burst past this: sealing and sending it took long
                                        ; enough to lengthen the next one's round-trip samples
UH3_READS           equ 64              ; reads of the socket in a row before the turn's end sends what is owed for them
UH3_REFUSED_FOR     equ 20              ; (C5) ms: a refused datagram that left this long after the first refusal is another probe: QUIC's timeouts are further apart, for
                                        ; each allows for the peer's delay of 25 ms (RFC 9002 6.2.1), and the datagrams of one burst are not
UH3_KEEP            equ 1048576         ; content an ended answer leaves unacknowledged, kept for its acknowledgment at most:
                                        ; more is cancelled (uh2.asm's UH2_OUTPUT_HIGH, what HTTP/2's output may hold)
UH3_SECTION         equ 131072          ; a HEADERS frame's section at most: twice our SETTINGS_MAX_FIELD_SECTION_SIZE, far
                                        ; above any encoding of a list within it
UH3_GRANT           equ 16384           ; octets a reader took that are told to QUIC at once (a quarter of the window when
                                        ; that is less: uh3.grant)
UH3_HEAP_INITIAL    equ 16              ; the microsecond heap's first room; it doubles as connections open
UH3_HEAD_ROOM       equ (uh3_size + 63) & ~63   ; the block's structure; the request's records, the strings, then QUIC's
UH3_FIXED           equ UH3_HEAD_ROOM + UH2_REQUEST_FIELDS * httpasm_field_size + UH2_SPACE     ; memory follow
    times -(UH3_FIXED % 16 != 0) db 0   ; (QUIC's memory 16-aligned behind malloc's: an assembly-time check, no octet)
    times -(uh2_size % 8 != 0) db 0     ; (the engine's part ends on a qword: the shared part's qwords stay aligned)
; httpasm_quic_config_h3_client's choices (httpasm.h says each)
UH3C_IDLE_MS        equ 30000
UH3C_STREAMS        equ 256
UH3C_STREAM_WINDOW  equ 1 << 20
UH3C_WINDOW         equ UH3C_STREAMS * UH3C_STREAM_WINDOW
UH3C_WINDOW_MOST    equ 16 << 20        ; (C4h) .NET's most for an HTTP/2 stream
UH3C_UNI_WINDOW     equ 65536
UH3C_FLIGHT         equ 1024
UH3C_SEGMENTS       equ 32
UH3C_PRESENT        equ (1 << HTTPASM_QUIC_TP_MAX_IDLE_TIMEOUT) | (1 << HTTPASM_QUIC_TP_MAX_DATA) | (1 << HTTPASM_QUIC_TP_BIDI_LOCAL) | (1 << HTTPASM_QUIC_TP_UNI) | (1 << HTTPASM_QUIC_TP_STREAMS_UNI)

section .text

; =============================================================================
; The worker's HTTP/3 side: made at the first dial, its clock, its timers
; =============================================================================

; -----------------------------------------------------------------------------
; httpasm_quic_config_h3_client: int (httpasm_quic_config *config, const httpasm_tls13_client_config *tls)
;   An HTTP/3 client's QUIC configuration with the library's own choices (httpasm.h says each and why), written whole and
;   initialized.
;   In: rdi, rsi. Out: eax = 0; -1: either NULL, or what httpasm_quic_config_init refuses.
; -----------------------------------------------------------------------------
global httpasm_quic_config_h3_client:function (httpasm_quic_config_h3_client.end - httpasm_quic_config_h3_client)
align 16
httpasm_quic_config_h3_client:
    test    rdi, rdi
    jz      .refused
    test    rsi, rsi
    jz      .refused
    mov     rdx, rdi
    xor     eax, eax
    mov     ecx, httpasm_quic_config_size
    rep     stosb
    mov     [rdx + httpasm_quic_config.tls_client], rsi
    lea     rax, [rel ha_tls_random]
    mov     [rdx + httpasm_quic_config.random], rax
    mov     dword [rdx + httpasm_quic_config.versions], HTTPASM_QUIC_V1
    mov     dword [rdx + httpasm_quic_config.versions + 4], HTTPASM_QUIC_V2
    lea     rax, [rel ha_quic_room]
    mov     [rdx + httpasm_quic_config.room], rax
    mov     dword [rdx + httpasm_quic_config.streams], UH3C_STREAMS
    mov     dword [rdx + httpasm_quic_config.segments], UH3C_SEGMENTS
    mov     dword [rdx + httpasm_quic_config.flight], UH3C_FLIGHT
    mov     qword [rdx + httpasm_quic_config.params + httpasm_quic_params.max_idle_timeout], UH3C_IDLE_MS
    mov     qword [rdx + httpasm_quic_config.params + httpasm_quic_params.initial_max_data], UH3C_WINDOW
    mov     qword [rdx + httpasm_quic_config.params + httpasm_quic_params.initial_max_stream_data_bidi_local], UH3C_STREAM_WINDOW
    mov     qword [rdx + httpasm_quic_config.params + httpasm_quic_params.initial_max_stream_data_uni], UH3C_UNI_WINDOW
    mov     qword [rdx + httpasm_quic_config.params + httpasm_quic_params.initial_max_streams_uni], HC_UNIS
    mov     qword [rdx + httpasm_quic_config.window_most], UH3C_WINDOW_MOST
    mov     qword [rdx + httpasm_quic_config.params + httpasm_quic_params.present], UH3C_PRESENT
    mov     rdi, rdx
    jmp     httpasm_quic_config_init        ; (a tail call)
.refused:
    mov     eax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; uh3_worker: the worker's HTTP/3 side (worker.uquic), made on the first dial - the rooms its connections' datagrams share -, and
;   room on its heap for one connection more than are open, so no later timer of this one can fail for memory.
;   In: rdi = worker. Out: eax = 0, or -ENOMEM (what was made stays the worker's). Clobbers the caller-saved registers.
;   Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
WK_BLOCK    equ 0       ; posix_memalign's answer
align 16
uh3_worker:
    push    rbx
    push    r12
    push    r13
    sub     rsp, 16                         ; three pushes + 16: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + worker.uquic]
    test    r12, r12
    jnz     .heap
    lea     rdi, [rsp + WK_BLOCK]
    mov     esi, 64
    mov     edx, uqw_size
    call    posix_memalign wrt ..plt
    test    eax, eax
    jnz     .no_memory
    mov     r12, [rsp + WK_BLOCK]
    mov     rdi, r12
    xor     eax, eax
    mov     ecx, uqw.in / 8                 ; (the two rooms are written before they are read)
    rep     stosq
    xor     edi, edi
    xor     esi, esi
    call    httpasm_qpack_decoder_size
    add     rax, 63
    and     rax, -64                        ; (on cache lines of its own)
    mov     [r12 + uqw.decoder_size], rax
    xor     edi, edi
    xor     esi, esi
    call    httpasm_qpack_encoder_size
    mov     [r12 + uqw.encoder_size], rax
    mov     [rbx + worker.uquic], r12
.heap:
    mov     eax, [r12 + uqw.conns]
    cmp     eax, [r12 + uqw.heap + qheap.capacity]
    jb      .ready
    mov     r13d, UH3_HEAP_INITIAL
    lea     ecx, [rax * 2]
    cmp     r13d, ecx
    cmovb   r13d, ecx
    mov     rdi, [r12 + uqw.heap + qheap.items]
    lea     rsi, [r13 * 8]
    call    realloc wrt ..plt
    test    rax, rax
    jz      .no_memory                      ; (the old room stays)
    mov     [r12 + uqw.heap + qheap.items], rax
    mov     [r12 + uqw.heap + qheap.capacity], r13d
.ready:
    xor     eax, eax
    jmp     .out
.no_memory:
    mov     eax, -ENOMEM
.out:
    add     rsp, 16
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; ha_uh3_worker_free: the worker ends (ha_up_free, every connection of it closed): its HTTP/3 side goes.
;   In: rdi = worker (worker.uquic set). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh3_worker_free:function hidden (ha_uh3_worker_free.end - ha_uh3_worker_free)
align 16
ha_uh3_worker_free:
    push    rbx                             ; one push: aligned for the calls
    mov     rbx, [rdi + worker.uquic]
    mov     qword [rdi + worker.uquic], 0
    mov     rdi, [rbx + uqw.heap + qheap.items]
    call    free wrt ..plt
    mov     rdi, rbx
    pop     rbx
    jmp     free wrt ..plt                  ; (a tail call)
.end:

; -----------------------------------------------------------------------------
; uh3_clock: CLOCK_MONOTONIC in microseconds (the vDSO's, no system call), QUIC's clock, into uqw.now.
;   In: r13 = the uqw; called with rsp 16-aligned. Out: rax = now. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
uh3_clock:
    sub     rsp, 24                         ; a timespec; aligned for the call
    mov     edi, CLOCK_MONOTONIC
    mov     rsi, rsp
    call    clock_gettime wrt ..plt
    mov     rax, [rsp + 8]                  ; nanoseconds
    xor     edx, edx
    mov     ecx, 1000
    div     rcx
    imul    rcx, [rsp], 1000000
    add     rax, rcx
    mov     [r13 + uqw.now], rax
    add     rsp, 24
    ret

; -----------------------------------------------------------------------------
; ha_uh3_timeout: how long the worker may wait for its HTTP/3 upstreams' QUIC timers (worker_main's .quic_wait): the
;   earliest one's distance by the clock as it is now - the turn may have worked long since a connection last read it.
;   In: rdi = worker (worker.uquic set); called with rsp 16-aligned. Out: rax = microseconds, 0 when one is due, -1 when no
;   connection has a timer. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_uh3_timeout:function hidden (ha_uh3_timeout.end - ha_uh3_timeout)
align 16
ha_uh3_timeout:
    push    r13                             ; one push: aligned for the call
    mov     r13, [rdi + worker.uquic]
    mov     rax, -1
    cmp     dword [r13 + uqw.heap + qheap.count], 0
    je      .out
    call    uh3_clock
    mov     rcx, [r13 + uqw.heap + qheap.items]
    mov     rcx, [rcx]
    mov     rcx, [rcx + qconn.deadline]
    xor     edx, edx
    sub     rcx, rax
    cmovb   rcx, rdx                        ; due already
    mov     rax, rcx
.out:
    pop     r13
    ret
.end:

; -----------------------------------------------------------------------------
; ha_uh3_expire: (ha_up_expire: each turn's end) every HTTP/3 connection whose QUIC deadline came runs its timers -
;   an acknowledgment owed, a loss by time, a probe, the pacer's leave, the idle timeout, events an array had no room for -,
;   its events are handled and its turn ends (uh3_turn: what is due leaves, the next deadline goes on the heap). At most as
;   many turns a call as connections had a deadline when it began, the earliest first, so one that is due again at once waits
;   for all that were due before it, and a call has an end: what is due then is the next turn's, which comes at once.
;   In: rdi = worker (worker.uquic set). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh3_expire:function hidden (ha_uh3_expire.end - ha_uh3_expire)
align 16
ha_uh3_expire:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; five pushes: aligned for the calls
    mov     r13, [rdi + worker.uquic]
    mov     r15d, [r13 + uqw.heap + qheap.count]
    test    r15d, r15d
    jz      .out
    call    uh3_clock
.next:
    dec     r15d
    js      .out
    lea     rdi, [r13 + uqw.heap]
    call    ha_heap_top
    test    rax, rax
    jz      .out                            ; the connections before closed
    mov     rcx, [r13 + uqw.now]
    cmp     [rax + qconn.deadline], rcx
    ja      .out                            ; the earliest is still to come
    mov     r14, rax
    lea     rdi, [r13 + uqw.heap]
    mov     rsi, r14
    call    ha_heap_remove                  ; off until its flush puts it back
    mov     rbx, [r14 + qconn.app]
    mov     r12, [rbx + UPX + upx.h2]
    or      dword [r12 + uh2.flags], UH2F_BUSY  ; (uh3_turn clears it)
    lea     rdi, [r12 + uh3.side + h3c.conn]
    mov     rsi, [r13 + uqw.now]
    lea     rdx, [r13 + uqw.events]
    mov     ecx, UQ_EVENTS
    call    httpasm_quic_expire
    test    rax, rax
    js      .gone
    jz      .turn                           ; nothing to tell: the pacer's leave, an acknowledgment's delay over
    mov     rcx, rax
    call    uh3_events                      ; eax = 1: the connection closed
    test    eax, eax
    jnz     .next
.turn:
    call    uh3_turn
    jmp     .next
.gone:
    call    uh3_gone
    jmp     .next
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; =============================================================================
; The dial: a UDP socket and QUIC's handshake
; =============================================================================

; -----------------------------------------------------------------------------
; ha_uh3_dial: a new connection to an HTTP/3 member (ha_uh2_take, whose queue its request then joins) - up_open's work over
;   QUIC: the block, a non-blocking UDP socket connected to the member (so the kernel takes its datagrams alone and reports
;   an ICMP refusal of ours), its options - don't-fragment for DPLPMTUD, the ECN mark of each datagram, GRO -, the QUIC
;   connection under the upstream's configuration and TLS options, the registration with the worker's wait, the dial's
;   timer, and the first flight sent. The handshake ends in uh3_connected or uh3_closed.
;   In: rdi = pool, esi = member, rdx = (C4d) the open HTTP/3 connection of the member's it is one more beside, or 0, ecx = (C4e)
;   non-zero when a request waits for it: under HTTPASM_UPSTREAM_EARLY_DATA its session is offered with early data then. Where the
;   session takes that (UH2F_EARLY) nothing was sent yet: the caller puts the request on its queue and calls ha_uh2_early, and the
;   hello leaves with the requests that may go early.
;   (C4c) To a raced member it is one side of a race (UH2F_RACE), its handshake's window race.asm's (ha_race_window), its
;   endpoint what is known of the member's HTTP/3 (ha_alt_dial): the alternative its origin named, or its own address. (C4d) One more
;   goes where the one beside it is, by the same name: HTTP/3 may be elsewhere by now, or be said to be, where it does not work.
;   (C4e) Its hello offers the newest session that endpoint gave the upstream, and its first packets carry the newest address token
;   (sessions.asm): each is this connection's alone from here on.
;   Out: eax = 0 with rcx = the connection (its block made, no request on it), or -errno with edx = 1 when the member is at
;   fault (an address no route leads to; -EINVAL: TLS options QUIC's handshake refuses) or 0 when this side is (no memory,
;   no descriptor) - as ha_up_open answers; on failure nothing is left.
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
DI_ADDRESS  equ 0       ; the member as a sockaddr_in6 at most (28, room 32)
DI_LOCAL    equ 32      ; getsockname's answer (likewise)
DI_OPTION   equ 64      ; an option's int, getsockname's length, epoll_event (12)
DI_LENGTH   equ 76      ; the sockaddr's length: 16 or 28
DI_FAULT    equ 80      ; whose fault a failure is
DI_BESIDE   equ 88      ; (C4d) the connection it is one more beside, or 0
DI_WAITS    equ 84      ; (C4e) a request waits for it
DI_NOW      equ 96      ; QUIC's clock; then the address token
DI_TLS      equ 104     ; (C4e) TLS's options for this connection: the upstream's, and the session it offers
DI_FRAME    equ 184     ; six pushes + 184: aligned for the calls
    times -(DI_TLS + httpasm_tls13_client_options_size > DI_FRAME) db 0 ; (an assembly-time check: emits nothing)
%macro DIAL_OPTION 3    ; level, name, value: setsockopt(fd, level, name, &value, 4); eax = its answer
    mov     dword [rsp + DI_OPTION], %3
    mov     edi, [rbx + conn.fd]
    mov     esi, %1
    mov     edx, %2
    lea     r10, [rsp + DI_OPTION]
    mov     r8d, 4
    mov     eax, SYS_setsockopt
    syscall
%endmacro
global ha_uh3_dial:function hidden (ha_uh3_dial.end - ha_uh3_dial)
align 16
ha_uh3_dial:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, DI_FRAME
    mov     r14, rdi                        ; pool
    mov     r15d, esi                       ; member
    xor     ebx, ebx                        ; the connection, once allocated
    mov     dword [rsp + DI_FAULT], 0
    mov     [rsp + DI_WAITS], ecx
    mov     [rsp + DI_BESIDE], rdx
    mov     rdi, [r14 + upool.worker]
    call    ha_up_heap_reserve              ; the millisecond timer's room, as every upstream connection's
    test    eax, eax
    jnz     .failed
    mov     rdi, [r14 + upool.worker]
    call    uh3_worker
    test    eax, eax
    jnz     .failed
    mov     rax, [r14 + upool.worker]
    mov     r13, [rax + worker.uquic]
    mov     edi, 1
    mov     esi, UPX + upx_size
    call    calloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     rbx, rax
    mov     rax, [r14 + upool.worker]
    mov     [rbx + conn.worker], rax
    mov     dword [rbx + conn.fd], -1
    mov     dword [rbx + conn.flags], C_UPSTREAM
    mov     dword [rbx + conn.state], US_HANDSHAKE
    mov     [rbx + UPX + upx.pool], r14
    mov     [rbx + UPX + upx.member], r15d
    mov     qword [rbx + UPX + upx.heap_index], -1
    mov     edi, HTTPASM_CLIENT_FIELDS * httpasm_field_size
    call    malloc wrt ..plt
    mov     [rbx + conn.fields], rax
    test    rax, rax
    jz      .no_memory
    ; The block: the structure zeroed, the rest written before it is read (QUIC's memory by httpasm_quic_connect); behind that
    ; QPACK's two codecs, on a cache line's boundary. They are the connection's own though they have no dynamic table, for they do keep one thing
    ; of it: that its server sent what they refuse, after which they take and give no more. (Fuzzing found one pair a worker,
    ; 2026-12-23: such a server ended HTTP/3 to every other. Mutation testing: without a table neither writes past its header, so
    ; a block short of the boundary's 63 octets, or the two in one place, would show in no answer: the sizes are theirs to say.)
    mov     rbp, [r14 + upool.upstream]
    mov     rax, [rbp + upstream.quic]
    mov     rdi, [rax + httpasm_quic_config.memory]
    add     rdi, [r13 + uqw.decoder_size]
    add     rdi, [r13 + uqw.encoder_size]
    add     rdi, UH3_FIXED + 63
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     r12, rax
    mov     rdi, rax
    xor     eax, eax
    mov     ecx, uh3_size / 8
    rep     stosq
    mov     [rbx + UPX + upx.h2], r12
    ; The engine's part (uh2_create's, for HTTP/3): no limit on streams and no GOAWAY known yet.
    mov     [r12 + uh2.conn], rbx
    mov     dword [r12 + uh2.flags], UH2F_H3
    lea     rax, [r12 + UH3_HEAD_ROOM]
    mov     [r12 + uh2.rfields], rax
    add     rax, UH2_REQUEST_FIELDS * httpasm_field_size
    mov     [r12 + uh2.space], rax
    mov     dword [r12 + uh2.next_id], 1
    mov     dword [r12 + uh2.last_id], -1
    mov     dword [r12 + uh2.max_streams], -1
    call    ha_uh2_settings                 ; the upstream's keep-alive and ping, until the idle timeout is known
    ; HTTP/3's side, the shared code's (client_quic.asm).
    lea     rax, [rel uh3_failed]
    mov     [r12 + uh3.side + h3c.fail], rax
    lea     rax, [rel uh3_away]
    mov     [r12 + uh3.side + h3c.away], rax
    mov     rax, -1
    mov     [r12 + uh3.side + h3c.control], rax
    mov     [r12 + uh3.side + h3c.peer_control], rax
    mov     [r12 + uh3.side + h3c.peer_encoder], rax
    mov     [r12 + uh3.side + h3c.peer_decoder], rax
    mov     [r12 + uh3.side + h3c.peer_field_limit], rax
    mov     [r12 + uh3.side + h3c.goaway], rax
    mov     rax, [rbp + upstream.quic]
    mov     rax, [rax + httpasm_quic_config.memory]
    lea     rdi, [r12 + rax + UH3_FIXED + 63]
    and     rdi, -64
    mov     rsi, [r13 + uqw.decoder_size]
    lea     rax, [rdi + rsi]
    mov     [r12 + uh3.side + h3c.decoder], rdi
    mov     [r12 + uh3.side + h3c.encoder], rax
    xor     edx, edx
    xor     ecx, ecx
    call    httpasm_qpack_decoder_init      ; (its own size and limits: it cannot refuse)
    mov     rdi, [r12 + uh3.side + h3c.encoder]
    mov     rsi, [r13 + uqw.encoder_size]
    xor     edx, edx
    xor     ecx, ecx
    mov     r8d, HTTPASM_QPACK_HUFFMAN      ; strings Huffman-coded where that is shorter: a head crosses networks
    call    httpasm_qpack_encoder_init      ; (likewise)
    mov     [r12 + uh3.timer + qconn.app], rbx
    mov     qword [r12 + uh3.timer + qconn.deadline], -1
    mov     dword [r12 + uh3.timer + qconn.heap_index], HA_HEAP_NONE
    ; What a reader took is told at a quarter of the stream's window at the latest (UH3_GRANT when that is less), so a
    ; window of any width moves on before the server has used it up.
    mov     rax, [rbp + upstream.quic]
    mov     rax, [rax + httpasm_quic_config.params + httpasm_quic_params.initial_max_stream_data_bidi_local]
    shr     rax, 2
    mov     ecx, UH3_GRANT
    cmp     rax, rcx
    cmova   rax, rcx
    mov     [r12 + uh3.grant], eax

    ; The member's address as the kernel takes it, and as the QUIC path names it.
    mov     rcx, [rbp + upstream.members]
    imul    eax, r15d, httpasm_upstream_member_size
    test    dword [rcx + rax + httpasm_upstream_member.flags], HTTPASM_UPSTREAM_MEMBER_TLS
    jnz     .raced
    lea     rsi, [rcx + rax + httpasm_upstream_member.address]  ; HTTP/3 alone
    lea     rdi, [r12 + uh3.path + httpasm_quic_path.remote]
    mov     ecx, httpasm_address_size
    rep     movsb
    jmp     .address
.raced:
    or      dword [r12 + uh2.flags], UH2F_RACE
    mov     rdx, [rsp + DI_BESIDE]
    test    rdx, rdx
    jnz     .beside
    mov     rdi, r14
    mov     esi, r15d
    mov     rdx, r12
    call    ha_alt_dial
    jmp     .address
.beside:
    mov     rdx, [rdx + UPX + upx.h2]
    mov     eax, [rdx + uh2.known_at]
    mov     [r12 + uh2.known_at], eax       ; (it has seen what that one saw; mutation testing: it would look once more)
    lea     rsi, [rdx + uh3.path + httpasm_quic_path.remote]
    lea     rdi, [r12 + uh3.path + httpasm_quic_path.remote]
    mov     ecx, httpasm_address_size
    rep     movsb
    mov     ecx, [rdx + uh3.alt_used_length]
    mov     [r12 + uh3.alt_used_length], ecx
    lea     rsi, [rdx + uh3.alt_used]
    lea     rdi, [r12 + uh3.alt_used]
    rep     movsb
.address:
    lea     rsi, [r12 + uh3.path + httpasm_quic_path.remote]
    movzx   eax, word [rsi + httpasm_address.port]
    xchg    al, ah                          ; network byte order
    mov     [rsp + DI_ADDRESS + 2], ax      ; the port: at 2 in both sockaddrs
    movzx   edi, word [rsi + httpasm_address.family]
    mov     [rsp + DI_ADDRESS], di          ; sa_family: at 0 in both
    mov     [r12 + uh3.path + httpasm_quic_path.local + httpasm_address.family], di
    cmp     edi, AF_INET6
    je      .address6
    mov     eax, [rsi + httpasm_address.address]
    mov     [rsp + DI_ADDRESS + 4], eax
    mov     qword [rsp + DI_ADDRESS + 8], 0 ; sin_zero
    mov     dword [rsp + DI_LENGTH], 16
    jmp     .addressed
.address6:
    mov     dword [rsp + DI_ADDRESS + 4], 0 ; no flow information
    mov     rax, [rsi + httpasm_address.address]
    mov     [rsp + DI_ADDRESS + 8], rax
    mov     rax, [rsi + httpasm_address.address + 8]
    mov     [rsp + DI_ADDRESS + 16], rax
    mov     eax, [rsi + httpasm_address.scope_id]
    mov     [rsp + DI_ADDRESS + 24], eax    ; a link-local member's interface
    mov     dword [rsp + DI_LENGTH], SOCKADDR_IN6_SIZE
.addressed:
    mov     esi, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC      ; (edi: the family)
    xor     edx, edx
    mov     eax, SYS_socket
    syscall
    test    eax, eax
    js      .failed                         ; EMFILE, ENFILE, ENOBUFS: this side's
    mov     [rbx + conn.fd], eax
    ; Don't-fragment set and the kernel's path-MTU cache unused: DPLPMTUD sizes the datagrams (RFC 8899). The two options
    ; after it may be refused: without the mark the server's ECN validation stops marking, without GRO each datagram is a
    ; read of its own.
    cmp     word [rsp + DI_ADDRESS], AF_INET6
    je      .options6
    DIAL_OPTION IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_PROBE
    test    eax, eax
    js      .failed
    DIAL_OPTION IPPROTO_IP, IP_RECVTOS, 1
    jmp     .gro
.options6:
    DIAL_OPTION IPPROTO_IPV6, IPV6_MTU_DISCOVER, IPV6_PMTUDISC_PROBE
    test    eax, eax
    js      .failed
    DIAL_OPTION IPPROTO_IPV6, IPV6_RECVTCLASS, 1
.gro:
    DIAL_OPTION SOL_UDP, UDP_GRO, 1
    mov     edi, [rbx + conn.fd]
    call    ha_udp_room
    mov     edi, [rbx + conn.fd]
    lea     rsi, [rsp + DI_ADDRESS]
    mov     edx, [rsp + DI_LENGTH]
    mov     eax, SYS_connect
    syscall
    test    eax, eax
    js      .member_fault                   ; no route to it (ENETUNREACH, EHOSTUNREACH)
    mov     dword [rsp + DI_OPTION], SOCKADDR_IN6_SIZE
    mov     edi, [rbx + conn.fd]
    lea     rsi, [rsp + DI_LOCAL]
    lea     rdx, [rsp + DI_OPTION]
    mov     eax, SYS_getsockname
    syscall
    test    eax, eax
    js      .failed
    ; The path's local side: the socket's own address and port (the route's choice).
    lea     rdi, [r12 + uh3.path + httpasm_quic_path.local]
    movzx   eax, word [rsp + DI_LOCAL + 2]
    xchg    al, ah
    mov     [rdi + httpasm_address.port], ax
    cmp     word [rdi + httpasm_address.family], AF_INET6
    je      .local6
    mov     eax, [rsp + DI_LOCAL + 4]
    mov     [rdi + httpasm_address.address], eax
    jmp     .connect
.local6:
    mov     rax, [rsp + DI_LOCAL + 8]
    mov     [rdi + httpasm_address.address], rax
    mov     rax, [rsp + DI_LOCAL + 16]
    mov     [rdi + httpasm_address.address + 8], rax
    mov     eax, [rsp + DI_LOCAL + 24]
    mov     [rdi + httpasm_address.scope_id], eax
.connect:
    call    uh3_clock
    mov     [rsp + DI_NOW], rax
.offer:
    mov     rdi, r14
    mov     esi, r15d
    lea     rdx, [r12 + uh3.path + httpasm_quic_path.remote]
    mov     r10d, ukept.sessions
    call    ha_kept_take
    mov     [r12 + uh3.session], rax
    mov     rdx, rax
    lea     rdi, [rsp + DI_TLS]
    mov     ecx, httpasm_tls13_client_options_size / 8
    mov     rsi, [rbp + upstream.tls_options]
    test    rsi, rsi
    jz      .no_options
    rep     movsq
    jmp     .options
.no_options:
    xor     eax, eax
    rep     stosq
.options:
    test    rdx, rdx
    jz      .begin
    lea     rax, [rdx + ukeep.octets]
    mov     [rsp + DI_TLS + httpasm_tls13_client_options.session], rax
    mov     rax, [rdx + ukeep.length]
    mov     [rsp + DI_TLS + httpasm_tls13_client_options.session_length], rax
    cmp     dword [rsp + DI_WAITS], 0
    je      .begin
    test    dword [rbp + upstream.flags], HTTPASM_UPSTREAM_EARLY_DATA
    jz      .begin
    or      dword [rsp + DI_TLS + httpasm_tls13_client_options.flags], HTTPASM_TLS_RESUME_EARLY_DATA
.begin:
    lea     rdi, [r12 + uh3.side + h3c.conn]
    mov     rsi, [rbp + upstream.quic]
    lea     rdx, [r12 + UH3_FIXED]
    mov     rcx, [rsi + httpasm_quic_config.memory]
    lea     r8, [r12 + uh3.path]
    lea     r9, [rsp + DI_TLS]              ; (read during the call alone; the session until the handshake ended)
    sub     rsp, 8                          ; (16-aligned at the call with the seventh pushed)
    push    qword [rsp + 8 + DI_NOW]        ; now, the seventh argument
    call    httpasm_quic_connect
    add     rsp, 16
    test    eax, eax
    jz      .begun
    ; Refused: a session that cannot be offered any more - its lifetime is over, say - makes way for the next, and the last for none;
    ; without one it is TLS's options: a trust store and no name to judge by, say.
    mov     rdi, [r12 + uh3.session]
    test    rdi, rdi
    mov     eax, -EINVAL
    jz      .member_fault
    mov     qword [r12 + uh3.session], 0
    call    ha_kept_drop
    jmp     .offer
.begun:
    mov     rdi, r14
    mov     esi, r15d
    lea     rdx, [r12 + uh3.path + httpasm_quic_path.remote]
    mov     r10d, ukept.tokens
    call    ha_kept_take
    test    rax, rax
    jz      .no_token
    mov     [rsp + DI_NOW], rax
    lea     rdi, [r12 + uh3.side + h3c.conn]
    lea     rsi, [rax + ukeep.octets]
    mov     rdx, [rax + ukeep.length]
    call    httpasm_quic_set_token          ; (a copy is taken; one past its limit is refused: the hello goes without)
    mov     rdi, [rsp + DI_NOW]
    call    ha_kept_drop
.no_token:
    ; (C4e) HTTP/3 keeps to the settings its session remembers in early data, as QUIC does to its limits (RFC 9000 7.4.1). A session that
    ; takes none is found out by the first stream, our control stream's: it cannot open (ha_uh3_early).
    test    dword [rsp + DI_TLS + httpasm_tls13_client_options.flags], HTTPASM_TLS_RESUME_EARLY_DATA
    jz      .no_early
    or      dword [r12 + uh2.flags], UH2F_EARLY
    mov     rax, [r12 + uh3.session]
    mov     rax, [rax + ukeep.field_limit]
    mov     [r12 + uh3.side + h3c.peer_field_limit], rax
    mov     [r12 + uh3.promised], rax
.no_early:

    ; The worker's wait has it: IN from the start (the handshake is the server's datagrams).
    mov     rax, [r14 + upool.worker]
    cmp     dword [rax + worker.uring], 0
    jne     .ring
    mov     dword [rsp + DI_OPTION], EPOLLIN | EPOLLRDHUP
    mov     [rsp + DI_OPTION + 4], rbx
    mov     edi, [rax + worker.epfd]
    mov     esi, EPOLL_CTL_ADD
    mov     edx, [rbx + conn.fd]
    lea     r10, [rsp + DI_OPTION]
    mov     eax, SYS_epoll_ctl
    syscall
    test    eax, eax
    js      .wipe
    mov     dword [rbx + conn.pad], EPOLLIN | EPOLLRDHUP    ; the events epoll has (ha_set_interest compares)
    jmp     .registered
.ring:
    mov     ecx, [rax + worker.ring_gen]
    mov     [rbx + conn.ring_gen], ecx
    mov     rdi, rbx
    call    ha_uring_pending                ; the walk arms its poll (ha_interest_mask)
.registered:
    ; up_open's books: from here on ha_up_close undoes them.
    inc     dword [r13 + uqw.conns]
    mov     rax, [r14 + upool.worker]
    inc     qword [rax + worker.conn_count]
    mov     rcx, [r14 + upool.open]
    inc     dword [rcx + r15 * 4]           ; (r15d: the member, zero-extended)
    mov     rcx, [r14 + upool.taking]
    inc     dword [rcx + r15 * 4]
    mov     rcx, [rax + worker.now_ms]
    mov     [rbx + UPX + upx.born_ms], rcx  ; the lifetime counts from the dial
    mov     rdi, rbx
    test    dword [r12 + uh2.flags], UH2F_RACE
    jnz     .race_window
    mov     esi, [rbp + upstream.connect_ms]
    add     rsi, rcx
    call    ha_up_heap_set                  ; the dial's window, the handshake inside it
    jmp     .first_flight
.race_window:
    call    ha_race_window
.first_flight:
    test    dword [r12 + uh2.flags], UH2F_EARLY
    jnz     .dialled                        ; (it waits for the requests: ha_uh2_early)
    mov     rdi, rbx
    call    ha_uh3_flush                    ; the ClientHello
.dialled:
    xor     eax, eax
    xor     edx, edx
    mov     rcx, rbx
    jmp     .out

.member_fault:
    mov     dword [rsp + DI_FAULT], 1       ; (what it means for the member is the caller's to judge)
    mov     r13d, eax
    jmp     .undo
.wipe:
    ; The registration refused (epoll: no memory, its limit): the connection had begun, and its keys go.
    mov     r13d, eax
    lea     rdi, [r12 + uh3.side + h3c.conn]
    call    httpasm_quic_wipe
    jmp     .undo
.no_memory:
    mov     eax, -ENOMEM
.failed:
    mov     r13d, eax
.undo:
    ; Nothing registered yet: the socket (if any), the block, the records, the connection.
    test    rbx, rbx
    jz      .answer
    mov     edi, [rbx + conn.fd]
    test    edi, edi
    js      .no_socket
    mov     eax, SYS_close
    syscall
.no_socket:
    mov     rax, [rbx + UPX + upx.h2]
    test    rax, rax
    jz      .no_block
    mov     rdi, [rax + uh3.session]
    call    ha_kept_drop                    ; (C4e: taken, so no other connection's; its hello may have gone)
.no_block:
    mov     rdi, [rbx + UPX + upx.h2]
    call    free wrt ..plt
    mov     rdi, [rbx + conn.fields]
    call    free wrt ..plt
    mov     rdi, rbx
    call    free wrt ..plt
.answer:
    mov     eax, r13d
    mov     edx, [rsp + DI_FAULT]
.out:
    add     rsp, DI_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; =============================================================================
; Datagrams out
; =============================================================================

; -----------------------------------------------------------------------------
; ha_uh3_flush: what QUIC may send now, to the socket (uh2_flush's place in the engine, and every turn of the handshake):
;   first a train the socket had no room for, then burst after burst (httpasm_quic_send) until nothing is due - the
;   congestion window or the pacer holds the rest back - or the socket is full; then the connection's next QUIC deadline
;   goes on the worker's heap (now, when events wait that an array had no room for).
;   A burst's ECN codepoint is set on the socket when it changed: rare - once ECT(0) at the start, Not-ECT if the path
;   fails the test. A full socket keeps the train's rest (uh3.held, UH2F_TLS_OUT asking for OUT); during the handshake it
;   is dropped instead - its loss timer sends a flight again, and the handshake's state waits for IN alone.
;   In: rdi = conn (open, with its HTTP/3 block). Out: eax = 0: no refusal of a datagram is the connection's end - QUIC's
;   own timers judge the path (an ICMP refusal is noted: UH2F_REFUSED). Clobbers the caller-saved registers. Keeps rbx, rbp,
;   r12-r15.
; -----------------------------------------------------------------------------
global ha_uh3_flush:function hidden (ha_uh3_flush.end - ha_uh3_flush)
align 16
ha_uh3_flush:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; five pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.h2]
    mov     rax, [rbx + conn.worker]
    mov     r13, [rax + worker.uquic]
    cmp     qword [r12 + uh3.held], 0
    jne     .held
.clock:
    call    uh3_clock
.burst:
    lea     rdi, [r12 + uh3.side + h3c.conn]
    lea     rsi, [r13 + uqw.out]
    mov     edx, UH3_SEND_ROOM
    mov     rcx, [r13 + uqw.now]
    lea     r8, [r12 + uh3.burst]
    call    httpasm_quic_send
    test    rax, rax
    jle     .timer                          ; nothing due (0), or closed (-1)
    mov     r14, rax                        ; the burst's octets
    mov     eax, [r12 + uh3.burst + httpasm_quic_burst.ecn]
    cmp     eax, [r12 + uh3.ecn_sent]
    je      .marked
    call    uh3_mark
.marked:
    lea     rdi, [r13 + uqw.out]
    mov     esi, r14d
    mov     edx, [r12 + uh3.burst + httpasm_quic_burst.size]
    call    uh3_send                        ; eax = the octets dealt with
    cmp     eax, r14d
    jb      .full
    cmp     r14d, UH3_CLOCK_BURST
    ja      .clock
    jmp     .burst
.full:
    cmp     dword [rbx + conn.state], US_H2
    jne     .timer                          ; the handshake's: dropped
    mov     r15d, eax
    sub     r14, r15                        ; the rest
    mov     rdi, r14
    call    malloc wrt ..plt
    test    rax, rax
    jz      .timer                          ; dropped, as a full queue on the way would drop it
    mov     [r12 + uh3.held], rax
    mov     dword [r12 + uh3.held_from], 0
    mov     [r12 + uh3.held_length], r14d
    mov     ecx, [r12 + uh3.burst + httpasm_quic_burst.size]
    mov     [r12 + uh3.held_size], ecx
    mov     rdi, rax
    lea     rsi, [r13 + uqw.out]
    add     rsi, r15
    mov     rcx, r14
    rep     movsb
    or      dword [r12 + uh2.flags], UH2F_TLS_OUT
    jmp     .timer
.held:
    mov     eax, [r12 + uh3.held_from]
    mov     rdi, [r12 + uh3.held]
    add     rdi, rax
    mov     esi, [r12 + uh3.held_length]
    sub     esi, eax
    mov     edx, [r12 + uh3.held_size]
    call    uh3_send
    add     eax, [r12 + uh3.held_from]
    mov     [r12 + uh3.held_from], eax
    cmp     eax, [r12 + uh3.held_length]
    jb      .timer                          ; still full: nothing more is sealed before it left
    mov     rdi, [r12 + uh3.held]
    call    free wrt ..plt
    mov     qword [r12 + uh3.held], 0
    and     dword [r12 + uh2.flags], ~UH2F_TLS_OUT
    jmp     .clock
.timer:
    lea     rdi, [r12 + uh3.side + h3c.conn]
    call    httpasm_quic_deadline
    mov     rdx, rax
    test    rax, rax
    cmovz   rdx, [r13 + uqw.now]            ; events wait: this turn's end takes them (ha_uh3_expire)
    lea     rdi, [r13 + uqw.heap]
    lea     rsi, [r12 + uh3.timer]
    call    ha_heap_set                     ; (-1, no timer: off the heap)
    xor     eax, eax
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; uh3_mark: the socket's ECN codepoint made eax's (HTTPASM_QUIC_ECN_*: IP_TOS's low bits, IPV6_TCLASS over IPv6);
;   uh3.ecn_sent then says it. Refused, the old codepoint stays: the server's counts then fail QUIC's ECN test, which asks
;   for Not-ECT itself (RFC 9000 13.4.2).
;   In: rbx, r12, eax. A leaf but for the system call: clobbers rax, rcx, rdx, rsi, rdi, r8, r10, r11.
; -----------------------------------------------------------------------------
align 16
uh3_mark:
    sub     rsp, 8
    mov     [rsp], eax                      ; the option's int
    mov     edi, [rbx + conn.fd]
    mov     esi, IPPROTO_IP
    mov     edx, IP_TOS
    cmp     word [r12 + uh3.path + httpasm_quic_path.remote + httpasm_address.family], AF_INET6
    jne     .set
    mov     esi, IPPROTO_IPV6
    mov     edx, IPV6_TCLASS
.set:
    mov     r10, rsp
    mov     r8d, 4
    mov     eax, SYS_setsockopt
    syscall
    test    eax, eax
    jnz     .out
    mov     eax, [rsp]
    mov     [r12 + uh3.ecn_sent], eax
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; uh3_send: a train of datagrams on the connected socket: several in one sendmsg that the kernel cuts (UDP_SEGMENT), one
;   alone with sendto. A route that cannot segment (EIO), or a kernel that does not know the option (EINVAL, and it says so
;   when asked: ha_udp_segments), sends them one by one from then on (uqw.gso_off). (C5) A kernel that knows it and says EINVAL
;   means this train - the link got smaller, or the socket's address has gone -, which alone is cut, each of its datagrams then
;   judged by itself: a program whose machine changed its network keeps its trains. A datagram the kernel refuses for itself -
;   larger than the link (EMSGSIZE: a DPLPMTUD probe past it), no route now, a firewall's EPERM, a device queue full (ENOBUFS) -
;   is lost, as the network would lose it.
;   An ICMP refusal the socket reports is noted (UH2F_REFUSED) and the same datagram sent again: the report took the call.
;   In: rbx = conn, r12 = its block, r13 = the uqw, rdi = the octets, esi = their count, edx = the datagrams' size (the last
;   possibly shorter); called with rsp 16-aligned. Out: eax = the octets dealt with: all, or fewer once the socket was full.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
SN_IOV      equ 0       ; struct iovec
SN_MSG      equ 16      ; struct msghdr (56)
SN_CMSG     equ 72      ; UDP_SEGMENT's control message: 16 + a uint16_t, 24 with its padding
SN_SIZE     equ 96      ; the datagrams' size
SN_ONE      equ 100     ; the one datagram's octets being sent
SN_CUT      equ 104     ; not 0: this train goes one datagram at a time
SN_FRAME    equ 112     ; three pushes + 112: aligned
align 16
uh3_send:
    push    rbp
    push    r14
    push    r15
    sub     rsp, SN_FRAME
    mov     r14, rdi
    mov     r15d, esi
    mov     [rsp + SN_SIZE], edx
    mov     eax, [r13 + uqw.gso_off]
    mov     [rsp + SN_CUT], eax
    xor     ebp, ebp                        ; the offset reached
.next:
    mov     eax, r15d
    sub     eax, ebp
    jz      .out
    mov     ecx, [rsp + SN_SIZE]
    cmp     eax, ecx
    jbe     .one                            ; the last, or the only one
    cmp     dword [rsp + SN_CUT], 0
    jne     .cut
    lea     rcx, [r14 + rbp]
    mov     [rsp + SN_IOV], rcx
    mov     [rsp + SN_IOV + 8], rax
    xor     eax, eax
    mov     [rsp + SN_MSG + MH_NAME], rax   ; (connected: no address)
    mov     [rsp + SN_MSG + MH_NAMELEN], rax
    lea     rcx, [rsp + SN_IOV]
    mov     [rsp + SN_MSG + MH_IOV], rcx
    mov     qword [rsp + SN_MSG + MH_IOVLEN], 1
    lea     rcx, [rsp + SN_CMSG]
    mov     [rsp + SN_MSG + MH_CONTROL], rcx
    mov     qword [rsp + SN_MSG + MH_CONTROLLEN], CMSG_DATA + 8
    mov     [rsp + SN_MSG + MH_FLAGS], rax
    mov     qword [rcx], CMSG_DATA + 2      ; cmsg_len: CMSG_LEN(sizeof(u16))
    mov     dword [rcx + CMSG_LEVEL], SOL_UDP
    mov     dword [rcx + CMSG_TYPE], UDP_SEGMENT
    mov     eax, [rsp + SN_SIZE]
    mov     [rcx + CMSG_DATA], rax
    mov     edi, [rbx + conn.fd]
    lea     rsi, [rsp + SN_MSG]
    mov     edx, MSG_DONTWAIT
    mov     eax, SYS_sendmsg
    syscall
    test    rax, rax
    js      .train_refused
    add     ebp, eax                        ; (a datagram socket takes a message whole)
.went:
    mov     rax, [rbx + conn.worker]
    mov     rax, [rax + worker.now_ms]
    mov     [r12 + uh3.sent_ms], rax        ; (C5: uh3_refused)
    jmp     .next
.train_refused:
    cmp     rax, -EINTR
    je      .next
    cmp     rax, -EAGAIN
    je      .out
    cmp     rax, -ECONNREFUSED
    je      .refused
    cmp     rax, -EIO
    je      .no_segments
    cmp     rax, -EINVAL
    je      .which
    mov     ebp, r15d                       ; lost, every one of it: each alone would meet the same
    jmp     .out
.which:
    mov     edi, [rbx + conn.fd]
    call    ha_udp_segments
    test    eax, eax
    jnz     .this_one
.no_segments:
    mov     dword [r13 + uqw.gso_off], 1
.this_one:
    mov     dword [rsp + SN_CUT], 1
    jmp     .next
.refused:
    call    uh3_refused
    jmp     .next
.cut:
    mov     eax, ecx
.one:
    mov     [rsp + SN_ONE], eax
    mov     edi, [rbx + conn.fd]
    lea     rsi, [r14 + rbp]
    mov     edx, eax
    mov     r10d, MSG_DONTWAIT
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_sendto
    syscall
    cmp     rax, -EINTR
    je      .next
    cmp     rax, -EAGAIN
    je      .out
    cmp     rax, -ECONNREFUSED
    je      .refused
    add     ebp, [rsp + SN_ONE]             ; sent, or lost
    test    rax, rax
    jns     .went
    jmp     .next
.out:
    mov     eax, ebp
    add     rsp, SN_FRAME
    pop     r15
    pop     r14
    pop     rbp
    ret

; -----------------------------------------------------------------------------
; uh3_refused: the kernel told an ICMP refusal of a datagram: nobody has the server's port. The handshake is judged by that (UH2F_REFUSED). (C5) Behind
;   it one refusal proves nothing, for a path may refuse a datagram and carry the next, and a burst brings many at once. One of a datagram that left
;   UH3_REFUSED_FOR ms behind the first refusal, with nothing heard between (uh3_read forgets the first then), is QUIC's next probe that met the same:
;   the server is gone (UH2F_GONE). The socket keeps a refusal until its next call, so what counts is when the last datagram left (uh3.sent_ms), not
;   when its refusal is read. (Until 2026-12-27 that counted: a worker that the machine held up for 20 ms between two calls took the refusals of one
;   burst for two probes', and a content was given up whose server's port had been away for three milliseconds.)
;   In: rbx = conn, r12 = its block. A leaf: clobbers rax, rcx.
; -----------------------------------------------------------------------------
align 16
uh3_refused:
    or      dword [r12 + uh2.flags], UH2F_REFUSED
    mov     rcx, [r12 + uh3.refused_ms]
    test    rcx, rcx
    jz      .first
    mov     rax, [r12 + uh3.sent_ms]
    sub     rax, rcx
    cmp     rax, UH3_REFUSED_FOR
    jl      .out                            ; (signed: it left before the first refusal was read, as a rule)
    or      dword [r12 + uh2.flags], UH2F_GONE
.out:
    ret
.first:
    mov     rax, [rbx + conn.worker]
    mov     rax, [rax + worker.now_ms]
    mov     [r12 + uh3.refused_ms], rax
    ret

; =============================================================================
; Datagrams in: the connection's turns
; =============================================================================

; -----------------------------------------------------------------------------
; ha_uh3_event: an HTTP/3 connection's readiness (ha_up_event, by way of ha_uh2_event), its handshake's too. Anything but
;   room alone is read - every datagram that came (uh3_read) -; then the turn ends (uh3_turn). Inside the turn the
;   connection is BUSY: a request a done() sends to this member only joins the queue.
;   In: rdi = conn (open), esi = the events. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh3_event:function hidden (ha_uh3_event.end - ha_uh3_event)
align 16
ha_uh3_event:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.h2]
    mov     rax, [rbx + conn.worker]
    mov     r13, [rax + worker.uquic]
    or      dword [r12 + uh2.flags], UH2F_BUSY
    test    esi, EPOLLIN | EPOLLRDHUP | EPOLLERR | EPOLLHUP
    jz      .turn
    call    uh3_read                        ; eax = 1: the connection closed
    test    eax, eax
    jnz     .out
.turn:
    call    uh3_turn                        ; (BUSY clears there)
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; uh3_turn: the end of every turn of the connection that is not the engine's own (an event, a QUIC timer). Open: the
;   engine's (ha_uh2_settle: content and queued requests to QUIC, the flush, the millisecond timer, the events). During the
;   handshake: what it has to say (ha_uh3_flush) and the events; an ICMP refusal met while sending ends the dial, as one
;   met while reading does: nothing listens there.
;   In: rbx, r12, r13 (open); called with rsp 16-aligned. Out: eax = 0 (open), 1 (closed). Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
uh3_turn:
    cmp     dword [rbx + conn.state], US_H2
    je      ha_uh2_settle                   ; (a tail call: rbx, r12)
    sub     rsp, 8                          ; aligned for the calls
    and     dword [r12 + uh2.flags], ~UH2F_BUSY
    mov     rdi, rbx
    call    ha_uh3_flush
    test    dword [r12 + uh2.flags], UH2F_REFUSED
    jnz     .refused
    mov     rdi, rbx
    call    ha_set_interest
    xor     eax, eax
    jmp     .out
.refused:
    mov     rdi, rbx
    mov     esi, -ECONNREFUSED
    mov     edx, UF_DIAL
    call    ha_uh2_fail
    mov     eax, 1
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; uh3_read: the socket's datagrams until it is empty, or UH3_READS reads (epoll and the ring report what is left at the
;   next wait): each read a whole GRO batch into the worker's room, its ECN mark and segment size from the control
;   messages, then each datagram to QUIC (httpasm_quic_receive: opened in place) and its events handled (uh3_events) before
;   the next. Anything that came proves the server there: the silence a ping counts starts again, and a ping awaited is
;   answered.
;   An ICMP refusal during the handshake ends the dial (-ECONNREFUSED); after it, it proves nothing to a request that the
;   connection's own timers would not, (C5) but the rest of a content is waited for no longer once QUIC's next probe met the same
;   (uh3_refused). Another socket error ends the connection: it stays readable, and reading on would spin.
;   In: rbx, r12, r13; called with rsp 16-aligned. Out: eax = 0, or 1 (closed). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
RD_IOV      equ 0       ; struct iovec: the receive room
RD_MSG      equ 16      ; struct msghdr (56)
RD_SIZE     equ 72      ; the batch's datagrams' size (the last possibly shorter)
RD_READS    equ 76      ; reads left
RD_FRAME    equ 96      ; three pushes + 96: aligned
align 16
uh3_read:
    push    rbp
    push    r14
    push    r15
    sub     rsp, RD_FRAME
    mov     dword [rsp + RD_READS], UH3_READS
.recv:
    ; The header is made again for each read: the kernel shortens msg_controllen to what it wrote.
    lea     rax, [r13 + uqw.in]
    mov     [rsp + RD_IOV], rax
    mov     qword [rsp + RD_IOV + 8], UQ_ROOM
    xor     eax, eax
    mov     [rsp + RD_MSG + MH_NAME], rax   ; (connected: no address wanted)
    mov     [rsp + RD_MSG + MH_NAMELEN], rax
    lea     rcx, [rsp + RD_IOV]
    mov     [rsp + RD_MSG + MH_IOV], rcx
    mov     qword [rsp + RD_MSG + MH_IOVLEN], 1
    lea     rcx, [r13 + uqw.cmsg]
    mov     [rsp + RD_MSG + MH_CONTROL], rcx
    mov     qword [rsp + RD_MSG + MH_CONTROLLEN], UQ_CMSG
    mov     [rsp + RD_MSG + MH_FLAGS], rax
    mov     edi, [rbx + conn.fd]
    lea     rsi, [rsp + RD_MSG]
    mov     edx, MSG_DONTWAIT
    mov     eax, SYS_recvmsg
    syscall
    cmp     rax, -EINTR
    je      .recv
    cmp     rax, -EAGAIN
    je      .drained
    cmp     rax, -ECONNREFUSED
    je      .refused
    test    rax, rax
    js      .failed
    jz      .again                          ; an empty datagram: no packet in it
    mov     r15, rax                        ; the batch's octets left
    lea     r14, [r13 + uqw.in]             ; the next datagram
    mov     [rsp + RD_SIZE], eax            ; one datagram, unless UDP_GRO says a batch
    ; The control messages, those the socket asked for alone (ha_uh3_dial), so their level tells them apart: UDP_GRO's segment
    ; size, and the ECN mark - IP_TOS's one octet, or over IPv6 IPV6_TCLASS's int, whose first octet holds the same bits; the
    ; low two of them (none: Not-ECT). The walk ends at the control's end, or at a header that claims less than itself.
    xor     ebp, ebp
    lea     rsi, [r13 + uqw.cmsg]
    mov     rdx, [rsp + RD_MSG + MH_CONTROLLEN]
    add     rdx, rsi
.cmsg:
    lea     rax, [rsi + CMSG_DATA]
    cmp     rax, rdx
    ja      .heard
    mov     rcx, [rsi]                      ; cmsg_len
    cmp     rcx, CMSG_DATA
    jb      .heard
    cmp     dword [rsi + CMSG_LEVEL], SOL_UDP
    je      .udp
    movzx   ebp, byte [rsi + CMSG_DATA]
    and     ebp, 3
    jmp     .next_cmsg
.udp:
    mov     eax, [rsi + CMSG_DATA]
    test    eax, eax
    cmovz   eax, [rsp + RD_SIZE]            ; (never 0; a size of none would never end the batch)
    mov     [rsp + RD_SIZE], eax
.next_cmsg:
    add     rcx, 7
    and     rcx, -8                         ; CMSG_ALIGN
    add     rsi, rcx
    jmp     .cmsg
.heard:
    mov     rax, [rbx + conn.worker]
    mov     rax, [rax + worker.now_ms]
    mov     [r12 + uh2.heard_ms], rax
    mov     qword [r12 + uh3.refused_ms], 0
    and     dword [r12 + uh2.flags], ~(UH2F_PING | UH2F_GONE)
    call    uh3_clock
.datagram:
    mov     edx, [rsp + RD_SIZE]
    cmp     rdx, r15
    cmova   rdx, r15                        ; the last, possibly shorter
    mov     rsi, r14
    add     r14, rdx
    sub     r15, rdx
    lea     rdi, [r12 + uh3.side + h3c.conn]
    xor     ecx, ecx                        ; the path: the active one's (the socket is connected to it)
    mov     r8d, ebp                        ; the ECN mark
    mov     r9, [r13 + uqw.now]
    push    UQ_EVENTS                       ; the eighth argument: the array's room
    lea     rax, [r13 + uqw.events]
    push    rax                             ; the seventh: the array (two pushes: still aligned)
    call    httpasm_quic_receive
    add     rsp, 16
    test    rax, rax
    js      .gone
    jz      .taken                          ; nothing to tell: an acknowledgment of what no one awaits, a drop
    mov     rcx, rax
    call    uh3_events                      ; eax = 1: closed
    test    eax, eax
    jnz     .out
.taken:
    test    r15, r15
    jnz     .datagram
.again:
    dec     dword [rsp + RD_READS]
    jnz     .recv
.drained:
    xor     eax, eax
    jmp     .out
.refused:
    call    uh3_refused
    cmp     dword [rbx + conn.state], US_H2
    je      .recv                           ; (told once: the next read finds the datagrams, or none)
    mov     eax, -ECONNREFUSED
.failed:
    mov     esi, eax
    call    uh3_lost                        ; (eax = 1)
    jmp     .out
.gone:
    call    uh3_gone                        ; (eax = 1)
.out:
    add     rsp, RD_FRAME
    pop     r15
    pop     r14
    pop     rbp
    ret

; -----------------------------------------------------------------------------
; uh3_lost: the connection ended with an error of the dial's while the handshake ran (UF_DIAL: the member's), of the
;   connection's after it (UF_NONE: what it carried fails, or goes again where a broken connection's may).
;   In: rbx, esi = the error; called with rsp 16-aligned. Out: eax = 1 (closed). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
uh3_lost:
    sub     rsp, 8
    mov     eax, UF_DIAL
    mov     edx, UF_NONE
    cmp     dword [rbx + conn.state], US_H2
    cmovne  edx, eax
    mov     rdi, rbx
    call    ha_uh2_fail
    mov     eax, 1
    add     rsp, 8
    ret

; uh3_gone: the core answered -1: the connection closed already, its CLOSED event told or lost with an earlier call's:
; -ECONNRESET. In: rbx; called with rsp 16-aligned. Out: eax = 1. Clobbers the caller-saved registers.
align 16
uh3_gone:
    mov     esi, -ECONNRESET
    jmp     uh3_lost                        ; (a tail call)

; -----------------------------------------------------------------------------
; uh3_events: the events one receive or expire wrote (uqw.events), each to its handler - the acknowledgments first,
;   wherever they stand: the core tells a datagram's streams as it reads them and its acknowledgments after, and an answer
;   that ends its request must find that request's own octets acknowledged (this file's header). A rule the server broke on
;   its unidirectional streams (HC_FAILED) closes the connection.
;   (C4e) Session tickets and address tokens are kept for the member's next connections, unless this one left its list - HTTP/3 may be
;   somewhere else by now - or runs in another QUIC version than they will begin in (HC_ANOTHER).
;   Nothing is done with DATAGRAM (none asked for), nor with the path's and the IDs' events (no migration is asked for).
;   In: rbx, r12, r13, rcx = the count (1 at least); called with rsp 16-aligned. Out: eax = 0 (open), 1 (closed). Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
uh3_events:
    push    r14
    push    r15
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    lea     r15, [r13 + uqw.events]
    imul    r14, rcx, httpasm_quic_event_size
    add     r14, r15                        ; the end
.acks:
    cmp     dword [r15 + httpasm_quic_event.kind], HTTPASM_QUIC_EVENT_ACKED
    jne     .next_ack
    call    uh3_acked
.next_ack:
    add     r15, httpasm_quic_event_size
    cmp     r15, r14
    jb      .acks
    lea     r15, [r13 + uqw.events]
.next:
    mov     eax, [r15 + httpasm_quic_event.kind]
    cmp     eax, HTTPASM_QUIC_EVENT_STREAM
    je      .stream
    cmp     eax, HTTPASM_QUIC_EVENT_CLOSED
    je      .closed
    cmp     eax, HTTPASM_QUIC_EVENT_CONNECTED
    je      .connected
    cmp     eax, HTTPASM_QUIC_EVENT_STREAM_RESET
    je      .reset
    cmp     eax, HTTPASM_QUIC_EVENT_STOP_SENDING
    je      .stop
    cmp     eax, HTTPASM_QUIC_EVENT_SESSION
    je      .session
    cmp     eax, HTTPASM_QUIC_EVENT_NEW_TOKEN
    je      .token
.skip:
    add     r15, httpasm_quic_event_size
    cmp     r15, r14
    jb      .next
    xor     eax, eax
    jmp     .out
.stream:
    mov     eax, [r15 + httpasm_quic_event.a]
    and     eax, 3
    cmp     eax, 3
    je      .uni
    ; (Our own bidirectional streams alone come here: the core refuses one of the server's - initial_max_streams_bidi is
    ; 0 - and data on our control stream, which is send-only.)
    call    uh3_stream
    jmp     .judged
.uni:
    add     r12, uh3.side
    call    ha_h3c_uni_data                 ; (r12 = the shared part, r15 = the event)
    sub     r12, uh3.side
    mov     rdx, [r15 + httpasm_quic_event.length]  ; (0, a FIN alone: nothing told)
    lea     rdi, [r12 + uh3.side + h3c.conn]
    mov     rsi, [r15 + httpasm_quic_event.a]
    call    httpasm_quic_stream_consumed    ; (a stream stopped since: every octet counted already, nothing changes)
    test    dword [r12 + uh3.side + h3c.flags], HC_SETTLED
    jnz     .settled
.broken:
    test    dword [r12 + uh3.side + h3c.flags], HC_FAILED
    jz      .skip
    mov     edi, [r12 + uh3.error]
    call    uh3_conn_error
    jmp     .judged
.settled:
    ; (C4e) The server's SETTINGS came (once: the reader refuses a second): the sessions it gave before them go by them.
    and     dword [r12 + uh3.side + h3c.flags], ~HC_SETTLED     ; (mutation testing: heard again, they would say the same, under a lock)
    ; (C5) And whoever asks for the limit hears it (httpasm_upstream_field_limit). The member's next connection goes by it in early data alone,
    ; with its session: without that a server's settings begin at their defaults (RFC 9114 7.2.4.2), where HTTP/2 leaves it open (uh2_create).
    call    ha_uh2_limit_at
    mov     rcx, [r12 + uh3.side + h3c.peer_field_limit]
    not     rcx                             ; (no limit: 0)
    cmp     [rax], rcx                      ; (the workers share the line)
    je      .remembered
    mov     [rax], rcx
.remembered:
    mov     rdi, rbx
    call    ha_kept_limit
    ; It may have taken early data that went by a limit it had told with the session. It may raise that, not lower it, nor leave it out:
    ; "this MUST be treated as a connection error of type H3_SETTINGS_ERROR" (RFC 9114 7.2.4.2).
    mov     rax, [r12 + uh3.promised]
    cmp     rax, -1
    je      .broken
    mov     qword [r12 + uh3.promised], -1
    test    dword [r12 + uh3.side + h3c.flags], HC_LIMITED
    jz      .taken_back
    cmp     [r12 + uh3.side + h3c.peer_field_limit], rax
    jae     .broken
.taken_back:
    mov     edi, HTTPASM_H3_SETTINGS_ERROR
    call    uh3_conn_error
    jmp     .judged
.connected:
    call    uh3_connected
    jmp     .judged
.reset:
    mov     eax, [r15 + httpasm_quic_event.a]
    and     eax, 3
    cmp     eax, 3
    jne     .request_reset
    add     r12, uh3.side
    call    ha_h3c_uni_reset
    sub     r12, uh3.side
    jmp     .broken
.request_reset:
    call    uh3_reset
    jmp     .skip
.stop:
    mov     rax, [r15 + httpasm_quic_event.a]
    cmp     rax, [r12 + uh3.side + h3c.control]
    jne     .request_stopped
    ; Our control stream may not end (RFC 9114 6.2.1): the server's STOP_SENDING ends it.
    mov     edi, HTTPASM_H3_CLOSED_CRITICAL_STREAM
    call    uh3_conn_error
    jmp     .judged
.request_stopped:
    call    uh3_stopped
    jmp     .skip
.session:
    test    dword [r12 + uh2.flags], UH2F_CLOSING
    jnz     .skip
    test    dword [r12 + uh3.side + h3c.flags], HC_ANOTHER
    jnz     .skip                           ; (mutation testing: kept, the core would pass it over at the dial that took it)
    call    uh3_tickets
    jmp     .skip
.token:
    test    dword [r12 + uh2.flags], UH2F_CLOSING
    jnz     .skip
    test    dword [r12 + uh3.side + h3c.flags], HC_ANOTHER
    jnz     .skip
    mov     rdi, rbx
    mov     rsi, [r15 + httpasm_quic_event.data]
    mov     rdx, [r15 + httpasm_quic_event.length]
    mov     ecx, ukept.tokens
    call    ha_kept_keep
    jmp     .skip
.closed:
    call    uh3_closed
.judged:
    test    eax, eax                        ; 1: the connection closed - the rest of the array is no one's
    jz      .skip
.out:
    add     rsp, 8
    pop     r15
    pop     r14
    ret

; -----------------------------------------------------------------------------
; ha_uh3_early: (C4e) the requests that wait for a connection whose handshake runs, on a session that takes early data, go in it: a
;   round trip sooner than the handshake's end, and before anything of the server's is heard. Who watches the network can record
;   early data and send it again (RFC 9001 9.2), so only what may be processed twice without harm goes: GET, HEAD, OPTIONS and TRACE
;   (safe: RFC 9110 9.2.1; RFC 8470 asks no less of a client), without content, and nothing the server would not have early before
;   (UST_LATER). The others wait for the handshake, one that cannot start now among them - it has content, or a head past the
;   session's field section limit: it is tried again then. Our control stream opens first (RFC 9114 6.2.1), as within the session's
;   limits; one whose tickets take no early data lets none open, and the hello goes alone. What goes is a stream like any other from here
;   on (UH2S_EARLY), but that its connection may yet give it back (ha_uh2_unstart). Then everything leaves, the hello with it.
;   In: rdi = conn (HTTP/3, UH2F_EARLY). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh3_early:function hidden (ha_uh3_early.end - ha_uh3_early)
align 16
ha_uh3_early:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; five pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.h2]
    cmp     qword [r12 + uh3.side + h3c.control], -1
    jne     .walk
    add     r12, uh3.side
    call    ha_h3c_open_control
    sub     r12, uh3.side
    test    eax, eax
    jnz     .unused                         ; (mutation testing: a server that lets requests go early and no control stream had its first
                                            ; connection end at that, before a request)
.walk:
    lea     r14, [r12 + uh2.queue]          ; the link to the request looked at
    xor     r15d, r15d                      ; the one before it, or 0
.each:
    mov     r13, [r14]
    test    r13, r13
    jz      .walked
    mov     ecx, [r13 + usend.method]       ; (HTTPASM_METHOD_*: 0 for one the library has no number of)
    mov     eax, (1 << HTTPASM_METHOD_GET) | (1 << HTTPASM_METHOD_HEAD) | (1 << HTTPASM_METHOD_OPTIONS) | (1 << HTTPASM_METHOD_TRACE)
    bt      eax, ecx
    jnc     .next
    test    dword [r13 + usend.stream], UST_UPLOAD | UST_LATER
    jnz     .next
    lea     rdi, [r12 + uh3.side + h3c.conn]
    xor     esi, esi
    call    httpasm_quic_streams_left
    test    rax, rax
    jz      .walked                         ; as many as the session remembers: the rest wait (mutation testing: each would be refused
                                            ; its stream in turn, its head written for nothing)
    mov     rax, [r13 + usend.h2_next]      ; off the queue
    mov     [r14], rax
    cmp     [r12 + uh2.queue_tail], r13
    jne     .off
    mov     [r12 + uh2.queue_tail], r15
.off:
    dec     dword [r12 + uh2.queued]
    mov     qword [r13 + usend.h2_next], 0
    mov     rdi, r13
    call    ha_uh2_start                    ; eax = 0: a stream; or -errno, nothing sent
    test    eax, eax
    jnz     .refused
    test    dword [r13 + usend.stream], UST_RELAYED
    jnz     .each                           ; (a 425 is its answer)
    or      dword [r13 + usend.h2_flags], UH2S_EARLY
    jmp     .each                           ; (the link leads to the next now)
.refused:
    lock or dword [r13 + usend.stream], UST_LATER
    mov     rdi, r12                        ; behind the others, none of which waits for it
    mov     rsi, r13
    call    ha_uh2_enqueue
    jmp     .each                           ; (the link leads to the next, or to this one, passed by now)
.next:
    mov     r15, r13
    lea     r14, [r13 + usend.h2_next]
    jmp     .each
.unused:
    and     dword [r12 + uh2.flags], ~UH2F_EARLY    ; (mutation testing: left, each later request would ask for the stream again, in vain)
.walked:
    mov     rdi, rbx
    call    ha_uh3_flush
    mov     rdi, rbx
    call    ha_set_interest                 ; (a flight the socket did not take waits to be written; mutation testing: a new socket has
                                            ; room for more than a first flight, and the probe timeout would send it too)
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; uh3_tickets: (C4e) session tickets came (SESSION: a of them): each one's session is kept (ha_kept_keep), the last the newest - now, for
;   a ticket's octets lie in the datagram that brought it (httpasm_quic_session_save). Each is written into the worker's send room
;   first, where nothing of a burst's is while events are handled, and which is wiped after it: a session holds a key.
;   In: rbx, r12, r13, r15 = the event; called with rsp 16-aligned. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
uh3_tickets:
    push    rbp
    push    r14                             ; two pushes, and the room below: aligned for the calls
    sub     rsp, 8
    xor     ebp, ebp
.each:
    cmp     rbp, [r15 + httpasm_quic_event.a]
    jae     .out
    lea     rdi, [r12 + uh3.side + h3c.conn]
    mov     rsi, rbp
    lea     rdx, [r13 + uqw.out]
    mov     ecx, UQ_ROOM
    call    httpasm_quic_session_save       ; rax = its octets (a ticket of this event's, and room for the largest session there is, for TLS
    mov     r14, rax                        ; keeps no ticket past 4,096 octets: it cannot refuse)
    mov     rdi, rbx
    lea     rsi, [r13 + uqw.out]
    mov     rdx, rax
    mov     ecx, ukept.sessions
    call    ha_kept_keep
    lea     rdi, [r13 + uqw.out]            ; (mutation testing: nothing reads it again: no test can miss the wipe)
    mov     rcx, r14
    xor     eax, eax
    rep     stosb
    inc     rbp
    jmp     .each
.out:
    add     rsp, 8
    pop     r14
    pop     rbp
    ret

; =============================================================================
; The connection's life: connected, closed, its rules broken, its close
; =============================================================================

; -----------------------------------------------------------------------------
; uh3_connected: the handshake completed (CONNECTED: the protocol ALPN chose). "h3" is the one this client speaks: another
;   the configuration offered beside it is refused, as TLS over TCP refuses a protocol its member cannot use (UH2_REFUSED,
;   -EPROTO, QUIC's no_application_protocol: RFC 9001 8.1). Then our control stream (RFC 9114 6.2.1) - a server that lets us
;   open no unidirectional stream leaves HTTP/3 none: refused alike, H3_GENERAL_PROTOCOL_ERROR ((C5) which is what its requests
;   hear), for the next connection would meet the same -, and the connection is the engine's (US_H2): its queue's windows run
;   from now, and the turn's end starts it.
;   (C4e) After early data: the server took it (EF_EARLY), and its streams are the connection's as they are, their windows running from
;   now; or it did not (EF_REJECTED: the core reset them all), and HTTP/3 starts over - the control stream, and the requests from the
;   queue's head, before those that waited -, by the server's new settings alone (RFC 9001 4.6.2).
;   The QUIC version in force may be another than the configuration's, which every dial begins in: a server may prefer version 2, or speak
;   it alone. "Clients MUST NOT use a session ticket or token from a QUIC version 1 connection to initiate a QUIC version 2 connection,
;   and vice versa" (RFC 9369 5): such a connection's are not kept (HC_ANOTHER).
;   The QUIC idle timeout in force narrows the keep-alive: a connection with a stream open pings after a third of it in
;   silence - RFC 9114 5.1 expects a client to keep the transport open while an answer is owed -, whatever the upstream's own
;   delay when that is longer; one carrying nothing closes a second before it (a quarter of a short one), past which the
;   server may have let it go already (RFC 9000 10.1.2).
;   In: rbx, r12, r13, r15 = the event; called with rsp 16-aligned. Out: eax = 0 (open), 1 (closed). Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
uh3_connected:
    sub     rsp, 8                          ; aligned for the calls
    mov     rdi, [r12 + uh3.session]        ; (C4e) read to its end
    mov     qword [r12 + uh3.session], 0
    call    ha_kept_drop
    cmp     qword [r15 + httpasm_quic_event.length], 2
    jne     .not_h3
    mov     rax, [r15 + httpasm_quic_event.data]
    cmp     word [rax], 'h3'
    jne     .not_h3
    mov     rax, [rbx + UPX + upx.pool]
    mov     rax, [rax + upool.upstream]
    mov     rax, [rax + upstream.quic]
    mov     eax, [rax + httpasm_quic_config.version]
    cmp     [r15 + httpasm_quic_event.a], rax
    je      .version
    or      dword [r12 + uh3.side + h3c.flags], HC_ANOTHER
.version:
    test    dword [r15 + httpasm_quic_event.flags], HTTPASM_QUIC_EF_EARLY
    jnz     .early
    ; None went early, or none was taken: nothing of HTTP/3 is on the connection. (The blocks a stream leaves: ha_uh2_unstart.)
    call    ha_uh2_unstart
    mov     rax, -1
    mov     [r12 + uh3.side + h3c.control], rax
    mov     [r12 + uh3.side + h3c.peer_field_limit], rax
    mov     [r12 + uh3.promised], rax
.early:
    cmp     qword [r12 + uh3.side + h3c.control], -1
    jne     .controlled                     ; opened in early data
    add     r12, uh3.side
    call    ha_h3c_open_control
    sub     r12, uh3.side
    test    eax, eax
    jnz     .no_control
.controlled:
    mov     dword [rbx + conn.state], US_H2
    and     dword [r12 + uh2.flags], ~(UH2F_REFUSED | UH2F_EARLY)
    mov     rdi, rbx
    call    ha_race_opened                  ; (C4c) a race's: it won what waits, and goes first (before the windows start)
    call    ha_uh2_open
    lea     rdi, [r12 + uh3.side + h3c.conn]
    call    httpasm_quic_idle_timeout
    xor     edx, edx
    mov     ecx, 1000
    div     rcx                             ; in milliseconds
    test    rax, rax
    jz      .open                           ; none: the upstream's settings as they are
    mov     r8, rax
    xor     edx, edx
    mov     ecx, 3
    div     rcx
    lea     r9, [rax + 1]                   ; a third of it, never 0
    mov     ecx, [r12 + uh2.ping_ms]
    test    ecx, ecx
    jz      .ping
    cmp     r9, rcx
    cmova   r9, rcx                         ; the upstream's own delay, when shorter
.ping:
    mov     eax, 0x7FFFFFFF
    cmp     r9, rax
    cmova   r9, rax
    mov     [r12 + uh2.ping_ms], r9d
    mov     rcx, r8
    shr     rcx, 2
    mov     eax, 1000
    cmp     rcx, rax
    cmova   rcx, rax
    sub     r8, rcx                         ; what a connection carrying nothing may stay
    mov     ecx, [r12 + uh2.keep_ms]
    cmp     r8, rcx
    cmova   r8, rcx
    mov     [r12 + uh2.keep_ms], r8d
.open:
    xor     eax, eax
    jmp     .out
.no_control:
    mov     dword [rsp], -(HTTPASM_ERROR_PROTOCOL + HTTPASM_H3_GENERAL_PROTOCOL_ERROR)
    mov     esi, HTTPASM_H3_GENERAL_PROTOCOL_ERROR
    mov     edx, 1                          ; an application's close
    jmp     .refused
.not_h3:
    mov     dword [rsp], -EPROTO
    mov     esi, QUIC_NO_APPLICATION_PROTOCOL
    xor     edx, edx                        ; a transport's
.refused:
    lea     rdi, [r12 + uh3.side + h3c.conn]
    xor     ecx, ecx
    xor     r8d, r8d
    call    httpasm_quic_close
    mov     rdi, rbx
    mov     esi, [rsp]
    mov     edx, UH2_REFUSED
    call    ha_uh2_fail
    mov     eax, 1
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; uh3_closed: the connection ended (CLOSED: a its code, flags HTTPASM_QUIC_EF_*), as the engine hears a connection's end:
;   the idle timeout -ETIMEDOUT; a stateless reset, or the server's close, -ECONNRESET - but its CONNECTION_REFUSED (RFC 9000
;   5.2.2: a server too busy to accept) and no version in common -ECONNREFUSED; our own core's close -EPROTO: the server
;   broke QUIC's rules. (C5) Where its HTTP/3 closed an open connection, the code: -(HTTPASM_ERROR_CONNECTION_ENDED + it). TLS's alert
;   (CRYPTO_ERROR + the alert, RFC 9001 4.8) its code, -(HTTPASM_ERROR_TLS_ALERT + alert [+
;   HTTPASM_ERROR_TLS_PEER for the server's]): the next connection would meet the same, so every request on this one fails
;   with it (UH2_REFUSED), as TLS over TCP does - (C4e) and no session of the member's is offered again (ha_kept_forget).
;   In: rbx, r12, r15 = the event; called with rsp 16-aligned. Out: eax = 1 (closed). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
uh3_closed:
    mov     ecx, [r15 + httpasm_quic_event.flags]
    mov     esi, -ETIMEDOUT
    test    ecx, HTTPASM_QUIC_EF_IDLE
    jnz     uh3_lost                        ; (tail calls: the stack as this routine's caller left it)
    mov     esi, -ECONNREFUSED
    test    ecx, HTTPASM_QUIC_EF_REFUSED
    jnz     uh3_lost
    mov     esi, -ECONNRESET
    test    ecx, HTTPASM_QUIC_EF_APPLICATION
    jnz     .application
    test    ecx, HTTPASM_QUIC_EF_RESET
    jnz     uh3_lost
    mov     rax, [r15 + httpasm_quic_event.a]
    mov     rdx, rax
    sub     rdx, HTTPASM_QUIC_CRYPTO_ERROR
    cmp     rdx, 0xFF
    jbe     .alert
    mov     edi, -EPROTO
    test    ecx, HTTPASM_QUIC_EF_PEER
    cmovz   esi, edi                        ; our core closed it
    jz      uh3_lost
    mov     edi, -ECONNREFUSED
    cmp     rax, QUIC_CONNECTION_REFUSED
    cmove   esi, edi
    jmp     uh3_lost
.application:
    mov     rax, [r15 + httpasm_quic_event.a]
    mov     rdx, rax
    cmp     dword [rbx + conn.state], US_H2
    jne     .why                            ; inside the handshake the dial failed, as with a server that closes in TLS's over TCP
    CODE_ERROR rax, HTTPASM_ERROR_CONNECTION_ENDED
    mov     esi, eax
.why:
    cmp     rdx, HTTPASM_H3_VERSION_FALLBACK
    jne     uh3_lost
    test    dword [r12 + uh2.flags], UH2F_RACE
    jz      uh3_lost
    mov     r9d, esi                        ; (which the call leaves alone)
    call    ha_race_lowered                 ; (C4c) "The peer should retry over HTTP/1.1" (RFC 9114 8.1): over TCP
    mov     esi, r9d
    jmp     uh3_lost
.alert:
    lea     esi, [rdx + HTTPASM_ERROR_TLS_ALERT]
    lea     eax, [rsi + HTTPASM_ERROR_TLS_PEER]
    test    ecx, HTTPASM_QUIC_EF_PEER
    cmovnz  esi, eax                        ; the server's alert: it refused something of ours
    neg     esi
    sub     rsp, 8                          ; aligned for the calls
    mov     [rsp], esi
    mov     rdi, rbx
    call    ha_kept_forget
    mov     esi, [rsp]
    mov     rdi, rbx
    mov     edx, UH2_REFUSED
    call    ha_uh2_fail
    mov     eax, 1
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; uh3_failed: h3c.fail, what the shared code (client_quic.asm) does with a rule the server broke on its unidirectional
;   streams: the code kept, HC_FAILED set. That code reads no further once it is, and the connection closes when it
;   returned (uh3_events' .broken; not here: it still reads the shared part it was called with), so one is all there ever is.
;   In: r12 = the shared part, edi = the code. A leaf: clobbers nothing.
; -----------------------------------------------------------------------------
align 16
uh3_failed:
    or      dword [r12 + h3c.flags], HC_FAILED
    mov     [r12 - uh3.side + uh3.error], edi
    ret

; -----------------------------------------------------------------------------
; uh3_away: h3c.away: the server's GOAWAY (h3c.goaway: the first request stream it will not process, RFC 9114 5.2). The
;   requests at or past it, and the queue, go again on another connection (ha_uh2_goaway); the ones below finish here.
;   In: rbx = the connection, r12 = the shared part; called with rsp 16-aligned. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
uh3_away:
    push    r12                             ; one push: aligned for the call
    mov     rax, [r12 + h3c.goaway]
    sub     r12, uh3.side
    mov     ecx, 0xFFFFFFFF
    cmp     rax, rcx
    cmova   rax, rcx                        ; usend.h2_id is the stream + 1: the last one processed, this very number
    call    ha_uh2_goaway
    pop     r12
    ret

; -----------------------------------------------------------------------------
; uh3_conn_error: a connection error of HTTP/3's or QPACK's (RFC 9114 8; RFC 9204 6): the connection closes with the code as
;   an application's error - its CONNECTION_CLOSE sent as it closes (ha_uh3_closing) - and what it carried ends with it,
;   -(HTTPASM_ERROR_PROTOCOL + the code), or goes again where a broken connection's may.
;   In: rbx, r12, edi = the code; called with rsp 16-aligned. Out: eax = 1 (closed). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
uh3_conn_error:
    sub     rsp, 8
    mov     esi, edi
    CODE_ERROR rdi, HTTPASM_ERROR_PROTOCOL
    mov     [rsp], edi
    lea     rdi, [r12 + uh3.side + h3c.conn]
    mov     edx, 1                          ; an application's error
    xor     ecx, ecx                        ; no reason phrase
    xor     r8d, r8d
    call    httpasm_quic_close              ; (-1 when closing already: the first close stands)
    mov     rdi, rbx
    mov     esi, [rsp]
    mov     edx, UF_NONE
    call    ha_uh2_fail
    mov     eax, 1
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; ha_uh3_closing: up_close's part for an HTTP/3 connection (ha_uh2_closing, while the socket is still open): one still sound
;   says it is done - H3_NO_ERROR, an application's close (RFC 9114 5.2) -, and whatever close it has leaves once, as far as
;   the socket takes it (the closing period is the server's to keep: nothing waits here). Then it leaves the worker's heap,
;   its secrets are wiped, and the blocks that only waited for acknowledgments go: no octet of theirs is read any more.
;   In: rdi = conn. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh3_closing:function hidden (ha_uh3_closing.end - ha_uh3_closing)
align 16
ha_uh3_closing:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.h2]
    mov     rax, [rbx + conn.worker]
    mov     r13, [rax + worker.uquic]
    lea     rdi, [r12 + uh3.side + h3c.conn]
    mov     esi, HTTPASM_H3_NO_ERROR
    mov     edx, 1
    xor     ecx, ecx
    xor     r8d, r8d
    call    httpasm_quic_close              ; (-1 when closing, draining or closed already: that close stands)
    ; A train held for a full socket would stand before the close: it goes unsent.
    mov     rdi, [r12 + uh3.held]
    mov     qword [r12 + uh3.held], 0
    call    free wrt ..plt
    mov     rdi, rbx
    call    ha_uh3_flush
    mov     rdi, [r12 + uh3.held]           ; (the socket full again: the close itself held, and dropped)
    mov     qword [r12 + uh3.held], 0
    call    free wrt ..plt
    lea     rdi, [r13 + uqw.heap]
    lea     rsi, [r12 + uh3.timer]
    call    ha_heap_remove
    dec     dword [r13 + uqw.conns]
    lea     rdi, [r12 + uh3.side + h3c.conn]
    call    httpasm_quic_wipe
    mov     rdi, [r12 + uh3.session]        ; (C4e) its handshake never ended
    mov     qword [r12 + uh3.session], 0
    call    ha_kept_drop
.lingering:
    mov     rdi, [r12 + uh3.lingering]
    test    rdi, rdi
    jz      .out
    mov     rax, [rdi + uh3s.next]
    mov     [r12 + uh3.lingering], rax
    call    uh3_give
    jmp     .lingering
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_uh3_free: a closed HTTP/3 connection's block goes (ha_conn_free): its pool's blocks, then the block itself, QUIC's
;   memory with it. (Every stream's own went back to the pool as its record left: ha_uh3_leave.)
;   In: rdi = the block. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh3_free:function hidden (ha_uh3_free.end - ha_uh3_free)
align 16
ha_uh3_free:
    push    rbx                             ; one push: aligned for the calls
    mov     rbx, rdi
.block:
    mov     rdi, [rbx + uh3.blocks]
    test    rdi, rdi
    jz      .last
    mov     rax, [rdi + uh3s.next]
    mov     [rbx + uh3.blocks], rax
    call    free wrt ..plt
    jmp     .block
.last:
    mov     rdi, rbx
    pop     rbx
    jmp     free wrt ..plt                  ; (a tail call)
.end:

; -----------------------------------------------------------------------------
; ha_uh3_ping: (uh2_ping_send's place) a PING in the next packet (RFC 9000 10.1.2): ack-eliciting, so the server answers it
;   within its acknowledgment delay and both idle timers start again; anything heard ends the wait (uh3_read).
;   In: rbx, r12; called with rsp 16-aligned. Out: eax = 0. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_uh3_ping:function hidden (ha_uh3_ping.end - ha_uh3_ping)
align 16
ha_uh3_ping:
    sub     rsp, 8
    lea     rdi, [r12 + uh3.side + h3c.conn]
    call    httpasm_quic_ping               ; (refused only by a connection closing: its end is on its way)
    mov     rax, [rbx + conn.worker]
    mov     rax, [rax + worker.now_ms]
    mov     [r12 + uh2.ping_sent_ms], rax
    or      dword [r12 + uh2.flags], UH2F_PING
    xor     eax, eax
    add     rsp, 8
    ret
.end:

; -----------------------------------------------------------------------------
; ha_uh3_room: (uh2_pump) how many streams the connection may carry at once now, as the engine counts them: the open ones
;   and those QUIC lets us open - the server's MAX_STREAMS counts streams ever opened, so what is left of it is asked each
;   time -, into uh2.max_streams.
;   In: rbx, r12; called with rsp 16-aligned. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_uh3_room:function hidden (ha_uh3_room.end - ha_uh3_room)
align 16
ha_uh3_room:
    sub     rsp, 8
    lea     rdi, [r12 + uh3.side + h3c.conn]
    xor     esi, esi
    call    httpasm_quic_streams_left       ; (at most the slots of the configuration: far below 2^32)
    add     eax, [r12 + uh2.active]
    mov     [r12 + uh2.max_streams], eax
    add     rsp, 8
    ret
.end:

; =============================================================================
; Requests out: a stream's head and content, until the server acknowledged them
; =============================================================================

; -----------------------------------------------------------------------------
; uh3_take: a stream's block with room for this many octets of head frames: the pool's, a new one, or one of its own size
;   past the pool's (UH3S_LARGE) - its state zeroed.
;   In: r12, rdi = the octets; called with rsp 16-aligned. Out: rax = the block, or 0 (no memory). Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
uh3_take:
    push    r14                             ; one push: aligned for the calls
    xor     r14d, r14d                      ; its flags
    lea     rdi, [rdi + uh3s.octets]
    cmp     rdi, UH3S_BLOCK
    ja      .large
    mov     rax, [r12 + uh3.blocks]
    test    rax, rax
    jz      .new
    mov     rcx, [rax + uh3s.next]
    mov     [r12 + uh3.blocks], rcx
    jmp     .zero
.large:
    mov     r14d, UH3S_LARGE
    jmp     .allocate
.new:
    mov     edi, UH3S_BLOCK
.allocate:
    call    malloc wrt ..plt
    test    rax, rax
    jz      .out
.zero:
    mov     rdx, rax
    mov     rdi, rax
    xor     eax, eax
    mov     ecx, uh3s.octets / 8
    rep     stosq
    mov     rax, rdx
    mov     [rax + uh3s.flags], r14d
.out:
    pop     r14
    ret

; -----------------------------------------------------------------------------
; uh3_give: a stream's block is done with: the section it was gathering, the content it kept and (C4b) the blocks of its
;   copied pieces go, and the block back to the pool (or freed, when it is one of its own) - (C5) its request's head wiped
;   first where credentials are in it.
;   In: r12, rdi = the block; called with rsp 16-aligned. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
uh3_give:
    push    r14                             ; one push: aligned for the calls
    mov     r14, rdi
    mov     rdi, [r14 + uh3s.section]
    test    rdi, rdi
    jz      .kept                           ; (the usual stream has neither: two compares, no call)
    call    free wrt ..plt
.kept:
    mov     rdi, [r14 + uh3s.kept]
    test    rdi, rdi
    jz      .copies
    call    free wrt ..plt
.copies:
    mov     rdi, [r14 + uh3s.copies]
    test    rdi, rdi
    jz      .block
    mov     rax, [rdi + uh3k.next]
    mov     [r14 + uh3s.copies], rax
    call    free wrt ..plt
    jmp     .copies
.block:
    mov     rsi, [r14 + uh3s.secret]
    test    rsi, rsi
    jnz     .secret
.wiped:
    test    dword [r14 + uh3s.flags], UH3S_LARGE
    jnz     .large
    mov     rax, [r12 + uh3.blocks]
    mov     [r14 + uh3s.next], rax
    mov     [r12 + uh3.blocks], r14
    pop     r14
    ret
.large:
    mov     rdi, r14
    pop     r14
    jmp     free wrt ..plt                  ; (a tail call)
.secret:
    lea     rdi, [r14 + uh3s.octets]
    call    ha_up_wipe
    jmp     .wiped

; -----------------------------------------------------------------------------
; ha_uh3_headers: (uh2_headers_out's place, its contract) a request's field list (conn.fields) as its stream's HEADERS: a
;   new QUIC stream, the section encoded against the static table alone (RFC 9204: our encoder never inserts), its frame's
;   head written just before it, given to QUIC with the FIN when no content follows. Content whose length is known - a
;   whole body, or (C4b) an upload of a declared length - is one DATA frame: its head is written behind the section, so
;   both heads are one write, but for a content that waits for the server's 100 (usend.hold), which its frame's head waits
;   with (uh3s.data_head).
;   A list past the server's SETTINGS_MAX_FIELD_SECTION_SIZE is not sent (RFC 9114 4.2.2: a client that knows the limit
;   should not) - the request fails with PEER_FIELD_LIMIT. (C5: it was HEAD_TOO_LARGE, which says of an answer that it is too large.)
;   (C5) A request's credentials stay in the section until the server acknowledged it, for QUIC sends it again from there:
;   the block says how far they reach (uh3s.secret), and they are wiped as it is given back.
;   In: rbx = conn, r12 = its block, rdi = usend, esi = the list's records, r8d = H2_FLAG_END_STREAM (no content) or 0;
;   called with rsp 16-aligned.
;   Out: eax = 0 (usend.h2_id and .h3_stream set), or nothing sent: -ENOMEM, -(HTTPASM_ERROR_RULE + PEER_FIELD_LIMIT), or
;   -ECONNRESET - QUIC opened no stream though it said one may (ha_uh3_room): the connection is closing, its end not told
;   yet. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
HD_COUNT    equ 0       ; the list's records
HD_END      equ 4       ; END_STREAM: no content
HD_BOUND    equ 8       ; the section's bound
HD_HEAD     equ 16      ; the HEADERS frame's head as written (2 to 9 octets, room 16)
HD_FRAME    equ 40      ; four pushes + 40: aligned for the calls
align 16
global ha_uh3_headers:function hidden (ha_uh3_headers.end - ha_uh3_headers)
ha_uh3_headers:
    push    rbp
    push    r13
    push    r14
    push    r15
    sub     rsp, HD_FRAME
    mov     r13, rdi
    mov     [rsp + HD_COUNT], esi
    mov     [rsp + HD_END], r8d
    ; The list's size as the limit counts it (RFC 9114 4.2.2: each field's name, value and 32), when the server gave one.
    cmp     qword [r12 + uh3.side + h3c.peer_field_limit], -1
    je      .within
    mov     rdx, [rbx + conn.fields]
    mov     ecx, esi
    xor     eax, eax
.field:
    mov     edi, [rdx + httpasm_field.name_length]
    add     rax, rdi
    mov     edi, [rdx + httpasm_field.value_length]
    lea     rax, [rax + rdi + 32]
    add     rdx, httpasm_field_size
    dec     ecx
    jnz     .field                          ; (never empty: :method is always there)
    cmp     rax, [r12 + uh3.side + h3c.peer_field_limit]
    ja      .too_large
.within:
    mov     rdi, [rbx + conn.fields]
    mov     esi, [rsp + HD_COUNT]
    call    httpasm_qpack_encode_bound
    mov     [rsp + HD_BOUND], rax
    lea     rdi, [rax + 32]                 ; the two frame heads' room
    call    uh3_take
    test    rax, rax
    jz      .no_memory
    mov     r14, rax                        ; the stream's block
    lea     rdi, [r12 + uh3.side + h3c.conn]
    xor     esi, esi
    call    httpasm_quic_stream_open
    test    rax, rax
    js      .no_stream
    mov     [r14 + uh3s.id], rax
    lea     rdi, [r14 + uh3s.reader]
    mov     esi, HTTPASM_H3_READ_REQUEST | HTTPASM_H3_READ_FROM_SERVER
    call    httpasm_h3_reader_init
    mov     rdi, [r12 + uh3.side + h3c.encoder]
    mov     rsi, [r14 + uh3s.id]
    mov     rdx, [rbx + conn.fields]
    mov     ecx, [rsp + HD_COUNT]
    lea     r8, [r14 + uh3s.octets + 16]
    mov     r9, [rsp + HD_BOUND]
    call    httpasm_qpack_encode            ; (the bound's room, the static table: it does not fall short; and it is this connection's own:
                                            ; it refuses once its server's stream was, and that ended the connection)
    mov     rbp, rax                        ; the section's octets
    lea     rdi, [rsp + HD_HEAD]
    mov     esi, 16
    mov     edx, HTTPASM_H3_FRAME_HEADERS
    mov     rcx, rax
    call    httpasm_h3_write_head
    lea     r15, [r14 + uh3s.octets + 16]
    sub     r15, rax                        ; the frame's start: its head just before the section
    mov     rdi, r15
    lea     rsi, [rsp + HD_HEAD]
    mov     rcx, rax
    add     rbp, rax                        ; the octets so far
    rep     movsb
    test    dword [r13 + usend.stream], UST_SECRET
    jz      .plain
    lea     rax, [r15 + rbp - uh3s.octets]
    sub     rax, r14
    mov     [r14 + uh3s.secret], rax        ; (the section's end, from the block's first octet of room)
.plain:
    cmp     dword [rsp + HD_END], 0
    jne     .write
    ; Content follows. Its length known, it is one DATA frame, whose head goes with ours - or waits with the content for the
    ; server's 100 - (its octets from where they lie: ha_uh3_content); (C4b) an upload of unknown length is a DATA frame a
    ; piece, one of length 0 none. (Mutation testing: without the unknown length's test nothing changes, by luck: .upload_left
    ; is -1 then, a length no frame's head can hold, and the writer writes none.)
    mov     rcx, [r13 + usend.h2_data_left]
    test    dword [r13 + usend.stream], UST_UPLOAD
    jz      .length_known
    test    dword [r13 + usend.stream], UST_CHUNKED
    jnz     .write
    mov     rcx, [r13 + usend.upload_left]  ; (all of it: a request that goes again gave no piece back)
    test    rcx, rcx
    jz      .write
.length_known:
    lea     rdi, [r15 + rbp]
    mov     [r14 + uh3s.data_at], rdi
    mov     esi, UH3_DATA_HEAD
    xor     edx, edx                        ; HTTPASM_H3_FRAME_DATA
    call    httpasm_h3_write_head
    cmp     qword [r13 + usend.hold], 0
    jne     .held
    add     rbp, rax
    jmp     .write
.held:
    mov     [r14 + uh3s.data_head], eax
.write:
    lea     rdi, [r12 + uh3.side + h3c.conn]
    mov     rsi, [r14 + uh3s.id]
    mov     rdx, r15
    mov     rcx, rbp
    mov     r8d, [rsp + HD_END]             ; the FIN with it when no content follows
    call    httpasm_quic_stream_write       ; (a fresh stream takes its first write)
    mov     [r14 + uh3s.written], rbp
    mov     [r14 + uh3s.piece_from], rbp    ; (C4b) an upload's first piece begins here - a held one's past its frame's head
    mov     [r13 + usend.h3_stream], r14
    mov     rax, [r14 + uh3s.id]
    lea     ecx, [rax + 1]
    mov     [r13 + usend.h2_id], ecx        ; the stream's number in the engine: its ID + 1, never 0
    ; Past 2^30 requests the next one's number would not fit the engine's 32 bits: uh2_pump takes the connection for used up
    ; before (next_id past H2_MAX_WINDOW), as HTTP/2's own ids run out.
    shr     rax, 1
    add     eax, 3
    mov     [r12 + uh2.next_id], eax
    xor     eax, eax
.out:
    add     rsp, HD_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     rbp
    ret
.too_large:
    mov     eax, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_PEER_FIELD_LIMIT)
    cmp     qword [r12 + uh3.promised], -1
    je      .out
    mov     eax, -EAGAIN                    ; (C4e) the limit is a remembered one: the server's SETTINGS, on their way, may raise it
    jmp     .out
.no_memory:
    mov     eax, -ENOMEM
    jmp     .out
.no_stream:
    mov     rdi, r14
    call    uh3_give
    mov     eax, -ECONNRESET
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; ha_uh3_content: (uh2_send_data's place, its contract) a request's content given to QUIC, which sends it as its windows let it
;   and reads it again after a loss, until it is acknowledged:
;   - first the DATA frame's head a content held for the server's 100 waited with;
;   - a whole body in one write, from where it lies - the caller's memory or the record's -, with the FIN;
;   - (C4b) an upload's pieces taken and not given yet, in order, the last with the FIN: a small one copied and back to its
;     caller at once (uh3_copy), any other lent until its acknowledgment (uh3_pieces_back). One past a known length's rest,
;     or a last one short of it, fails the upload (-EMSGSIZE), as over HTTP/2. Out of pieces, the stream waits on its caller:
;     piece_take finds its connection by usend.upload_conn, and its window runs only while the server has pieces to
;     acknowledge.
;   What QUIC has no segment for (config.segments) stays, and goes in the turn of the acknowledgment that frees one.
;   In: rbx = conn, r12 = its block, rdi = usend (open, with content to go); called with rsp 16-aligned. Out: eax = 0.
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh3_content:function hidden (ha_uh3_content.end - ha_uh3_content)
align 16
ha_uh3_content:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the calls
    mov     r13, rdi
    mov     r14, [r13 + usend.h3_stream]
    test    dword [r13 + usend.stream], UST_UNWANTED
    jnz     .out                            ; an upload refused, or whose stream ended: nothing of it goes, no frame's head
    mov     ecx, [r14 + uh3s.data_head]
    test    ecx, ecx
    jz      .framed
    mov     rdx, [r14 + uh3s.data_at]
    xor     r8d, r8d
    call    uh3_write                       ; (right behind the request's head, whose segment it joins: refused only by a
    test    eax, eax                        ; connection closing)
    jnz     .out
    mov     dword [r14 + uh3s.data_head], 0
    mov     rax, [r14 + uh3s.written]
    mov     [r14 + uh3s.piece_from], rax    ; (an upload's: its first piece begins behind it)
.framed:
    test    dword [r13 + usend.stream], UST_UPLOAD
    jnz     .piece
    mov     rdx, [r13 + usend.h2_data]
    mov     rcx, [r13 + usend.h2_data_left]
    mov     r8d, 1
    call    uh3_write
    test    eax, eax
    jnz     .out
    mov     qword [r13 + usend.h2_data_left], 0
    or      dword [r13 + usend.h2_flags], UH2S_ENDED_LOCAL
    cmp     qword [r13 + usend.body], 0
    jne     .out                            ; lent: the caller's
    or      dword [r14 + uh3s.flags], UH3S_COPIED
    jmp     .out
.piece:
    ; The next piece: behind the last one QUIC still reads, or the list's first when it reads none.
    lea     rax, [r13 + usend.piece_first]
    mov     rcx, [r14 + uh3s.piece_out]
    test    rcx, rcx
    jz      .next
    lea     rax, [rcx + PIECE_NEXT]
.next:
    mov     r15, [rax]
    test    r15, r15
    jz      .starved
    mov     rcx, [r15 + httpasm_upstream_piece.length]
    test    dword [r13 + usend.stream], UST_CHUNKED
    jnz     .sized
    ; A known length holds, counted from the pieces that went back (usend.upload_left) and the ones QUIC still reads.
    mov     rax, [r13 + usend.upload_left]
    add     rax, [r14 + uh3s.piece_from]
    sub     rax, [r14 + uh3s.written]
    cmp     rcx, rax
    ja      .misfit
    je      .sized
    test    dword [r15 + httpasm_upstream_piece.flags], HTTPASM_UPSTREAM_PIECE_LAST
    jnz     .misfit
.sized:
    ; Small, and nothing lent before it - pieces go back in their order -: copied, unless the server is far behind already,
    ; or its own head went before QUIC ran out of segments (a second one would frame it twice).
    cmp     qword [r14 + uh3s.piece_out], 0
    jne     .lend
    test    dword [r14 + uh3s.flags], UH3S_FRAMED
    jnz     .lend
    cmp     rcx, UH3_COPY_PIECE
    ja      .lend
    mov     rax, [r14 + uh3s.written]
    sub     rax, [r14 + uh3s.acked]
    cmp     rax, UH3_COPY_MAX
    ja      .lend
    call    uh3_copy                        ; eax = 0: its octets went, from our copy
    test    eax, eax
    jnz     .lend                           ; no memory for a copy, or no segment: lent, or it waits
    mov     rax, [r14 + uh3s.written]
    mov     [r14 + uh3s.piece_from], rax    ; the next piece begins there
    mov     rdi, r13
    call    ha_uh2_piece_done               ; its caller's again; eax = 1: it was the last
    test    eax, eax
    jz      .piece
    or      dword [r13 + usend.h2_flags], UH2S_ENDED_LOCAL
    jmp     .out
.lend:
    mov     rcx, [r15 + httpasm_upstream_piece.length]
    test    rcx, rcx
    jz      .octets                         ; (no octets: no frame)
    test    dword [r13 + usend.stream], UST_CHUNKED
    jz      .octets
    test    dword [r14 + uh3s.flags], UH3S_FRAMED
    jnz     .octets                         ; its head went in an earlier turn
    lea     rdi, [r15 + PIECE_DATA_HEAD]
    mov     esi, UH3_DATA_HEAD
    xor     edx, edx                        ; HTTPASM_H3_FRAME_DATA
    call    httpasm_h3_write_head
    mov     [r15 + PIECE_DATA_SIZE], al
    lea     rdx, [r15 + PIECE_DATA_HEAD]
    mov     ecx, eax
    xor     r8d, r8d
    call    uh3_write
    test    eax, eax
    jnz     .out
    or      dword [r14 + uh3s.flags], UH3S_FRAMED
.octets:
    mov     rdx, [r15 + httpasm_upstream_piece.octets]
    mov     rcx, [r15 + httpasm_upstream_piece.length]
    mov     r8d, [r15 + httpasm_upstream_piece.flags]
    and     r8d, HTTPASM_UPSTREAM_PIECE_LAST
    mov     rax, rcx
    or      rax, r8
    jz      .given                          ; neither octets nor the end: nothing to write
    call    uh3_write
    test    eax, eax
    jnz     .out
.given:
    and     dword [r14 + uh3s.flags], ~UH3S_FRAMED
    mov     [r14 + uh3s.piece_out], r15
    test    dword [r15 + httpasm_upstream_piece.flags], HTTPASM_UPSTREAM_PIECE_LAST
    jz      .piece
    or      dword [r13 + usend.h2_flags], UH2S_ENDED_LOCAL
    jmp     .settled
.starved:
    or      dword [r13 + usend.h2_flags], UH2S_STARVED
    mov     [r13 + usend.upload_conn], rbx
.settled:
    mov     rdi, r13
    mov     rsi, [r14 + uh3s.acked]
    call    uh3_pieces_back                 ; (one with no octets waits for no acknowledgment)
    jmp     .out
.misfit:
    mov     rdi, r13
    mov     esi, H2_CANCEL
    mov     edx, -EMSGSIZE
    call    ha_uh2_stream_error             ; (its pieces back with the error, then head(): ha_uh2_end)
.out:
    xor     eax, eax
    pop     r15
    pop     r14
    pop     r13
    ret
.end:

; -----------------------------------------------------------------------------
; uh3_write: octets given to QUIC on a request's stream, and counted.
;   In: r12, r14 = the stream's state, rdx = the octets, rcx = their count, r8d = nonzero for the FIN with them (then the
;   count may be 0); called with rsp 16-aligned. Out: eax = 0, or -1 - QUIC has no segment free, or the connection is
;   closing -, nothing taken. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
uh3_write:
    push    rcx                             ; one push: aligned for the call
    lea     rdi, [r12 + uh3.side + h3c.conn]
    mov     rsi, [r14 + uh3s.id]
    call    httpasm_quic_stream_write
    pop     rcx
    test    eax, eax
    jnz     .out
    add     [r14 + uh3s.written], rcx
.out:
    ret

; -----------------------------------------------------------------------------
; uh3_copy: (C4b) a small piece's octets - with a DATA head before them when the length is unknown - copied behind the ones
;   before, into the stream's last block or a new one, and given to QUIC from there, the FIN with the last piece's. Pieces
;   copied in a row are one segment of QUIC's, for they lie in a row (httpasm_quic_stream_write). A piece of no octets
;   needs no copy: the FIN alone, or nothing.
;   In: r12, r13 = usend, r14 = the stream's state, r15 = the piece (UH3_COPY_PIECE octets at most); called with rsp
;   16-aligned. Out: eax = 0, or nonzero: nothing written (no memory, or QUIC took nothing). Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
CP_BLOCK    equ 0
CP_COUNT    equ 8       ; the octets, their DATA head counted
CP_FRAME    equ 24      ; + 24: aligned for the calls
align 16
uh3_copy:
    sub     rsp, CP_FRAME
    mov     rcx, [r15 + httpasm_upstream_piece.length]
    test    rcx, rcx
    jz      .empty
    ; Room for the octets and a head: the last block's, or a new one's.
    mov     rax, [r14 + uh3s.copies_last]
    test    rax, rax
    jz      .new
    mov     edx, [rax + uh3k.used]
    lea     rdx, [rdx + rcx + UH3_DATA_HEAD]
    cmp     rdx, UH3_COPY_ROOM
    jbe     .room
.new:
    mov     edi, uh3k.octets + UH3_COPY_ROOM
    call    malloc wrt ..plt
    test    rax, rax
    jz      .refused
    xor     ecx, ecx
    mov     [rax + uh3k.next], rcx
    mov     [rax + uh3k.end], rcx
    mov     [rax + uh3k.used], ecx
    mov     rdx, [r14 + uh3s.copies_last]
    test    rdx, rdx
    jz      .first
    mov     [rdx + uh3k.next], rax
    jmp     .linked
.first:
    mov     [r14 + uh3s.copies], rax
.linked:
    mov     [r14 + uh3s.copies_last], rax
.room:
    mov     [rsp + CP_BLOCK], rax
    mov     edx, [rax + uh3k.used]
    lea     rdi, [rax + uh3k.octets + rdx]
    xor     eax, eax                        ; no head: the octets of the one frame its length began
    test    dword [r13 + usend.stream], UST_CHUNKED
    jz      .octets
    mov     esi, UH3_DATA_HEAD
    xor     edx, edx                        ; HTTPASM_H3_FRAME_DATA
    mov     rcx, [r15 + httpasm_upstream_piece.length]
    call    httpasm_h3_write_head
.octets:
    mov     rcx, [r15 + httpasm_upstream_piece.length]
    lea     rdx, [rax + rcx]
    mov     [rsp + CP_COUNT], rdx
    mov     r8, [rsp + CP_BLOCK]
    mov     edi, [r8 + uh3k.used]
    lea     rdx, [r8 + uh3k.octets + rdi]   ; where these begin
    lea     rdi, [rdx + rax]
    mov     rsi, [r15 + httpasm_upstream_piece.octets]
    rep     movsb
    mov     rcx, [rsp + CP_COUNT]
    mov     r8d, [r15 + httpasm_upstream_piece.flags]
    and     r8d, HTTPASM_UPSTREAM_PIECE_LAST
    call    uh3_write
    test    eax, eax
    jnz     .out
    mov     r8, [rsp + CP_BLOCK]
    mov     ecx, [rsp + CP_COUNT]
    add     [r8 + uh3k.used], ecx
    mov     rcx, [r14 + uh3s.written]
    mov     [r8 + uh3k.end], rcx
    jmp     .out
.empty:
    xor     eax, eax
    mov     r8d, [r15 + httpasm_upstream_piece.flags]
    and     r8d, HTTPASM_UPSTREAM_PIECE_LAST
    jz      .out
    xor     edx, edx
    call    uh3_write
    jmp     .out
.refused:
    mov     eax, -1
.out:
    add     rsp, CP_FRAME
    ret

; -----------------------------------------------------------------------------
; uh3_pieces_back: (C4b) the pieces QUIC reads no more go back to their caller, in order (on_sent, 0: ha_uh2_piece_done) -
;   those whose octets, their DATA head counted, all lie before an offset: what the server acknowledged, or all that was
;   written once a copy took their place (ha_uh3_own) -, and the blocks of copied pieces acknowledged whole are done with:
;   freed, or the last one empty again. A piece of no octets waits for nothing. Then a stream out of pieces and with none
;   lent waits on its caller alone: no window of its runs, unless its answer began (its reader's state times it then).
;   In: rbx, r12, rdi = usend (an upload's, its stream open), rsi = the offset; called with rsp 16-aligned. Clobbers the
;   caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh3_pieces_back:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the calls
    mov     r13, rdi
    mov     r14, [r13 + usend.h3_stream]
    mov     r15, rsi
.piece:
    cmp     qword [r14 + uh3s.piece_out], 0
    je      .copies
    mov     rsi, [r13 + usend.piece_first]
    mov     rax, [rsi + httpasm_upstream_piece.length]
    test    rax, rax
    jz      .back
    test    dword [r13 + usend.stream], UST_CHUNKED
    jz      .sized
    movzx   ecx, byte [rsi + PIECE_DATA_SIZE]
    add     rax, rcx
.sized:
    add     rax, [r14 + uh3s.piece_from]    ; its end
    cmp     rax, r15
    ja      .copies                         ; not all of it: nor any behind it
    mov     [r14 + uh3s.piece_from], rax
.back:
    cmp     rsi, [r14 + uh3s.piece_out]
    jne     .others
    mov     qword [r14 + uh3s.piece_out], 0 ; it was the last one lent
.others:
    mov     rdi, r13
    call    ha_uh2_piece_done
    jmp     .piece
.copies:
    mov     rdi, [r14 + uh3s.copies]
    test    rdi, rdi
    jz      .waits
    cmp     [rdi + uh3k.end], r15
    ja      .waits
    mov     rax, [rdi + uh3k.next]
    test    rax, rax
    jz      .empty
    mov     [r14 + uh3s.copies], rax
    call    free wrt ..plt
    jmp     .copies
.empty:
    ; The last: the next small pieces' again. (Mutation testing: without it that block is freed once a new one follows it - an
    ; allocation for each 16 KiB of small pieces, nothing else.)
    mov     dword [rdi + uh3k.used], 0
.waits:
    test    dword [r13 + usend.h2_flags], UH2S_STARVED
    jz      .out
    cmp     qword [r14 + uh3s.piece_out], 0
    jne     .out
    test    dword [r13 + usend.h2_flags], UH2S_FINAL
    jnz     .out
    mov     rdi, r13
    call    ha_uh2_untime
.out:
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; uh3_state: the state of one of our request streams, wherever it is: its request's (open), or lingering.
;   In: rbx, r12, rdi = the QUIC stream. Out: rax = its struc uh3s, or 0 (no octet of it is awaited any more), rdx = its
;   usend, or 0 when it lingers, rcx = the link that names it on the lingering list. Clobbers rsi, rdi.
; -----------------------------------------------------------------------------
align 16
uh3_state:
    mov     rsi, rdi
    lea     edi, [rdi + 1]
    call    ha_uh2_find
    mov     rdx, rax
    test    rax, rax
    jz      .lingering
    mov     rax, [rax + usend.h3_stream]
    ret
.lingering:
    lea     rcx, [r12 + uh3.lingering]
.next:
    mov     rax, [rcx]
    test    rax, rax
    jz      .out
    cmp     [rax + uh3s.id], rsi
    je      .out
    lea     rcx, [rax + uh3s.next]
    jmp     .next
.out:
    ret

; -----------------------------------------------------------------------------
; uh3_acked: the server acknowledged a stream's first b octets (ACKED; EF_FIN: the FIN too, our side done). An open
;   request's window runs from now while some are still to go - the server is taking its content, as an HTTP/2 WINDOW_UPDATE
;   says -, and (C4b) an upload's pieces among them go back to their caller; a lingering stream's block goes once all are, (C5) and
;   each acknowledgment of one is counted: the window of a connection with no stream open begins anew with it (uh2_timer).
;   In: rbx, r12, r15 = the event; called with rsp 16-aligned. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
uh3_acked:
    sub     rsp, 8
    mov     rdi, [r15 + httpasm_quic_event.a]
    call    uh3_state
    test    rax, rax
    jz      .out                            ; our control stream's, or a stream reset since
    mov     rsi, [r15 + httpasm_quic_event.b]
    mov     [rax + uh3s.acked], rsi
    test    dword [r15 + httpasm_quic_event.flags], HTTPASM_QUIC_EF_FIN
    jz      .more
    or      dword [rax + uh3s.flags], UH3S_SENT
    test    rdx, rdx
    jnz     .open
    mov     rdi, [rax + uh3s.next]
    mov     [rcx], rdi                      ; off the lingering list
    mov     rdi, rax
    call    uh3_give
.lingering:
    inc     qword [r12 + uh2.left]
    jmp     .out
.more:
    test    rdx, rdx
    jz      .lingering
    mov     rdi, rdx
    call    ha_uh2_touch                    ; (keeps rdi, not rdx)
    mov     rdx, rdi
.open:
    test    dword [rdx + usend.stream], UST_UPLOAD
    jz      .out
    mov     rdi, rdx
    mov     rsi, [r15 + httpasm_quic_event.b]
    call    uh3_pieces_back
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; ha_uh3_own: a request's content is about to leave its caller's memory or its record's - head() gives a lent body back
;   (uh2_stream_head), an answer's end frees the record (uh3_finish): what QUIC may still read of it moves to the stream's
;   block first. A copied body's octets (the record's .bytes) go with it as they are - (C5) but for the head before them, which is
;   wiped now where it holds credentials: the record's mark of them does not go along -; a lent one's rest is copied, and the
;   stream reads the copy (httpasm_quic_stream_detach). Nothing to do when all of it was acknowledged, or the side was reset -
;   nor (C4b) for an upload, whose pieces are lent past head() and settled at the answer's end alone (uh3_finish).
;   In: rbx, r12, rdi = usend (open); called with rsp 16-aligned. Out: eax = 0, or -ENOMEM (nothing changed). Clobbers the
;   caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh3_own:function hidden (ha_uh3_own.end - ha_uh3_own)
align 16
ha_uh3_own:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the calls
    mov     r13, rdi
    mov     r14, [r13 + usend.h3_stream]
    test    dword [r14 + uh3s.flags], UH3S_SENT
    jnz     .owned
    mov     r15, [r14 + uh3s.written]
    sub     r15, [r14 + uh3s.acked]
    jz      .owned                          ; (the FIN alone awaited: it has no octets)
    test    dword [r14 + uh3s.flags], UH3S_COPIED
    jnz     .copied
    cmp     qword [r13 + usend.body], 0
    je      .owned                          ; no content but the head, which is the block's - or an upload's
    call    uh3_detach
    jmp     .out
.copied:
    and     dword [r14 + uh3s.flags], ~UH3S_COPIED
    test    dword [r13 + usend.stream], UST_SECRET
    jz      .unmarked
    mov     rdi, r13                        ; (QUIC reads the section, encoded from that head long ago, and the body behind it)
    call    ha_up_unsecret
.unmarked:
    mov     rax, [r13 + usend.bytes]
    mov     [r14 + uh3s.kept], rax
    mov     qword [r13 + usend.bytes], 0    ; the block's now
.owned:
    xor     eax, eax
.out:
    pop     r15
    pop     r14
    pop     r13
    ret
.end:

; -----------------------------------------------------------------------------
; uh3_detach: what a stream still has unacknowledged is copied into a block the stream's state keeps (uh3s.kept), and QUIC
;   reads the copy from now on: every buffer lent to the stream is its caller's again.
;   In: r12, r14 = the stream's state (.kept 0), r15 = the octets (> 0: written less acknowledged); called with rsp
;   16-aligned. Out: eax = 0, or -ENOMEM (nothing changed). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
uh3_detach:
    sub     rsp, 8
    mov     rdi, r15
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [r14 + uh3s.kept], rax
    lea     rdi, [r12 + uh3.side + h3c.conn]
    mov     rsi, [r14 + uh3s.id]
    mov     rdx, rax
    mov     rcx, r15
    call    httpasm_quic_stream_detach      ; (the count is the core's own: it fits; refused by a connection closing, which
    xor     eax, eax                        ; reads nothing any more)
    add     rsp, 8
    ret
.no_memory:
    mov     eax, -ENOMEM
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; uh3_finish: a stream's answer is about to end (its FIN came, everything before it read): what its request still has on the
;   way is settled first, for the engine's routines free the record. All given to QUIC: up to UH3_KEEP octets not
;   acknowledged yet are kept for their acknowledgment (ha_uh3_own) and the stream lingers - RFC 9114 4.1 asks a client whose
;   request was not aborted to go on sending it; more, or no memory to keep them, are cancelled: UH2S_ENDED_LOCAL goes, and
;   the engine resets our side with H3_REQUEST_CANCELLED, as it does for content never given to QUIC. (C4b) An upload's
;   pieces still lent are copied the same way and go back, sent (on_sent, 0); cancelled, they go back -ECANCELED.
;   In: rbx, r12, rdi = usend (open); called with rsp 16-aligned. Clobbers the caller-saved registers but rdi.
; -----------------------------------------------------------------------------
align 16
uh3_finish:
    test    dword [rdi + usend.h2_flags], UH2S_ENDED_LOCAL
    jz      .out
    mov     rax, [rdi + usend.h3_stream]
    test    dword [rax + uh3s.flags], UH3S_SENT
    jnz     .out                            ; the usual end: the answer came with the request's last acknowledgment
    mov     rcx, [rax + uh3s.written]
    sub     rcx, [rax + uh3s.acked]
    cmp     rcx, UH3_KEEP
    ja      .cancel
    cmp     qword [rax + uh3s.piece_out], 0
    jne     .pieces
    push    rdi                             ; one push: aligned for the call
    call    ha_uh3_own
    pop     rdi
    test    eax, eax
    jz      .out
.cancel:
    and     dword [rdi + usend.h2_flags], ~UH2S_ENDED_LOCAL
.out:
    ret
.pieces:
    push    r14
    push    r15
    push    rdi                             ; three pushes: aligned for the calls
    mov     r14, rax
    mov     r15, rcx
    call    uh3_detach
    test    eax, eax
    jnz     .kept_none
    mov     rdi, [rsp]
    mov     rsi, [r14 + uh3s.written]
    call    uh3_pieces_back                 ; all of them: QUIC reads the copy
    pop     rdi
    pop     r15
    pop     r14
    ret
.kept_none:
    pop     rdi
    pop     r15
    pop     r14
    jmp     .cancel

; -----------------------------------------------------------------------------
; ha_uh3_control: (uh2_control's place, its contract) the engine ends a stream - RST_STREAM in HTTP/2: over QUIC both its
;   sides end, ours with RESET_STREAM and the server's with STOP_SENDING (RFC 9114 4.1.1), with HTTP/3's code for HTTP/2's:
;   CANCEL is H3_REQUEST_CANCELLED, PROTOCOL_ERROR - a malformed answer - H3_MESSAGE_ERROR, any other H3_INTERNAL_ERROR
;   (INTERNAL_ERROR: no memory of ours). Each side already over refuses its own quietly. No octet of the request is QUIC's
;   any more: a lingering stream's block goes, an open one's with its record.
;   In: rbx = conn, edi = H2_RST_STREAM (the engine writes no other frame for an HTTP/3 connection), esi = the stream's
;   usend.h2_id, edx = HTTP/2's code; called with rsp 16-aligned. Out: eax = 0. Clobbers the caller-saved registers. Keeps
;   rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh3_control:function hidden (ha_uh3_control.end - ha_uh3_control)
align 16
ha_uh3_control:
    push    r12
    push    r14
    push    r15                             ; three pushes: aligned for the calls
    mov     r12, [rbx + UPX + upx.h2]
    lea     r14d, [rsi - 1]                 ; the QUIC stream
    mov     r15d, HTTPASM_H3_INTERNAL_ERROR
    mov     eax, HTTPASM_H3_REQUEST_CANCELLED
    cmp     edx, H2_CANCEL
    cmove   r15d, eax
    mov     eax, HTTPASM_H3_MESSAGE_ERROR
    cmp     edx, H2_PROTOCOL_ERROR
    cmove   r15d, eax
    call    uh3_abandon
    xor     eax, eax
    pop     r15
    pop     r14
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; uh3_abandon: a request stream's two sides ended with an HTTP/3 code, and what QUIC read of it given back: the stream's
;   state says so (UH3S_SENT), or goes when it only lingered.
;   In: rbx, r12, r14 = the stream, r15 = the code; called with rsp 16-aligned less the return address, as any routine.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
uh3_abandon:
    sub     rsp, 8
    lea     rdi, [r12 + uh3.side + h3c.conn]
    mov     rsi, r14
    mov     rdx, r15
    call    httpasm_quic_stream_reset
    lea     rdi, [r12 + uh3.side + h3c.conn]
    mov     rsi, r14
    mov     rdx, r15
    call    httpasm_quic_stream_stop
    mov     rdi, r14
    call    uh3_state
    test    rax, rax
    jz      .out
    or      dword [rax + uh3s.flags], UH3S_SENT
    test    rdx, rdx
    jnz     .out
    mov     rdi, [rax + uh3s.next]
    mov     [rcx], rdi                      ; off the lingering list
    mov     rdi, rax
    call    uh3_give
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; ha_uh3_leave: a request's stream leaves its connection (uh2_unlink), or its record outlives a connection that closed
;   (uh2_release, uh2_detach): its state leaves the record. What came on the stream and was not told consumed is told now -
;   its reader has it, or no one will -, which lets QUIC's slot go; the block goes back to the pool, or lingers while the
;   server has octets of the request to acknowledge.
;   In: rdi = usend (.h3_stream set, .h2_conn its connection); called with rsp 16-aligned less the return address. Clobbers
;   the caller-saved registers but rdi. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh3_leave:function hidden (ha_uh3_leave.end - ha_uh3_leave)
align 16
ha_uh3_leave:
    push    rbx
    push    r12
    push    r14
    push    rdi
    sub     rsp, 8                          ; four pushes + 8: aligned for the calls
    mov     r14, [rdi + usend.h3_stream]
    mov     qword [rdi + usend.h3_stream], 0
    mov     rbx, [rdi + usend.h2_conn]
    mov     r12, [rbx + UPX + upx.h2]
    test    dword [rbx + conn.flags], C_CLOSED | C_ZOMBIE
    jnz     .done                           ; QUIC reads nothing of a closed connection's
    mov     rdx, [r14 + uh3s.received]
    sub     rdx, [r14 + uh3s.told]
    jz      .told
    lea     rdi, [r12 + uh3.side + h3c.conn]
    mov     rsi, [r14 + uh3s.id]
    call    httpasm_quic_stream_consumed    ; (a side reset or stopped: counted already)
.told:
    test    dword [r14 + uh3s.flags], UH3S_SENT
    jnz     .done
    mov     rax, [r12 + uh3.lingering]
    mov     [r14 + uh3s.next], rax
    mov     [r12 + uh3.lingering], r14
    jmp     .out
.done:
    mov     rdi, r14
    call    uh3_give
.out:
    add     rsp, 8
    pop     rdi
    pop     r14
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; uh3_stopped: the server asked one of our request streams to stop (STOP_SENDING: the core reset our side already and gave
;   its buffers back): nothing more of the request goes - a content still held for the server's 100 never does, an upload's
;   pieces come back -, and the answer may still come: RFC 9114 4.1 lets a server answer early and stop the rest with
;   H3_NO_ERROR, and forbids discarding that answer. (C4b) A server that rejects a request unprocessed stops both its
;   directions, with H3_REQUEST_REJECTED (RFC 9114 4.1.1), and either may be read first: its STOP_SENDING gives no piece
;   back, for with none back the upload goes again at the reset (uh3_reset). Whatever the stream waited on before - an
;   upload out of pieces waits on its caller, with no window -, it waits on the server from now, unless its answer began
;   (its reader's state times it then). No acknowledgment is told of a side that was reset, so nothing looks at the pieces
;   that were out (uh3s.piece_out) again.
;   In: rbx, r12, r15 = the event; called with rsp 16-aligned. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
uh3_stopped:
    push    r14                             ; one push: aligned for the calls
    mov     rdi, [r15 + httpasm_quic_event.a]
    call    uh3_state
    test    rax, rax
    jz      .out
    or      dword [rax + uh3s.flags], UH3S_SENT
    test    rdx, rdx
    jz      .lingering
    mov     r14, rdx
    test    dword [r14 + usend.h2_flags], UH2S_EXPECT
    jz      .content
    mov     rdi, r14
    call    ha_uh2_refuse
.content:
    or      dword [r14 + usend.h2_flags], UH2S_ENDED_LOCAL
    mov     qword [r14 + usend.h2_data_left], 0
    test    dword [r14 + usend.h2_flags], UH2S_FINAL
    jnz     .upload
    mov     rdi, r14
    call    ha_uh2_time
.upload:
    test    dword [r14 + usend.stream], UST_UPLOAD
    jz      .out
    cmp     qword [r15 + httpasm_quic_event.b], HTTPASM_H3_REQUEST_REJECTED
    je      .out
    mov     rdi, r14
    mov     esi, -ECANCELED
    call    ha_uh2_upload_stop
    jmp     .out
.lingering:
    mov     rdi, [rax + uh3s.next]
    mov     [rcx], rdi
    mov     rdi, rax
    call    uh3_give
.out:
    pop     r14
    ret

; -----------------------------------------------------------------------------
; uh3_reset: the server reset an answer (STREAM_RESET: b its code). Our side ends too (H3_REQUEST_CANCELLED: nothing of the
;   request is wanted now), and the request ends with that code, -(HTTPASM_ERROR_STREAM_RESET + it) - but one the server says it did not process
;   (H3_REQUEST_REJECTED, RFC 9114 4.1.1) goes again, (C5) a few times, unless its answer began or a piece of its
;   upload went back, which ends -EAGAIN: REFUSED_STREAM's rule (uh2_rst). (C4c) So does one it would serve over a lower version alone (H3_VERSION_FALLBACK),
;   to a raced member: over TCP. (C5) Where the member has none, and no answer began, it ends -HTTPASM_ERROR_HTTP11_REQUIRED.
;   In: rbx, r12, r15 = the event; called with rsp 16-aligned. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
uh3_reset:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the calls
    mov     r14, [r15 + httpasm_quic_event.a]
    mov     r13, [r15 + httpasm_quic_event.b]   ; the code
    lea     edi, [r14 + 1]
    call    ha_uh2_find
    test    rax, rax
    jz      .out                            ; its request ended already
    push    rax
    sub     rsp, 8                          ; aligned
    mov     r15d, HTTPASM_H3_REQUEST_CANCELLED
    call    uh3_abandon
    add     rsp, 8
    pop     r15                             ; the usend
    mov     rdi, r15
    call    ha_uh2_unlink
    cmp     r13, HTTPASM_H3_REQUEST_REJECTED
    je      .again
    ; (C4c) "The requested operation cannot be served over HTTP/3. The peer should retry over HTTP/1.1" (RFC 9114 8.1): over
    ; TCP, where the member has it.
    cmp     r13, HTTPASM_H3_VERSION_FALLBACK
    jne     .ends
    test    dword [r12 + uh2.flags], UH2F_RACE
    jz      .ends
    lock or dword [r15 + usend.stream], UST_LOWER
.again:
    test    dword [r15 + usend.h2_flags], UH2S_FINAL
    jnz     .ends
    test    dword [r15 + usend.stream], UST_PIECED
    jnz     .pieced
    mov     rdi, [rbx + UPX + upx.pool]
    mov     rsi, r15
    cmp     r13, HTTPASM_H3_REQUEST_REJECTED
    je      .rejected
    mov     rax, [rdi + upool.worker]       ; (C5) its try window begins anew there, however long this server took to say so
    mov     rax, [rax + worker.now_ms]
    mov     [rsi + usend.started], rax
    mov     edx, -ECONNRESET
    call    ha_uh2_retry                    ; (to TCP, once: nothing to count)
    jmp     .out
.rejected:
    call    ha_uh2_unserved
    jmp     .out
.pieced:
    ; (C5) Its caller alone can send it again, and hears that it may: as it is, or over a lower version (.ends).
    mov     rdi, r15
    mov     esi, -EAGAIN
    cmp     r13, HTTPASM_H3_REQUEST_REJECTED
    je      .code_known
.ends:
    mov     rdi, r15
    cmp     r13, HTTPASM_H3_VERSION_FALLBACK
    jne     .code
    mov     esi, -HTTPASM_ERROR_HTTP11_REQUIRED
    test    dword [r15 + usend.h2_flags], UH2S_FINAL
    jz      .code_known
.code:
    CODE_ERROR r13, HTTPASM_ERROR_STREAM_RESET
    mov     esi, r13d
.code_known:
    call    ha_uh2_end
.out:
    pop     r15
    pop     r14
    pop     r13
    ret

; =============================================================================
; Answers in: a stream's octets, frame by frame
; =============================================================================

; -----------------------------------------------------------------------------
; ha_uh3_grant: (uh2_stream_grant's place, its contract) the octets a streamed body's reader took (usend.h2_unacked) told to
;   QUIC as consumed once uh3.grant of them were: it moves the stream's window itself (MAX_STREAM_DATA at half a window).
;   In: rbx, r12, rdi = usend (open, not paused); called with rsp 16-aligned. Out: eax = 0. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
global ha_uh3_grant:function hidden (ha_uh3_grant.end - ha_uh3_grant)
align 16
ha_uh3_grant:
    mov     edx, [rdi + usend.h2_unacked]
    cmp     edx, [r12 + uh3.grant]
    jb      .out
    mov     dword [rdi + usend.h2_unacked], 0
    mov     rax, [rdi + usend.h3_stream]
    add     [rax + uh3s.told], rdx
    mov     rsi, [rax + uh3s.id]
    lea     rdi, [r12 + uh3.side + h3c.conn]
    sub     rsp, 8                          ; aligned for the call
    call    httpasm_quic_stream_consumed
    add     rsp, 8
.out:
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; uh3_stream: octets of an answer (a STREAM event on one of our request streams), through its stream's reader: HEADERS'
;   section decoded where it lies when this event holds it whole, else gathered (uh3_section takes it); DATA to the answer's
;   body (uh3_data); a PUSH_PROMISE, which no MAX_PUSH_ID of ours allowed, H3_ID_ERROR; frames out of HTTP/3's order - DATA
;   before the final head, anything after the trailers - H3_FRAME_UNEXPECTED (RFC 9114 4.1), and a frame the reader refuses
;   its own code: each the connection's end. The FIN ends the answer: inside a frame H3_FRAME_ERROR (7.1); before a final
;   head the request ends -ECONNRESET, unanswered; else the answer is whole.
;   Every octet is counted (uh3s.received) and told consumed: frames' heads, sections and a body held whole at once, a
;   streamed body's as its reader takes them (ha_uh3_grant). A stream whose request ended already is only counted.
;   In: rbx, r12, r13, r15 = the event; called with rsp 16-aligned. Out: eax = 0 (open), 1 (the connection closed).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
ST_USEND    equ 0       ; its request's record
ST_TELL     equ 8       ; this event's octets to tell consumed at its end
ST_DATA     equ 16      ; a DATA payload's octets in the event
ST_SIZE     equ 24      ; their count
ST_SECTION  equ 32      ; a gathered section's room while it is decoded, or 0: freed after
ST_FRAME    equ 40      ; two pushes + 40: aligned for the calls
align 16
uh3_stream:
    push    rbp
    push    r14
    sub     rsp, ST_FRAME
    mov     rbp, [r15 + httpasm_quic_event.length]  ; the octets left
    mov     r14, [r15 + httpasm_quic_event.data]    ; the next one
    mov     qword [rsp + ST_SECTION], 0
    mov     edi, [r15 + httpasm_quic_event.a]
    inc     edi
    call    ha_uh2_find
    test    rax, rax
    jz      .stray
    mov     [rsp + ST_USEND], rax
    mov     [rsp + ST_TELL], rbp
    mov     rcx, [rax + usend.h3_stream]
    add     [rcx + uh3s.received], rbp
    mov     rdi, rax
    call    ha_uh2_touch                    ; its window from now, when it waits on the server
.read:
    mov     rax, [rsp + ST_USEND]
    mov     rdi, [rax + usend.h3_stream]
    add     rdi, uh3s.reader
    mov     rsi, r14
    mov     rdx, rbp
    lea     rcx, [r13 + uqw.h3event]
    call    httpasm_h3_read
    test    rax, rax
    js      .broken
    add     r14, rax
    sub     rbp, rax
    mov     rdi, [rsp + ST_USEND]
    mov     r8, [rdi + usend.h3_stream]
    mov     eax, [r13 + uqw.h3event + httpasm_h3_event.event]
    cmp     eax, HTTPASM_H3_EVENT_PAYLOAD
    je      .payload
    cmp     eax, HTTPASM_H3_EVENT_FRAME
    je      .frame
    cmp     eax, HTTPASM_H3_EVENT_NONE
    je      .taken
    ; END (a request stream reports no SETTING or STREAM): only an empty HEADERS still waits for its section here - a whole
    ; one was taken with its last octet.
    test    dword [r8 + uh3s.flags], UH3S_SECTION
    jz      .read
    mov     rsi, r14
    xor     edx, edx
    jmp     .section
.frame:
    mov     rcx, [r13 + uqw.h3event + httpasm_h3_event.type]
    mov     rdx, [r13 + uqw.h3event + httpasm_h3_event.value]
    cmp     rcx, HTTPASM_H3_FRAME_DATA
    je      .data
    cmp     rcx, HTTPASM_H3_FRAME_HEADERS
    je      .headers
    mov     edi, HTTPASM_H3_ID_ERROR        ; PUSH_PROMISE, the one frame left the reader reports here (RFC 9114 7.2.5)
    jmp     .connection_error
.data:
    test    dword [rdi + usend.h2_flags], UH2S_FINAL
    jz      .unexpected                     ; before the final head
    test    dword [r8 + uh3s.flags], UH3S_TRAILERS
    jz      .read
.unexpected:
    mov     edi, HTTPASM_H3_FRAME_UNEXPECTED
    jmp     .connection_error
.headers:
    test    dword [r8 + uh3s.flags], UH3S_TRAILERS
    jnz     .unexpected                     ; nothing follows the trailers
    cmp     rdx, UH3_SECTION
    ja      .head_too_large
    or      dword [r8 + uh3s.flags], UH3S_SECTION
    mov     [r8 + uh3s.section_length], rdx
    mov     qword [r8 + uh3s.gathered], 0
    jmp     .read
.payload:
    mov     rsi, [r13 + uqw.h3event + httpasm_h3_event.data]
    mov     rdx, [r13 + uqw.h3event + httpasm_h3_event.size]
    test    dword [r8 + uh3s.flags], UH3S_SECTION
    jz      .body
    mov     rcx, [r8 + uh3s.gathered]
    add     rcx, rdx
    cmp     rcx, [r8 + uh3s.section_length]
    jne     .gather                         ; more of it to come
    cmp     qword [r8 + uh3s.gathered], 0
    je      .section                        ; whole in this event: decoded where it lies
.gather:
    ; Its room at its frame's length (UH3_SECTION at most), on its first octets.
    mov     [rsp + ST_DATA], rsi
    mov     [rsp + ST_SIZE], rdx
    cmp     qword [r8 + uh3s.section], 0
    jne     .copy
    mov     rdi, [r8 + uh3s.section_length]
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     rdi, [rsp + ST_USEND]
    mov     r8, [rdi + usend.h3_stream]
    mov     [r8 + uh3s.section], rax
.copy:
    mov     rdi, [r8 + uh3s.section]
    add     rdi, [r8 + uh3s.gathered]
    mov     rsi, [rsp + ST_DATA]
    mov     rcx, [rsp + ST_SIZE]
    add     [r8 + uh3s.gathered], rcx
    rep     movsb
    mov     rdx, [r8 + uh3s.gathered]
    cmp     rdx, [r8 + uh3s.section_length]
    jne     .read
    ; Whole: its room is this section's alone (the next one may be larger), and the stream may be gone once it was read.
    mov     rsi, [r8 + uh3s.section]
    mov     qword [r8 + uh3s.section], 0
    mov     [rsp + ST_SECTION], rsi
    mov     rdi, [rsp + ST_USEND]
.section:
    and     dword [r8 + uh3s.flags], ~UH3S_SECTION
    call    uh3_section                     ; eax = 0 (the stream goes on), 1 (it is gone), 2 (the connection closed)
    mov     [rsp + ST_SIZE], rax
    mov     rdi, [rsp + ST_SECTION]
    test    rdi, rdi
    jz      .section_read
    mov     qword [rsp + ST_SECTION], 0
    call    free wrt ..plt
.section_read:
    mov     eax, [rsp + ST_SIZE]
    test    eax, eax
    jz      .read
    dec     eax
    jmp     .out
.body:
    ; A streamed body's octets are told as its reader takes them.
    test    dword [rdi + usend.stream], UST_HEAD
    jz      .last
    sub     [rsp + ST_TELL], rdx
.last:
    ; The body's last octets, when the event ends with them, its FIN with it and the frame whole (the reader says END, and
    ; that the stream may end here): the answer ends in the same call.
    xor     ecx, ecx
    test    rbp, rbp
    jnz     .deliver
    test    dword [r15 + httpasm_quic_event.flags], HTTPASM_QUIC_EF_FIN
    jz      .deliver
    mov     [rsp + ST_DATA], rsi
    mov     [rsp + ST_SIZE], rdx
    lea     rdi, [r8 + uh3s.reader]
    mov     rsi, r14
    xor     edx, edx
    lea     rcx, [r13 + uqw.h3event]
    call    httpasm_h3_read
    mov     rdi, [rsp + ST_USEND]
    mov     rdi, [rdi + usend.h3_stream]
    add     rdi, uh3s.reader
    call    httpasm_h3_reader_end
    xor     ecx, ecx
    test    eax, eax
    setz    cl                              ; (not so: the FIN cuts the frame - found at .taken, these octets delivered)
    mov     rdi, [rsp + ST_USEND]
    mov     rsi, [rsp + ST_DATA]
    mov     rdx, [rsp + ST_SIZE]
.deliver:
    call    uh3_data                        ; eax = 0 (the stream goes on), 1 (it is gone)
    test    eax, eax
    jz      .read
    xor     eax, eax
    jmp     .out
.taken:
    test    dword [r15 + httpasm_quic_event.flags], HTTPASM_QUIC_EF_FIN
    jnz     .ended
    ; The event's octets told consumed, but the ones a streamed body's reader still has to take.
    mov     rdx, [rsp + ST_TELL]
    test    rdx, rdx
    jz      .open
    add     [r8 + uh3s.told], rdx
    lea     rdi, [r12 + uh3.side + h3c.conn]
    mov     rsi, [r8 + uh3s.id]
    call    httpasm_quic_stream_consumed
.open:
    xor     eax, eax
    jmp     .out
.ended:
    lea     rdi, [r8 + uh3s.reader]
    call    httpasm_h3_reader_end
    test    eax, eax
    jnz     .cut                            ; inside a frame
    mov     rdi, [rsp + ST_USEND]
    call    uh3_ended
    xor     eax, eax
    jmp     .out
.stray:
    ; No request awaits it (answered, failed, cancelled): counted, so the window the server sends in moves on.
    lea     rdi, [r12 + uh3.side + h3c.conn]
    mov     rsi, [r15 + httpasm_quic_event.a]
    mov     rdx, rbp
    call    httpasm_quic_stream_consumed
    jmp     .open
.no_memory:
    mov     rdi, [rsp + ST_USEND]
    mov     esi, H2_INTERNAL_ERROR
    mov     edx, -ENOMEM
    call    ha_uh2_stream_error
    xor     eax, eax
    jmp     .out
.head_too_large:
    mov     esi, H2_CANCEL                  ; (rdi: the usend)
    mov     edx, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_HEAD_TOO_LARGE)
    call    ha_uh2_stream_error
    xor     eax, eax
    jmp     .out
.broken:
.cut:
    neg     eax                             ; the reader's -code: the code
    mov     edi, eax
.connection_error:
    call    uh3_conn_error                  ; (eax = 1)
.out:
    add     rsp, ST_FRAME
    pop     r14
    pop     rbp
    ret

; -----------------------------------------------------------------------------
; uh3_ended: an answer's stream ended cleanly (its FIN after whole frames) with no octet left to give: before a final head,
;   the server ended the exchange unanswered (-ECONNRESET, our side cancelled); a streamed body, its reader hears the end
;   (ha_uh2_deliver, which holds it to its content-length); else the answer is whole (ha_uh2_answer, likewise).
;   In: rbx, r12, rdi = usend (open); called with rsp 16-aligned. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
uh3_ended:
    sub     rsp, 8
    test    dword [rdi + usend.h2_flags], UH2S_FINAL
    jz      .unanswered
    call    uh3_finish                      ; (keeps rdi)
    test    dword [rdi + usend.stream], UST_HEAD
    jz      .whole
    xor     esi, esi
    xor     edx, edx
    mov     ecx, H2_FLAG_END_STREAM
    call    ha_uh2_deliver
    jmp     .out
.whole:
    call    ha_uh2_answer
    jmp     .out
.unanswered:
    mov     esi, H2_CANCEL
    mov     edx, -ECONNRESET
    call    ha_uh2_stream_error
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; uh3_data: octets of an answer's content (uh2_data's rules past the frame): none where none may come (HEAD, 204, 304), never
;   past its content-length (RFC 9114 4.1.2: malformed, the stream H3_MESSAGE_ERROR), nor past max_response for an answer
;   held whole (-EMSGSIZE, the stream cancelled). A streamed body's go to its reader (ha_uh2_deliver); an answer held whole
;   gathers them - or, when all of it came in these, is lent them where they lie, as uh2_whole_ahead lends a frame.
;   In: rbx, r12, rdi = usend (open, its final head taken), rsi = the octets, rdx = their count (> 0), ecx = nonzero when the
;   answer ends with them; called with rsp 16-aligned. Out: eax = 0 (the stream goes on), 1 (it is gone: ended or failed).
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
DT_USEND    equ 0
DT_OCTETS   equ 8
DT_COUNT    equ 16
DT_END      equ 24
DT_ID       equ 28      ; its number in the engine: asked again once a reader may have ended it
DT_FRAME    equ 40      ; + 40: aligned for the calls
align 16
uh3_data:
    sub     rsp, DT_FRAME
    mov     [rsp + DT_USEND], rdi
    mov     [rsp + DT_OCTETS], rsi
    mov     [rsp + DT_COUNT], rdx
    mov     [rsp + DT_END], ecx
    mov     eax, [rdi + usend.h2_id]
    mov     [rsp + DT_ID], eax
    mov     ecx, [rdi + usend.h2_response + httpasm_client_response.head + httpasm_response_head.flags]
    test    ecx, HTTPASM_RESPONSE_HEAD_NO_BODY
    jnz     .content_length
    mov     rax, [rdi + usend.h2_body_length]
    add     rax, rdx                        ; the body's octets with these
    test    ecx, HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH
    jz      .within
    cmp     rax, [rdi + usend.h2_response + httpasm_client_response.head + httpasm_response_head.content_length]
    ja      .content_length
    je      .within
    cmp     dword [rsp + DT_END], 0
    jne     .content_length                 ; ended short of it - found before the octets are lent below
.within:
    test    dword [rdi + usend.stream], UST_HEAD
    jz      .whole
    mov     [rdi + usend.h2_body_length], rax
    cmp     dword [rsp + DT_END], 0
    je      .deliver
    call    uh3_finish                      ; (keeps rdi) the request's own octets settled before the record may go
.deliver:
    mov     rdi, [rsp + DT_USEND]
    mov     rsi, [rsp + DT_OCTETS]
    mov     edx, [rsp + DT_COUNT]           ; (an event's octets: below 2^32)
    mov     ecx, [rsp + DT_END]
    call    ha_uh2_deliver
    mov     edi, [rsp + DT_ID]
    call    ha_uh2_find                     ; ended there, or failed for memory: gone
    test    rax, rax
    setz    al
    movzx   eax, al
    jmp     .out
.whole:
    mov     rcx, [rbx + UPX + upx.pool]
    mov     rcx, [rcx + upool.upstream]
    cmp     rax, [rcx + upstream.max_response]
    ja      .too_large
    cmp     dword [rsp + DT_END], 0
    je      .append
    cmp     qword [rdi + usend.h2_body_length], 0
    jne     .append
    ; All of it, here: lent from the datagram through done(), never copied.
    mov     [rdi + usend.h2_body], rsi
    mov     [rdi + usend.h2_body_length], rdx
    or      dword [rdi + usend.h2_flags], UH2S_BORROWED
    jmp     .answer
.append:
    mov     ecx, edx
    call    ha_uh2_body_append
    test    eax, eax
    jnz     .no_memory
    cmp     dword [rsp + DT_END], 0
    je      .out                            ; (eax 0)
    mov     rdi, [rsp + DT_USEND]
.answer:
    call    uh3_finish
    call    ha_uh2_answer
    mov     eax, 1
    jmp     .out
.content_length:
    mov     esi, H2_PROTOCOL_ERROR
    mov     edx, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_CONTENT_LENGTH)
    jmp     .stream_error
.too_large:
    mov     esi, H2_CANCEL
    mov     edx, -EMSGSIZE
    jmp     .stream_error
.no_memory:
    mov     esi, H2_INTERNAL_ERROR
    mov     edx, -ENOMEM
.stream_error:
    mov     rdi, [rsp + DT_USEND]
    call    ha_uh2_stream_error
    mov     eax, 1
.out:
    add     rsp, DT_FRAME
    ret

; -----------------------------------------------------------------------------
; uh3_section: a whole field section of an answer (uh2_section's work, over QPACK): decoded into the connection's scratch
;   (our table is empty, so a section that needs an entry is malformed: QPACK_DECOMPRESSION_FAILED, the connection's), kept
;   in a block of its own (ha_uh2_keep), and checked:
;   - one past what we take - the records, the strings, our SETTINGS_MAX_FIELD_SECTION_SIZE - fails its request
;     (TOO_MANY_FIELDS, HEAD_TOO_LARGE) and cancels the stream;
;   - a head (httpasm_h3_response): 1xx is interim and dropped - a 100 releases a content held for it (ha_uh2_continue) -, but
;     101 (no Upgrade in HTTP/3: RFC 9114 4.5), or one the stream ends with, malformed; a final one is kept, a content held
;     for a 100 that never came refused (ha_uh2_refuse), HEAD's answer without content whatever it says (RFC 9110 9.3.2). (C4c)
;     On a raced member's connection its Alt-Svc is heard (ha_alt_heard), and a 421 goes again over TCP (ha_alt_misdirected). (C4e) A
;     425 (Too Early) to a request that went in early data is no answer: it goes again, now that the handshake is done (RFC 8470 5.2) -
;     but an intermediary's that carries Early-Data, whose client is to hear it;
;   - after the final head, trailers (httpasm_h3_trailers), kept until the answer's end was told.
;   Where the final head leaves the answer: ended with it, whole now; a streamed post's whose rest of this event is its whole
;   body and the end - one DATA frame to the FIN, within its content-length, the request's own content all given -, lent
;   where it lies and answered whole in one callback (C3e's rule: uh2_whole_ahead); (C5) one whose rest is that DATA frame, or none,
;   and its trailers' HEADERS to the FIN: held back, for the frames behind it gather it and its trailers answer it whole
;   (uh3_data, uh3_ended), in one callback too; any other streamed post's head() hears it
;   now (ha_uh2_stream_head); an answer held whole past max_response is cancelled before its octets come.
;   In: rbx, r12, r13, rdi = usend, rsi = the section, rdx = its octets, r14 = what follows it in the event, rbp = those
;   octets, r15 = the event; called with rsp 16-aligned. Out: eax = 0 (the stream goes on), 1 (it is gone), 2 (the connection
;   closed). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
SE_USEND    equ 0
SE_BLOCK    equ 8       ; the kept section
SE_COUNT    equ 16      ; its records
SE_END      equ 20      ; 1 when the stream ends with this section
SE_VALUE    equ 24      ; the length of a frame ahead
SE_DATA     equ 32      ; (C5) the octets of data ahead
SE_NEXT     equ 40      ; (C5) where the frame behind them begins, from r14
SE_FRAME    equ 56      ; + 56: aligned for the calls
align 16
uh3_section:
    sub     rsp, SE_FRAME
    mov     [rsp + SE_USEND], rdi
    xor     eax, eax
    test    rbp, rbp
    jnz     .not_last
    test    dword [r15 + httpasm_quic_event.flags], HTTPASM_QUIC_EF_FIN
    setnz   al                              ; (the frame is whole: its section is)
.not_last:
    mov     [rsp + SE_END], eax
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
    mov     rcx, rdx                        ; its octets
    mov     rdx, rsi
    mov     rsi, [r15 + httpasm_quic_event.a]
    mov     rdi, [r12 + uh3.side + h3c.decoder]
    call    httpasm_qpack_decode
    test    rax, rax
    js      .undecoded
    jnz     .excessive                      ; 1: the records or the strings ran out
    cmp     qword [r12 + uh2.output + httpasm_hpack_output.list_size], UH2_LIST_SIZE
    ja      .excessive
    call    ha_uh2_keep
    test    rax, rax
    jz      .no_memory
    mov     [rsp + SE_BLOCK], rax
    mov     esi, [r12 + uh2.output + httpasm_hpack_output.count]
    mov     [rsp + SE_COUNT], esi
    mov     rdx, [rsp + SE_USEND]
    mov     rdi, rax
    test    dword [rdx + usend.h2_flags], UH2S_FINAL
    jnz     .trailers
    lea     rdx, [rdx + usend.h2_response + httpasm_client_response.head]
    call    httpasm_h3_response
    test    eax, eax
    jnz     .malformed_block
    mov     rdi, [rsp + SE_USEND]
    movzx   ecx, word [rdi + usend.h2_response + httpasm_client_response.head + httpasm_response_head.status]
    cmp     ecx, 200
    jae     .final
    ; Interim: dropped.
    mov     [rsp + SE_COUNT], ecx           ; (the status, kept across the free)
    mov     rdi, [rsp + SE_BLOCK]
    call    free wrt ..plt
    mov     edx, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_STATUS)
    cmp     dword [rsp + SE_COUNT], 101
    je      .malformed
    cmp     dword [rsp + SE_END], 0
    jne     .malformed
    mov     rdi, [rsp + SE_USEND]
    mov     eax, [r12 + uh2.output + httpasm_hpack_output.list_size]    ; (C5) all of them together within one list's bound (uh2_section says why)
    add     eax, [rdi + usend.h2_interim]
    mov     [rdi + usend.h2_interim], eax
    mov     edx, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_HEAD_TOO_LARGE)
    cmp     eax, UH2_LIST_SIZE
    ja      .cancelled
    cmp     dword [rsp + SE_COUNT], 100
    jne     .goes_on
    test    dword [rdi + usend.h2_flags], UH2S_EXPECT
    jz      .goes_on
    call    ha_uh2_continue
    jmp     .goes_on
.final:
    test    dword [rdi + usend.h2_flags], UH2S_EARLY
    jnz     .went_early
.in_time:
    test    dword [r12 + uh2.flags], UH2F_RACE
    jnz     .raced
.heard:
    test    dword [rdi + usend.h2_flags], UH2S_EXPECT
    jz      .final_head
    call    ha_uh2_refuse
    mov     rdi, [rsp + SE_USEND]
.final_head:
    mov     rax, [rsp + SE_BLOCK]
    mov     [rdi + usend.h2_head], rax
    or      dword [rdi + usend.h2_flags], UH2S_FINAL
    lea     rax, [rdi + usend.h2_response + httpasm_client_response.head]
    cmp     dword [rdi + usend.method], HTTPASM_METHOD_HEAD
    jne     .bodied
    or      dword [rax + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_NO_BODY
.bodied:
    cmp     dword [rsp + SE_END], 0
    jne     .answer                         ; the stream ends with its head
    test    dword [rax + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_NO_BODY
    jnz     .goes_on                        ; nothing may come but the end
    cmp     qword [rdi + usend.on_body], 0
    jne     .streams
    test    dword [rax + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH
    jz      .goes_on
    mov     rcx, [rbx + UPX + upx.pool]
    mov     rcx, [rcx + upool.upstream]
    mov     rdx, [rax + httpasm_response_head.content_length]
    cmp     rdx, [rcx + upstream.max_response]
    jbe     .goes_on
    mov     esi, H2_CANCEL
    mov     edx, -EMSGSIZE
    jmp     .stream_error
.streams:
    test    dword [r15 + httpasm_quic_event.flags], HTTPASM_QUIC_EF_FIN
    jz      .head_now                       ; its end has not come
    test    dword [rdi + usend.h2_flags], UH2S_ENDED_LOCAL
    jz      .head_now                       ; its own content still goes: its caller may still touch it
    xor     ecx, ecx
    mov     [rsp + SE_DATA], rcx
    cmp     byte [r14], HTTPASM_H3_FRAME_DATA   ; (an octet at least follows: with none the head ended the stream, above)
    jne     .behind                         ; (C5) no data: its trailers, perhaps
    lea     rdi, [r14 + 1]
    lea     rsi, [rbp - 1]
    lea     rdx, [rsp + SE_VALUE]
    call    httpasm_quic_varint_read        ; its octets, or 0: cut
    test    rax, rax
    jz      .head_now
    lea     rcx, [rax + 1]
    add     rcx, [rsp + SE_VALUE]
    mov     rdx, [rsp + SE_VALUE]
    mov     [rsp + SE_DATA], rdx
    cmp     rcx, rbp
    jb      .behind                         ; (C5) a frame more: its trailers, perhaps
    ja      .head_now                       ; one the FIN cuts: read frame by frame
    mov     rdi, [rsp + SE_USEND]
    test    dword [rdi + usend.h2_response + httpasm_client_response.head + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH
    jz      .lent
    cmp     rdx, [rdi + usend.h2_response + httpasm_client_response.head + httpasm_response_head.content_length]
    jne     .head_now                       ; malformed: found as it streams
.lent:
    lea     rax, [r14 + rax + 1]
    mov     [rdi + usend.h2_body], rax
    mov     [rdi + usend.h2_body_length], rdx
    or      dword [rdi + usend.h2_flags], UH2S_BORROWED
.answer:
    mov     rdi, [rsp + SE_USEND]
    call    uh3_finish
    call    ha_uh2_answer
    jmp     .gone
.behind:
    ; (C5) The frame at r14 + rcx: its trailers' HEADERS, and nothing behind it? Then no head() yet (uh2_whole_ahead says why it may be so).
    ; What is wrong with them is found as they are read.
    cmp     byte [r14 + rcx], HTTPASM_H3_FRAME_HEADERS
    jne     .head_now
    mov     [rsp + SE_NEXT], rcx
    lea     rdi, [r14 + rcx + 1]
    lea     rsi, [rbp - 1]
    sub     rsi, rcx                        ; (0 where the FIN cuts it behind its type: no length then)
    lea     rdx, [rsp + SE_VALUE]
    call    httpasm_quic_varint_read
    test    rax, rax
    jz      .head_now
    lea     rcx, [rax + 1]
    add     rcx, [rsp + SE_NEXT]
    add     rcx, [rsp + SE_VALUE]
    cmp     rcx, rbp
    jne     .head_now                       ; something behind it, or it is cut
    mov     rdi, [rsp + SE_USEND]
    mov     rdx, [rsp + SE_DATA]
    test    dword [rdi + usend.h2_response + httpasm_client_response.head + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH
    jz      .bounded
    cmp     rdx, [rdi + usend.h2_response + httpasm_client_response.head + httpasm_response_head.content_length]
    jne     .head_now                       ; malformed: found as it streams
.bounded:
    mov     rcx, [rbx + UPX + upx.pool]
    mov     rcx, [rcx + upool.upstream]
    cmp     rdx, [rcx + upstream.max_response]
    jbe     .goes_on                        ; (more than an answer held whole may have: its caller streams it)
.head_now:
    mov     rdi, [rsp + SE_USEND]
    call    ha_uh2_stream_head
    mov     edi, [r15 + httpasm_quic_event.a]
    inc     edi
    call    ha_uh2_find                     ; (no memory for its content's copy: it failed there)
    test    rax, rax
    jz      .gone
.goes_on:
    xor     eax, eax
    jmp     .out
.trailers:
    call    httpasm_h3_trailers             ; (rdi = the block, esi = its records)
    test    eax, eax
    jnz     .malformed_block
    mov     rdx, [rsp + SE_USEND]
    mov     rcx, [rdx + usend.h3_stream]
    or      dword [rcx + uh3s.flags], UH3S_TRAILERS
    ; An answer held whole has them in its response; (C5) a streamed one's reader asks for them at its body's end, which may
    ; come later than they do (httpasm_upstream_trailers): the stream's until then, and freed with its state (uh2_release).
    mov     rax, [rsp + SE_BLOCK]
    mov     [rdx + usend.h2_trailers], rax
    mov     eax, [rsp + SE_COUNT]
    mov     [rdx + usend.h2_trailer_count], eax
    cmp     dword [rsp + SE_END], 0
    je      .goes_on
    mov     rdi, [rsp + SE_USEND]
    call    uh3_ended
.gone:
    mov     eax, 1
    jmp     .out
.went_early:
    cmp     ecx, 425
    jne     .in_time
    mov     rdi, [rsp + SE_BLOCK]
    call    free wrt ..plt
    mov     rax, [rsp + SE_USEND]
    mov     edi, H2_RST_STREAM
    mov     esi, [rax + usend.h2_id]
    mov     edx, H2_CANCEL
    call    ha_uh3_control                  ; its stream ends, both ways
    mov     rdi, [rsp + SE_USEND]
    call    ha_uh2_unlink
    mov     rsi, [rsp + SE_USEND]
    lock or dword [rsi + usend.stream], UST_LATER   ; (never early again: a 425 then is its answer)
    mov     rdi, [rbx + UPX + upx.pool]
    call    ha_uh2_place
    jmp     .gone
.raced:
    ; (C4c) Where the member's HTTP/3 is, if the answer says so.
    cmp     ecx, 421
    je      .misdirected
    lea     rsi, [rdi + usend.h2_response + httpasm_client_response.head]
    mov     rdi, rbx
    call    ha_alt_heard
    mov     rdi, [rsp + SE_USEND]
    jmp     .heard
.misdirected:
    ; (C4c) 421 (Misdirected Request): this server does not speak for the origin (RFC 7838 6, RFC 9110 15.5.20). TCP's does: the
    ; request goes there, "regardless of the idempotency of the request method" - unless a piece of its content went back to its
    ; caller: then the 421 is its answer.
    mov     rdi, rbx
    call    ha_alt_misdirected
    mov     rdi, [rsp + SE_USEND]
    test    dword [rdi + usend.stream], UST_PIECED
    jnz     .heard
    mov     rdi, [rsp + SE_BLOCK]
    call    free wrt ..plt
    mov     rax, [rsp + SE_USEND]
    mov     edi, H2_RST_STREAM
    mov     esi, [rax + usend.h2_id]
    mov     edx, H2_CANCEL
    call    ha_uh3_control                  ; its stream ends, both ways
    mov     rdi, [rsp + SE_USEND]
    call    ha_uh2_unlink
    mov     rsi, [rsp + SE_USEND]
    lock or dword [rsi + usend.stream], UST_LOWER
    mov     rdi, [rbx + UPX + upx.pool]
    mov     rax, [rdi + upool.worker]       ; (C5) its try window begins anew there, however long this server took to say so
    mov     rax, [rax + worker.now_ms]
    mov     [rsi + usend.started], rax
    mov     edx, -ECONNRESET
    call    ha_uh2_retry
    jmp     .gone
.malformed_block:
    ; eax = -rule: the request answers -(HTTPASM_ERROR_RULE + rule)
    mov     [rsp + SE_COUNT], eax
    mov     rdi, [rsp + SE_BLOCK]
    call    free wrt ..plt
    mov     edx, [rsp + SE_COUNT]
    sub     edx, HTTPASM_ERROR_RULE
.malformed:
    mov     esi, H2_PROTOCOL_ERROR          ; H3_MESSAGE_ERROR on its stream (RFC 9114 4.1.2)
    jmp     .stream_error
.excessive:
    mov     edx, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_HEAD_TOO_LARGE)
    mov     ecx, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_TOO_MANY_FIELDS)
    cmp     dword [r12 + uh2.output + httpasm_hpack_output.count], UH2_FIELDS
    cmovae  edx, ecx
.cancelled:
    mov     esi, H2_CANCEL
    jmp     .stream_error
.no_memory:
    mov     esi, H2_INTERNAL_ERROR
    mov     edx, -ENOMEM
.stream_error:
    mov     rdi, [rsp + SE_USEND]
    call    ha_uh2_stream_error
    jmp     .gone
.undecoded:
    cmp     rax, -HTTPASM_ERROR_QPACK_TOO_LARGE
    jne     .decompression
    ; An integer past what we count: this stream's error alone (RFC 9204 7.4), the decoder goes on.
    mov     esi, H2_PROTOCOL_ERROR
    mov     edx, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_QPACK_TOO_LARGE)
    jmp     .stream_error
.decompression:
    mov     edi, QPACK_DECOMPRESSION_FAILED
    call    uh3_conn_error
    mov     eax, 2
.out:
    add     rsp, SE_FRAME
    ret
