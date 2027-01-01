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
;     dial's, then (step 3) the earliest response window of its streams waiting on the server and its queued requests
;     - each stream's its own, set again by its own frames: a stream stalled while others move fails alone, and a
;     connection silent through a window fails whole -, the keep-alive while none, and (step 2) none at all while every
;     open stream waits on its caller.
;   - (step 3) a member's connections on a worker are a list (upool.h2[member], through uh2.sibling): one, unless
;     HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS opens more past the server's stream limit (ha_uh2_take).
;   - (step 4) over TLS too: a member requiring HTTP/2 over TLS (TLS with H2C), and a TLS member whose configuration
;     offers h2 (until its server chooses HTTP/1.1 on the worker: upool.h1). Such a connection waits on the list
;     through its handshake, its queue the requests that came meanwhile; the protocol ALPN chose then decides -
;     h2: it opens (ha_uh2_tls_open); HTTP/1.1: it leaves as an HTTP/1.1 connection (ha_uh2_downgrade). Its frames
;     are sealed into records and read from them (uh2_flush, uh2_read: upstream.asm's utls_flush and utls_recv).
; (C3a step 2: "C3a step 2's design", docs/DESIGN.md) A streamed post's answer streams: head() names the record as its
; stream at the final head (uh2_stream_head), and its body goes to C2's deliveries from the stream's frames
; (uh2_deliver) - pushed to on_body from the connection's input, or pulled into the buffer of the read taken -, what the
; reader did not take yet held in the stream's input (at most what the server may send ahead of it: (C4h) uh2_credit says how much), its
; window granted back only as the reader takes octets or lends room for them. The reader's resumes, reads and drains come
; from stream_control (ha_uh2_control, ha_uh2_drain). A stream whose end - END_STREAM, or a failure - came while its
; reader waited on its caller leaves the connection and waits detached, on its worker's list, with what it holds and
; its end (uh2_end): the reader hears the end after the octets, as it would meet an HTTP/1.1 connection's end behind
; the octets the kernel holds.
; (M5's client, C4a: "C4a's design", docs/DESIGN.md) HTTP/3's connections (uh3.asm) are carried by the same engine: their
; block begins with this file's (struc uh3: struc uh2 first, UH2F_H3 set), and everything here that names no HTTP/2 frame -
; the queue, the open streams, their windows, the readers, what outlives its connection, retries, cancels, stops - is theirs
; as it is. The protocol's own work tests that bit and goes to uh3.asm: the dial (ha_uh2_take), a request's head
; (uh2_headers_out), its content (uh2_send_data), the output (uh2_flush), a stream's reset (uh2_control), its credit
; (uh2_stream_grant), its room (uh2_pump), a ping, an event, the close.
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
EPIPE               equ 32
EPROTO              equ 71
EOPNOTSUPP          equ 95
ENOTCONN            equ 107         ; (step 4) a TLS connection's engine takes no data any more (upstream.asm's)
; up_fail's kinds (upstream.asm's UF_*), as ha_uh2_fail takes them; driver.inc's UH2_TIMEOUT and UH2_ABORT add two
UF_NONE             equ 0
UF_DIAL             equ 1
UF_UNSENT           equ 2

; Sizes - each a first choice that C3e's measurement may move
UH2_TABLE           equ 4096        ; HPACK's tables both ways: SETTINGS_HEADER_TABLE_SIZE's initial value (not sent)
UH2_STREAM_WINDOW   equ 65536       ; our SETTINGS_INITIAL_WINDOW_SIZE: (C3a step 2) a stream's first window, near .NET's 65,535. What
                                    ; of it waits for its reader is copied twice, so next to its server a narrow one costs least
UH2_FAR_WINDOW      equ 1048576     ; (C4h) a stream's first window where the server is far, HTTP/3's: all it may send of an
                                    ; answer before it hears of us again, and that takes a round trip
UH2_FAR_US          equ 1000        ; (C4h) the path's round trip from which a server is far (us): the pacer's bound for a near path
UH2_WHOLE_WINDOW    equ 1048576     ; (step 2) an answer held whole: its window raised to this at its final head when its body may pass a
                                    ; narrower one (step 1's window: nothing waits for a reader there)
UH2_WINDOW_MOST     equ 16777216    ; (C4h) what a stream's window grows to at most from a far server (uh2_credit), as .NET's and HTTP/3's
UH2_HOLD            equ 65536       ; (step 2) the first room for a streamed body's octets that wait for their reader (uh2_hold)
UH2_NEVER           equ -1          ; (step 2) a timer that never comes (upstream.asm's HA_UP_NEVER): every open stream
                                    ; waits on its caller - the latest deadline in the heap's unsigned order
UH2_CONN_WINDOW     equ 16777216    ; the connection's receive window (its one WINDOW_UPDATE goes in the preface)
                                    ; (UH2_LIST_SIZE, UH2_SPACE, UH2_FIELDS, UH2_REQUEST_FIELDS: driver.inc's since C4a,
                                    ; HTTP/3's connections having the same)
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
; every connection: no push (8.4), a stream's first window and the header list's limit. HEADER_TABLE_SIZE,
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
s_https:        db "https"                ; (:scheme over TLS: the connection's own security, RFC 9113 8.3.1)
s_alt_used:     db "alt-used"             ; (C4c) over HTTP/3 to an alternative service (RFC 7838 5)
S_ALT_USED      equ $ - s_alt_used
uh2_empty:      db 0                ; the body of an answer that has none: a valid pointer all the same

section .text

; =============================================================================
; Taking requests and opening connections
; =============================================================================

; -----------------------------------------------------------------------------
; ha_uh2_take: a request for an H2C member (up_dispatch, once member_pick chose it). The member's HTTP/2 connections on
;   this worker (upool.h2's list: one, unless HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS) take it: the first with a
;   stream free (its open streams and queue below the server's MAX_CONCURRENT_STREAMS - no limit until its SETTINGS
;   came) queues it for a stream, started at once when the connection is open and not inside its own turn (else
;   that turn's end, or the dial's, starts it). With every one full, (step 3) the flag dials another for it within
;   max_connections per member and worker; without the flag, or at that limit, it queues on the connection whose queue
;   is shortest (with one connection: that one, as step 1 did). With none, a new connection is dialled for it
;   (ha_up_open) with its block (uh2_create), last on the list, and the request waits on its queue for the dial.
;   A connection past its lifetime (httpasm_upstream_options.lifetime_ms) takes no new request: it leaves the list,
;   closed at once when it carries nothing (else when its streams end), and the walk goes on with the next.
;   (C4c) A raced member's list holds HTTP/3's connections and TCP's: one of HTTP/3's in the background (UH2F_LATE) is
;   passed by, another connection beside full ones speaks what they speak, and with none at all the dial is the race's
;   (ha_race_dial). A request marked UST_LOWER takes TCP's alone (ha_race_lower).
;   (C4d) A connection more that cannot be dialled, beside ones that serve, is no failure: the request waits for a stream on
;   those, as one does that had such a dial already (UST_STAYS).
;   In: rdi = pool, esi = member, rdx = usend (on no list).
;   Out: eax = 0 (the request is a connection's now), or -errno with edx = 1 when the member is at fault (the dial was
;   refused at once: it rests, unless the upstream fails fast) or 0 when this side is (no memory, no descriptor) - as
;   ha_up_open answers, the request the caller's again (up_dispatch waits it for a tick, or tries another member).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_take:function hidden (ha_uh2_take.end - ha_uh2_take)
align 16
ha_uh2_take:
    test    dword [rdx + usend.stream], UST_LOWER
    jnz     ha_race_lower                   ; (C4c: a tail call, the same contract)
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 8                          ; six pushes + 8: aligned for the calls
    mov     rbx, rdi                        ; pool
    mov     r14d, esi                       ; member
    mov     r13, rdx                        ; usend
    mov     rax, [rbx + upool.h2]
    mov     r15, [rax + r14 * 8]            ; the member's first connection, or 0
    xor     r12d, r12d                      ; (step 3) the full one with the shortest queue so far, or 0
.each:
    test    r15, r15
    jz      .full
    mov     rbp, [r15 + UPX + upx.h2]
    ; Past its lifetime: off the list (a request goes to the next, or a new one); closed now when it carries nothing
    ; and is not inside its own turn - inside it, that turn's end closes it (uh2_settle: CLOSING and empty).
    mov     rcx, [rbx + upool.upstream]
    mov     ecx, [rcx + upstream.lifetime_ms]
    test    ecx, ecx
    jz      .room
    mov     rax, [rbx + upool.worker]
    mov     rax, [rax + worker.now_ms]
    sub     rax, [r15 + UPX + upx.born_ms]
    cmp     rax, rcx
    jb      .room
    mov     rdi, r15
    mov     r15, [rbp + uh2.sibling]        ; (read first: the retire takes it off the list)
    call    uh2_retire
    jmp     .each
.room:
    ; (step 3) A stream free: its open streams and the requests already waiting below the server's limit.
    mov     eax, [rbp + uh2.active]
    add     eax, [rbp + uh2.queued]
    cmp     eax, [rbp + uh2.max_streams]
    jb      .attach
    ; (C5) Open, and its server's SETTINGS still to come, which they do at once: what is past the first hundred streams waits here to
    ; hear how many there may be, and is spread then (uh2_spread). Another connection now might be one too many.
    mov     eax, [rbp + uh2.flags]
    test    eax, UH2F_SETTINGS_SEEN | UH2F_H3
    jz      .attach
    test    eax, UH2F_LATE
    jnz     .next                           ; (C4c) HTTP/3 in the background: no request waits for it
    ; (C5) A server that allows no stream at all yet, as one of HTTP/3's may say in its handshake, would answer another connection likewise:
    ; what comes waits here until it allows some, as what came during the dial does (uh2_spread). One that gave streams and has none left is
    ; full like any other.
    cmp     dword [rbp + uh2.max_streams], 0
    jne     .is_full
    cmp     dword [rbp + uh2.next_id], 1
    je      .attach
.is_full:
    test    r12, r12
    jz      .shorter
    mov     rcx, [r12 + UPX + upx.h2]
    mov     ecx, [rcx + uh2.queued]
    cmp     [rbp + uh2.queued], ecx
    jae     .next
.shorter:
    mov     r12, r15
.next:
    mov     r15, [rbp + uh2.sibling]
    jmp     .each
.full:
    ; (step 3) None with a stream free. None at all (or every one retired): a new one. Else another with the flag,
    ; while the member has room under max_connections; without it, or at that limit, the shortest queue.
    test    r12, r12
    jz      .dial
    test    dword [r13 + usend.stream], UST_STAYS
    jnz     .shortest
    mov     rdi, rbx
    mov     esi, r14d
    mov     rdx, [r12 + UPX + upx.h2]
    call    uh2_may_dial
    jb      .dial
.shortest:
    mov     r15, r12
.attach:
    mov     r12, [r15 + UPX + upx.h2]
    mov     rdi, r12
    mov     rsi, r13
    call    uh2_enqueue
    cmp     dword [r15 + conn.state], US_H2
    jne     .dialling
    test    dword [r12 + uh2.flags], UH2F_BUSY
    jnz     .taken                          ; inside its own turn: the turn's end starts it
    ; (C3e) Inside a batch of posts (ha_up_posted): the batch's end starts it (ha_uh2_settle_due), with every other
    ; request the batch gives this connection - their HEADERS in one flush, where settling here sent each alone.
    mov     rax, [rbx + upool.worker]
    cmp     dword [rax + worker.up_batching], 0
    jne     .due
    mov     rbx, r15                        ; (uh2_settle's registers: rbx = conn, r12 = uh2)
    call    uh2_settle                      ; started now, the output sent (a failure there is the request's done())
.taken:
    xor     eax, eax
    jmp     .out
.dialling:
    mov     rdi, r15                        ; the dial's end starts the queue - (C4e) or its early data what may go in it
    call    ha_uh2_early
    jmp     .taken
.due:
    test    dword [r12 + uh2.flags], UH2F_DUE
    jnz     .taken                          ; on the batch's list already
    or      dword [r12 + uh2.flags], UH2F_DUE
    mov     rcx, [rax + worker.uh2_due]
    mov     [r12 + uh2.due_next], rcx
    mov     [rax + worker.uh2_due], r12
    jmp     .taken
.dial:
    mov     rax, [rbx + upool.upstream]
    mov     rax, [rax + upstream.members]
    imul    ecx, r14d, httpasm_upstream_member_size
    mov     eax, [rax + rcx + httpasm_upstream_member.flags]
    test    eax, HTTPASM_UPSTREAM_MEMBER_H3
    jnz     .dial_h3
.dial_tcp:
    mov     rdi, rbx
    mov     esi, r14d
    call    ha_uh2_dial                     ; eax = 0 with rcx = the connection, or -errno with edx
    test    eax, eax
    jnz     .not_dialled
    mov     r15, rcx
.on_list:
    ; Last on the member's list (step 3: one of several with the flag; the first, and only, without it), and the
    ; member's from here on.
    mov     rdi, r15
    call    ha_uh2_link
    mov     rdi, [r15 + UPX + upx.h2]
    mov     rsi, r13
    call    uh2_enqueue
    jmp     .dialling
.dial_h3:
    test    eax, HTTPASM_UPSTREAM_MEMBER_TLS
    jnz     .raced
.dial_quic:
    ; (C4a) Over QUIC: a UDP socket and its handshake (uh3.asm), the block made with the connection.
    mov     rdi, rbx
    mov     esi, r14d
    mov     rdx, r12                        ; (C4d) one more beside this full one, or beside none
    mov     ecx, 1                          ; (C4e) for this request
    call    ha_uh3_dial                     ; eax = 0 with rcx = the connection, or -errno with edx, as ha_up_open
    test    eax, eax
    jnz     .not_dialled
    mov     r15, rcx
    jmp     .on_list
.not_dialled:
    test    r12, r12
    jz      .out                            ; none beside it serves: the caller's to judge
    lock or dword [r13 + usend.stream], UST_STAYS
    jmp     .shortest
.raced:
    ; (C4c) Beside full ones, another of their protocol; else the race's dial, whose answer is this routine's.
    test    r12, r12
    jz      .race
    mov     rcx, [r12 + UPX + upx.h2]
    test    dword [rcx + uh2.flags], UH2F_H3
    jnz     .dial_quic
    jmp     .dial_tcp
.race:
    mov     rdi, rbx
    mov     esi, r14d
    mov     rdx, r13
    call    ha_race_dial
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
; uh2_may_dial: whether the member may have another connection beside its full ones on this worker: the flag of the protocol
;   they speak is set (HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS or _HTTP3_), and there is room under max_connections -
;   where HTTP/3's dial in the background counts for none, (C5) nor one that takes no more requests (C4c: as for member_pick).
;   In: rdi = pool, esi = member, rdx = the block of a full one. Out: CF set: it may. A leaf: clobbers rax, rcx, rdx, r8.
; -----------------------------------------------------------------------------
align 16
uh2_may_dial:
    mov     rax, [rdi + upool.upstream]
    mov     ecx, HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS
    mov     r8d, HTTPASM_UPSTREAM_MULTIPLE_HTTP3_CONNECTIONS
    test    dword [rdx + uh2.flags], UH2F_H3
    cmovnz  ecx, r8d                        ; (C4a) each protocol by its own flag
    test    [rax + upstream.flags], ecx
    jz      .out                            ; (test cleared CF)
    mov     r8d, esi
    mov     rcx, [rdi + upool.taking]
    mov     ecx, [rcx + r8 * 4]
    mov     rdx, [rdi + upool.h2]
    mov     rdx, [rdx + r8 * 8]
.each:
    test    rdx, rdx
    jz      .counted
    mov     r8, [rdx + UPX + upx.h2]
    mov     rdx, [r8 + uh2.sibling]
    test    dword [r8 + uh2.flags], UH2F_LATE
    jz      .each
    dec     ecx                             ; (one at most, the list's last)
.counted:
    cmp     ecx, [rax + upstream.max_conns]
.out:
    ret

; -----------------------------------------------------------------------------
; ha_uh2_attach: (C4c: ha_race_lower's) a request to the connection chosen for it, as ha_uh2_take attaches one: on its queue,
;   started now when the connection is open, outside its own turn and outside a batch of posts.
;   In: rdi = pool, rsi = conn, rdx = usend (on no list). Out: eax = 0. Clobbers the caller-saved registers. Keeps rbx,
;   rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_attach:function hidden (ha_uh2_attach.end - ha_uh2_attach)
align 16
ha_uh2_attach:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 8                          ; ha_uh2_take's frame, and its registers
    mov     rbx, rdi
    mov     r15, rsi
    mov     r13, rdx
    jmp     ha_uh2_take.attach
.end:

; -----------------------------------------------------------------------------
; ha_uh2_dial: a new connection to a member over TCP whose requests are streams - or wait on it to learn, over TLS, whether
;   they are: ha_up_open's dial and its block (uh2_create), on no list yet and with no request.
;   In: rdi = pool, esi = member. Out: as ha_up_open: eax = 0 with rcx = the connection, or -errno with edx = 1 when the
;   member is at fault or 0 when this side is (no memory for the block among it: nothing is left).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_dial:function hidden (ha_uh2_dial.end - ha_uh2_dial)
align 16
ha_uh2_dial:
    push    rbx                             ; one push: aligned for the calls
    xor     edx, edx                        ; no request of its own: they wait on the block's queue, never in upx.send
    call    ha_up_open
    test    eax, eax
    jnz     .out
    mov     rbx, rcx
    mov     rdi, rcx
    call    uh2_create                      ; eax = 0, or -ENOMEM
    test    eax, eax
    jnz     .no_block
    xor     edx, edx
    mov     rcx, rbx
.out:
    pop     rbx
    ret
.no_block:
    ; The connection goes before it was used (its block, if made, with its memory: on no list, so nothing else finds
    ; it): a local failure, so the request waits for a tick, as after one of ha_up_open's own.
    mov     rdi, rbx
    call    ha_up_close
    mov     eax, -ENOMEM
    xor     edx, edx
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; ha_uh2_link: a new connection joins its member's list on the worker (upool.h2, through uh2.sibling), last - (C4c) but before
;   one that shakes hands in the background (UH2F_LATE), which stays behind every connection that takes requests: the list's
;   first is what ha_race_route and member_pick look at, its last what ha_uh2_take counts for none.
;   In: rdi = conn (on no list). Clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
global ha_uh2_link:function hidden (ha_uh2_link.end - ha_uh2_link)
align 16
ha_uh2_link:
    mov     rax, [rdi + UPX + upx.pool]
    mov     rax, [rax + upool.h2]
    mov     ecx, [rdi + UPX + upx.member]
    lea     rax, [rax + rcx * 8]            ; the link to the first
.last:
    mov     rcx, [rax]
    test    rcx, rcx
    jz      .here
    mov     rdx, [rcx + UPX + upx.h2]
    test    dword [rdx + uh2.flags], UH2F_LATE
    jnz     .here
    lea     rax, [rdx + uh2.sibling]
    jmp     .last
.here:
    mov     rdx, [rdi + UPX + upx.h2]
    mov     [rdx + uh2.sibling], rcx
    mov     [rax], rdi
    ret
.end:

; -----------------------------------------------------------------------------
; ha_uh2_settle_due: (C3e) the end of a batch of posts (ha_up_posted): every HTTP/2 connection the batch gave requests
;   to (worker.uh2_due, through uh2.due_next: ha_uh2_take linked it instead of settling it for each request) settles
;   once now - its queued requests' HEADERS and content written together and sent in one flush, where C3e measured a
;   sendto a request at 32 streams in flight. A connection that closed during the batch (a cancel's, a failure's: its
;   memory waits for the turn's reap, ha_conn_reap, so the list may still name it) is skipped: its requests were failed
;   or sent elsewhere by its close. The list is emptied before the walk, so a settle that dispatches a request again
;   (uh2_settle's failures: ha_uh2_fail) settles that request's new connection at once, outside the batch's rule. (C4e) One still
;   dialling has its early data to fill (ha_uh2_early).
;   In: rdi = worker (worker.up_batching 0: the batch is over). Clobbers the caller-saved registers. Keeps rbx, rbp,
;   r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_settle_due:function hidden (ha_uh2_settle_due.end - ha_uh2_settle_due)
align 16
ha_uh2_settle_due:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     r13, [rdi + worker.uh2_due]
    mov     qword [rdi + worker.uh2_due], 0
.each:
    test    r13, r13
    jz      .out
    mov     r12, r13                        ; (uh2_settle's registers: rbx = conn, r12 = uh2)
    mov     r13, [r12 + uh2.due_next]
    mov     qword [r12 + uh2.due_next], 0
    and     dword [r12 + uh2.flags], ~UH2F_DUE
    mov     rbx, [r12 + uh2.conn]
    test    dword [rbx + conn.flags], C_CLOSED | C_ZOMBIE
    jnz     .each                           ; closed in the batch: nothing of it to settle
    cmp     dword [rbx + conn.state], US_H2
    jne     .dialling
    call    uh2_settle                      ; the queue started, the output sent (a failure there is the requests' done())
    jmp     .each
.dialling:
    mov     rdi, rbx
    call    ha_uh3_early
    jmp     .each
.out:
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
    call    ha_uh2_limit_at                 ; (C5) the first requests leave before this server's own word: the last one's holds for them
    mov     rax, [rax]
    not     rax
    mov     [r12 + uh2.peer_list], eax      ; (nothing said: all ones, no limit)
    mov     qword [r12 + uh2.send_window], H2_DEFAULT_WINDOW
    mov     qword [r12 + uh2.recv_window], H2_DEFAULT_WINDOW
    call    uh2_settings_taken              ; (C4a) the keep-alive and the ping, the upstream's
    ; (C4c) A raced member's is race.asm's to judge, and its answers altsvc.asm's to hear - one dialled for streams, and one
    ; dialled the HTTP/1.1 way whose server chose h2 (ha_uh2_adopt).
    mov     rcx, [rbx + UPX + upx.pool]
    mov     rcx, [rcx + upool.upstream]
    imul    eax, [rbx + UPX + upx.member], httpasm_upstream_member_size
    add     rax, [rcx + upstream.members]
    mov     eax, [rax + httpasm_upstream_member.flags]
    test    eax, HTTPASM_UPSTREAM_MEMBER_TLS
    jz      .clear
    or      dword [r12 + uh2.flags], UH2F_SECURE    ; (C5) what its requests' :scheme says
.clear:
    test    eax, HTTPASM_UPSTREAM_MEMBER_H3
    jz      .input
    or      dword [r12 + uh2.flags], UH2F_RACE
.input:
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
; ha_uh2_limit_at: (C5) where the upstream keeps what a connection's member said of the size of a request's fields, in the protocol that the
;   connection speaks (upstream.field_limits).
;   In: rbx = conn (its pool and member set), r12 = its block (uh2.flags' UH2F_H3 set). Out: rax = the place. A leaf: clobbers rcx, rdx.
; -----------------------------------------------------------------------------
global ha_uh2_limit_at:function hidden (ha_uh2_limit_at.end - ha_uh2_limit_at)
align 16
ha_uh2_limit_at:
    mov     rdx, [rbx + UPX + upx.pool]
    mov     rdx, [rdx + upool.upstream]
    mov     rdx, [rdx + upstream.field_limits]
    mov     ecx, [rbx + UPX + upx.member]
    xor     eax, eax
    test    dword [r12 + uh2.flags], UH2F_H3
    setnz   al
    lea     rax, [rax + rcx * 2]            ; two a member: HTTP/2's, HTTP/3's
    lea     rax, [rdx + rax * 8]
    ret
.end:

; -----------------------------------------------------------------------------
; uh2_settings_taken: (C4a) a new connection takes the upstream's keep-alive and ping into its block (uh2.keep_ms,
;   uh2.ping_ms, UH2F_PING_IDLE), where uh2_timer and ha_uh2_expire read them: HTTP/2's stay these, HTTP/3's are narrowed
;   to what the QUIC idle timeout allows once it is known (uh3_connected).
;   In: rbx = conn (upx.pool set), r12 = its block. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
global ha_uh2_settings:function hidden
align 16
ha_uh2_settings:
uh2_settings_taken:
    mov     rax, [rbx + UPX + upx.pool]
    mov     rax, [rax + upool.upstream]
    mov     ecx, [rax + upstream.keepalive_ms]
    mov     [r12 + uh2.keep_ms], ecx
    mov     ecx, [rax + upstream.ping_delay_ms]
    mov     [r12 + uh2.ping_ms], ecx
    test    ecx, ecx
    jz      .out                            ; no pings: ALWAYS says nothing without a delay (httpasm.h)
    test    dword [rax + upstream.flags], HTTPASM_UPSTREAM_PING_ALWAYS
    jz      .out
    or      dword [r12 + uh2.flags], UH2F_PING_IDLE
.out:
    ret

; -----------------------------------------------------------------------------
; uh2_enqueue: a request joins a connection's queue, last, waiting for a stream - counted (uh2.queued), and (step 3)
;   its window from now: it waits no longer than response_ms for a stream (the queue is in its windows' order).
;   In: rdi = uh2, rsi = usend. Clobbers rax, rcx. (C4c: ha_uh2_enqueue to race.asm.)
; -----------------------------------------------------------------------------
global ha_uh2_enqueue:function hidden
align 16
ha_uh2_enqueue:
uh2_enqueue:
    mov     qword [rsi + usend.h2_next], 0
    mov     rax, [rdi + uh2.conn]
    mov     [rsi + usend.h2_conn], rax
    mov     rcx, [rax + conn.worker]
    mov     rcx, [rcx + worker.now_ms]
    mov     rax, [rax + UPX + upx.pool]
    mov     rax, [rax + upool.upstream]
    mov     eax, [rax + upstream.response_ms]
    add     rax, rcx
    mov     [rsi + usend.h2_due], rax
    inc     dword [rdi + uh2.queued]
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
; uh2_leave_slot: the connection is no longer its member's - a request for the member goes to another of its
;   connections, or dials anew - when it was: off the member's list (upool.h2, through uh2.sibling: step 3), wherever
;   it is on it. (C5) And off the count of those that take requests (upool.taking): it holds no place under max_connections while it
;   stays open for the answers it still carries. Requests waited for the last of those once, for ever behind an event stream's.
;   In: rdi = conn. Clobbers rax, rcx, rdx. (C4c: ha_uh2_leave to race.asm.)
; -----------------------------------------------------------------------------
global ha_uh2_leave:function hidden
align 16
ha_uh2_leave:
uh2_leave_slot:
    mov     rax, [rdi + UPX + upx.pool]
    mov     rax, [rax + upool.h2]
    mov     ecx, [rdi + UPX + upx.member]
    lea     rax, [rax + rcx * 8]            ; the link to the member's first connection
.scan:
    mov     rcx, [rax]
    test    rcx, rcx
    jz      .out                            ; not on it: it left before
    cmp     rcx, rdi
    je      .found
    mov     rcx, [rcx + UPX + upx.h2]
    lea     rax, [rcx + uh2.sibling]        ; the link to the next
    jmp     .scan
.found:
    mov     rcx, [rdi + UPX + upx.h2]
    mov     rdx, [rcx + uh2.sibling]
    mov     [rax], rdx                      ; the link skips it
    mov     qword [rcx + uh2.sibling], 0
    or      dword [rcx + uh2.flags], UH2F_AWAY
    mov     rax, [rdi + UPX + upx.pool]
    mov     rax, [rax + upool.taking]
    mov     ecx, [rdi + UPX + upx.member]
    dec     dword [rax + rcx * 4]
.out:
    ret

; -----------------------------------------------------------------------------
; uh2_counts: (C5) a connection that left its member's list (uh2_leave_slot) is one of those that take requests again, by upool.taking: it goes
;   back on the list (race_front), it speaks HTTP/1.1 from here (ha_uh2_downgrade), or it closes, and up_close takes every connection off both
;   counts. One that is on the list, or never was, counted all along. No branch: the flag's bit is what is added.
;   In: rdi = conn, its block there still. Clobbers rax, rcx, rdx. (ha_uh2_counts to race.asm.)
; -----------------------------------------------------------------------------
global ha_uh2_counts:function hidden
align 16
ha_uh2_counts:
uh2_counts:
    mov     rdx, [rdi + UPX + upx.h2]
    mov     rax, [rdi + UPX + upx.pool]
    mov     rax, [rax + upool.taking]
    mov     ecx, [rdi + UPX + upx.member]
    btr     dword [rdx + uh2.flags], UH2B_AWAY
    adc     dword [rax + rcx * 4], 0
    ret

; -----------------------------------------------------------------------------
; uh2_retire: a connection that should take no new request (its lifetime passed) leaves its slot and is CLOSING: what
;   it carries finishes there (its queue still starts), and it closes once it carries nothing (uh2_settle) - at once
;   here when it carries nothing already and is not inside its own turn. (C4c) One side of a race stays while requests
;   wait on the other: whichever opens takes them, and the other closes then (ha_race_opened, ha_race_failed). (C5) One whose last
;   request's content is on its way still closes behind that (uh2_settle), or by the timer that it has.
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
    call    uh2_lingers
    jnz     .out
    mov     rax, [r12 + uh2.rival]
    test    rax, rax
    jz      .close
    mov     rax, [rax + UPX + upx.h2]
    cmp     qword [rax + uh2.queue], 0
    jne     .out                            ; (C4c) the race goes on for the other side's requests: this one may win them
.close:
    call    uh2_parts
    test    eax, eax
    jnz     .out                            ; (C5) it closes in stages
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
;   the response windows (uh2_settle) - (step 3) the queued requests' from now, the dial having had its own.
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
    call    uh2_open
    mov     dword [r12 + uh2.max_streams], UH2_STREAMS_FIRST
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

; -----------------------------------------------------------------------------
; uh2_open: (C4a: ha_uh2_connected's, for uh3.asm too) the dial ended: the requests that waited for it wait for a stream
;   from now - (step 3) the dial had its own timer - and (C3c) the keep-alive ping's silence counts from now: nothing was
;   read yet (heard_ms 0 would make the first ping due at once), and a ping before the server's preface would prove
;   nothing. A stream's silent window reads it the same way as before: no stream starts earlier, so a window with nothing
;   heard still ends silent - (C4e) but one that went in early data, whose window begins now too: all of them alike, so the timer list
;   keeps its order. (C4d) What its server's stream limit leaves of them is spread at the turn's end (uh2_spread).
;   In: rbx = conn, r12 = its block. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
global ha_uh2_open:function hidden
align 16
ha_uh2_open:
uh2_open:
    or      dword [r12 + uh2.flags], UH2F_SPREADS
    mov     rax, [rbx + conn.worker]
    mov     rcx, [rax + worker.now_ms]
    mov     [r12 + uh2.heard_ms], rcx
    mov     rax, [rbx + UPX + upx.pool]
    mov     rax, [rax + upool.upstream]
    mov     eax, [rax + upstream.response_ms]
    add     rcx, rax                        ; their windows' end
    mov     rax, [r12 + uh2.timed]
.early:
    test    rax, rax
    jz      .waiting
    mov     [rax + usend.h2_due], rcx
    mov     rax, [rax + usend.h2_tnext]
    jmp     .early
.waiting:
    mov     rax, [r12 + uh2.queue]
.queued:
    test    rax, rax
    jz      .out
    mov     [rax + usend.h2_due], rcx
    mov     rax, [rax + usend.h2_next]
    jmp     .queued
.out:
    ret

; -----------------------------------------------------------------------------
; ha_uh2_tls_open: (C3a step 4) a TLS connection's handshake ended with h2 chosen (utls_handshake), its block made - at
;   its dial (ha_uh2_take) or just now (ha_uh2_adopt). It opens as an HTTP/2 connection (ha_uh2_connected: the preface,
;   the queue's windows from now, the queue as streams); then the records that came behind the server's Finished are
;   read - its SETTINGS may be among them, sent at once (RFC 9113 3.4; TLS 1.3's 0.5-RTT data) -, since no readiness
;   comes for octets the handshake's reads already took off the socket. Inside that read the connection is BUSY, as in
;   any turn of it (ha_uh2_event).
;   (C5) Through a proxy's tunnel an H2C member's connection opens so too: its server's first frames may lie behind the answer that
;   opened the tunnel, in the input already, or in the proxy's TLS layer. How far the server is the kernel cannot say there: its
;   acknowledgment of the SETTINGS that go here is timed (uh2_settings, uh2_far).
;   In: rdi = conn (TLS, open, with its block; C5: or its tunnel open). Clobbers the caller-saved registers. Keeps rbx, rbp,
;   r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_tls_open:function hidden (ha_uh2_tls_open.end - ha_uh2_tls_open)
align 16
ha_uh2_tls_open:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.h2]
    test    dword [r12 + uh2.flags], UH2F_RACE
    jz      .connected
    call    ha_race_gather                  ; (C4d: rdi) streams: its upstream's one worker, where it asked for one
.connected:
    mov     rax, [rbx + UPX + upx.pool]
    mov     rax, [rax + upool.upstream]
    cmp     qword [rax + upstream.tunnel], 0
    jne     .through                        ; (C5)
.open:
    mov     rdi, rbx
    call    ha_uh2_connected                ; (rdi = conn) the preface, the queue, the settle - or it failed there
    test    dword [rbx + conn.flags], C_CLOSED | C_ZOMBIE
    jnz     .out                            ; no room for the preface: closed, its queue elsewhere
    or      dword [r12 + uh2.flags], UH2F_BUSY
    cmp     qword [rbx + conn.rlen], 0
    je      .read
    call    uh2_frames                      ; (C5) what lay behind the tunnel's answer; eax = 1: closed
    test    eax, eax
    jnz     .out
.read:
    call    uh2_read                        ; eax = 1: the connection closed (failed)
    test    eax, eax
    jnz     .out
    call    uh2_settle                      ; (BUSY clears there)
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.through:
    call    ha_up_clock
    neg     rax
    mov     [r12 + uh2.path], rax           ; when our SETTINGS went, below 0 until they are acknowledged
    jmp     .open
.end:

; -----------------------------------------------------------------------------
; ha_uh2_adopt: (C3a step 4) a TLS connection dialled the HTTP/1.1 way - its member marked HTTP/1.1 on this worker, a
;   request of its own (upx.send) - whose server chose h2 all the same: it must speak HTTP/2 (RFC 7301: the protocol
;   chosen is the one spoken). Its block is made (uh2_create), its request becomes the queue's first, it joins the
;   member's HTTP/2 list last, and the member's mark goes: its server speaks HTTP/2 again.
;   In: rdi = conn (TLS, open, upx.h2 0, upx.send its request). Out: eax = 0; or -ENOMEM, the connection left for the
;   caller to fail (UF_UNSENT: nothing went) - its request on the block's queue when the block was made (ha_uh2_fail then
;   finds it there), else still upx.send (up_fail's HTTP/1.1 way).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_adopt:function hidden (ha_uh2_adopt.end - ha_uh2_adopt)
align 16
ha_uh2_adopt:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, 8                          ; four pushes + 8: aligned for the calls
    mov     rbx, rdi
    call    uh2_create                      ; eax = 0, or -ENOMEM (the block the connection's when it was made)
    mov     r14d, eax
    mov     r12, [rbx + UPX + upx.h2]
    test    r12, r12
    jz      .out                            ; no block: the request stays upx.send (-ENOMEM)
    mov     r13, [rbx + UPX + upx.send]
    mov     qword [rbx + UPX + upx.send], 0
    mov     rdi, r12
    mov     rsi, r13
    call    uh2_enqueue                     ; (on the block's queue whatever comes: ha_uh2_fail's to find)
    test    r14d, r14d
    jnz     .out                            ; the input's growth failed: the caller fails it, the queue elsewhere
    ; Last on the member's list (step 3: one of several only with the flag), and the member's mark gone.
    mov     rax, [rbx + UPX + upx.pool]
    mov     ecx, [rbx + UPX + upx.member]
    mov     rdx, [rax + upool.h1]
    mov     dword [rdx + rcx * 4], 0
    mov     rdi, rbx
    call    ha_uh2_link
.out:
    mov     eax, r14d
    add     rsp, 8
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_uh2_downgrade: (C3a step 4) a TLS connection that waited to learn its protocol - dialled for its member's HTTP/2
;   list, its queue the requests that came meanwhile - whose server chose HTTP/1.1 (or no protocol), its member a TLS
;   one (a member requiring HTTP/2 fails instead: utls_handshake). It leaves the list and becomes an HTTP/1.1
;   connection carrying the queue's first request (upx.send: the caller sends it); the others are dispatched again as
;   HTTP/1.1 requests (ha_up_dispatch: an idle connection, or a dial of their own - none of them went, so no attempt
;   is counted); the member is marked HTTP/1.1 on this worker (upool.h1), so its later requests go that way at once, as
;   .NET's pool stops trying HTTP/2 once a server chose HTTP/1.1; and the block goes now (upx.h2 0: every other path
;   takes the connection for HTTP/1.1 from here). The input keeps its HTTP/2 size (UH2_INPUT), which HTTP/1.1 reads into
;   as into any.
;   In: rdi = conn. Out: eax = 0 (upx.send set), or 1: the queue was empty - every request cancelled during the
;   handshake - and the caller closes the connection.
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_downgrade:function hidden (ha_uh2_downgrade.end - ha_uh2_downgrade)
align 16
ha_uh2_downgrade:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; five pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.h2]
    test    dword [r12 + uh2.flags], UH2F_RACE
    jz      .member
    call    ha_race_spread                  ; (C4d: rdi) every worker's, though one was asked for
.member:
    mov     rdi, rbx
    call    uh2_leave_slot
    call    uh2_counts                      ; (C5: rdi) its answer done, it takes the next request: before the queue's others look for room
    mov     r15, [rbx + UPX + upx.pool]
    mov     ecx, [rbx + UPX + upx.member]
    mov     rax, [r15 + upool.h1]
    mov     dword [rax + rcx * 4], 1        ; HTTP/1.1 from here, on this worker
    mov     r13, [r12 + uh2.queue]          ; the requests (never started: no stream, no timer list)
    ; The block goes: nothing else holds it (no stream, the gathered field block none before a stream).
    mov     rdi, [r12 + uh2.block]
    call    free wrt ..plt
    mov     rdi, r12
    call    free wrt ..plt
    mov     qword [rbx + UPX + upx.h2], 0
    mov     eax, 1
    test    r13, r13
    jz      .out                            ; nothing to carry: the caller closes it
    mov     r14, [r13 + usend.h2_next]
    mov     rdi, r13
    call    uh2_release                     ; its HTTP/2 fields back to 0 (h2_next among them)
    mov     [rbx + UPX + upx.send], r13
.rest:
    test    r14, r14
    jz      .done
    mov     r13, r14
    mov     r14, [r14 + usend.h2_next]      ; (read first: the release zeroes it)
    mov     rdi, r13
    call    uh2_release
    mov     rdi, r15
    mov     rsi, r13
    call    ha_up_dispatch                  ; the HTTP/1.1 way now: the member is marked
    jmp     .rest
.done:
    xor     eax, eax
.out:
    pop     r15
    pop     r14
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
;   one). (C4h) The plain reads that the turn brought octets for are answered first (uh2_ready). The bodies and the queued requests go
;   as far as the windows and the server's stream limit let them (uh2_pump), the output to the socket (uh2_flush) - again and again while the socket takes all of it and content the
;   output's 1 MiB mark held back waits (UH2F_MORE): nothing else would wake the connection for it, since OUT is asked
;   for only while output waits and the server may send nothing -; (C4d) the first time, requests its server's stream limit left
;   waiting go to other connections, where the upstream may have more (uh2_spread); then a connection that may take no new
;   stream (GOAWAY, CLOSING,
;   the worker stopping) and carries nothing closes - a request waiting on the pool may take its room -, (C5) in stages where the end of a
;   content may be on its way (uh2_parts), and any other
;   gets its timer (uh2_timer) and the events its state waits for (ha_set_interest). A failure on the way - no memory
;   for output, a send that failed - fails the connection (ha_uh2_fail, UF_NONE).
;   In: rbx = conn (open: every caller settles one - ha_uh2_take's from its slot, which a closed one has left; the
;   dial's end; an event whose read did not close it; a cancel, whose done() cannot close it), r12 = uh2.
;   Out: eax = 0 (open), 1 (closed: done, or failed).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_settle:function hidden
align 16
ha_uh2_settle:
uh2_settle:
    push    r13                             ; one push: aligned for the calls
    cmp     dword [r12 + uh2.ready], 0
    jne     .ready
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
    test    dword [r12 + uh2.flags], UH2F_SPREADS
    jnz     .spread
.spread_out:
    cmp     dword [r12 + uh2.active], 0
    jne     .timer
    cmp     qword [r12 + uh2.queue], 0
    jne     .timer
    cmp     qword [rbx + UPX + upx.tls], 0
    je      .idles
    mov     rdi, rbx
    call    ha_up_seal_end                  ; (C5) no stream is open: its buffer for whole records goes back
.idles:
    test    dword [r12 + uh2.flags], UH2F_GOAWAY | UH2F_CLOSING
    jnz     .last
    mov     rax, [rbx + conn.worker]
    cmp     dword [rax + worker.stopping], 0
    je      .timer
.last:
    call    uh2_lingers                     ; (C5) its last request's content may be on its way still: it closes behind that, or by its timer. (A
    jnz     .timer                          ; stop too waits for it, within its grace)
    call    uh2_parts
    test    eax, eax
    jz      .finish
    xor     eax, eax                        ; (its timer and its events are set)
    jmp     .out
.timer:
    call    uh2_timer
    mov     rdi, rbx
    call    ha_set_interest
    xor     eax, eax
    jmp     .out
.finish:
    ; Nothing on it, and nothing more may come: it closes (out of its slot already, or now), and a request waiting for
    ; room takes its place - (C4d) or one that waits on another connection.
    mov     r13, [rbx + UPX + upx.pool]
    mov     rdi, rbx
    call    ha_up_close
    mov     rdi, r13
    call    ha_up_pool_kick
    mov     rdi, r13
    mov     esi, [rbx + UPX + upx.member]
    call    uh2_room_made
    jmp     .closed
.spread:
    call    uh2_spread
    jmp     .spread_out
.ready:
    call    uh2_ready                       ; (C4h) the reads the turn brought octets for (inside it: BUSY)
    jmp     .pump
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
; uh2_lingers: (C5) whether a content is on its way still on a connection that has no stream open: its answer came first, and a client goes on
;   sending what its server did not stop (RFC 9114 4.1; RFC 9113 8.1 has the server ask for the end). An HTTP/2 stream is over once its last
;   frame lies in the output, up to UH2_OUTPUT_HIGH octets before the socket has it, or in a record sealed for a full one: whoever closes the
;   connection then cuts a request short that both sides hold for sent. HTTP/3's goes until its last octet is acknowledged (uh3.lingering), but
;   not to a server that is gone (UH2F_GONE): its connection went with it, and whoever stops or closes would wait for nothing.
;   HTTP/2's look is at what was counted: where the furthest content ends whose request was answered (uh2.content_end), and how much of the output has
;   left (uh2.left). Whatever else waits for the socket is nobody's: the rest of a content that was given up, its RST_STREAM, a PING's ACK. (Until
;   2026-12-26 it counted too, and a program that cancelled an upload to a server that had stopped reading, and disposed its client, stood still for
;   the stop's grace of five seconds.) Over TLS what left the output may lie in records that the socket has no room for (UH2F_TLS_OUT): these are
;   counted as they are, with TLS's own octets, so a content's end passes for one of them a little longer than it is.
;   In: rbx = conn, r12 = uh2. Out: ZF clear: it is. Over HTTP/2 and with uh2.content_end not 0: rcx = how many octets the socket was given behind that
;   end, at the least (uh2_parts); below 0 while it is on its way to the socket. Clobbers rcx alone.
; -----------------------------------------------------------------------------
align 16
uh2_lingers:
    test    dword [r12 + uh2.flags], UH2F_H3
    jnz     .h3
    cmp     qword [r12 + uh2.content_end], 0
    je      .out                            ; (ZF set) nobody waits for anything that it sent. (Mutation testing: without this look the count below says the same, but where TLS's own
                                            ; octets outweigh all that ever left: under two layers, with everything in their records still)
    xor     ecx, ecx
    test    dword [r12 + uh2.flags], UH2F_TLS_OUT
    jz      .with_socket
    push    rdi
    mov     rdi, [rbx + UPX + upx.tls]
    call    ha_sealed_waits                 ; (rcx, and rdi: nothing else)
    pop     rdi
.with_socket:
    neg     rcx
    add     rcx, [r12 + uh2.left]
    sub     rcx, [r12 + uh2.content_end]
    js      .out                            ; (ZF clear) the end has not left, or lies in a record
    cmp     ecx, ecx                        ; (ZF set, and rcx kept)
.out:
    ret
.h3:
    cmp     qword [r12 + uh3.lingering], 0
    je      .none
    mov     ecx, [r12 + uh2.flags]
    not     ecx
    test    ecx, UH2F_GONE                  ; (ZF set: it is gone)
.none:
    ret

; -----------------------------------------------------------------------------
; uh2_content_ended: (C5) a request's content ends where the output does now (usend.h2_content_end), its last frame with it. In: rbx = conn, r12 = uh2,
;   r13 = usend. Clobbers rax.
; uh2_went: (C5) a frame of a request's went into the output, and ends where that does now (usend.h2_went). The same registers.
; -----------------------------------------------------------------------------
align 16
uh2_content_ended:
    call    uh2_went
    mov     [r13 + usend.h2_content_end], rax
    ret
align 16
uh2_went:
    mov     rax, [rbx + conn.wlen]
    sub     rax, [rbx + conn.wsent]
    add     rax, [r12 + uh2.left]
    mov     [r13 + usend.h2_went], rax
    ret

; -----------------------------------------------------------------------------
; uh2_content_wanted: (C5) a stream's answer ended, so what its request sent is to arrive, and its connection closes behind that: the place where its
;   content ends counts for the connection from here on, unless another's lies further on (uh2.content_end: uh2_lingers, uh2_parts). Every other end of
;   a stream - a cancel, a window that passed, a reset, a refusal - leaves what was sent of it to nobody, and does not come by here.
;   Where some of the content is on its way yet, the server answered first and reads on (UH2F_READS_ON). The kernel knows, and is asked where the content is
;   long enough for it (UH2_AT_ONCE; octets of other streams between it and the last one's end pass for its own, which costs a question at the most). One
;   that does not say (UH2_UNTOLD) leaves it possible, and that is enough. Over TLS its own octets around what went behind the content may pass for some of
;   it, as in uh2_parts: the connection waits for its server's close then, and loses nothing. The answer to a stream that began behind the content ends
;   that: a server reads a connection's frames in their order.
;   In: rbx = conn, r12 = uh2, r13 = usend. Clobbers rax, rcx, rdx, rsi, rdi, r11.
; -----------------------------------------------------------------------------
align 16
uh2_content_wanted:
    test    dword [r12 + uh2.flags], UH2F_READS_ON
    jnz     .reads_on
.content:
    mov     rax, [r13 + usend.h2_content_end]   ; (0: it had none, or its answer cut it short)
    mov     rcx, rax
    sub     rcx, [r12 + uh2.content_end]
    jbe     .out                            ; (what was found out as that one's answer ended goes for all before it)
    mov     [r12 + uh2.content_end], rax
    cmp     rcx, UH2_AT_ONCE
    jb      .out
    call    uh2_on_the_way
    call    uh2_lingers                     ; rcx (rax is kept): below 0 where its end waits here yet, or in a record
    cmp     rax, rcx
    jle     .out                            ; what is on its way came behind it
    or      dword [r12 + uh2.flags], UH2F_READS_ON
    mov     eax, [r12 + uh2.next_id]
    mov     [r12 + uh2.reads_id], eax
.out:
    ret
.reads_on:
    mov     eax, [r13 + usend.h2_id]
    cmp     eax, [r12 + uh2.reads_id]
    jb      .content
    and     dword [r12 + uh2.flags], ~UH2F_READS_ON
    jmp     .content

; -----------------------------------------------------------------------------
; uh2_parts: (C5) a connection that carries nothing more is to close. Where the end of a request's content may still be on its way, its answer having
;   come first, it closes in stages, as RFC 9112 9.6 has a server do it: our side now - TLS's close_notify, FIN -, and the rest once the server
;   closed its own (uh2_read) or takes nothing more (ha_uh2_expire). Closed at once, the kernel would send on by itself, but answer the next frame of
;   the server's with a reset, or one that lies here unread, and drop what the server does not have yet, up to 4 MiB: and a server that reads a content says
;   WINDOW_UPDATE all the while.
;   What is on its way the kernel knows (uh2_on_the_way), and uh2.content_end where the last of them ended. What was written behind it is counted
;   without TLS's own octets, so over TLS a few of those may pass for content: such a connection waits for its server's close, and loses nothing.
;   But what the server's kernel has, its program need not have read: one that answered first and reads on (UH2F_READS_ON) would hear of the reset at its
;   next word, and give up the content with up to a whole receive buffer of it unread. Nothing but its close says that it has come to the end, so such a
;   connection closes in stages though nothing is on its way. (Until 2026-12-27 it closed at once then, and 13 of 600 contents whose server was reading as
;   their connection was to close lost their end.) Not covered is a content that the server's kernel had whole by the time that its answer was read here:
;   nothing tells it from one that was read.
;   Where the kernel does not say what is on its way (UH2_UNTOLD), all that the connection sent up to the content's end counts in its place. A first flight
;   (UH2_FIRST_FLIGHT) left at once, and our FIN goes behind it: what the server says of it finds nothing here to cut, but for what the network lost. Of
;   anything longer some may lie here still, so such a connection waits for its server's close, which answers our FIN as a rule, and for its whole window
;   where none comes.
;   HTTP/3's contents were acknowledged before it comes here (uh2_lingers).
;   What waits in the output then is of a content that was given up, or says something about the connection. It goes nowhere: TLS's state is gone behind
;   its close_notify, and only the FIN would keep those octets from leaving in the clear.
;   In: rbx = conn (US_H2, no stream open, nothing queued), r12 = uh2; called with rsp 16-aligned. Out: eax = 1: it closes in stages, its timer and its
;   events set; 0: the caller closes it. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_parts:
    test    dword [r12 + uh2.flags], UH2F_PARTED
    jnz     .does                           ; (each of its turns comes by here)
    cmp     qword [r12 + uh2.content_end], 0
    je      .no                             ; (HTTP/3's always)
    call    uh2_on_the_way
    call    uh2_lingers                     ; rcx (rax is kept)
    jnz     .no                             ; its end has not even left, for which the time is over
    test    dword [r12 + uh2.flags], UH2F_READS_ON
    jnz     .parts
    cmp     eax, UH2_UNTOLD
    jne     .told
    mov     ecx, UH2_FIRST_FLIGHT
    mov     rax, [r12 + uh2.content_end]
.told:
    cmp     rcx, rax
    jae     .no                             ; whatever is on its way came behind the content (or: all of it left at once)
.parts:
    sub     rsp, 8                          ; aligned for the calls
    mov     rax, [rbx + conn.wlen]
    mov     [rbx + conn.wsent], rax         ; nothing waits in the output any more (the next flush wipes what it held of credentials)
    cmp     qword [rbx + UPX + upx.tls], 0
    je      .fin
    mov     rdi, rbx
    call    ha_up_tls_free
.fin:
    mov     edi, [rbx + conn.fd]
    mov     esi, SHUT_WR
    mov     eax, SYS_shutdown
    syscall                                 ; (where the server reset it this fails, and its event says so)
    and     dword [r12 + uh2.flags], ~UH2F_TLS_OUT  ; (nor in records)
    or      dword [r12 + uh2.flags], UH2F_PARTED | UH2F_CLOSING
    mov     rdi, rbx
    call    uh2_leave_slot                  ; (its keep-alive may have ended it: no request comes here any more)
    call    uh2_on_the_way
    mov     rdx, [rbx + conn.worker]
    mov     rdx, [rdx + worker.now_ms]
    call    uh2_parted_window
    mov     rdi, rbx
    call    ha_set_interest                 ; (no room is waited for any more: the socket has it, and would wake the worker over and over)
    add     rsp, 8
.does:
    mov     eax, 1
    ret
.no:
    xor     eax, eax
    ret

; -----------------------------------------------------------------------------
; uh2_on_the_way: (C5) the octets that the socket has and the server's kernel has not acknowledged, TLS's own and our FIN among them. Where the kernel does
;   not say, UH2_UNTOLD: any of them may be on their way then, and whoever closes the connection must not take that silence for their arrival. (gVisor's
;   knows this question of no TCP socket. Until 2026-12-27 it counted as 0, and there a content whose answer came first was cut as its connection closed.)
;   In: rbx = conn (over TCP). Out: rax. Clobbers rcx, rdx, rsi, rdi, r11.
; -----------------------------------------------------------------------------
align 16
uh2_on_the_way:
    push    0                               ; the answer, an int
    mov     edi, [rbx + conn.fd]
    mov     esi, SIOCOUTQ
    mov     rdx, rsp
    mov     eax, SYS_ioctl
    syscall
    test    eax, eax
    pop     rax                             ; (this and the mov leave the flags)
    mov     ecx, UH2_UNTOLD
    cmovnz  eax, ecx
    ret

; -----------------------------------------------------------------------------
; uh2_parted_window: (C5) a connection that closes in stages has its window from now, which is uh2_timer's for a content on its way (the keep-alive,
;   UH2_LINGER_LEAST at the least): for the server to take more, and once it has all, to read it and close. The next look comes sooner (ha_uh2_expire).
;   In: rbx = conn, r12 = uh2, rax = what is on its way, rdx = now; called with rsp 16-aligned. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_parted_window:
    mov     [r12 + uh2.lingered], rax
    mov     eax, [r12 + uh2.keep_ms]
    mov     ecx, UH2_LINGER_LEAST
    cmp     eax, ecx
    cmovb   eax, ecx
    add     rax, rdx
    mov     [r12 + uh2.idle_due], rax
    lea     rsi, [rdx + UH2_PARTED_LOOK]
    mov     rdi, rbx
    jmp     ha_up_heap_set                  ; (a tail call)

; -----------------------------------------------------------------------------
; uh2_ready: (C4h) the plain reads that this turn brought octets for (UH2S_READY) are answered, each with all that came for it: the
;   oldest stream's first, along the open list until none is left (uh2.ready counts them, so the walk ends at the last). A plain read
;   wants any octet, and the first frame's would do: answered with those alone, it left the rest of the turn's to wait for the next
;   read - copied into the stream's input and out of it again, 1.4 KiB of a 64 KiB batch of HTTP/3's going the straight way.
;   In: rbx = conn (inside its turn: BUSY, so a request that on_body sends only joins the queue), r12 = uh2 (uh2.ready not 0). Clobbers
;   the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_ready:
    push    r13
    push    r14
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    mov     r13, [r12 + uh2.streams]
.each:
    mov     r14, [r13 + usend.h2_next]
    test    dword [r13 + usend.h2_flags], UH2S_READY
    jz      .next
    mov     rdi, r13
    xor     esi, esi
    call    uh2_answer_read
    mov     rdi, r13
    call    uh2_wait_caller                 ; answered: no read taken now (and one fewer ready)
    cmp     dword [r12 + uh2.ready], 0
    je      .out
.next:
    mov     r13, r14
    jmp     .each
.out:
    add     rsp, 8
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; uh2_spread: (C4d) the requests that waited for this connection to open and find every stream its server allows taken. While it was
;   dialled no limit was known - (C5) over HTTP/2 none is until its SETTINGS came, which bring the mark again -, so all that came joined
;   its queue; now, where the upstream may have another connection, they are
;   placed again as if they came at this moment (ha_uh2_take): a stream free elsewhere, a connection on its way, or one more. That
;   one takes them all in turn, and spreads what its own limit leaves: one connection more at a time, as .NET's pool opens them. A
;   server that allows no stream at all yet would answer another connection likewise: ha_uh2_take puts them back here, until it allows some.
;   And again when another connection closed (uh2_room_made).
;   (Mutation testing: four things here change no answer. Without the look at the SETTINGS, or without asking uh2_may_dial first, ha_uh2_take
;   would look or ask for each request and put each back; with the mark left at the end, every turn would do so; and BUSY left, the next turn clears it, before which no
;   request could use the connection: its streams are all taken. BUSY set, though, matters where the dial fails at once, which only
;   tests/native/faults.c makes happen: the request comes back here, and a turn inside this one would spread it for ever.)
;   In: rbx = conn (open, UH2F_SPREADS, not BUSY), r12 = uh2. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_spread:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the calls (r15 for that alone)
    mov     r13, [r12 + uh2.queue]
    test    r13, r13
    jz      .over                           ; every one is a stream
    test    dword [r12 + uh2.flags], UH2F_SETTINGS_SEEN | UH2F_H3
    jz      .over
    mov     r14, [rbx + UPX + upx.pool]
    mov     rdi, r14
    mov     esi, [rbx + UPX + upx.member]
    mov     rdx, r12
    call    uh2_may_dial
    jae     .over
    xor     eax, eax
    mov     [r12 + uh2.queue], rax
    mov     [r12 + uh2.queue_tail], rax
    mov     [r12 + uh2.queued], eax
    or      dword [r12 + uh2.flags], UH2F_BUSY  ; (one that comes back only joins the queue: no turn inside this one)
.each:
    mov     rsi, r13
    mov     r13, [r13 + usend.h2_next]
    mov     rdi, r14
    call    uh2_place
    test    r13, r13
    jnz     .each
    and     dword [r12 + uh2.flags], ~UH2F_BUSY
.over:
    and     dword [r12 + uh2.flags], ~UH2F_SPREADS
.out:
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; uh2_timer: the connection's one timer follows what it carries. (C3a step 3) Streams waiting on the server, or requests
;   waiting for a stream: the earliest of their response windows - the first on the timer list (uh2.timed: the order
;   the windows end), or the first queued request's (the queue is in that order too) - set again whenever it moved (a
;   frame moved a stream to the list's end, a stream left, a request was queued or started) or the connection is off
;   the heap (its timer came: ha_uh2_expire). (C3b) The first stream holding its content for the server's 100 has its
;   expectation window among them (uh2.expecting's first). (Step 2) Every open stream waiting on its caller (paused,
;   no read taken, or - C3b - an upload starved for pieces: off the timer list) and none queued or holding: no timer at
;   all (never, set once: UH2F_NO_TIMER) - a reader that waits holds the server, as a paused HTTP/1.1 connection has no
;   timer. None open: the keep-alive (keepalive_ms, ending no
;   later than the connection's lifetime - at once when that passed while it carried streams), set once when the last
;   ends.
;   (C3c) With keep-alive pings (upstream.ping_delay_ms) the ping's moment comes first whenever it is earlier: while
;   one awaits its ACK (UH2F_PING), that ACK's end - whatever the policy: a ping that went is answered, or the
;   connection is broken -; else, while a stream is open or always (HTTPASM_UPSTREAM_PING_ALWAYS), the delay from the
;   last octets heard. It turns "never" into that moment (a response window's kind: its expiry judges only windows
;   that ended), and goes before the keep-alive's end, which stays as it was set (uh2.idle_due): pings never keep
;   an unused connection open. Without pings every path below is as before, one compare more.
;   (C5) A connection whose last request was answered while its content went still (uh2_lingers) is not idle. Its window is the keep-alive,
;   UH2_LINGER_LEAST at the least, and no lifetime ends it sooner; it begins anew whenever some of the content went (uh2_taken: the server's kernel
;   has it; over HTTP/3 uh2.left: acknowledged), and as the last of it did the keep-alive proper begins. A server that takes nothing more is left at
;   its end, where ha_uh2_expire looks once more: a server's kernel takes octets without a word that would wake the connection. (Until 2026-12-27 what
;   our socket took was counted, a lump of up to 1.3 MiB at a time: a server that needed longer than the window for one was left in its middle.)
;   In: rbx = conn, r12 = uh2. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_timer:
    mov     rax, [rbx + UPX + upx.pool]
    mov     r8, [rax + upool.upstream]
    mov     rax, [rbx + conn.worker]
    mov     r9, [rax + worker.now_ms]
    mov     eax, [r12 + uh2.flags]
    ; (C3c) The ping's moment, rdx (-1: none - later than any end, unsigned).
    mov     rdx, -1
    mov     ecx, [r12 + uh2.ping_ms]        ; (C4a: the connection's - HTTP/3's may come from its idle timeout)
    test    ecx, ecx
    jz      .windows                        ; no pings
    test    eax, UH2F_PING
    jz      .ping_next
    mov     edx, [r8 + upstream.ping_timeout_ms]
    add     rdx, [r12 + uh2.ping_sent_ms]   ; its ACK's end (a 32-bit timeout: no overflow)
    jmp     .windows
.ping_next:
    cmp     dword [r12 + uh2.active], 0
    jne     .ping_at
    test    eax, UH2F_PING_IDLE
    jz      .windows                        ; HTTPASM_UPSTREAM_PING_ALWAYS not asked for: none while no stream is open
.ping_at:
    mov     rdx, [r12 + uh2.heard_ms]
    add     rdx, rcx                        ; silent this long since the last octets heard
.windows:
    mov     rsi, -1                         ; (step 3) the earliest window's end: none yet
    mov     rcx, [r12 + uh2.timed]
    test    rcx, rcx
    jz      .queued
    mov     rsi, [rcx + usend.h2_due]
.queued:
    mov     rcx, [r12 + uh2.queue]
    test    rcx, rcx
    jz      .expecting
    cmp     rsi, [rcx + usend.h2_due]
    cmova   rsi, [rcx + usend.h2_due]       ; (unsigned: "none" is later than any end)
.expecting:
    mov     rcx, [r12 + uh2.expecting]      ; (C3b) and the first held content's expectation window
    test    rcx, rcx
    jz      .chosen
    cmp     rsi, [rcx + usend.h2_due]
    cmova   rsi, [rcx + usend.h2_due]
.chosen:
    cmp     rsi, -1
    jne     .response                       ; a window runs
    cmp     dword [r12 + uh2.active], 0
    jne     .no_timer                       ; (step 2) every open stream waits on its caller
    xor     r10d, r10d                      ; (C5) how far a content behind its answer has come, or 0: none is on its way
    call    uh2_lingers
    jz      .come
    mov     r10, [r12 + uh2.left]
    test    eax, UH2F_H3
    jnz     .counted
    push    rax
    push    rdx
    call    uh2_taken                       ; (it keeps r8 and r9)
    mov     r10, rax
    pop     rdx
    pop     rax
.counted:
    inc     r10
.come:
    cmp     r10, [r12 + uh2.lingered]
    je      .as_it_was
    mov     [r12 + uh2.lingered], r10
    and     eax, ~UH2F_IDLE_TIMER           ; it went on, or is there: the window begins now
.as_it_was:
    test    eax, UH2F_IDLE_TIMER
    jnz     .idle                           ; the keep-alive runs already: its end as it was set
    and     eax, ~(UH2F_RESPONSE_TIMER | UH2F_NO_TIMER)
    or      eax, UH2F_IDLE_TIMER
    mov     [r12 + uh2.flags], eax
    mov     esi, [r12 + uh2.keep_ms]
    test    r10, r10
    jnz     .lingers
    mov     ecx, [r8 + upstream.lifetime_ms]
    test    ecx, ecx
    jz      .set
    mov     r10, r9                         ; (C3c: r10 - rdx holds the ping's moment)
    sub     r10, [rbx + UPX + upx.born_ms]
    sub     rcx, r10                        ; what is left of its lifetime (signed: it may have passed)
    jle     .now
    cmp     rsi, rcx
    cmova   rsi, rcx
    jmp     .set
.lingers:
    mov     ecx, UH2_LINGER_LEAST
    cmp     esi, ecx
    cmovb   esi, ecx
    jmp     .set
.now:
    xor     esi, esi
.set:
    add     rsi, r9
    mov     [r12 + uh2.idle_due], rsi       ; (C3c) kept: a ping's timer before it must not move it
    cmp     rsi, rdx
    cmova   rsi, rdx                        ; (C3c) the ping's moment first, when earlier
    mov     rdi, rbx
    jmp     ha_up_heap_set                  ; (a tail call)
.idle:
    ; (C3c) Its end as it was set - without pings, the timer as it stands (the compare below finds it) -, or the
    ; ping's moment when earlier.
    mov     rsi, [r12 + uh2.idle_due]
    cmp     rsi, rdx
    cmova   rsi, rdx
    jmp     .placed
.response:
    ; (step 3) The earliest window's end, as it is now: set when it moved, or when the connection is off the heap.
    ; (C3c) The ping's moment first, when earlier.
    cmp     rsi, rdx
    cmova   rsi, rdx
.ping_timer:
    and     eax, ~(UH2F_IDLE_TIMER | UH2F_NO_TIMER)
    or      eax, UH2F_RESPONSE_TIMER
    mov     [r12 + uh2.flags], eax
.placed:
    cmp     qword [rbx + UPX + upx.heap_index], -1
    je      .set_response
    cmp     rsi, [rbx + conn.deadline]
    je      .out                            ; as it was
.set_response:
    mov     rdi, rbx
    jmp     ha_up_heap_set                  ; (a tail call)
.no_timer:
    ; (C3c) Every open stream waits on its caller, and a ping comes: its moment is the timer.
    cmp     rdx, -1
    je      .never
    mov     rsi, rdx
    jmp     .ping_timer
.never:
    ; (step 2) Never, until a reader asks again (uh2_wait_server: its window from then): the connection stays on the
    ; heap - up_cancel and ha_up_free find every open upstream connection there - with the latest deadline of all.
    test    eax, UH2F_NO_TIMER
    jnz     .out                            ; never already
    and     eax, ~(UH2F_RESPONSE_TIMER | UH2F_IDLE_TIMER)
    or      eax, UH2F_NO_TIMER
    mov     [r12 + uh2.flags], eax
    mov     rsi, UH2_NEVER
    mov     rdi, rbx
    jmp     ha_up_heap_set                  ; (a tail call)
.out:
    ret

; -----------------------------------------------------------------------------
; uh2_flush: the output to the socket, as much as it takes now (sendto, MSG_NOSIGNAL | MSG_DONTWAIT; EINTR tried
;   again). A full socket leaves the rest for its OUT (ha_interest_mask asks for it while output waits); all sent, the
;   output is empty again (wlen and wsent 0). (Step 4) Over TLS the records sealed so far go first (utls_flush), then
;   the frames not sealed yet are sealed, (C5) as many as there is room for (ha_seal: 0 when there is no more, so
;   the flush runs again) - until every frame is sealed and every record gone, or the socket is full: then
;   UH2F_TLS_OUT asks for OUT while records wait, wherever the frames are (wsent counts the octets sealed).
;   In: rdi = conn. Out: eax = 0, or -errno (the send failed: the connection is to fail; over TLS, -ENOTCONN when the
;   engine takes no data any more). Clobbers rax, rcx, rdx, rsi, rdi, r8-r11. Keeps rbx, rbp, r12-r15.
;   (C5) Where requests' credentials were in what left (uh2.secret), their place is zeroed before the output is used again or lies idle.
; -----------------------------------------------------------------------------
align 16
uh2_flush:
    test    dword [r12 + uh2.flags], UH2F_H3    ; (C4a: r12 is the block at both its calls)
    jnz     ha_uh3_flush                    ; (a tail call: the same contract) what QUIC may send now, as datagrams
    push    rbx                             ; (one push: aligned for the TLS path's calls)
    mov     rbx, rdi
    cmp     qword [rbx + UPX + upx.tls], 0
    jne     .tls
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
    add     [r12 + uh2.left], rax
    jmp     .again
.error:
    cmp     rax, -EINTR
    je      .again
    cmp     rax, -EAGAIN
    jne     .out                            ; eax = -errno
    xor     eax, eax                        ; full: the rest waits for OUT
    jmp     .out
.empty:
    cmp     qword [r12 + uh2.secret], 0
    jne     .wipe
.wiped:
    xor     eax, eax
    mov     [rbx + conn.wlen], rax
    mov     [rbx + conn.wsent], rax
.out:
    pop     rbx
    ret
.wipe:
    mov     rdi, [rbx + conn.wbuf]
    mov     rsi, [r12 + uh2.secret]
    mov     qword [r12 + uh2.secret], 0
    call    ha_up_wipe
    jmp     .wiped
.tls:
    mov     rdi, rbx
    call    ha_up_tls_flush                 ; rax = 0 every record out, 1 the socket full, < 0 its error
    test    rax, rax
    js      .out
    jnz     .tls_full
    mov     rax, [rbx + conn.wlen]
    cmp     rax, [rbx + conn.wsent]
    je      .tls_empty
.tls_seal:
    mov     rdx, [rbx + conn.wlen]
    mov     rsi, [rbx + conn.wsent]
    sub     rdx, rsi
    jz      .tls                            ; all of them sealed: the records go
    add     rsi, [rbx + conn.wbuf]
    mov     rcx, rdx
    mov     rdi, [rbx + UPX + upx.tls]
    call    ha_seal                         ; the octets it sealed (0: what is sealed goes first); -1: it takes none any more
    test    rax, rax
    js      .tls_refused
    jz      .tls
    add     [rbx + conn.wsent], rax
    add     [r12 + uh2.left], rax
    jmp     .tls_seal
.tls_full:
    mov     rax, [rbx + UPX + upx.h2]
    or      dword [rax + uh2.flags], UH2F_TLS_OUT
    xor     eax, eax
    jmp     .out
.tls_empty:
    mov     rax, [rbx + UPX + upx.h2]
    and     dword [rax + uh2.flags], ~UH2F_TLS_OUT
    jmp     .empty
.tls_refused:
    mov     eax, -ENOTCONN                  ; (a failed engine: its alert said why)
    jmp     .out

; -----------------------------------------------------------------------------
; uh2_pump: what may go now goes into the output - first the content of open streams (uh2_send_data: within each
;   stream's and the connection's send windows, while the output waiting stays under UH2_OUTPUT_HIGH; (C3b) an upload's
;   pieces as they come, none of a stream whose content waits for the server's 100), then queued requests become
;   streams (uh2_start) while the server's MAX_CONCURRENT_STREAMS has room. None starts once GOAWAY came; past the last
;   id a client may use (2^31 - 1, RFC 9113 5.1.1) the connection takes no new stream (GOAWAY's mark) and its queue goes
;   elsewhere. A request uh2_start refuses (CONNECT, a head it cannot carry) fails alone: its done() hears why. (C4e) One whose head is
;   past the limit HTTP/3's session remembers waits, first in the queue, for the server's SETTINGS, which come behind its handshake.
;   (C4d) With none waiting here and room for one, what waits on another connection of the member's comes here (uh2_share).
;   In: rbx = conn, r12 = uh2. Out: eax = 0, or -ENOMEM (no room for content: the caller fails the connection).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_pump:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the calls
    and     dword [r12 + uh2.flags], ~UH2F_MORE ; (set again by a stream's content the output's mark holds back)
    test    dword [r12 + uh2.flags], UH2F_H3
    jnz     .h3_room
.room_known:
    ; (C5) Most requests have no content, and a program may wait for a thousand answers here: they are gone through only while one of them has some to send.
    test    dword [r12 + uh2.flags], UH2F_CONTENT
    jz      .queued
    xor     r15d, r15d                      ; UH2F_CONTENT once the walk met such a stream
    mov     r13, [r12 + uh2.streams]
.content:
    test    r13, r13
    jz      .looked
    mov     r14, [r13 + usend.h2_next]      ; (uh2_send_data unlinks only the stream it fails: never the next)
    ; (C3b) Content held for the server's 100, all sent, or an upload waiting for its caller's next piece: nothing to
    ; go now. An upload with no piece being framed takes its next (uh2_send_data); a whole body goes while it lasts.
    mov     eax, [r13 + usend.h2_flags]
    test    eax, UH2S_ENDED_LOCAL
    jnz     .next_content
    mov     r15d, UH2F_CONTENT              ; (what this turn sends to its end the next one's walk finds sent)
    test    eax, UH2S_EXPECT | UH2S_STARVED
    jnz     .next_content
    cmp     qword [r13 + usend.h2_data_left], 0
    jne     .send
    test    dword [r13 + usend.stream], UST_UPLOAD
    jz      .next_content
.send:
    mov     rdi, r13
    call    uh2_send_data
    test    eax, eax
    jnz     .out
.next_content:
    mov     r13, r14
    jmp     .content
.looked:
    and     dword [r12 + uh2.flags], ~UH2F_CONTENT
    or      [r12 + uh2.flags], r15d
.queued:
    test    dword [r12 + uh2.flags], UH2F_GOAWAY
    jnz     .done
    mov     r13, [r12 + uh2.queue]
    test    r13, r13
    jz      .none_waits
.waits:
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
    dec     dword [r12 + uh2.queued]
    mov     qword [r13 + usend.h2_next], 0
    mov     rdi, r13
    call    uh2_start                       ; eax = 0: a stream; or -errno, nothing sent
    test    eax, eax
    jz      .queued
    cmp     eax, -EAGAIN
    je      .not_yet
    mov     rdi, r13
    mov     esi, eax
    call    uh2_fail_request
    jmp     .queued
.not_yet:
    mov     rax, [r12 + uh2.queue]          ; back in front of the others, its window running on
    mov     [r13 + usend.h2_next], rax
    mov     [r12 + uh2.queue], r13
    inc     dword [r12 + uh2.queued]
    test    rax, rax
    jnz     .done
    mov     [r12 + uh2.queue_tail], r13
    jmp     .done
.h3_room:
    call    ha_uh3_room                     ; (C4a) QUIC's limit counts streams ever opened: how many may open now, asked
    jmp     .room_known
.none_waits:
    mov     rax, [rbx + UPX + upx.pool]
    mov     rax, [rax + upool.upstream]
    test    dword [rax + upstream.flags], UP_MULTIPLE
    jz      .done                           ; no other connection a request could wait on (mutation testing: none is found either)
    call    uh2_share
    mov     r13, rax
    test    rax, rax
    jnz     .waits
    jmp     .done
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
; uh2_share: (C4d) the oldest request that waits on another connection of the member's - for a stream there, every one of which may be
;   an answer that goes on for hours, or for its handshake - waits here from now on, where a stream is free. Where a member may have
;   several connections, a request joins one of their queues when it comes; without this it would stay behind that one's streams
;   whichever connection had room first. One of the same protocol: what waits on a raced member's TCP is not HTTP/3's to take.
;   In: rbx = conn (open), r12 = uh2 (no request waits on it, no GOAWAY came); called with rsp 16-aligned. Out: rax = the request, now first on this
;   queue, or 0: none waits, or this connection has no stream for it. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
uh2_share:
    mov     eax, [r12 + uh2.active]
    cmp     eax, [r12 + uh2.max_streams]
    jae     .none
    test    dword [r12 + uh2.flags], UH2F_CLOSING
    jnz     .none                           ; it left the member's list: it takes no request but its own
    mov     rax, [rbx + UPX + upx.pool]
    mov     rax, [rax + upool.h2]
    mov     ecx, [rbx + UPX + upx.member]
    mov     rax, [rax + rcx * 8]
.each:
    test    rax, rax
    jz      .out
    mov     rcx, [rax + UPX + upx.h2]
    mov     rax, [rcx + uh2.sibling]
    mov     rsi, [rcx + uh2.queue]
    test    rsi, rsi
    jz      .each
    mov     edx, [rcx + uh2.flags]
    xor     edx, [r12 + uh2.flags]
    test    edx, UH2F_H3
    jnz     .each
    mov     rdx, [rsi + usend.h2_next]      ; off that queue's head
    mov     [rcx + uh2.queue], rdx
    test    rdx, rdx
    jnz     .off
    mov     [rcx + uh2.queue_tail], rdx
.off:
    dec     dword [rcx + uh2.queued]
    push    rsi                             ; one push: aligned for the call
    mov     rdi, [rcx + uh2.conn]
    call    uh2_left                        ; (C5) that one's first: a dial that hangs is not kept for the others
    pop     rsi
    mov     rdi, r12
    call    uh2_enqueue                     ; (a leaf: rax, rcx)
    mov     rax, rsi
.out:
    ret
.none:
    xor     eax, eax
    ret

; -----------------------------------------------------------------------------
; uh2_room_made: (C4d) a connection of the member's closed, so one more may be dialled under max_connections: what waits on another of
;   them, for a stream of its own, is placed again as when that one opened (uh2_spread) - at the end of a turn of that connection's, which its
;   timer begins now (this may be the inside of one). (A member that may have one connection alone finds nothing there: uh2_may_dial.)
;   In: rdi = pool, esi = member. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_room_made:
    mov     rdx, [rdi + upool.worker]
    mov     rax, [rdi + upool.h2]
    mov     ecx, esi
    mov     rdi, [rax + rcx * 8]
.each:
    test    rdi, rdi
    jz      .out
    mov     rcx, [rdi + UPX + upx.h2]
    cmp     qword [rcx + uh2.queue], 0
    je      .next
    cmp     dword [rdi + conn.state], US_H2
    je      .waits
.next:
    mov     rdi, [rcx + uh2.sibling]
    jmp     .each
.waits:
    or      dword [rcx + uh2.flags], UH2F_SPREADS
    mov     rsi, [rdx + worker.now_ms]
    jmp     ha_up_heap_set                  ; (a tail call)
.out:
    ret

; -----------------------------------------------------------------------------
; ha_uh2_early: (C4e) a request joined the queue of a connection that is not open: where its handshake takes early data (UH2F_EARLY) and
;   the request may go in it, it goes - with the others of its batch, when it came in one (as uh2_settle's .due).
;   In: rdi = conn (dialling). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_early:function hidden (ha_uh2_early.end - ha_uh2_early)
align 16
ha_uh2_early:
    mov     rcx, [rdi + UPX + upx.h2]
    test    dword [rcx + uh2.flags], UH2F_EARLY
    jz      .out
    mov     rax, [rdi + conn.worker]
    cmp     dword [rax + worker.up_batching], 0
    je      ha_uh3_early                    ; (a tail call)
    test    dword [rcx + uh2.flags], UH2F_DUE
    jnz     .out                            ; on the batch's list already
    or      dword [rcx + uh2.flags], UH2F_DUE
    mov     rdx, [rax + worker.uh2_due]
    mov     [rcx + uh2.due_next], rdx
    mov     [rax + worker.uh2_due], rcx
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_uh2_unstart: (C4e) the requests an HTTP/3 connection sent in its early data wait on its queue again, before those that waited there,
;   all in their order: the server did not take the data, the dial failed, or the other side of a race takes what waits - a handshake
;   that goes on after that takes others early yet (UH2F_EARLY stays), should it lead again. No answer to
;   one was read, which only the handshake's end would allow; what the server may have made of one it may make again
;   (ha_uh3_early's choice of them). Their streams end, where the connection still knows them.
;   In: rbx = conn (HTTP/3, not open), r12 = its block. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_unstart:function hidden (ha_uh2_unstart.end - ha_uh2_unstart)
align 16
ha_uh2_unstart:
    cmp     qword [r12 + uh2.streams], 0
    je      .none
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the calls (r15 for that alone)
    mov     r14, [r12 + uh2.queue]
    xor     eax, eax
    mov     [r12 + uh2.queue], rax
    mov     [r12 + uh2.queue_tail], rax
    mov     [r12 + uh2.queued], eax
.stream:
    mov     r13, [r12 + uh2.streams]
    test    r13, r13
    jz      .waited
    mov     edi, H2_RST_STREAM
    mov     esi, [r13 + usend.h2_id]
    mov     edx, H2_CANCEL
    call    uh2_control                     ; (its block goes back to the pool with it)
    mov     rdi, r13
    call    uh2_unlink
    mov     rdi, r13
    call    uh2_release
    mov     rdi, r12
    mov     rsi, r13
    call    uh2_enqueue
    jmp     .stream
.waited:
    test    r14, r14
    jz      .out
    mov     rsi, r14
    mov     r14, [r14 + usend.h2_next]
    mov     rdi, r12
    call    uh2_enqueue
    jmp     .waited
.out:
    pop     r15
    pop     r14
    pop     r13
.none:
    ret
.end:

; -----------------------------------------------------------------------------
; uh2_requeue: the requests waiting for a stream go elsewhere (uh2_waited: ha_up_dispatch places each again): no new
;   stream may start on this connection. (C5) Where its server wants
;   HTTP/1.1 (UH2F_LOWER) they end instead, with -HTTPASM_ERROR_HTTP11_REQUIRED.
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
    mov     [r12 + uh2.queued], eax
    mov     r14, [rbx + UPX + upx.pool]
.each:
    test    r13, r13
    jz      .out
    mov     rsi, r13
    mov     r13, [r13 + usend.h2_next]
    test    dword [r12 + uh2.flags], UH2F_LOWER
    jnz     .lower
    mov     rdi, r14
    mov     edx, -ECONNRESET
    call    uh2_waited
    jmp     .each
.lower:
    mov     rdi, rsi
    mov     esi, -HTTPASM_ERROR_HTTP11_REQUIRED
    call    uh2_fail_request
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
; uh2_start: a queued request becomes a stream. Refused here when HTTP/2's path cannot carry it: CONNECT (RFC 9113 8.5:
;   no tunnels here), a target other than origin-form or "*" - (C4e) and, on a connection whose early data it would go in, one with
;   content (-EAGAIN: it waits for the handshake). Its HTTP/1.1 head (up_prepare's, in .bytes) is parsed
;   back (httpasm_h1_parse_request: our own writer's octets) and turned into HTTP/2's field list in conn.fields:
;   :method, :scheme (http, or https over TLS), :authority from Host, :path from the target (8.3.1), then every field
;   but Host and the connection-specific fields the head can hold (the writer's Connection, and (C3b) its
;   Transfer-Encoding for an upload of unknown length: 8.2.2 - the writer refuses both from a caller), names
;   lower-cased (8.2.1) into the block's space. The connection's encoder makes the block - into HEADERS, and
;   CONTINUATION frames past the server's frame
;   size (uh2_headers_out) - with END_STREAM when no content follows: never for an upload, whose last piece ends it.
;   The stream gets the next odd id, the server's initial window to send in and ours to receive in, joins the open list
;   (counted in active), and its content starts (uh2_send_data: a whole body's, or (C3b) an upload's pieces) - unless
;   (C3b) its writer wrote Expect: 100-continue (.hold): then the content waits for the server's 100 or its window,
;   on the expectation list (uh2_expect) rather than the timer list.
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
global ha_uh2_start:function hidden
align 16
ha_uh2_start:
uh2_start:
    push    rbp
    push    r13
    push    r14
    push    r15
    sub     rsp, ST_FRAME
    mov     r13, rdi
    cmp     dword [r13 + usend.attempts], 0
    jne     .tried
    mov     rax, [rbx + conn.worker]        ; (C5) its first attempt, however long it waited for a stream: its try window begins
    mov     rax, [rax + worker.now_ms]
    mov     [r13 + usend.started], rax
.tried:
    mov     eax, -EOPNOTSUPP
    cmp     dword [r13 + usend.method], HTTPASM_METHOD_CONNECT
    je      .out
    ; The head, parsed back: no limit but the records' room (our writer made it; the server's own limit is the
    ; server's to apply), and any target that it let through.
    xor     eax, eax
    mov     [rsp + ST_SCAN], rax
    mov     dword [rsp + ST_LIMITS + httpasm_h1_limits.max_head], 0xFFFFFFFF
    mov     dword [rsp + ST_LIMITS + httpasm_h1_limits.max_target], 0xFFFFFFFF
    mov     dword [rsp + ST_LIMITS + httpasm_h1_limits.max_fields], UH2_REQUEST_FIELDS
    mov     qword [rsp + ST_LIMITS + httpasm_h1_limits.max_line], 0     ; (and max_section: whatever it writes)
    mov     dword [rsp + ST_LIMITS + httpasm_h1_limits.flags], HTTPASM_H1_RAW_TARGETS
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
    ; :scheme says the connection's security, as a URI of the request would: "http" in the clear, "https" over TLS
    ; (RFC 9113 8.3.1). (Step 4 left "http" over TLS too; a server that compares it with its transport - Kestrel
    ; does - resets every such stream with PROTOCOL_ERROR.)
    lea     rax, [rel s_scheme]
    lea     rcx, [rel s_http]
    mov     r8d, 4
    test    dword [r12 + uh2.flags], UH2F_H3 | UH2F_SECURE  ; (C4a) QUIC is TLS 1.3 always
    jz      .scheme
    lea     rcx, [rel s_https]
    mov     r8d, 5
.scheme:
    mov     edx, 7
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
    ; The regular fields, Host and the connection-specific ones left out. Of 8.2.2's list only two can be in the head:
    ; the writer's own Connection (close, for HTTPASM_REQUEST_CLOSE) and (C3b) its own Transfer-Encoding (chunked, for
    ; an upload of unknown length: HTTP/2's DATA frames carry the content, END_STREAM its end). The writer refuses a
    ; request's Connection, Keep-Alive, Proxy-Connection, Transfer-Encoding and Upgrade from its caller
    ; (HTTPASM_ERROR_FRAMING_FIELD). (M5's client, C5) A TE is "trailers" and nothing else (the writer again): the one value that
    ; HTTP/2 and HTTP/3 take (RFC9113-8.2.2-2, RFC9114-4.2-4), so it goes as any field, without its connection option. An upload of
    ; known length keeps its Content-Length.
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
    cmp     eax, HA_FIELD_TRANSFER_ENCODING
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
    test    dword [r12 + uh2.flags], UH2F_H3
    jz      .counted
    cmp     dword [r12 + uh3.alt_used_length], 0
    jne     .alternative
.counted:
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
    ; (An upload's head is all of .bytes - up_prepare's mode 2 - so its content here is none: its pieces come later.)
    test    dword [r12 + uh2.flags], UH2F_EARLY
    jnz     .early
.its_time:
    mov     [r13 + usend.h2_data], rax
    mov     [r13 + usend.h2_data_left], rcx
    ; The block, into HEADERS (and CONTINUATION): END_STREAM when no content follows - (C3b) never for an upload, even
    ; one of length 0: its last piece ends the stream (an empty DATA frame for an empty one).
    xor     r8d, r8d
    test    rcx, rcx
    jnz     .with_content
    test    dword [r13 + usend.stream], UST_UPLOAD
    jnz     .with_content
    mov     r8d, H2_FLAG_END_STREAM
.with_content:
    mov     [rsp + ST_SCAN], r8d            ; (the parser's resume point is spent: END_STREAM, kept across the call)
    mov     rdi, r13
    mov     esi, [rsp + ST_COUNT]
    call    uh2_headers_out                 ; eax = 0 (the id taken), or -ENOMEM
    test    eax, eax
    jnz     .out
    test    dword [rsp + ST_SCAN], H2_FLAG_END_STREAM
    jz      .windows
    or      dword [r13 + usend.h2_flags], UH2S_ENDED_LOCAL  ; the HEADERS ended the stream: nothing more of ours
.windows:
    mov     eax, [r12 + uh2.peer_window]
    mov     [r13 + usend.h2_send_window], rax
    mov     dword [r13 + usend.h2_recv_window], UH2_STREAM_WINDOW
    mov     dword [r13 + usend.h2_window], UH2_STREAM_WINDOW
    mov     dword [r13 + usend.h2_unacked], 0
    ; (C4h) From a far server a wider one, right behind the HEADERS: the answer must not wait a round trip for it. (No room for the
    ; frame: it begins as our SETTINGS say - mutation testing's HW27, which only an allocation that fails right here would show.
    ; HTTP/3's streams, whose windows QUIC keeps, never have one.)
    mov     edx, [r12 + uh2.first_window]
    test    edx, edx
    jz      .near
    sub     edx, UH2_STREAM_WINDOW
    mov     edi, H2_WINDOW_UPDATE
    mov     esi, [r13 + usend.h2_id]
    call    uh2_control
    mov     ecx, [r12 + uh2.first_window]
    mov     edx, UH2_STREAM_WINDOW
    test    eax, eax
    cmovnz  ecx, edx
    mov     [r13 + usend.h2_recv_window], ecx
    mov     [r13 + usend.h2_window], ecx
.near:
    ; On the open list, last (the list stays in id order), counted; (C5) and first in its bucket.
    mov     rcx, [r12 + uh2.streams_tail]
    mov     qword [r13 + usend.h2_next], 0
    mov     [r13 + usend.h2_prev], rcx
    mov     [r12 + uh2.streams_tail], r13
    lea     rax, [rcx + usend.h2_next]
    lea     rdx, [r12 + uh2.streams]
    test    rcx, rcx
    cmovz   rax, rdx                        ; the link that names it: the youngest's before it, or the list's own
    mov     [rax], r13
    mov     eax, [r13 + usend.h2_id]
    UH2_BUCKET eax
    mov     rcx, [r12 + uh2.table + rax * 8]
    mov     [r13 + usend.h2_chain], rcx
    mov     [r12 + uh2.table + rax * 8], r13
    inc     dword [r12 + uh2.active]
    call    uh2_went
    test    dword [r13 + usend.h2_flags], UH2S_ENDED_LOCAL
    jnz     .all_sent
    or      dword [r12 + uh2.flags], UH2F_CONTENT
.all_sent:
    ; (C3b) Expect: 100-continue written - up_prepare sets .hold only when content follows: the content waits for the
    ; server's 100 or the expectation's window, on the expectation list; nothing of it goes now.
    cmp     qword [r13 + usend.hold], 0
    je      .timed
    mov     rdi, r13
    call    uh2_expect
    jmp     .started
.timed:
    mov     rdi, r13
    call    uh2_time                        ; (step 3) its response window: from its HEADERS leaving
    ; Its content, as far as the windows let it go now - a whole body's, or (C3b) an upload's pieces taken so far (out
    ; of them, it starves) -; the rest from the next pumps (a failure to make room recurs there and fails the
    ; connection: the stream is open already). HEADERS that did not end the stream had content after them (a body's
    ; rest, or an upload): END_STREAM went on them exactly when neither was there.
    test    dword [r13 + usend.h2_flags], UH2S_ENDED_LOCAL
    jnz     .started
    mov     rdi, r13
    call    uh2_send_data
.started:
    xor     eax, eax
    jmp     .out
.early:
    test    rcx, rcx
    jnz     .not_now
    ; "Intermediaries MUST forward a 425 (Too Early) status code if the request that it received and forwarded contained an Early-Data
    ; header field" (RFC 8470 5.2): one that carries it says that it is such a request.
    mov     rdx, [r12 + uh2.rfields]
    mov     r8d, [rsp + ST_REQUEST + httpasm_request.field_count]
.relayed:
    dec     r8d
    js      .its_time
    cmp     word [rdx + httpasm_field.id], HA_FIELD_EARLY_DATA
    lea     rdx, [rdx + httpasm_field_size] ; (the flags stay)
    jne     .relayed
    lock or dword [r13 + usend.stream], UST_RELAYED
    jmp     .its_time
.not_now:
    mov     eax, -EAGAIN
    jmp     .out
.alternative:
    ; (C4c) "When using an alternative service, clients SHOULD include an Alt-Used header field in all requests" (RFC 7838 5) -
    ; unless the caller sent one: that one stands. (Room for it: Host left the records and :authority took its place.)
    mov     rcx, [rel s_alt_used]
    mov     rax, [rbx + conn.fields]
.used:
    cmp     rax, r14
    jae     .name_it
    cmp     dword [rax + httpasm_field.name_length], S_ALT_USED
    jne     .used_next
    mov     rdx, [rax + httpasm_field.name]
    cmp     [rdx], rcx
    je      .counted
.used_next:
    add     rax, httpasm_field_size
    jmp     .used
.name_it:
    lea     rax, [rel s_alt_used]
    lea     rcx, [r12 + uh3.alt_used]
    mov     edx, S_ALT_USED
    mov     r8d, [r12 + uh3.alt_used_length]
    call    uh2_pseudo                      ; (the list's next record, a regular field's as well)
    jmp     .counted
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
;   (C5) A request's credentials are in the block as they are, never indexed (RFC 7541 7.1.3): the output is marked up to the block's end
;   (uh2.secret), to be wiped there once it left.
;   (C5) A list past the server's SETTINGS_MAX_HEADER_LIST_SIZE is not sent. The setting is advisory (RFC 9113 10.5.1), and until 2026-12-25 it was
;   passed over: a server that holds to it may end the connection for such a request, and every other request on it ended with it.
;   In: rbx = conn, r12 = uh2, rdi = usend, esi = the list's records, r8d = H2_FLAG_END_STREAM or 0.
;   Out: eax = 0, or with nothing written and no id taken: -ENOMEM, -(HTTPASM_ERROR_RULE + PEER_FIELD_LIMIT). Clobbers the caller-saved registers. Keeps rbx, rbp,
;   r12-r15.
; -----------------------------------------------------------------------------
HO_COUNT    equ 0       ; the list's records
HO_FLAGS    equ 4       ; the HEADERS' END_STREAM
HO_BOUND    equ 8       ; the encoder's bound
HO_FRAME    equ 24      ; four pushes + 24: aligned for the calls
align 16
uh2_headers_out:
    test    dword [r12 + uh2.flags], UH2F_H3
    jnz     ha_uh3_headers                  ; (C4a: a tail call, the same contract)
    mov     r9d, [r12 + uh2.peer_list]
    cmp     r9d, -1
    je      .within
    mov     rdx, [rbx + conn.fields]
    mov     ecx, esi
    xor     eax, eax
.field:
    mov     r10d, [rdx + httpasm_field.name_length]
    add     rax, r10
    mov     r10d, [rdx + httpasm_field.value_length]
    lea     rax, [rax + r10 + 32]           ; as the setting counts (6.5.2)
    add     rdx, httpasm_field_size
    dec     ecx
    jnz     .field                          ; (never empty: :method is always there)
    cmp     rax, r9
    ja      .past_limit
.within:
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
    jmp     .written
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
.written:
    test    dword [r13 + usend.stream], UST_SECRET
    jz      .plain
    ; The mark never moves back: what left the output's front since (ha_output_reserve) leaves older octets where they stood, behind its end.
    mov     rax, [rbx + conn.wlen]
    cmp     rax, [r12 + uh2.secret]
    jb      .plain
    mov     [r12 + uh2.secret], rax
.plain:
    xor     eax, eax
.out:
    add     rsp, HO_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     rbp
    ret
.past_limit:
    mov     eax, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_PEER_FIELD_LIMIT)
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
;   (C5) Each frame of it that goes moves the stream's response window (uh2_touch): a content has the time it needs.
;   (C3b) An upload's content is its pieces, one at a time (UH2S_PIECE: .h2_data and .h2_data_left are the first
;   piece's rest), copied into frames as a lent body is:
;   - a piece whose octets are all in frames goes back to its caller (uh2_piece_done: on_sent 0, UST_PIECED), its
;     octets counted against a known length, and the next is taken - checked first against that length: past what is
;     left, or a last piece short of it, the stream ends with RST_STREAM(CANCEL) and the upload fails -EMSGSIZE
;     (uh2_stream_error), the connection unharmed;
;   - END_STREAM rides on the last piece's last frame (UST_SENT, UH2S_ENDED_LOCAL); an empty last piece sends an empty
;     DATA frame with it, whatever the windows hold - it takes nothing from them -; an empty piece before the last goes
;     back at once;
;   - out of pieces before the last, the stream starves (UH2S_STARVED, usend.upload_conn): it waits on its caller, off
;     the timer list until its answer's head came (then its reader's state times it), and piece_take wakes it
;     (ha_uh2_piece); an upload refused or ended (UST_UNWANTED) sends nothing more.
;   In: rbx = conn, r12 = uh2, rdi = usend (open, with content left, or an upload's pieces to take). Out: eax = 0 (the
;   stream may have failed alone, off the open list), or -ENOMEM (the caller fails the connection).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_send_data:
    test    dword [r12 + uh2.flags], UH2F_H3
    jnz     ha_uh3_content                  ; (C4a: a tail call, the same contract) lent to QUIC, not copied
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the calls
    mov     r13, rdi
.frame:
    mov     r14, [r13 + usend.h2_data_left]
    test    r14, r14
    jnz     .content
    test    dword [r13 + usend.stream], UST_UPLOAD
    jz      .done                           ; a whole body: all of it went
    ; (C3b) An upload: the piece being framed is in frames whole - back to its caller -, then the next is taken.
    test    dword [r13 + usend.h2_flags], UH2S_PIECE
    jz      .take
    mov     rdi, r13
    call    uh2_piece_done                  ; eax = 1: it was the last (its END_STREAM went)
    test    eax, eax
    jnz     .done
.take:
    test    dword [r13 + usend.stream], UST_UNWANTED
    jnz     .done                           ; refused, or its stream ended: nothing more of it goes
    mov     r15, [r13 + usend.piece_first]
    test    r15, r15
    jz      .starved
    ; A known length holds: a piece past what is left, or a last piece short of it, fails the upload (as over HTTP/1.1:
    ; the length went in the head, so the server would wait for octets that never come, or read too many).
    mov     rax, [r15 + httpasm_upstream_piece.length]
    test    dword [r13 + usend.stream], UST_CHUNKED
    jnz     .sized
    cmp     rax, [r13 + usend.upload_left]
    ja      .misfit
    test    dword [r15 + httpasm_upstream_piece.flags], HTTPASM_UPSTREAM_PIECE_LAST
    jz      .sized
    cmp     rax, [r13 + usend.upload_left]
    jne     .misfit
.sized:
    mov     rcx, [r15 + httpasm_upstream_piece.octets]
    mov     [r13 + usend.h2_data], rcx
    mov     [r13 + usend.h2_data_left], rax
    or      dword [r13 + usend.h2_flags], UH2S_PIECE
    test    rax, rax
    jnz     .frame                          ; its octets, as DATA
    test    dword [r15 + httpasm_upstream_piece.flags], HTTPASM_UPSTREAM_PIECE_LAST
    jz      .frame                          ; empty, not the last: in frames whole already - back to its caller
    ; The last piece, empty: END_STREAM on an empty DATA frame, which no window holds back.
    mov     rdi, rbx
    mov     esi, H2_FRAME_HEADER
    call    ha_output_reserve
    test    eax, eax
    jnz     .out
    mov     rdi, [rbx + conn.wbuf]
    add     rdi, [rbx + conn.wlen]
    xor     esi, esi
    mov     edx, H2_DATA
    mov     ecx, H2_FLAG_END_STREAM
    mov     r8d, [r13 + usend.h2_id]
    call    uh2_header
    add     qword [rbx + conn.wlen], H2_FRAME_HEADER
    call    uh2_content_ended
    or      dword [r13 + usend.h2_flags], UH2S_ENDED_LOCAL
    lock or dword [r13 + usend.stream], UST_SENT
    jmp     .frame                          ; (it finds the piece in frames whole: back, the last)
.starved:
    ; Out of pieces before the last (the last one's END_STREAM would have ended the content): the stream waits on its
    ; caller. piece_take finds its connection here; until its answer's head came no response window runs (an HTTP/1.1
    ; upload starved has no timer either) - after it, its reader's state times the stream as step 2 says.
    or      dword [r13 + usend.h2_flags], UH2S_STARVED
    mov     [r13 + usend.upload_conn], rbx
    test    dword [r13 + usend.h2_flags], UH2S_FINAL
    jnz     .done
    mov     rdi, r13
    call    uh2_untime
    jmp     .done
.misfit:
    mov     rdi, r13
    mov     esi, H2_CANCEL
    mov     edx, -EMSGSIZE
    call    uh2_stream_error                ; (its pieces back with the error, then head(): uh2_end)
    jmp     .done
.content:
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
    ; The content's last octets: the stream's end - for an upload (C3b) only in its last piece.
    test    dword [r13 + usend.stream], UST_UPLOAD
    jz      .ends
    mov     rax, [r13 + usend.piece_first]
    test    dword [rax + httpasm_upstream_piece.flags], HTTPASM_UPSTREAM_PIECE_LAST
    jz      .not_last
    lock or dword [r13 + usend.stream], UST_SENT
.ends:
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
    test    r15d, r15d
    jz      .moves
    call    uh2_content_ended
.moves:
    ; (C5) It moves, so its response window runs from now. The server need not say that it takes a content: one that opened its windows wide
    ; at once sends nothing before its answer, and without this the content had one window for all of its way, after which the whole
    ; connection passed for silent. (A server that stops reading fills the socket, then the output: .held, and the window ends. One that
    ; reads on, but slower than the socket makes room again, is found at that end: uh2_goes_on.)
    call    uh2_went
    mov     rdi, r13
    call    uh2_touch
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
; uh2_piece_done: (C3b) an upload's piece being framed is in frames whole: off the upload's list, its octets counted
;   against a known length (usend.upload_left: what the pieces still to come must make up), and back to its caller
;   (on_sent(context, piece, 0)): its memory is the caller's again - the output holds copies, as TLS's records hold
;   copies of a piece that goes back once sealed over HTTP/1.1. UST_PIECED from now on: the body can no longer go again
;   whole.
;   (C4b: ha_uh2_piece_done to uh3.asm, whose pieces go back once copied or acknowledged.)
;   In: rdi = usend (its first piece the one that is done). Out: eax = 1 when that piece was the last (its END_STREAM
;   went), else 0. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_piece_done:function hidden
align 16
ha_uh2_piece_done:
uh2_piece_done:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the call
    mov     rbx, rdi
    and     dword [rbx + usend.h2_flags], ~UH2S_PIECE
    mov     r12, [rbx + usend.piece_first]
    mov     rax, [r12 + PIECE_NEXT]
    mov     [rbx + usend.piece_first], rax
    test    rax, rax
    jnz     .unlinked
    mov     qword [rbx + usend.piece_last], 0
.unlinked:
    test    dword [rbx + usend.stream], UST_CHUNKED
    jnz     .counted
    mov     rax, [r12 + httpasm_upstream_piece.length]
    sub     [rbx + usend.upload_left], rax
.counted:
    lock or dword [rbx + usend.stream], UST_PIECED
    mov     r13d, [r12 + httpasm_upstream_piece.flags]      ; (read first: on_sent makes the piece the caller's)
    mov     rdi, rbx
    mov     rsi, r12
    xor     edx, edx
    call    ha_up_piece_answer              ; (not final: it never frees the record)
    xor     eax, eax
    test    r13d, HTTPASM_UPSTREAM_PIECE_LAST
    setnz   al
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; uh2_upload_stop: (C3b) an upload's stream ends before its pieces all went - it failed, was cancelled or reset, its
;   answer ended (RST_STREAM CANCEL: nothing more of ours is wanted), or a final answer refused its content: every
;   piece it holds goes back to its caller with the status, UST_UNWANTED gives back those that come later (piece_take,
;   -ECANCELED), and no connection waits for its pieces any more. Over HTTP/2 an answer may stream while its upload
;   still goes (the server's choice), so pieces can outlive head(): every end of such a stream comes here - its
;   failures through uh2_end and uh2_fail_request, its answer's end through uh2_close_stream and uh2_answer. Again
;   for an upload already stopped: nothing (no piece held). (C4b) Over HTTP/3 its stream's sending side ended first
;   (reset by us or stopped by the server, or the connection closed), or none of its content went: QUIC reads no piece.
;   In: rdi = usend (UST_UPLOAD), esi = the status (< 0). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_upload_stop:function hidden
align 16
ha_uh2_upload_stop:
uh2_upload_stop:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the call
    mov     rbx, rdi
    mov     r12d, esi
    lock or dword [rbx + usend.stream], UST_UNWANTED
    mov     qword [rbx + usend.upload_conn], 0
    and     dword [rbx + usend.h2_flags], ~(UH2S_STARVED | UH2S_PIECE)
.piece:
    mov     rsi, [rbx + usend.piece_first]
    test    rsi, rsi
    jz      .given
    mov     rax, [rsi + PIECE_NEXT]
    mov     [rbx + usend.piece_first], rax
    lock or dword [rbx + usend.stream], UST_PIECED
    mov     rdi, rbx
    mov     edx, r12d
    call    ha_up_piece_answer              ; (not final yet: it never frees the record)
    jmp     .piece
.given:
    mov     qword [rbx + usend.piece_last], 0
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; ha_uh2_piece: (C3b) piece_take's work for an HTTP/2 upload starved for pieces (usend.upload_conn named its
;   connection): one came. The stream waits on the server again - its response window from now, unless its answer's
;   head came (its reader's state times it then) -, its content is pumped (uh2_send_data takes the piece), and the turn
;   settles: the frames out, the timer - BUSY meanwhile, as in any turn (on_sent may post more pieces: they come
;   through the posts' stack, never into this turn).
;   In: rdi = conn (US_H2), rsi = usend (UH2S_STARVED, still on the connection: every end of its stream clears
;   upload_conn first). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_piece:function hidden (ha_uh2_piece.end - ha_uh2_piece)
align 16
ha_uh2_piece:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.h2]
    mov     r13, rsi
    or      dword [r12 + uh2.flags], UH2F_BUSY  ; (uh2_settle clears it)
    and     dword [r13 + usend.h2_flags], ~UH2S_STARVED
    test    dword [r13 + usend.h2_flags], UH2S_FINAL
    jnz     .settle
    mov     rdi, r13
    call    uh2_time
.settle:
    call    uh2_settle                      ; (rbx = conn, r12 = uh2; it may close a failed connection)
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; uh2_control: a control frame with a 4-octet payload into the output - RST_STREAM's error code or WINDOW_UPDATE's
;   increment, big-endian.
;   In: rbx = conn, edi = the type, esi = the stream, edx = the payload's value.
;   Out: eax = 0, or -ENOMEM (nothing written). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_control:
    mov     rax, [rbx + UPX + upx.h2]
    test    dword [rax + uh2.flags], UH2F_H3
    jnz     ha_uh3_control                  ; (C4a: a tail call) a stream's reset, QUIC's both ways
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
    mov     rax, [rdi + UPX + upx.h2]
    test    dword [rax + uh2.flags], UH2F_H3
    jnz     ha_uh3_event                    ; (C4a: a tail call) datagrams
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
; uh2_read: the socket's octets into the input until it is empty (recvfrom, MSG_DONTWAIT; EINTR tried again; (C5) a receive that did
;   not fill the input's room says so by itself: UP_DRY) - (C5) or was read
;   HA_UP_READS times: the rest waits for the next turn, or a server that sends without a pause would keep the worker -, the
;   frames taken whole as they come (uh2_frames). The end of the stream - the server closed - or a socket error fails
;   the connection (ha_uh2_fail, UF_NONE: what it carried fails, or goes again where it may). (Step 4) Over TLS the
;   input is plaintext from the records (utls_recv: a ticket or a key update taken on the way, what the engine owes
;   for them sent as far as the socket takes it); the server's close_notify, or a FIN without it, is the end of the
;   stream, and a TLS failure fails the connection with its code (our alert sent first). (C5) What comes over a connection that
;   closes in stages is read and discarded, records as they are: the end of the stream is all that is waited for.
;   In: rbx = conn, r12 = uh2. Out: eax = 0 (read to EAGAIN, or as often as a turn may), 1 (closed).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_read:
    sub     rsp, 8                          ; aligned for the calls
    UP_TURN rbx
.recv:
    mov     rdx, [rbx + conn.rcap]
    mov     rsi, [rbx + conn.rlen]
    sub     rdx, rsi                        ; the room (never 0: a frame is at most UH2_FRAME_MAX + 9 octets, and the
                                            ; input keeps at most one partial frame between reads)
    add     rsi, [rbx + conn.rbuf]
    cmp     qword [rbx + UPX + upx.tls], 0
    jne     .tls                            ; (C5: counted where the records are read: utls_layer_fill)
    UP_DRY  rbx, .drained
    dec     dword [rbx + UPX + upx.reads]
    jz      .drained
    mov     edi, [rbx + conn.fd]
    mov     r10d, MSG_DONTWAIT
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_recvfrom
    syscall
    cmp     rax, rdx                        ; (unsigned: an error is above any room)
    jae     .judge
    mov     dword [rbx + UPX + upx.dry], 1
.judge:
    test    rax, rax
    jg      .octets
    jz      .ended
    cmp     rax, -EINTR
    je      .recv
.no_octets:
    cmp     rax, -EAGAIN
    je      .drained
    mov     esi, eax                        ; a socket error (ECONNRESET, ...); (step 4) or a TLS failure's code
    jmp     .fail
.tls:
    mov     rdi, rbx
    call    ha_up_tls_recv                  ; rax = octets; 0 close_notify; -EAGAIN; -ECONNRESET at a bare FIN; -errno
    test    rax, rax
    jg      .octets
    jz      .ended
    jmp     .no_octets
.ended:
    mov     esi, -ECONNRESET                ; the server closed it: what it carried ends
.fail:
    mov     rdi, rbx
    mov     edx, UF_NONE
    call    ha_uh2_fail
    mov     eax, 1
    jmp     .out
.octets:
    test    dword [r12 + uh2.flags], UH2F_PARTED
    jnz     .recv
    add     [rbx + conn.rlen], rax
    mov     rax, [rbx + conn.worker]
    mov     rax, [rax + worker.now_ms]
    mov     [r12 + uh2.heard_ms], rax       ; (step 3) the connection is heard: a window that ends finds it alive
    call    uh2_frames                      ; eax = 1: closed
    test    eax, eax
    jz      .recv
    jmp     .out
.drained:
    xor     eax, eax
.out:
    mov     dword [rbx + UPX + upx.reads], 0    ; (a closed connection's memory stays until the batch ends)
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; uh2_frames: every whole frame in the input, in order (uh2_frame); a frame larger than our SETTINGS_MAX_FRAME_SIZE is
;   a FRAME_SIZE_ERROR (RFC 9113 4.2) as soon as its header is read - (C5) but before the server's preface it is no frame at
;   all (an HTTP/1.1 server's "HTTP/1.1 400" reads as one of 4,740,180 octets): PROTOCOL_ERROR (3.4). The partial frame left
;   moves to the input's start; then the connection's window is granted again once half of it was taken (uh2_grant).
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
    mov     [r12 + uh2.frame_end], r13      ; (C3e) where the frames after it start: uh2_whole_ahead looks there
    call    uh2_frame
    test    eax, eax
    jz      .frame
    jmp     .out                            ; closed: the input is no longer the connection's concern
.too_large:
    mov     edi, H2_PROTOCOL_ERROR
    mov     eax, H2_FRAME_SIZE_ERROR
    test    dword [r12 + uh2.flags], UH2F_SETTINGS_SEEN
    cmovnz  edi, eax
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
;   row on its stream (6.10); the server's first frame is its SETTINGS (3.4) - (C5) a GOAWAY there breaks that rule, but it says
;   why the server wants no connection, and the requests hear its code -; a PUSH_PROMISE answers our ENABLE_PUSH 0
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
    jne     .no_preface                     ; the server's preface is a SETTINGS frame (3.4)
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
    cmp     edi, H2_ALTSVC
    je      .altsvc
.ignored:
    xor     eax, eax                        ; an extension's: ignored
    jmp     .out
.altsvc:
    test    dword [r12 + uh2.flags], UH2F_RACE
    jz      .ignored
    mov     rdi, r13                        ; (C4c) a raced member's HTTP/3, named by a frame (RFC 7838 4)
    mov     esi, r14d
    mov     edx, r15d
    call    ha_alt_frame
    jmp     .ignored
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
.no_preface:
    cmp     edi, H2_GOAWAY
    jne     .protocol
    cmp     r14d, 8
    jb      .protocol
    mov     eax, [r13 + 4]
    bswap   eax                             ; the server's code
    mov     esi, -HTTPASM_ERROR_HTTP11_REQUIRED
    cmp     eax, H2_HTTP_1_1_REQUIRED
    je      .said                           ; (uh2_goaway's rule)
    CODE_ERROR rax, HTTPASM_ERROR_CONNECTION_ENDED
    mov     esi, eax
.said:
    mov     edi, H2_PROTOCOL_ERROR
    call    uh2_conn_end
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
;   window is granted again as it is taken (uh2_credit); END_STREAM delivers the answer (uh2_answer). DATA of a stream
;   that is gone (answered, failed, cancelled) is dropped - its octets granted again with the connection's.
;   (C3a step 2) The connection's window is granted as DATA comes, whatever the stream does with it (as .NET's handler
;   extends its own): the streams' windows bound what is held. The frame's octets that are no data - its padding and
;   their length - are taken at once; its data when the body takes it: appended to an answer held whole, or taken by a
;   streamed body's reader (uh2_deliver: granted at the reader's pace; max_response bounds only answers held whole -
;   httpasm.h).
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
    sub     eax, r14d                       ; (step 2) the padding and its length octet: taken now
    add     [r15 + usend.h2_unacked], eax
    mov     rdi, r15
    call    uh2_touch                       ; (step 3) its window from now, when it waits on the server
    test    r14d, r14d
    jz      .counted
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
    test    dword [r15 + usend.stream], UST_HEAD
    jnz     .streamed                       ; (step 2) a streamed body: to its reader, unbounded by max_response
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
    add     [r15 + usend.h2_unacked], r14d  ; (step 2) the data: taken with the body
.counted:
    test    dword [r15 + usend.stream], UST_HEAD
    jnz     .deliver                        ; (step 2) a streamed body's empty DATA: its END_STREAM, if any, to its reader
.appended:
    test    dword [rsp + DA_FLAGS], H2_FLAG_END_STREAM
    jnz     .ended
    ; (step 2) An answer held whole takes every octet as it comes, the padding with the data (which counts against the
    ; window too).
    mov     rdi, r15
    call    uh2_credit
    test    eax, eax
    jnz     .no_memory
.done:
    xor     eax, eax
    jmp     .out
.ended:
    mov     rdi, r15
    call    uh2_answer
    jmp     .out
.streamed:
    mov     [r15 + usend.h2_body_length], rax   ; (step 2) the body's octets so far, these with them
.deliver:
    mov     rdi, r15
    mov     rsi, r13
    mov     edx, r14d
    mov     ecx, [rsp + DA_FLAGS]
    and     ecx, H2_FLAG_END_STREAM
    call    uh2_deliver                     ; (eax 0: a stream's end or failure never closes the connection)
    jmp     .out
.malformed:
    mov     rdi, r15
    mov     esi, H2_PROTOCOL_ERROR
    mov     edx, -(HTTPASM_ERROR_PROTOCOL + H2_PROTOCOL_ERROR)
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
    mov     edx, -(HTTPASM_ERROR_PROTOCOL + H2_FLOW_CONTROL_ERROR)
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
global ha_uh2_body_append:function hidden
align 16
ha_uh2_body_append:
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
;     Upgrade in HTTP/2: 8.6) or ends the stream - malformed, -(HTTPASM_ERROR_RULE + STATUS) -, or (C5) the interim ones before one
;     answer come to more together than one list may (UH2_LIST_SIZE): HEAD_TOO_LARGE, for a server could send them without an end; a final one is kept,
;     HEAD's answer gets NO_BODY whatever it says (RFC 9110 9.3.2), and a content-length past max_response cancels the
;     stream now (-EMSGSIZE), before its octets come; with END_STREAM the answer is whole (uh2_answer);
;   - after the final head, trailers (httpasm_h2_trailers), which must end the stream (8.1: else malformed: PROTOCOL_ERROR);
;     then the answer is whole.
;   (C3a step 2) A final head that does not end its stream: a streamed post's goes to head() now (uh2_stream_head: its
;   body streams, not bounded by max_response), and its trailers' END_STREAM is the body's end, to its reader (uh2_deliver),
;   who may ask for them then ((C5) httpasm_upstream_trailers) -; an answer held whole whose body may pass its stream's window (no
;   content-length, or a longer one) gets it raised to UH2_WHOLE_WINDOW in one WINDOW_UPDATE.
;   (C3b) A stream holding its content for the server's 100 (UH2S_EXPECT): a 100 releases it (uh2_continue), a final
;   head first refuses it (uh2_refuse: the content never goes), other interim answers leave it held.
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
    mov     rdi, r13
    call    uh2_touch                       ; (step 3) a head, interim or final, or trailers: its window from now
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
    ; (C5) What all of them came to: each was within UH2_LIST_SIZE, so 32 bits hold the sum. Each also began the response window anew
    ; (uh2_touch), so without this bound nothing would end a server that sends no other answer.
    mov     eax, [r12 + uh2.output + httpasm_hpack_output.list_size]
    add     eax, [r13 + usend.h2_interim]
    mov     [r13 + usend.h2_interim], eax
    cmp     eax, UH2_LIST_SIZE
    ja      .too_many
    ; (C3b) The server's 100 (Continue) to a stream holding its content: it goes now. Any other interim answer (103,
    ; say) is no word on the content, and a 100 to a stream holding nothing is dropped as before.
    cmp     r15d, 100
    jne     .done
    test    dword [r13 + usend.h2_flags], UH2S_EXPECT
    jz      .done
    mov     rdi, r13
    call    uh2_continue
    jmp     .done
.final:
    ; (C3b) A final answer before the 100 to a stream holding its content: the content never goes (uh2_refuse), and the
    ; answer is taken as any.
    test    dword [r13 + usend.h2_flags], UH2S_EXPECT
    jz      .final_head
    mov     rdi, r13
    call    uh2_refuse
.final_head:
    test    dword [r12 + uh2.flags], UH2F_RACE
    jnz     .raced
.heard:
    mov     [r13 + usend.h2_head], r14
    or      dword [r13 + usend.h2_flags], UH2S_FINAL
    lea     rax, [r13 + usend.h2_response + httpasm_client_response.head]
    cmp     dword [r13 + usend.method], HTTPASM_METHOD_HEAD
    jne     .bodied
    or      dword [rax + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_NO_BODY
.bodied:
    test    dword [rax + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_NO_BODY
    jnz     .whole
    ; (step 2) A head that ends its stream is a whole answer: nothing to stream, no window to raise.
    test    dword [rsp + SE_FLAGS], H2_FLAG_END_STREAM
    jnz     .whole
    cmp     qword [r13 + usend.on_body], 0
    jne     .streams                        ; (step 2) a streamed post: head() now, its body to its reader
    test    dword [rax + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH
    jz      .raise
    mov     rcx, [rbx + UPX + upx.pool]
    mov     rcx, [rcx + upool.upstream]
    mov     rdx, [rax + httpasm_response_head.content_length]
    cmp     rdx, [rcx + upstream.max_response]
    ja      .too_large
    mov     ecx, [r13 + usend.h2_window]
    cmp     rdx, rcx
    jbe     .whole                          ; (step 2) within the stream's first window: no raise needed
.raise:
    ; (step 2) An answer held whole whose body may pass the stream's window (no content-length, or a longer one): raised to
    ; UH2_WHOLE_WINDOW now, in one WINDOW_UPDATE, so the server is not held to a streamed body's pace. (C4h) One from a far server began
    ; with as much.
    mov     r14d, UH2_WHOLE_WINDOW
    sub     r14d, [r13 + usend.h2_window]
    jz      .whole
    mov     edi, H2_WINDOW_UPDATE
    mov     esi, [r13 + usend.h2_id]
    mov     edx, r14d
    call    uh2_control
    test    eax, eax
    jnz     .no_memory                      ; (the head kept in .h2_head goes with the request: uh2_release)
    add     [r13 + usend.h2_recv_window], r14d
    add     [r13 + usend.h2_window], r14d
.whole:
    test    dword [rsp + SE_FLAGS], H2_FLAG_END_STREAM
    jz      .done
    mov     rdi, r13
    call    uh2_answer
    jmp     .out
.streams:
    ; (C3e) Its body whole in this read already: answered whole (uh2_whole_ahead), as an HTTP/1.1 answer whose body
    ; came with its head is - else head() now, and the body streams.
    mov     rdi, r13
    call    uh2_whole_ahead                 ; eax = 1: answered, the stream gone; (C5) 2: its trailers, in this read, answer it
    test    eax, eax
    jnz     .done
    mov     rdi, r13
    call    uh2_stream_head                 ; (eax 0: the connection stays open)
    jmp     .out
.raced:
    mov     rdi, rbx                        ; (C4c) where the member's HTTP/3 is, if the answer says so
    lea     rsi, [r13 + usend.h2_response + httpasm_client_response.head]
    call    ha_alt_heard
    jmp     .heard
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
    test    dword [r13 + usend.stream], UST_HEAD
    jnz     .stream_trailers                ; (step 2) a streamed body's
    mov     rdi, r13
    call    uh2_answer
    jmp     .out
.stream_trailers:
    ; (step 2) A streamed body's: their END_STREAM is the body's end, to its reader with no octets (uh2_deliver: the
    ; content-length's check first). (C5) The section stays with the stream until its reader heard that end, however
    ; late it comes for it, and goes with the stream's state whichever way that ends (uh2_release).
    mov     rdi, r13
    xor     esi, esi
    xor     edx, edx
    mov     ecx, H2_FLAG_END_STREAM
    call    uh2_deliver
    jmp     .out
.open_trailers:
    mov     rdi, r14
    call    free wrt ..plt
    mov     edx, -(HTTPASM_ERROR_PROTOCOL + H2_PROTOCOL_ERROR)  ; a second HEADERS that does not end the stream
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
.cancelled:
    mov     rdi, r13
    mov     esi, H2_CANCEL
    call    uh2_stream_error
    jmp     .out
.too_many:
    mov     edx, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_HEAD_TOO_LARGE)
    jmp     .cancelled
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
global ha_uh2_keep:function hidden
align 16
ha_uh2_keep:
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
global ha_uh2_answer:function hidden
align 16
ha_uh2_answer:
uh2_answer:
    push    r13
    push    r14
    push    r15
    sub     rsp, 16                         ; three pushes + 16: aligned for the calls
    mov     r13, rdi
    call    uh2_unlink
    call    uh2_content_wanted              ; (C5)
    or      dword [r12 + uh2.flags], UH2F_ANSWERED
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
    ; (C3b) An upload answered whole while pieces were still to go (a head that ended its stream): they go back,
    ; -ECANCELED, before head() hears the answer.
    test    dword [r13 + usend.stream], UST_UPLOAD
    jz      .built
    mov     rdi, r13
    mov     esi, -ECANCELED
    call    uh2_upload_stop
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
    test    dword [r13 + usend.h2_flags], UH2S_BORROWED
    jz      .owned
    xor     eax, eax                        ; (C3e) lent from the input (uh2_whole_ahead): nothing of ours to free
.owned:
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
; uh2_whole_ahead: (C3e) a streamed post's final head without END_STREAM (uh2_section's .streams). When the frames right
;   after it in this read are its own stream's DATA alone, the last with END_STREAM, every one whole in the input, its
;   data in one frame at most, and within what the frame-by-frame path checks them against - the frame size, the
;   padding, the stream's and the connection's windows, the content-length -, the answer is whole already: it goes to
;   head() whole (stream NULL) through uh2_answer, as an HTTP/1.1 answer whose body came with its head does - one
;   callback, where streaming it took head(), a read posted back and on_body (C3e measured that round trip on every
;   small answer). The body is lent from the input as it lies (UH2S_BORROWED: valid through head(), as every answer's
;   octets are); the frames stay in the input, and uh2_frames then drops them as a gone stream's (uh2_data counts them
;   against the connection's window there, as any).
;   (C5) In the place of its END_STREAM the data may have the answer's trailers behind it, a HEADERS frame of the stream's with
;   END_STREAM and END_HEADERS, whole in this read too: so a server answers a unary gRPC call, in one write. They cannot be read ahead
;   - HPACK's sections are decoded in the order they come -, so the answer's head is held back instead (eax = 2): without a head() the
;   frames behind it take the stream for an answer held whole, which uh2_data gathers (within max_response, asked here) and the
;   trailers' section answers (uh2_section), later in this very read and in one callback as well. That the answer's end is in this
;   read is all that allows it: a head held back for frames that are still to come would keep a program from what its server said.
;   Anything else - a frame of another kind or stream between, one not
;   whole yet, data in two frames or more, a check the frame-by-frame path would fail - leaves the body to stream as
;   before, so nothing is answered here that the frames would refuse; and so does a request whose own content is still
;   going (no END_STREAM of ours yet: an upload's pieces, a lent body being framed), whose caller may still touch it
;   until the streamed body's end.
;   In: rbx = conn, r12 = uh2 (frame_end: past the head's last frame), rdi = usend (open, UH2S_FINAL, its head kept, no
;   body held yet). Out: eax = 1 (answered: the stream is gone), 2 (C5: held back; its trailers, in this read, answer it), 0 (not
;   whole in this read: stream it).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
WA_DATA     equ 0       ; the data's first octet in the input (0: no data yet)
WA_LENGTH   equ 8       ; its octets
align 16
uh2_whole_ahead:
    push    r13
    push    r14
    push    r15
    sub     rsp, 32                         ; three pushes + 32: aligned for the call
    mov     r13, rdi
    ; Only a request whose own content has all gone (our END_STREAM: a GET's on its HEADERS, a body's on its last DATA):
    ; head() whole is the request's final status, after which its caller may touch nothing of it - an upload still
    ; sending its pieces, or a lent body still being framed, keeps its record until the streamed body's end, as before.
    test    dword [r13 + usend.h2_flags], UH2S_ENDED_LOCAL
    jz      .stream
    xor     eax, eax
    mov     [rsp + WA_DATA], rax
    mov     [rsp + WA_LENGTH], rax
    mov     r14, [r12 + uh2.frame_end]      ; the next frame's offset in the input
    xor     r15d, r15d                      ; the frames' payloads so far (padding counts against the windows too)
.frame:
    mov     rsi, [rbx + conn.rbuf]
    mov     rax, [rbx + conn.rlen]
    sub     rax, r14
    cmp     rax, H2_FRAME_HEADER
    jb      .stream                         ; no whole header: the body has not all come
    mov     ecx, [rsi + r14]
    bswap   ecx                             ; the length's three octets, then the type
    mov     edx, ecx
    shr     edx, 8                          ; the payload's length
    cmp     edx, UH2_FRAME_MAX
    ja      .stream                         ; uh2_frames' FRAME_SIZE_ERROR: its to find
    lea     r8, [rdx + H2_FRAME_HEADER]
    cmp     rax, r8
    jb      .stream                         ; not whole yet
    cmp     cl, H2_DATA
    jne     .behind                         ; another kind: its trailers, or frame by frame
    mov     eax, [rsi + r14 + 5]
    bswap   eax
    and     eax, H2_MAX_WINDOW
    cmp     eax, [r13 + usend.h2_id]
    jne     .stream                         ; another stream's between: frame by frame
    movzx   r9d, byte [rsi + r14 + 4]       ; the flags
    lea     r10, [rsi + r14 + H2_FRAME_HEADER]  ; the payload
    mov     r11d, edx                       ; its data, less any padding
    add     r15, rdx
    cmp     r15, [r12 + uh2.recv_window]
    ja      .stream                         ; past the connection's window (uh2_data's .flow)
    mov     eax, [r13 + usend.h2_recv_window]
    cmp     r15, rax
    ja      .stream                         ; past the stream's (uh2_data's .stream_flow)
    test    r9d, H2_FLAG_PADDED
    jz      .unpadded
    test    edx, edx
    jz      .stream                         ; no room for the pad length (uh2_data's .protocol)
    movzx   eax, byte [r10]
    inc     r10
    dec     r11d
    cmp     eax, r11d
    ja      .stream                         ; padding as long as the payload or longer
    sub     r11d, eax
.unpadded:
    test    r11d, r11d
    jz      .counted                        ; an empty DATA: no data of its own
    cmp     qword [rsp + WA_DATA], 0
    jne     .stream                         ; data in a second frame: streamed (one frame is lent, never copied)
    mov     [rsp + WA_DATA], r10
    mov     [rsp + WA_LENGTH], r11
.counted:
    add     r14, r8                         ; past it
    test    r9d, H2_FLAG_END_STREAM
    jz      .frame
    ; The end: the content-length, when the head gave one, must be the body's (uh2_data's and uh2_answer's checks).
    test    dword [r13 + usend.h2_response + httpasm_client_response.head + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH
    jz      .whole
    mov     rax, [rsp + WA_LENGTH]
    cmp     rax, [r13 + usend.h2_response + httpasm_client_response.head + httpasm_response_head.content_length]
    jne     .stream
.whole:
    mov     rax, [rsp + WA_DATA]
    mov     [r13 + usend.h2_body], rax      ; (0 with no data: uh2_answer lends its empty body)
    mov     rax, [rsp + WA_LENGTH]
    mov     [r13 + usend.h2_body_length], rax
    or      dword [r13 + usend.h2_flags], UH2S_BORROWED
    mov     rdi, r13
    call    uh2_answer                      ; head() whole, the stream gone (rbx = conn, r12 = uh2)
    mov     eax, 1
    jmp     .out
.behind:
    ; (C5) Its trailers, whole? What the frame-by-frame path would find wrong with them or the length it finds: a stream they do not end
    ; (8.1), a content-length the data missed (8.1.1), a section that breaks a rule of its own, which then fails an answer held whole.
    cmp     cl, H2_HEADERS
    jne     .stream
    mov     eax, [rsi + r14 + 5]
    bswap   eax
    and     eax, H2_MAX_WINDOW
    cmp     eax, [r13 + usend.h2_id]
    jne     .stream                         ; another stream's between: frame by frame
    movzx   eax, byte [rsi + r14 + 4]
    and     eax, H2_FLAG_END_STREAM | H2_FLAG_END_HEADERS | H2_FLAG_PADDED | H2_FLAG_PRIORITY
    cmp     eax, H2_FLAG_END_STREAM | H2_FLAG_END_HEADERS
    jne     .stream                         ; a CONTINUATION behind it, which may not be here yet; no end; or a padding or a priority, whose
                                            ; octets the frame may not have room for: a connection error, found frame by frame
    mov     rax, [rsp + WA_LENGTH]
    test    dword [r13 + usend.h2_response + httpasm_client_response.head + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH
    jz      .bounded
    cmp     rax, [r13 + usend.h2_response + httpasm_client_response.head + httpasm_response_head.content_length]
    jne     .stream
.bounded:
    mov     rcx, [rbx + UPX + upx.pool]
    mov     rcx, [rcx + upool.upstream]
    cmp     rax, [rcx + upstream.max_response]
    ja      .stream                         ; more than an answer held whole may have: its caller streams it
    mov     eax, 2
    jmp     .out
.stream:
    xor     eax, eax
.out:
    add     rsp, 32
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; uh2_priority: PRIORITY (6.3; deprecated, 5.3.2) - uh2_frame's handler contract: ignored, but on stream 0 a
;   PROTOCOL_ERROR, and a length other than 5 its stream's FRAME_SIZE_ERROR (the request hears that code).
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
    mov     edx, -(HTTPASM_ERROR_PROTOCOL + H2_FRAME_SIZE_ERROR)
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
;   it goes again, (C5) a few times (uh2_unserved); any other code ends its request with that code, -(HTTPASM_ERROR_STREAM_RESET + it: no RST
;   of ours: 5.4.2) - but HTTP_1_1_REQUIRED
;   in the place of an answer (C5), as IIS sends it for NTLM and Negotiate: -HTTPASM_ERROR_HTTP11_REQUIRED, for the caller to ask over HTTP/1.1.
;   A stream whose answer began never goes again, whatever the code. (C3a step 2: a streamed body's, for a second head() would
;   break its contract. (C5) And one whose answer is held whole: a server that says of a request it answered that it did nothing
;   of it is wrong in one of the two, and .NET's handler does not send it again either.) It ends with the code, its reader
;   hearing it after what the stream holds (uh2_end). (C3b) Nor does an upload one of whose pieces went back to its caller
;   (UST_PIECED): its body could not go again whole. (C5) It ends -EAGAIN: its caller may send it again, who may have the body still.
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
    test    dword [r15 + usend.h2_flags], UH2S_FINAL
    jnz     .reset
    mov     rdi, r15
    mov     esi, -EAGAIN
    test    dword [r15 + usend.stream], UST_PIECED
    jnz     .code_known
    mov     rdi, [rbx + UPX + upx.pool]
    mov     rsi, r15
    call    uh2_unserved
    jmp     .done
.reset:
    mov     rdi, r15
    cmp     eax, H2_HTTP_1_1_REQUIRED
    jne     .code
    mov     esi, -HTTPASM_ERROR_HTTP11_REQUIRED
    test    dword [r15 + usend.h2_flags], UH2S_FINAL
    jz      .code_known                     ; (C5) after its answer's head it is a code like any other
.code:
    CODE_ERROR rax, HTTPASM_ERROR_STREAM_RESET
    mov     esi, eax
.code_known:
    call    uh2_end                         ; (step 2: uh2_fail_request's for an answer that did not stream)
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
;   change (6.9.2: below 0 allowed; past 2^31 - 1, like the value itself, FLOW_CONTROL_ERROR), (C5) in one walk over the streams at the frame's
;   end, whatever number of values it holds: 2,730 fit in one, a server that allows them has a thousand streams of ours open, and a walk for each
;   had such a server keep the worker with frames that cost it nothing; MAX_FRAME_SIZE outside
;   2^14 .. 2^24 - 1 is a PROTOCOL_ERROR, else our frames' largest payload; MAX_HEADER_LIST_SIZE bounds a request's fields
;   (uh2_headers_out), here and at the beginning of the member's next connection; others are ignored. (C5) The first ends the time in which a hundred streams are all: with no word of streams in it there is no limit, and what
;   it leaves waiting is spread (UH2F_SPREADS). Then the ACK (6.5.3; one too many: uh2_count_ack). The pump at the turn's end uses what opened.
; -----------------------------------------------------------------------------
SW_OLD      equ 0                           ; the server's INITIAL_WINDOW_SIZE before the frame
SW_HIGH     equ 8                           ; the frame's highest one, or -1: it has none
SW_FRAME    equ 24                          ; (aligned for the calls)

align 16
uh2_settings:
    sub     rsp, SW_FRAME
    mov     eax, [r12 + uh2.peer_window]
    mov     [rsp + SW_OLD], rax
    mov     qword [rsp + SW_HIGH], -1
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
    test    dword [r12 + uh2.flags], UH2F_SETTINGS_SEEN
    jnz     .setting
    or      dword [r12 + uh2.flags], UH2F_SETTINGS_SEEN | UH2F_SPREADS
    mov     dword [r12 + uh2.max_streams], 0xFFFFFFFF
    mov     dword [r12 + uh2.peer_list], 0xFFFFFFFF ; (an earlier connection's word ends here)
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
    mov     [r12 + uh2.peer_window], edx
    cmp     [rsp + SW_HIGH], rdx            ; (signed, and -1 below every value: rdx is the zero-extended one)
    jge     .setting
    mov     [rsp + SW_HIGH], rdx
    jmp     .setting
.frame:
    cmp     edx, H2_MIN_FRAME_SIZE
    jb      .protocol
    cmp     edx, H2_MAX_FRAME_SIZE
    ja      .protocol
    mov     [r12 + uh2.peer_frame], edx
    jmp     .setting
.applied:
    ; The windows of the open streams: taken one after the other (6.5.3) the values move a window to and fro, and it ends where the last one has it. It
    ; may not pass 2^31 - 1 on the way, which the highest of them decides.
    mov     rcx, [rsp + SW_HIGH]
    test    rcx, rcx
    js      .moved                          ; none named: the walk is spared (it would add 0 to each window)
    mov     eax, [r12 + uh2.peer_window]
    sub     rcx, [rsp + SW_OLD]             ; the most that a window gains on the way, and what it gains in the end: signed
    sub     rax, [rsp + SW_OLD]
    mov     rdx, [r12 + uh2.streams]
.each:
    test    rdx, rdx
    jz      .moved
    mov     rsi, [rdx + usend.h2_send_window]
    lea     rdi, [rsi + rcx]
    add     rsi, rax
    cmp     rdi, H2_MAX_WINDOW
    jg      .flow
    mov     [rdx + usend.h2_send_window], rsi
    mov     rdx, [rdx + usend.h2_next]
    jmp     .each
.moved:
    ; (C5) What it says of the size of a request's fields the next connection begins with. (Compared first: the workers share the line.)
    call    ha_uh2_limit_at
    mov     ecx, [r12 + uh2.peer_list]
    xor     edx, edx
    cmp     ecx, -1
    not     rcx                             ; (no flag changes)
    cmove   rcx, rdx                        ; no limit: 0
    cmp     [rax], rcx
    je      .remembered
    mov     [rax], rcx
.remembered:
    call    uh2_count_ack
    test    eax, eax
    jnz     .calm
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
    jnz     .frame_size
    ; Our SETTINGS taken: nothing waits on it but, (C5) through a proxy's tunnel, how long that took.
    cmp     qword [r12 + uh2.path], 0
    jge     .done
    call    ha_up_clock
    add     rax, [r12 + uh2.path]
    or      rax, 1                          ; (never 0, which says that there is no tunnel)
    mov     [r12 + uh2.path], rax
    jmp     .done
.calm:
    mov     edi, H2_ENHANCE_YOUR_CALM
    jmp     .error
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
    add     rsp, SW_FRAME
    ret

; -----------------------------------------------------------------------------
; uh2_count_ack: (C5) one acknowledgment more that the server has us write. A SETTINGS or a PING costs it nine octets, and it may send
;   them for as long as it likes: from one that reads none of the answers they would gather here without an end (CVE-2019-9512, CVE-2019-9515).
;   So they are counted, and once UH2_ACKS_MOST of them were written and the first of these could not leave, the connection ends
;   (ENHANCE_YOUR_CALM, as our server ends such a client): twice as many may wait, never more. Those that left count no more: a
;   server that pings at every round trip of a long upload, as gRPC's do to find their window, gets each answer behind content
;   that keeps the output full for hours. Nor does it count what a single turn brought: that goes to the socket first.
;   In: rbx = conn, r12 = uh2; called with rsp 16-aligned. Out: eax = 0 (counted), 1 (too many). Clobbers the
;   caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_count_ack:
    cmp     dword [r12 + uh2.acks], UH2_ACKS_MOST
    jb      .count
    sub     rsp, 8                          ; aligned for the call
    mov     rdi, rbx
    call    uh2_flush
    add     rsp, 8
    test    eax, eax
    jnz     .counted                        ; a send that failed says so again at the turn's end
    mov     rax, [r12 + uh2.left]
    cmp     rax, [r12 + uh2.acks_from]
    jbe     .too_many                       ; not an octet of the first one went
    mov     dword [r12 + uh2.acks], 0
.count:
    cmp     dword [r12 + uh2.acks], 0
    jne     .counted
    mov     rax, [rbx + conn.wlen]          ; the first of a thousand: it begins behind what waits now
    sub     rax, [rbx + conn.wsent]
    add     rax, [r12 + uh2.left]
    mov     [r12 + uh2.acks_from], rax
.counted:
    inc     dword [r12 + uh2.acks]
    xor     eax, eax
    ret
.too_many:
    mov     eax, 1
    ret

; -----------------------------------------------------------------------------
; uh2_ping: PING (6.7) - uh2_frame's handler contract. On a stream, PROTOCOL_ERROR; a length other than 8,
;   FRAME_SIZE_ERROR. Answered with the same octets and ACK (one too many: uh2_count_ack). (C3c) An ACK whose octets name our keep-alive ping's
;   count (uh2_ping_send) ends that ping's wait (UH2F_PING off; the octets read just now restart the delay); any
;   other ACK - none of ours awaited, another payload - is ignored: RFC 9113 6.7 makes no error of it.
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
    jnz     .ack
    call    uh2_count_ack
    test    eax, eax
    jnz     .calm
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
.ack:
    ; (C3c) Ours? The count went big-endian, as .NET's handler writes its own.
    test    dword [r12 + uh2.flags], UH2F_PING
    jz      .out                            ; none awaited: ignored (eax 0)
    mov     rcx, [r13]
    bswap   rcx
    cmp     rcx, [r12 + uh2.ping_count]
    jne     .out                            ; another payload: not our ping's ACK, ignored
    and     dword [r12 + uh2.flags], ~UH2F_PING
    jmp     .out
.calm:
    mov     edi, H2_ENHANCE_YOUR_CALM
    jmp     .error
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
; uh2_ping_send: (C3c) our keep-alive PING (RFC 9113 6.7) into the output, for the turn's flush (uh2_settle): its
;   payload the next count, big-endian - 1, 2, ... as .NET's handler counts its own -, which the server's ACK names
;   back (uh2_ping); its ACK awaited from now (UH2F_PING, ping_sent_ms), so no other goes before it. (C5) Where more than
;   UH2_PING_AHEAD octets go before it, what the server has of them is noted, for the end of that wait (uh2_ping_waits).
;   In: rbx = conn (open), r12 = uh2. Out: eax = 0, or -ENOMEM (no room for the frame: the caller fails the
;   connection, as any turn whose output cannot grow). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_ping_send:
    test    dword [r12 + uh2.flags], UH2F_H3
    jnz     ha_uh3_ping                     ; (C4a: a tail call) QUIC's PING: any datagram of the server's answers it
    sub     rsp, 8                          ; aligned for the call
    mov     rdi, rbx
    mov     esi, H2_FRAME_HEADER + 8
    call    ha_output_reserve               ; (eax: 0, or -ENOMEM - returned as it is)
    test    eax, eax
    jnz     .out
    mov     rdi, [rbx + conn.wbuf]
    add     rdi, [rbx + conn.wlen]
    mov     esi, 8
    mov     edx, H2_PING
    xor     ecx, ecx
    xor     r8d, r8d
    call    uh2_header
    mov     rax, [r12 + uh2.ping_count]
    inc     rax
    mov     [r12 + uh2.ping_count], rax
    bswap   rax
    mov     [rdi], rax
    add     qword [rbx + conn.wlen], H2_FRAME_HEADER + 8
    call    uh2_taken                       ; (C5) rax: what the server has
    mov     rdx, [rbx + conn.wlen]
    sub     rdx, [rbx + conn.wsent]
    add     rdx, [r12 + uh2.left]
    mov     [r12 + uh2.ping_end], rdx
    lea     rcx, [rax + UH2_PING_AHEAD]
    cmp     rcx, rdx
    cmovge  rax, rdx                        ; next to nothing before it: as if the server had it
    mov     [r12 + uh2.ping_way], rax
    mov     rax, [rbx + conn.worker]
    mov     rax, [rax + worker.now_ms]
    mov     [r12 + uh2.ping_sent_ms], rax
    or      dword [r12 + uh2.flags], UH2F_PING
    xor     eax, eax
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; uh2_taken: (C5) how many octets of the output the server's kernel has, as far as our socket knows: those that left it, less the ones on their way. Over
;   TLS it is a little off, by the records that wait for the socket (some 64 KiB at the most) and by TLS's own octets: good enough to see whether anything
;   moves, and no exact count (uh2_lingers has one). Where the kernel does not say what is on its way, all that left the output counts: what our socket
;   takes shows that a server moves as well, in lumps. In: rbx = conn (over TCP), r12 = uh2. Out: rax, signed. Clobbers rcx, rdx, rsi, rdi, r11.
; -----------------------------------------------------------------------------
align 16
uh2_taken:
    call    uh2_on_the_way
    xor     ecx, ecx
    cmp     eax, UH2_UNTOLD
    cmove   eax, ecx
    neg     rax
    add     rax, [r12 + uh2.left]
    ret

; -----------------------------------------------------------------------------
; uh2_ping_waits: (C5) the time for our PING's answer is over: whether the way took it. A PING goes behind what waits before it, up to UH2_OUTPUT_HIGH of a
;   content in the output and some megabytes in the socket, and a line that takes 50 KB a second needs longer for these than the 20 s which the answer
;   usually has: a server that reads such a content without a word passed for one that is gone. So the time begins anew where the server took something
;   since the last look, unless the PING had come to it by then: whoever got it has at least one whole time to answer. A server that is gone takes
;   nothing, and is found at the first end, as ever.
;   In: rbx = conn, r12 = uh2, r13 = now. Out: eax = 1: it begins anew; 0: it is over. Clobbers rcx, rdx, rsi, rdi, r11.
; -----------------------------------------------------------------------------
align 16
uh2_ping_waits:
    mov     rax, [r12 + uh2.ping_way]
    cmp     rax, [r12 + uh2.ping_end]
    jge     .over                           ; it was there at the last look, or had next to nothing before it (HTTP/3's always)
    call    uh2_taken
    cmp     rax, [r12 + uh2.ping_way]
    jle     .over                           ; nothing moves
    mov     [r12 + uh2.ping_way], rax
    mov     [r12 + uh2.ping_sent_ms], r13
    mov     eax, 1
    ret
.over:
    xor     eax, eax
    ret

; -----------------------------------------------------------------------------
; uh2_goaway: GOAWAY (6.8) - uh2_frame's handler contract. On a stream, PROTOCOL_ERROR; shorter than 8 octets,
;   FRAME_SIZE_ERROR. No new stream starts here from now on, and the connection leaves its slot (a request for the
;   member dials anew); the streams past its last stream id were not processed, so they go again elsewhere, as the
;   queue does (uh2_unserved, uh2_requeue); those at or below it finish here, and the connection closes when none is left
;   (uh2_settle). A later GOAWAY may only lower the last id. (C3a step 2, C5) A stream past it whose answer began - the
;   server answered what it says it did not process - is not sent again (uh2_rst's rule): it ends with
;   the GOAWAY's code (uh2_end); (C3b) nor is an upload one of whose pieces went back to its caller (UST_PIECED): (C5) it ends -EAGAIN. With the code
;   HTTP_1_1_REQUIRED nothing goes again: streams and queue end -HTTPASM_ERROR_HTTP11_REQUIRED, but the one whose answer had begun.
;   The newest GOAWAY's code is kept (uh2.goaway_error): a stream that the connection's end meets open hears it (ha_uh2_fail).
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
    mov     ecx, [r13 + 4]
    bswap   ecx                             ; the code
    cmp     ecx, H2_HTTP_1_1_REQUIRED
    jne     .code_known
    or      dword [r12 + uh2.flags], UH2F_LOWER
.code_known:
    CODE_ERROR rcx, HTTPASM_ERROR_CONNECTION_ENDED
    mov     [r12 + uh2.goaway_error], ecx
    call    uh2_going_away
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
; uh2_going_away: (uh2_goaway's work, for HTTP/3's GOAWAY too: C4a) the server takes no stream past an id: no new one starts
;   here from now on (UH2F_GOAWAY, the slot left), the open ones past it - never processed - go again elsewhere ((C5) a few
;   times: uh2_unserved), or end where they may not: -EAGAIN where a piece went back already, for the caller alone can send that one again;
;   an answer that began with its code, or
;   -ECONNRESET over HTTP/3, whose GOAWAY has none. The
;   queue goes elsewhere too, and nothing is counted: a server that ends its connections after so many requests moves it often. Over
;   HTTP/3 each of those is reset first (H3_REQUEST_CANCELLED): QUIC would go on sending its content. (C5) Under UH2F_LOWER
;   none goes again: uh2_goaway says what they hear. Whoever waits to ask this server once more (uh2_unserved) goes over another
;   connection now. At the first GOAWAY alone: one that sends them on and on would have all that wait in the pool placed anew each time.
;   (Mutation testing: that is time alone. And woken before the slot is left, they would wait here for a stream until uh2_requeue sends them on.)
;   In: rbx = conn, r12 = its block, eax = the last usend.h2_id the server may have taken (a later call only lowers it).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_goaway:function hidden
align 16
ha_uh2_goaway:
uh2_going_away:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the calls
    cmp     eax, [r12 + uh2.last_id]
    jae     .marked
    mov     [r12 + uh2.last_id], eax
.marked:
    mov     r14, [rbx + UPX + upx.pool]
    test    dword [r12 + uh2.flags], UH2F_GOAWAY
    jnz     .streams
    or      dword [r12 + uh2.flags], UH2F_GOAWAY
    mov     rdi, rbx
    call    uh2_leave_slot
    mov     rdi, r14
    call    ha_up_pool_kick
.streams:
    mov     r13, [r12 + uh2.streams]
.stream:
    test    r13, r13
    jz      .queue
    mov     r15, [r13 + usend.h2_next]
    mov     eax, [r13 + usend.h2_id]
    cmp     eax, [r12 + uh2.last_id]
    jbe     .next
    test    dword [r12 + uh2.flags], UH2F_H3
    jz      .unlink
    mov     edi, H2_RST_STREAM
    mov     esi, eax
    mov     edx, H2_CANCEL
    call    uh2_control
.unlink:
    mov     rdi, r13
    call    uh2_unlink
    test    dword [r13 + usend.h2_flags], UH2S_FINAL
    jnz     .once
    ; (C5) An upload's pieces that went back do not matter: its caller may have it whole still, for HTTP/1.1.
    mov     esi, -HTTPASM_ERROR_HTTP11_REQUIRED
    test    dword [r12 + uh2.flags], UH2F_LOWER
    jnz     .ended
    ; Those of the others do: nothing was done with it, and its caller alone can send it again. (No code of the GOAWAY's could say so: a
    ; request that the server took hears the same one when the connection ends under it.)
    mov     esi, -EAGAIN
    test    dword [r13 + usend.stream], UST_PIECED
    jnz     .ended
    mov     rdi, r14
    mov     rsi, r13
    call    uh2_unserved
    jmp     .next
.once:
    mov     esi, [r12 + uh2.goaway_error]
    test    esi, esi
    jnz     .ended
    mov     esi, -ECONNRESET
.ended:
    mov     rdi, r13
    call    uh2_end
.next:
    mov     r13, r15
    jmp     .stream
.queue:
    call    uh2_requeue
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; uh2_window: WINDOW_UPDATE (6.9) - uh2_frame's handler contract. A length other than 4 is a FRAME_SIZE_ERROR. On
;   stream 0 the connection's send window grows (an increment of 0 a PROTOCOL_ERROR; past 2^31 - 1, FLOW_CONTROL_ERROR);
;   on a stream of ours, that stream's (0: its PROTOCOL_ERROR; past the maximum: its FLOW_CONTROL_ERROR - both the
;   stream's errors, which its request hears); an idle stream's is a PROTOCOL_ERROR, a stream that is gone ignored. The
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
    mov     rdi, rax
    call    uh2_touch                       ; (step 3) the server takes its content: its window from now
.done:
    xor     eax, eax
    jmp     .out
.stream_protocol:
    mov     rdi, rax
    mov     esi, H2_PROTOCOL_ERROR
    mov     edx, -(HTTPASM_ERROR_PROTOCOL + H2_PROTOCOL_ERROR)
    call    uh2_stream_error
    jmp     .out
.stream_flow:
    mov     rdi, rax
    mov     esi, H2_FLOW_CONTROL_ERROR
    mov     edx, -(HTTPASM_ERROR_PROTOCOL + H2_FLOW_CONTROL_ERROR)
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
; uh2_find: the open stream with this id, or 0 (never opened, or gone). (C5) By the table, a few at the most looked at. It walked the open list until
;   2026-12-25: a frame of 13 octets for the last of a thousand streams took the worker 3.0 to 4.5 us, for the last of four thousand 18, where one for
;   the first took 11 ns; so a server that is waited on by many requests could keep the worker, and every frame of a busy connection paid something.
;   In: r12 = uh2, edi = the id. Out: rax = the usend, or 0. Clobbers nothing else.
; -----------------------------------------------------------------------------
global ha_uh2_find:function hidden
align 16
ha_uh2_find:
uh2_find:
    mov     eax, edi
    UH2_BUCKET eax
    mov     rax, [r12 + uh2.table + rax * 8]
.next:
    test    rax, rax
    jz      .out
    cmp     [rax + usend.h2_id], edi
    je      .out
    mov     rax, [rax + usend.h2_chain]
    jmp     .next
.out:
    ret

; -----------------------------------------------------------------------------
; uh2_unlink: an open stream leaves the open list, one fewer active - (step 2) and one fewer held when its reader
;   waited on its caller (UH2S_CALLER: uh2_timer's count), (C4h) one fewer ready when its read was (UH2S_READY: whoever unlinks it answers
;   the read, uh2_end or uh2_deliver), (step 3) off the timer list when it waited on the server,
;   (C3b) off the expectation list when its content waited for the server's 100. One that is not on it is left alone.
;   In: r12 = uh2, rdi = usend; called with rsp 16-aligned (C4a: an HTTP/3 stream's leave calls on). Clobbers the
;   caller-saved registers but rdi.
; -----------------------------------------------------------------------------
global ha_uh2_unlink:function hidden
align 16
ha_uh2_unlink:
uh2_unlink:
    ; (C5) Its bucket says whether it is open, and has the link to it (a request that never started has the id 0, whose bucket it is not in).
    mov     eax, [rdi + usend.h2_id]
    UH2_BUCKET eax
    lea     rax, [r12 + uh2.table + rax * 8]
.scan:
    mov     rcx, [rax]
    test    rcx, rcx
    jz      .out
    cmp     rcx, rdi
    je      .found
    lea     rax, [rcx + usend.h2_chain]
    jmp     .scan
.found:
    xor     edx, edx
    mov     rcx, [rdi + usend.h2_chain]
    mov     [rax], rcx
    ; Off the open list by its two neighbours, or the list's own ends. (Its .h2_chain and .h2_prev stay as they are: whoever puts it on a list again sets them.)
    mov     rcx, [rdi + usend.h2_next]
    mov     rax, [rdi + usend.h2_prev]
    mov     [rdi + usend.h2_next], rdx
    lea     rdx, [rax + usend.h2_next]
    lea     rsi, [r12 + uh2.streams]
    test    rax, rax
    cmovz   rdx, rsi
    mov     [rdx], rcx
    lea     rdx, [rcx + usend.h2_prev]
    lea     rsi, [r12 + uh2.streams_tail]
    test    rcx, rcx
    cmovz   rdx, rsi
    mov     [rdx], rax
    dec     dword [r12 + uh2.active]
    btr     dword [rdi + usend.h2_flags], UH2S_READY_BIT
    sbb     dword [r12 + uh2.ready], 0
    test    dword [rdi + usend.h2_flags], UH2S_CALLER
    jz      .untime
    and     dword [rdi + usend.h2_flags], ~UH2S_CALLER
    dec     dword [r12 + uh2.held]
.untime:
    call    uh2_untime                      ; (step 3) off the timer list too
    cmp     qword [rdi + usend.h3_stream], 0
    je      uh2_unexpect                    ; (C3b: a tail call) or off the expectation list (on one at most)
    ; (C4a) An HTTP/3 stream's own state: back to the pool, or kept until the server acknowledged the request's octets.
    call    uh2_unexpect
    jmp     ha_uh3_leave                    ; (a tail call; it keeps rdi)
.out:
    ret

; -----------------------------------------------------------------------------
; uh2_release: a request's HTTP/2 state goes - the answer's blocks it gathered freed, every h2_* field back to 0 - before
;   it fails or goes again on another stream (whose start sets them afresh). (Step 2) A detached record leaves its
;   worker's list first (uh2_undetach: its links are among the fields zeroed), and a streamed body's input goes with
;   the body's blocks (.h2_body). (C3b) An upload starved on this connection is no longer: usend.upload_conn goes, so a
;   piece that comes waits for the next stream (its pieces stay on its list: a stream that goes again starts with the
;   piece that was being framed, from its first octet - UH2S_PIECE goes with the h2_* fields).
;   In: rdi = usend. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_release:
    push    rbx                             ; one push: aligned for the calls
    mov     rbx, rdi
    mov     qword [rbx + usend.upload_conn], 0
    call    uh2_undetach                    ; (rdi = usend; nothing for a record on no list)
    cmp     qword [rbx + usend.h3_stream], 0
    jne     .h3                             ; (C4a) taken off a connection that closed, not unlinked: its stream's state
.blocks:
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
.h3:
    mov     rdi, rbx
    call    ha_uh3_leave
    jmp     .blocks

; -----------------------------------------------------------------------------
; uh2_fail_request: a request off every list of this connection fails: its HTTP/2 state goes (uh2_release), then done()
;   hears the error (ha_up_fail_request: an upload's way too). (C3b) An upload's pieces held go back first, with the
;   error (uh2_upload_stop): one whose head() went has no upload_fail to give them back - its failure is its body's.
;   In: rdi = usend, esi = the error. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_fail_request:
    push    rbx
    push    r12
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    mov     rbx, rdi
    mov     r12d, esi
    test    dword [rbx + usend.stream], UST_UPLOAD
    jz      .release
    call    uh2_upload_stop                 ; (rdi, esi: the record, the error)
.release:
    mov     rdi, rbx
    call    uh2_release
    mov     rdi, rbx
    mov     esi, r12d
    add     rsp, 8
    pop     r12
    pop     rbx
    jmp     ha_up_fail_request              ; (a tail call)

; -----------------------------------------------------------------------------
; uh2_unserved: (C5) a request off every list of this connection, whose server said that it did not process it - REFUSED_STREAM
;   (RFC 9113 8.7), a GOAWAY whose last stream comes before it (6.8), HTTP/3's H3_REQUEST_REJECTED (RFC 9114 4.1.1) -: it goes
;   again, whatever its method, UH2_UNSERVED_AGAIN times; the next such answer ends it with -EAGAIN, which says that it
;   may safely be sent again, as httpasm_client_send's does. The count alone decides: its try window begins anew each time, for a server that
;   takes six seconds to say so says the same as one that takes none. (Until 2026-12-25 it had the first five in all.)
;   When: at once the first time, for most servers say it once - of what came as they retired the connection, of a stream more than they allow -, and the
;   next one finds another connection or the right number. From the second time on it waits in its pool (ha_up_pool_wait): for its moment (ha_uh2_again: 40 ms, then
;   160), or for a connection of the pool's to go, by a GOAWAY (uh2_going_away) or its end (pool_kick), whichever comes first. A server asked four times within a
;   moment says the same four times: one had sent GOAWAY and rejected what came after it, the GOAWAY's datagram was lost, and all four were over before QUIC could send
;   that again (the scenarios drawn by 7367 and 8295, 2026-12-26). It does not wait where that connection takes no more streams already, for it goes over another then;
;   nor where the pause would outlast its try window. And no stream's end wakes it: at a server that refuses for its load streams end all the time, and the
;   three would be used up as fast as ever.
;   A count of its own: such a server leaves its member good, and nothing would space the repeats or end them but the try window. One
;   that refused every stream was asked 9,956 times in three seconds over one connection, one that sent GOAWAY(0) to every
;   connection got 1,411 of them. And usend.attempts would not do: it counts the members that could not be reached as well, and
;   of a group of servers the one that lives may be the tenth.
;   One that a server may have processed all the same, its connection having broken before (UST_BROKE), ends with -ECONNRESET instead: what the
;   others say does not cover that one. (The fuzzer h3_client found it told -EAGAIN.)
;   In: rdi = pool, rsi = usend, r12 = the connection's block. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_unserved:function hidden
align 16
ha_uh2_unserved:
uh2_unserved:
    mov     edx, -EAGAIN
    mov     ecx, -ECONNRESET
    test    dword [rsi + usend.stream], UST_BROKE
    cmovnz  edx, ecx
    mov     rax, [rdi + upool.worker]
    mov     rax, [rax + worker.now_ms]
    mov     [rsi + usend.started], rax
    inc     dword [rsi + usend.unserved]
    cmp     dword [rsi + usend.unserved], UH2_UNSERVED_AGAIN
    ja      .ends
    inc     dword [rsi + usend.attempts]    ; (an attempt, and what it reports should its window close all the same: uh2_retry's)
    mov     [rsi + usend.error], edx
    test    dword [r12 + uh2.flags], UH2F_GOAWAY | UH2F_CLOSING
    jnz     uh2_place                       ; (a tail call) over another connection
    call    ha_uh2_again
    mov     rdx, rax                        ; its moment
    sub     rax, [rsi + usend.started]      ; its pause
    jz      uh2_place                       ; (a tail call) the first time: none
    mov     rcx, [rdi + upool.upstream]
    mov     ecx, [rcx + upstream.try_ms]
    cmp     rax, rcx
    jae     uh2_place                       ; (a tail call)
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the call
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, rdx
    mov     rdi, rsi
    call    uh2_release
    mov     rdi, rbx
    mov     rsi, r12
    mov     rdx, r13
    pop     r13
    pop     r12
    pop     rbx
    jmp     ha_up_pool_wait                 ; (a tail call)
.ends:
    mov     rdi, rsi
    mov     esi, edx
    jmp     uh2_fail_request                ; (a tail call)

; -----------------------------------------------------------------------------
; ha_uh2_again: (C5) the moment that a request waits for of which a server said that it had not processed it (uh2_unserved): that word's own the first time, UH2_AGAIN_MS
;   later the second, four times as long the third. One of which none said so has waited long enough.
;   In: rsi = usend. Out: rax = the moment (monotonic ms). Clobbers rcx. A leaf.
; -----------------------------------------------------------------------------
global ha_uh2_again:function hidden (ha_uh2_again.end - ha_uh2_again)
align 16
ha_uh2_again:
    xor     eax, eax
    mov     ecx, [rsi + usend.unserved]
    sub     ecx, 2
    jb      .known
    mov     eax, UH2_AGAIN_MS
    add     ecx, ecx
    shl     eax, cl
.known:
    add     rax, [rsi + usend.started]
    ret
.end:

; -----------------------------------------------------------------------------
; uh2_waited: (C5) a request that waited for a stream on a connection which takes no more goes elsewhere: no server ever saw it. Where the
;   connection opened a stream at all, nothing is counted, and its try window begins with its first attempt, which is still to come: a server that ends
;   its connections after so many requests, as nginx does after a thousand, moves a burst from one to the next for as long as it takes. A
;   connection that opened none - its dial failed, or its server ended it at once - may never open one: an attempt, bounded by that window.
;   In: rdi = pool, rsi = usend, r12 = the connection's block, edx = the error it reports if its window closed. Clobbers the caller-saved
;   registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_waited:
    cmp     dword [r12 + uh2.next_id], 1
    jbe     uh2_retry                       ; (a tail call)
    mov     rax, [rdi + upool.worker]
    mov     rax, [rax + worker.now_ms]
    mov     [rsi + usend.started], rax      ; (for one that was tried before, elsewhere)
    jmp     uh2_place                       ; (a tail call)

; -----------------------------------------------------------------------------
; uh2_retry: a request off every list of this connection goes again: its HTTP/2 state goes, it counts an attempt (so
;   up_dispatch's try window bounds it, failing it with this error once passed), and it is placed anew
;   (ha_up_dispatch: this member's next connection, or another member).
;   In: rdi = pool, rsi = usend, edx = the error it reports if its window closed.
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_retry:function hidden
align 16
ha_uh2_retry:
uh2_retry:
    inc     dword [rsi + usend.attempts]
    mov     [rsi + usend.error], edx
    ; ... and falls into uh2_place.

; uh2_place: (C4d) ... or it is placed anew without an attempt counted: it was tried nowhere, (C4e) or too early. In: rdi = pool, rsi =
; usend.
global ha_uh2_place:function hidden
ha_uh2_place:
uh2_place:
    push    rbx
    push    r12
    sub     rsp, 8                          ; two pushes + 8: aligned for the call
    mov     rbx, rdi
    mov     r12, rsi
    mov     rdi, rsi
    call    uh2_release
    mov     rdi, rbx
    mov     rsi, r12
    add     rsp, 8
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
;   with the error - (step 2) through uh2_end: a streamed body's reader that waits on its caller hears it after what
;   the stream holds.
;   In: rbx = conn, r12 = uh2, rdi = usend (open), esi = the code, edx = the error. Out: eax = 0.
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_stream_error:function hidden
align 16
ha_uh2_stream_error:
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
    call    uh2_end                         ; (step 2: uh2_fail_request's for an answer that did not stream)
    xor     eax, eax
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; uh2_conn_error: a connection error of ours (5.4.1): GOAWAY with the code - its last stream id 0: no stream of the
;   server's was processed - sent as far as the socket takes it now, then the connection fails (ha_uh2_fail, UF_NONE:
;   its requests hear the code, -(HTTPASM_ERROR_PROTOCOL + it), or go again elsewhere where they may). But INTERNAL_ERROR says that
;   there was no memory for an answer of ours: no fault of the server's, and they hear -ENOMEM.
;   In: rbx = conn, r12 = uh2, edi = the code. Out: eax = 1 (closed).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_conn_error:
    mov     esi, -ENOMEM
    cmp     edi, H2_INTERNAL_ERROR
    je      uh2_conn_end
    mov     esi, edi
    CODE_ERROR rsi, HTTPASM_ERROR_PROTOCOL
    ; ... and falls into uh2_conn_end.

; uh2_conn_end: ... the same, but its requests hear esi.
uh2_conn_end:
    push    r13
    push    r14
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    mov     r13d, edi
    mov     r14d, esi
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
    mov     esi, r14d
    mov     edx, UF_NONE
    call    ha_uh2_fail
    mov     eax, 1
    add     rsp, 8
    pop     r14
    pop     r13
    ret

; =============================================================================
; The connection's end: failures, timers, stops, closes, cancels
; =============================================================================

; -----------------------------------------------------------------------------
; ha_uh2_fail: up_fail's work for an HTTP/2 connection - a dial that failed or timed out (UF_DIAL), a socket error, the
;   server's close, a send that failed, a connection error of ours (UF_NONE, UF_UNSENT), its response window
;   (UH2_TIMEOUT), the worker's end (UH2_ABORT), (step 4) a TLS handshake that failed or chose a protocol its member
;   cannot use (UH2_REFUSED). Every request on it is taken off first - the open streams, the queue -
;   and it closes (out of its slot: ha_uh2_closing), so a done() below that sends to the member dials anew. Then:
;   - a dial: the member rests (unless the upstream fails fast: then every request fails with the dial's error, none
;     goes again, no member rests - up_fail's rule), (C5) its errno told with HTTPASM_ERROR_CONNECT. (C4d) But beside a connection of the member's that is open for the same
;     streams, one more than its server would have says nothing of the member: its requests wait for a stream there
;     (UST_STAYS), whatever the kind but UH2_ABORT;
;   - the open streams fail with the error - or, under UF_NONE and UF_UNSENT, on a connection that answered before (it
;     was good: a close under a request, as with a kept-alive HTTP/1.1 connection), a stream with no head of its
;     answer whose method may be repeated goes again (uh2_retry, bounded by its try window);
;   - the queue (never sent) goes again elsewhere (uh2_waited), unless UH2_ABORT or (step 4) UH2_REFUSED: it fails too;
;   - a request waiting on the pool may take the closed connection's room (not under UH2_ABORT), (C4d) or one that waits on another
;     of the member's connections, by a dial of its own (uh2_room_made).
;   (C3a step 2) An open stream's failure goes through uh2_end: a streamed body's reader that waits on its caller
;   hears it after what the stream holds, the record waiting detached - but at the worker's end (UH2_ABORT) every
;   stream ends now, what it holds dropped.
;   (C5) A connection that the server ended after its GOAWAY fails with the GOAWAY's code, whether its end showed as a close, a reset or a send
;   that failed: that is what the server had to say of it.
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
    ; (C4e) HTTP/3's handshake failed, a session offered with it: whatever it failed for, the member's next dial has none to offer.
    test    dword [r12 + uh2.flags], UH2F_H3
    jz      .whose
    cmp     qword [r12 + uh3.session], 0    ; (0 from the handshake's end on)
    je      .whose
    cmp     r15d, UH2_ABORT
    je      .whose                          ; the worker ends: no failure of the handshake's
    mov     rdi, rbx
    call    ha_kept_forget
    call    ha_uh2_unstart                  ; what went in its early data goes on as if it had waited
.whose:
    test    dword [r12 + uh2.flags], UH2F_RACE
    jz      .judge
    call    ha_race_failed                  ; (C4c) eax = 1: its requests are the other side's; 0: they fail as below, with
    test    eax, eax                        ; ebp and r15d as it left them
    jnz     .out
.judge:
    cmp     dword [rbx + conn.state], US_H2
    je      .judged                         ; it was open: what fails is what it carried
    cmp     r15d, UH2_ABORT
    je      .judged                         ; the worker ends (mutation testing: placed again, they would end with the rest)
    call    uh2_beside
    test    eax, eax
    jnz     .stay
.judged:
    cmp     r15d, UF_DIAL
    jne     .detach
    DIAL_ERROR ebp
    mov     rax, [r14 + upool.upstream]
    test    dword [rax + upstream.flags], HTTPASM_UPSTREAM_FAIL_FAST
    jz      .rest
    mov     r15d, UH2_ABORT                 ; fail fast: every request fails with the dial's error
    jmp     .detach
.rest:
    mov     rdi, r14
    mov     esi, [rbx + UPX + upx.member]
    mov     rdx, rbx
    call    ha_up_member_rest
.detach:
    mov     eax, [r12 + uh2.goaway_error]
    test    eax, eax
    jz      .said                           ; (nearly always)
    cmp     ebp, -ECONNRESET
    cmove   ebp, eax
    cmp     ebp, -EPIPE
    cmove   ebp, eax
.said:
    mov     r13, [r12 + uh2.streams]
    mov     rax, [r12 + uh2.queue]
    mov     [rsp], rax
    xor     eax, eax
    mov     [r12 + uh2.streams], rax
    mov     [r12 + uh2.queue], rax
    mov     [r12 + uh2.queue_tail], rax
    mov     [r12 + uh2.active], eax
    mov     [r12 + uh2.held], eax           ; (step 2: each stream's own mark goes with it below - uh2_end, uh2_release)
    mov     [r12 + uh2.queued], eax         ; (step 3: and the timer list, its marks likewise)
    mov     [r12 + uh2.timed], rax
    mov     [r12 + uh2.timed_tail], rax
    mov     [r12 + uh2.expecting], rax      ; (C3b: and the expectation list, likewise)
    mov     [r12 + uh2.expecting_tail], rax
    mov     [r12 + uh2.streams_tail], rax   ; (C5: and the table: whoever looks for one of these streams behind the close finds none, on the list or in it)
    lea     rdi, [r12 + uh2.table]
    mov     ecx, UH2_BUCKETS
    rep     stosq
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
    lock or dword [rdi + usend.stream], UST_BROKE   ; (C5) this server may have done what it asks for
    mov     rsi, rdi
    mov     rdi, r14
    mov     edx, ebp
    call    uh2_retry
    jmp     .open
.open_fails:
    mov     esi, ebp
    cmp     r15d, UH2_ABORT
    je      .open_ends                      ; the worker's end: now, whatever a stream holds
    call    uh2_end                         ; (step 2) a streamed body's reader may hear it after what it holds
    jmp     .open
.open_ends:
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
    jae     .queue_fails                    ; (the worker's end, or - step 4 - a protocol it cannot speak)
    mov     rdi, r14
    mov     edx, ebp
    call    uh2_waited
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
    mov     rdi, r14
    mov     esi, [rbx + UPX + upx.member]
    call    uh2_room_made
.out:
    add     rsp, 8
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.stay:
    mov     r13, [r12 + uh2.queue]
    xor     eax, eax
    mov     [r12 + uh2.queue], rax
    mov     [r12 + uh2.queue_tail], rax
    mov     [r12 + uh2.queued], eax
    mov     rdi, rbx
    call    ha_up_close
.stays:
    test    r13, r13
    jz      .kick
    mov     rsi, r13
    mov     r13, [r13 + usend.h2_next]
    lock or dword [rsi + usend.stream], UST_STAYS
    mov     rdi, r14
    call    uh2_place
    jmp     .stays
.end:

; uh2_beside: (C4d) whether a member has a connection open on this worker for what waits on this one, which is not: of the same
; protocol - a raced member's HTTP/3 serves nothing that was sent lower. The first on its list says it: one more is dialled only beside
; full ones, which are open and before it there. In: rbx = conn, r12 = its block, r14 = pool. Out: eax = 1 or 0. Clobbers rcx, rdx.
align 16
uh2_beside:
    mov     rcx, [r14 + upool.h2]
    mov     edx, [rbx + UPX + upx.member]
    mov     rcx, [rcx + rdx * 8]
    xor     eax, eax
    test    rcx, rcx
    jz      .out
    cmp     dword [rcx + conn.state], US_H2
    jne     .out
    mov     rcx, [rcx + UPX + upx.h2]
    mov     edx, [rcx + uh2.flags]
    xor     edx, [r12 + uh2.flags]
    test    edx, UH2F_H3
    setz    al
.out:
    ret

; -----------------------------------------------------------------------------
; ha_uh2_expire: an HTTP/2 connection's timer came (ha_up_expire took it off the heap). (C3c) The keep-alive ping first,
;   with pings (upstream.ping_delay_ms): an ACK awaited past its end (UH2F_PING: ping_sent_ms + ping_timeout_ms) breaks
;   the connection - ha_uh2_fail(-ETIMEDOUT, UF_NONE): its streams fail, or go again as a broken connection's may, its
;   queue elsewhere -, (C5) unless the ping is behind a content that still goes (uh2_ping_waits); else a ping whose moment came (silent for the delay since the last octets heard, while a stream
;   is open or always under HTTPASM_UPSTREAM_PING_ALWAYS) goes (uh2_ping_send; the turn's settle sends it). Then:
;   The keep-alive: it closes, and a request waiting for room takes its place - (C3c) once its end (uh2.idle_due)
;   came: before it the timer was a ping's, and the turn settles (the ping out, the timer again). (C3a step 3) A
;   response window: the first stream's on the timer list, or the first queued request's (uh2_timer chose the
;   earlier); (C3c) or a ping's moment, before any window ended: nothing below ends then, and the turn settles.
;   (C3b) Or an expectation's window: every stream holding
;   its content whose window ended releases it first (uh2_continue) - its content goes at the turn's end, its response
;   window from now -, then the response windows are judged as below.
;   - A stream's that ended with nothing heard on the connection since it began (uh2.heard_ms no later than its start:
;     no frame of any stream, no PING, SETTINGS or WINDOW_UPDATE) finds the whole connection silent: it fails as step
;     1's window failed it - its streams -ETIMEDOUT, its queue elsewhere (ha_uh2_fail, UH2_TIMEOUT) -, so new requests
;     dial anew rather than wait on it.
;   - Else each stream whose window ended fails alone, -ETIMEDOUT (RST_STREAM CANCEL, and its reader hears it as step 2
;     says: uh2_end), and each queued request whose window ended fails -ETIMEDOUT; the connection and the rest go on,
;     the turn settled (the resets out, the next window's timer). BUSY meanwhile: a done() that sends to this member
;     only joins the queue, as inside any turn.
;   (C5) - But a stream whose request the server does not have whole yet, or did not at its window's last end, has its window from the moment that the
;     server last took octets of the connection's (uh2_look, uh2_goes_on). A request lies in the output and in the socket, some megabytes before the
;     server's kernel, and which of them moves no frame of the server's tells: one that opened its windows wide is silent until its answer. Nor is a
;     connection silent whose octets it takes. (Until 2026-12-27 a content that took longer than a window from here to there failed, and the connection
;     with it, for a server that read 500,000 octets a second at a response_timeout_ms of a second.)
;   (C5) A connection that closes in stages is only looked after: it goes once its window passed without the server's taking anything more
;   (uh2_parted_window). Everything there, the server still has that time to read it and to close - from a worker that stops UH2_PARTED_STOP of it. (Until
;   2026-12-27 such a worker went at the first look that found nothing on the way, which may be a millisecond behind the last octet.)
;   In: rdi = conn (US_H2). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
EX_HAS      equ 0       ; uh2_look's answers: how much of the output the server's kernel has,
EX_UNTIL    equ 8       ; and when the window of whoever waits for that ends
global ha_uh2_expire:function hidden (ha_uh2_expire.end - ha_uh2_expire)
align 16
ha_uh2_expire:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 16                         ; five pushes and those two: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.h2]
    mov     rax, [rbx + conn.worker]
    mov     r13, [rax + worker.now_ms]      ; now
    test    dword [r12 + uh2.flags], UH2F_PARTED
    jnz     .parted
    ; (C3c) The keep-alive ping, before anything the timer may have come for: an overdue ACK ends the connection
    ; whatever else ended with it.
    mov     rax, [rbx + UPX + upx.pool]
    mov     rax, [rax + upool.upstream]
    mov     ecx, [r12 + uh2.ping_ms]
    test    ecx, ecx
    jz      .kind                           ; no pings
    test    dword [r12 + uh2.flags], UH2F_PING
    jz      .ping_due
    mov     ecx, [rax + upstream.ping_timeout_ms]
    add     rcx, [r12 + uh2.ping_sent_ms]
    cmp     rcx, r13
    ja      .kind                           ; its ACK may still come
    call    uh2_ping_waits                  ; (C5)
    test    eax, eax
    jnz     .kind                           ; it was on its way: its time began anew
    mov     rdi, rbx
    mov     esi, -ETIMEDOUT
    mov     edx, UF_NONE                    ; broken: its streams fail or go again where they may, the queue elsewhere
    call    ha_uh2_fail
    jmp     .out
.ping_due:
    cmp     dword [r12 + uh2.active], 0
    jne     .ping_allowed
    test    dword [r12 + uh2.flags], UH2F_PING_IDLE
    jz      .kind                           ; no stream open: the default policy sends none
.ping_allowed:
    add     rcx, [r12 + uh2.heard_ms]       ; (rcx: the delay) its moment
    cmp     rcx, r13
    ja      .kind                           ; something came since: not silent long enough
    call    uh2_ping_send
    test    eax, eax
    jz      .kind
    mov     rdi, rbx                        ; no room for it: the connection fails, as a turn's output that cannot grow
    mov     esi, eax
    mov     edx, UF_NONE
    call    ha_uh2_fail
    jmp     .out
.kind:
    test    dword [r12 + uh2.flags], UH2F_IDLE_TIMER
    jz      .window
    cmp     [r12 + uh2.idle_due], r13
    ja      .settle                         ; (C3c) a ping's timer before the keep-alive's end: it runs on
    call    uh2_lingers
    jz      .ends
    test    dword [r12 + uh2.flags], UH2F_H3
    jnz     .ends                           ; (its acknowledgments came by uh2_timer, each of them)
    call    uh2_taken
    inc     rax
    cmp     rax, [r12 + uh2.lingered]
    jne     .settle                         ; (C5) the server took some of the content: uh2_timer sees the same, and the window begins anew
.ends:
    call    uh2_parts
    test    eax, eax
    jnz     .out                            ; (C5) it closes in stages
    mov     r13, [rbx + UPX + upx.pool]
    mov     rdi, rbx
    call    ha_up_close
    mov     rdi, r13
    call    ha_up_pool_kick
    jmp     .out
.parted:
    call    uh2_on_the_way
    cmp     rax, [r12 + uh2.lingered]
    jne     .took
    mov     rcx, [r12 + uh2.idle_due]       ; its window's end
    test    rax, rax
    jnz     .some
    mov     rdx, [rbx + conn.worker]
    cmp     dword [rdx + worker.stopping], 0
    je      .some
    mov     eax, [r12 + uh2.keep_ms]
    mov     edx, UH2_LINGER_LEAST
    cmp     eax, edx
    cmovb   eax, edx
    sub     rcx, rax                        ; its window's start
    add     rcx, UH2_PARTED_STOP
.some:
    cmp     rcx, r13
    jbe     .gone
    lea     rsi, [r13 + UH2_PARTED_LOOK]
    mov     rdi, rbx
    call    ha_up_heap_set
    jmp     .out
.took:
    mov     rdx, r13
    call    uh2_parted_window
    jmp     .out
.gone:
    mov     rdi, rbx
    mov     esi, -ECONNRESET                ; (nobody hears it)
    mov     edx, UF_NONE
    call    ha_uh2_fail
    jmp     .out
.window:
    ; (r13: now, read above)
    ; (C3b) Held contents whose expectation window ended go now - no failure: .NET's handler sends its content then -
    ; before the response windows are judged (uh2_continue: each released stream's response window runs from now).
.expectation:
    mov     r15, [r12 + uh2.expecting]      ; (the list's head each time: uh2_continue takes it off)
    test    r15, r15
    jz      .judge
    cmp     [r15 + usend.h2_due], r13
    ja      .judge
    mov     rdi, r15
    call    uh2_continue
    jmp     .expectation
.judge:
    mov     rax, [rbx + UPX + upx.pool]
    mov     rax, [rax + upool.upstream]
    mov     r14d, [rax + upstream.response_ms]
    mov     rcx, [r12 + uh2.timed]
    test    rcx, rcx
    jz      .alone                          ; no stream waits on the server: a queued request's window ended
    cmp     [rcx + usend.h2_due], r13
    ja      .alone                          ; the first stream's window still runs: a queued request's ended
    call    uh2_look                        ; (C5) once for all whose windows ended
    mov     [rsp + EX_HAS], rax
    mov     [rsp + EX_UNTIL], rdx
.first:
    mov     rdi, [r12 + uh2.timed]          ; (whoever goes on is back on the list: it is never empty here)
    cmp     [rdi + usend.h2_due], r13
    ja      .alone                          ; (C5) all of them go on
    mov     rsi, [rsp + EX_HAS]
    mov     rdx, [rsp + EX_UNTIL]
    call    uh2_goes_on
    test    eax, eax
    jnz     .first
    cmp     [rsp + EX_UNTIL], r13
    ja      .alone                          ; (C5) the server took octets since, another stream's
    mov     rax, [r12 + uh2.timed]
    mov     rax, [rax + usend.h2_due]
    sub     rax, r14                        ; its window's start
    cmp     [r12 + uh2.heard_ms], rax
    ja      .alone                          ; something came since: the connection lives, the stream alone failed
    mov     rdi, rbx
    mov     esi, -ETIMEDOUT
    mov     edx, UH2_TIMEOUT
    call    ha_uh2_fail
    jmp     .out
.alone:
    or      dword [r12 + uh2.flags], UH2F_BUSY  ; (uh2_settle clears it)
.stream:
    mov     r15, [r12 + uh2.timed]          ; (the list's head each time: failing one may move others, never earlier)
    test    r15, r15
    jz      .queue
    cmp     [r15 + usend.h2_due], r13
    ja      .queue
    mov     rdi, r15
    mov     rsi, [rsp + EX_HAS]             ; (set: no window that ends now was running a moment ago)
    mov     rdx, [rsp + EX_UNTIL]
    call    uh2_goes_on
    test    eax, eax
    jnz     .stream
    mov     edi, H2_RST_STREAM
    mov     esi, [r15 + usend.h2_id]
    mov     edx, H2_CANCEL
    call    uh2_control                     ; (no room: the stream ends here all the same)
    mov     rdi, r15
    call    uh2_unlink                      ; (off the timer list with it)
    mov     rdi, r15
    mov     esi, -ETIMEDOUT
    call    uh2_end
    jmp     .stream
.queue:
    mov     r15, [r12 + uh2.queue]
    test    r15, r15
    jz      .settle
    cmp     [r15 + usend.h2_due], r13
    ja      .settle
    mov     rax, [r15 + usend.h2_next]      ; off the queue's head
    mov     [r12 + uh2.queue], rax
    test    rax, rax
    jnz     .dequeued
    mov     qword [r12 + uh2.queue_tail], 0
.dequeued:
    dec     dword [r12 + uh2.queued]
    mov     qword [r15 + usend.h2_next], 0
    mov     rdi, r15
    mov     esi, -ETIMEDOUT
    call    uh2_fail_request
    jmp     .queue
.settle:
    call    uh2_settle                      ; the resets out, the next window's timer, the events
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
; uh2_look: (C5) how far the connection's requests have come, for the streams whose windows ended.
;   In: rbx = conn, r12 = uh2, r13 = now, r14 = response_ms. Out: rax, signed = how much of the output the server's kernel has, counted as uh2.left is (over
;   TLS a little less, for TLS's own octets on their way count as the output's); rdx = the end of a window that began as the server last let octets
;   through, or 0 where it is over. Over HTTP/3, whose windows begin with acknowledgments: all, and 0. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
uh2_look:
    test    dword [r12 + uh2.flags], UH2F_H3
    jnz     .all
    push    r15
    call    uh2_taken
    mov     r15, rax
    test    dword [r12 + uh2.flags], UH2F_TLS_OUT
    jz      .kernel
    mov     rdi, [rbx + UPX + upx.tls]
    call    ha_sealed_waits                 ; what left the output for records that our socket has no room for
    sub     r15, rcx
.kernel:
    mov     rdi, rbx
    call    ha_conn_way                     ; ecx = how long ago the server let octets through
    xor     edx, edx
    mov     rax, r14
    sub     rax, rcx
    lea     rcx, [r13 + rax]
    cmovg   rdx, rcx
    mov     rax, r15
    pop     r15
    ret
.all:
    mov     rax, 0x7FFFFFFFFFFFFFFF
    xor     edx, edx
    ret

; -----------------------------------------------------------------------------
; uh2_goes_on: (C5) a stream whose window ended has more time where its request was on its way: it is so still, or came there since its window last ended
;   (UH2S_WAY), for then the server had less than a window for its answer. It has it from the moment that the server last let octets of the connection's
;   through, which is that of the request's own last octet or a later one, and only where that is less than a window ago: a server that takes nothing
;   has none. So a request is given up a window after it came there, or two at the most where others are behind it.
;   In: r12 = uh2, r13 = now, rdi = usend (on the timer list), rsi, rdx = uh2_look's answers. Out: eax = 1: it has, and its place on the list; 0: its
;   window is over. Clobbers rcx, rdx, rsi, r8; keeps rdi.
; -----------------------------------------------------------------------------
align 16
uh2_goes_on:
    cmp     rsi, [rdi + usend.h2_went]
    jl      .on_its_way
    btr     dword [rdi + usend.h2_flags], UH2S_WAY_BIT
    jc      .time
.over:
    xor     eax, eax
    ret
.on_its_way:
    or      dword [rdi + usend.h2_flags], UH2S_WAY
.time:
    cmp     rdx, r13
    jbe     .over                           ; nothing moves
    mov     rsi, rdx
    call    uh2_time_at
    mov     eax, 1
    ret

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
    push    rbx                             ; one push: aligned for the calls
    mov     rbx, rdi
    call    uh2_leave_slot
    call    uh2_counts                      ; (C5: rdi) up_close's books have it on both counts
    mov     rax, [rbx + UPX + upx.h2]
    or      dword [rax + uh2.flags], UH2F_CLOSING
    xor     ecx, ecx
    mov     rdx, [rax + uh2.rival]
    test    rdx, rdx
    jz      .alone
    mov     rdx, [rdx + UPX + upx.h2]       ; (C4c) the other side of its race goes on by itself
    mov     [rdx + uh2.rival], rcx
    mov     [rax + uh2.rival], rcx
.alone:
    mov     rdi, [rax + uh2.block]
    mov     [rax + uh2.block], rcx
    mov     [rax + uh2.block_capacity], rcx
    mov     [rax + uh2.block_length], rcx
    call    free wrt ..plt
    mov     rdi, rbx
    pop     rbx
    mov     rax, [rdi + UPX + upx.h2]
    test    dword [rax + uh2.flags], UH2F_H3
    jnz     ha_uh3_closing                  ; (C4a: a tail call) QUIC's CONNECTION_CLOSE, its timer, its secrets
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
;   (the reset sent, a queued request taking the stream's room); one still dialling sends nothing before its preface, and (C5) does not
;   go on for ever without the request that began it (uh2_left).
;   An exchange's request (usend.exchange set) is never a post's. (C3a step 2) A streamed body's stream hears it in
;   on_body, at once whatever it holds (stream_finish, as C2's cancel); one whose end came first is detached, on no
;   connection: up_cancel looks for it after them all (ha_uh2_cancel_detached).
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
    dec     dword [r12 + uh2.queued]
    mov     rdx, [r13 + usend.h2_next]
    mov     [rax], rdx
    cmp     [r12 + uh2.queue_tail], r13
    jne     .unqueued
    mov     [r12 + uh2.queue_tail], rcx     ; the one before is the tail now (0: the queue is empty)
.unqueued:
    or      rcx, [r12 + uh2.streams]        ; (C4e: what went in early data came before all that waits)
    jnz     .cancel
    mov     rdi, rbx
    call    uh2_left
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
    cmp     r13, [r12 + uh2.streams]
    jne     .not_first
    mov     rdi, rbx
    call    uh2_left                        ; (one that went in early data: the handshake it began may hang)
.not_first:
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

; -----------------------------------------------------------------------------
; uh2_left: (C5) the oldest request of a connection leaves it: cancelled, or another connection takes it. While that one still dials, it is the
;   request the dial began for. An HTTP/1.1 dial goes with its request. This one has others waiting on it perhaps, and may yet serve them,
;   or whoever comes next: it has UH2_LEFT_MS more, within its own window. Without an end it would hold every request to the origin that comes
;   after, where the caller sets no window (HttpAsmHandler, as .NET's handler, has none) and the dial hangs: a proxy that says nothing to
;   the CONNECT, a server that says nothing to TLS's hello. .NET ends such an attempt as long after its request.
;   Of a race (C4c), TCP's side is meant: QUIC's, where the requests wait, has a window of its own (ha_race_window), which a dial of HTTP/3 alone has
;   not. One that holds its handshake (US_HELD) keeps the hold's moment: ha_race_tls counts what is left.
;   In: rdi = conn (with its block). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_left:
    cmp     dword [rdi + conn.state], US_H2
    je      .out                            ; open: what leaves it leaves a stream free
    mov     rax, [rdi + UPX + upx.h2]
    mov     ecx, [rax + uh2.flags]
    and     ecx, UH2F_RACE | UH2F_H3
    cmp     ecx, UH2F_RACE | UH2F_H3
    jne     .this
    mov     rdi, [rax + uh2.rival]
    test    rdi, rdi
    jz      .out
    mov     rax, [rdi + UPX + upx.h2]
.this:
    cmp     qword [rax + uh2.left_due], 0
    jne     .out                            ; its time runs already
    mov     rcx, [rdi + conn.worker]
    mov     rsi, [rcx + worker.now_ms]
    add     rsi, UH2_LEFT_MS
    mov     [rax + uh2.left_due], rsi
    cmp     dword [rdi + conn.state], US_HELD
    je      .out
    cmp     rsi, [rdi + conn.deadline]
    jae     .out                            ; its own window ends sooner, and is the member's failure then
    jmp     ha_up_heap_set                  ; (a tail call)
.out:
    ret

; -----------------------------------------------------------------------------
; ha_uh2_give_up: (C5: ha_up_expire) a dial hangs still, UH2_LEFT_MS after the request that began it left it (uh2_left): it ends, and nothing else
;   does. That is no failure of the member's, which has its own window to be judged by: it does not rest. And no request hears of it, for who
;   waits here only found this dial on its way: each is placed anew without an attempt counted (uh2_place), the first beginning another dial.
;   Of a race whose requests wait on QUIC's side, TCP's side is dialled anew at once, by the moment for a known origin's (UH2F_RIVAL_DUE).
;   Through a proxy on_tunnel hears that its way is over, as at every close (ha_up_close).
;   HTTP/3's (a member of it alone) offers its session no more, as after a dial that failed: that may be what its server is silent about.
;   In: rdi = conn (dialling, off the heap). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_give_up:function hidden (ha_uh2_give_up.end - ha_uh2_give_up)
align 16
ha_uh2_give_up:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.h2]
    test    dword [r12 + uh2.flags], UH2F_H3
    jz      .detach
    cmp     qword [r12 + uh3.session], 0
    je      .detach
    call    ha_kept_forget                  ; (rdi)
    call    ha_uh2_unstart                  ; what went in its early data waits, before the others
.detach:
    mov     r13, [r12 + uh2.queue]
    xor     ecx, ecx
    mov     [r12 + uh2.queue], rcx
    mov     [r12 + uh2.queue_tail], rcx
    mov     [r12 + uh2.queued], ecx
    mov     r12, [r12 + uh2.rival]          ; (the close unties the two)
    mov     rdi, rbx
    call    ha_up_close                     ; out of its slot: what is placed below finds it no more
    test    r12, r12
    jz      .alone
    mov     rax, [r12 + UPX + upx.h2]
    mov     rcx, [rax + uh2.queue]
    or      rcx, [rax + uh2.streams]        ; (what went in early data waits there too)
    jz      .alone                          ; nobody waits: QUIC's side goes on by itself, for whoever comes next
    or      dword [rax + uh2.flags], UH2F_RIVAL_DUE
    mov     rdi, r12
    mov     rax, [r12 + conn.worker]
    mov     rsi, [rax + worker.now_ms]
    call    ha_up_heap_set
.alone:
    mov     r12, [rbx + UPX + upx.pool]
.each:
    test    r13, r13
    jz      .placed
    mov     rsi, r13
    mov     r13, [r13 + usend.h2_next]
    mov     rdi, r12
    call    uh2_place
    jmp     .each
.placed:
    mov     rdi, r12
    call    ha_up_pool_kick                 ; a request that waits for a connection may take its room
    mov     rdi, r12
    mov     esi, [rbx + UPX + upx.member]
    call    uh2_room_made
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; =============================================================================
; (C3a step 2) Streamed bodies: the head, the deliveries, the reader's resumes, reads and drains, and the end that came
; before the reader
; =============================================================================

; -----------------------------------------------------------------------------
; uh2_stream_head: a streamed post's final head whose stream goes on: head() gets it now with the record as its stream,
;   as C2's stream_head gives an HTTP/1.1 one - the response's head whole, its body NULL and 0, no trailers - and the
;   body follows to its reader (uh2_deliver). Before head(): the request's content still going stays the record's - a
;   lent body's rest copied into a block of the record's (.bytes, freed with it: head() hands a lent body back,
;   HTTPASM_UPSTREAM_STREAM_LENT), a copied body kept where it is (after the head in .bytes) -, and with none left the
;   request's octets go now (the answer began: never sent again). After head() the head's kept section goes - its
;   pointers were head()'s only until it returned - and a pulled stream waits on its caller (no read can come before
;   head() named the stream). A connection that delivered a head is proven (UH2F_ANSWERED), as one that answered whole.
;   In: rbx = conn, r12 = uh2, rdi = usend (open, its final head kept in .h2_head, UH2S_FINAL).
;   Out: eax = 0 (the connection stays open: no memory for the copy fails this request alone - RST_STREAM
;   INTERNAL_ERROR, head() hears -ENOMEM). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_stream_head:function hidden
align 16
ha_uh2_stream_head:
uh2_stream_head:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the calls
    mov     r13, rdi
    test    dword [r12 + uh2.flags], UH2F_H3
    jz      .content
    ; (C4a) QUIC reads a request's octets where they lie until they are acknowledged: what is still read of a lent body is
    ; copied, a copied one's block kept with the stream, before either goes below.
    call    ha_uh3_own                      ; eax = 0, or -ENOMEM (rdi = usend)
    test    eax, eax
    jnz     .no_memory
.content:
    mov     r14, [r13 + usend.h2_data_left]
    test    r14, r14
    jz      .content_gone
    cmp     qword [r13 + usend.body], 0
    je      .content_kept                   ; copied: after the head in .bytes, which lives as long as the record
    ; A lent body's rest: into a block of the record's before head() hands the body back.
    mov     rdi, r14
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     r15, rax
    mov     rdi, rax
    mov     rsi, [r13 + usend.h2_data]
    mov     rcx, r14
    rep     movsb
    HA_FREE_OCTETS r13                      ; the head's octets: sent already
    mov     [r13 + usend.bytes], r15        ; (stream_release frees it with the record)
    mov     [r13 + usend.h2_data], r15
    jmp     .lent_back
.content_gone:
    HA_FREE_OCTETS r13
    mov     qword [r13 + usend.bytes], 0
.lent_back:
    xor     eax, eax
    mov     [r13 + usend.body], rax         ; a lent body is the caller's again from head() on
    mov     [r13 + usend.body_length], rax
.content_kept:
    lea     rdx, [r13 + usend.h2_response]
    xor     eax, eax
    mov     [rdx + httpasm_client_response.body], rax
    mov     [rdx + httpasm_client_response.body_length], rax
    mov     [rdx + httpasm_client_response.trailers], rax
    mov     [rdx + httpasm_client_response.trailer_count], eax
    mov     [rdx + httpasm_client_response.result], eax
    or      dword [r12 + uh2.flags], UH2F_ANSWERED
    lock or dword [r13 + usend.stream], UST_HEAD
    mov     rdi, [r13 + usend.context]
    mov     rsi, r13                        ; the stream
    xor     ecx, ecx
    call    [r13 + usend.done]              ; the httpasm_upstream_head (rdx: the response)
    mov     rdi, [r13 + usend.h2_head]
    mov     qword [r13 + usend.h2_head], 0
    call    free wrt ..plt                  ; the head's section: head()'s until it returned
    test    dword [r13 + usend.stream], UST_PULL
    jz      .done
    mov     rdi, r13
    call    uh2_wait_caller                 ; no read yet: it waits on its caller
.done:
    xor     eax, eax
.out:
    pop     r15
    pop     r14
    pop     r13
    ret
.no_memory:
    mov     rdi, r13
    mov     esi, H2_INTERNAL_ERROR
    mov     edx, -ENOMEM
    call    uh2_stream_error                ; (no UST_HEAD yet: head() hears -ENOMEM; the kept head goes with it)
    jmp     .out

; -----------------------------------------------------------------------------
; uh2_deliver: a DATA frame's data for a stream whose body streams (UST_HEAD), or its end alone (the trailers'
;   END_STREAM), to its reader as C2 delivers an HTTP/1.1 body:
;   - pushed and not paused: on_body gets the octets where they are, in the connection's input - no copy - with status
;     1 on the last (END_STREAM); a nonzero return pauses the stream (UST_PAUSED: it waits on its caller);
;   - pulled with a read taken: the octets go straight into the read's buffer (one copy) - a read answered at once when that is
;     full, a plain one with room left (C4h) as the turn ends (uh2_ready), with what else it brings; the read that takes the last
;     after END_STREAM gets status 1;
;   - otherwise (paused, or no read taken) they wait in the stream's input (uh2_hold) for the resume or the next read.
;   Every octet a reader takes is granted back (uh2_stream_grant) - not while the stream is paused:
;   a pause holds the server, as TCP holds it under HTTP/1.1. END_STREAM: a body short of its content-length fails
;   (-(HTTPASM_ERROR_RULE + CONTENT_LENGTH), RST_STREAM PROTOCOL_ERROR when the request's content was still going -
;   uh2_end: its reader hears it after what the stream holds); else the stream leaves the connection (RST_STREAM
;   CANCEL when the request's content was still going: the answer is final) and, when its reader did not take
;   everything, the record waits detached with what it holds and status 1 (uh2_detach).
;   In: rbx = conn, r12 = uh2, rdi = usend (open), rsi = the data, edx = its octets (0: none), ecx = END_STREAM's flag
;   or 0; usend.h2_body_length counts these octets already.
;   Out: eax = 0 (a stream's end or failure never closes the connection).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
DV_DATA     equ 0       ; the data
DV_LENGTH   equ 8       ; its octets
DV_END      equ 12      ; END_STREAM's flag
DV_FRAME    equ 16      ; three pushes + 16: aligned for the calls
global ha_uh2_deliver:function hidden
align 16
ha_uh2_deliver:
uh2_deliver:
    push    r13
    push    r14
    push    r15
    sub     rsp, DV_FRAME
    mov     r13, rdi
    mov     [rsp + DV_DATA], rsi
    mov     [rsp + DV_LENGTH], edx
    mov     [rsp + DV_END], ecx
    test    ecx, ecx
    jz      .mode
    ; The end: a body short of its content-length is malformed (RFC 9113 8.1.1).
    test    dword [r13 + usend.h2_response + httpasm_client_response.head + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH
    jz      .mode
    mov     rax, [r13 + usend.h2_body_length]
    cmp     rax, [r13 + usend.h2_response + httpasm_client_response.head + httpasm_response_head.content_length]
    jne     .short
.mode:
    test    dword [r13 + usend.stream], UST_PULL
    jnz     .pull
    test    dword [r13 + usend.stream], UST_PAUSED
    jnz     .hold
    ; Pushed, its reader waiting - and so nothing held (a resume delivers all that is) -: the octets where they are.
    cmp     dword [rsp + DV_END], 0
    jne     .push_last
    cmp     dword [rsp + DV_LENGTH], 0
    je      .done                           ; an empty DATA: nothing to give
    mov     rdi, [r13 + usend.context]
    mov     rsi, [rsp + DV_DATA]
    mov     edx, [rsp + DV_LENGTH]
    xor     ecx, ecx
    call    [r13 + usend.on_body]
    mov     ecx, [rsp + DV_LENGTH]
    add     [r13 + usend.h2_unacked], ecx   ; taken
    test    eax, eax
    jz      .grant
    lock or dword [r13 + usend.stream], UST_PAUSED
    mov     rdi, r13
    call    uh2_wait_caller                 ; paused: granted again at its resume
    jmp     .done
.push_last:
    ; The last octets with status 1: the stream ends with this call.
    mov     rdi, r13
    mov     esi, H2_CANCEL
    call    uh2_close_stream
    lock or dword [r13 + usend.stream], UST_FINAL
    mov     rdi, [r13 + usend.context]
    mov     rsi, [rsp + DV_DATA]
    mov     edx, [rsp + DV_LENGTH]
    mov     ecx, 1
    call    [r13 + usend.on_body]
    mov     rdi, r13
    call    uh2_free_stream
    jmp     .done
.pull:
    mov     rdi, [r13 + usend.lent]
    test    rdi, rdi
    jz      .hold                           ; no read taken: held for the next
    ; A read waits - with nothing held: a read takes what is held first -: the octets straight into its buffer.
    mov     r14, [r13 + usend.lent_capacity]
    sub     r14, [r13 + usend.lent_filled]  ; its room
    mov     eax, [rsp + DV_LENGTH]
    cmp     r14, rax
    cmova   r14, rax                        ; what it takes
    add     rdi, [r13 + usend.lent_filled]
    mov     rsi, [rsp + DV_DATA]
    mov     rcx, r14
    rep     movsb
    add     [r13 + usend.lent_filled], r14
    add     [r13 + usend.h2_unacked], r14d  ; taken
    mov     edx, [rsp + DV_LENGTH]
    sub     edx, r14d                       ; what it had no room for
    jz      .took
    mov     rdi, r13
    mov     rsi, [rsp + DV_DATA]
    add     rsi, r14
    call    uh2_hold                        ; eax = 0, or -ENOMEM
    test    eax, eax
    jnz     .no_memory
    ; Full: answered now, status 0 - the rest, and the end if it came, wait for the next read.
    mov     rdi, r13
    xor     esi, esi
    call    uh2_answer_read
    mov     rdi, r13
    call    uh2_wait_caller                 ; answered: no read taken now
    cmp     dword [rsp + DV_END], 0
    jne     .ended
    jmp     .grant
.took:
    cmp     dword [rsp + DV_END], 0
    jne     .read_last
    mov     rax, [r13 + usend.lent_filled]
    cmp     rax, [r13 + usend.lent_capacity]
    jae     .full
    ; Room left. A fill read waits for more; (C4h) a plain one is answered as the turn ends, once it holds anything (an empty DATA
    ; brings nothing).
    test    dword [r13 + usend.stream], UST_FILL
    jnz     .grant
    test    rax, rax
    jz      .grant
    bts     dword [r13 + usend.h2_flags], UH2S_READY_BIT
    sbb     dword [r12 + uh2.ready], -1     ; one more, unless it was marked already (CF)
    jmp     .grant
.full:
    mov     rdi, r13
    xor     esi, esi
    call    uh2_answer_read
    mov     rdi, r13
    call    uh2_wait_caller                 ; answered: no read taken now
    jmp     .grant
.read_last:
    ; The last octets, all in the read's buffer: status 1, and the stream ends.
    mov     rdi, r13
    mov     esi, H2_CANCEL
    call    uh2_close_stream
    mov     rdi, r13
    mov     esi, 1
    call    uh2_answer_read                 ; (the record goes with it)
    jmp     .done
.hold:
    mov     rdi, r13
    mov     rsi, [rsp + DV_DATA]
    mov     edx, [rsp + DV_LENGTH]
    call    uh2_hold
    test    eax, eax
    jnz     .no_memory
    cmp     dword [rsp + DV_END], 0
    je      .done
.ended:
    ; The end before its reader took everything: the stream leaves the connection, and the record waits detached with
    ; what it holds and status 1.
    mov     rdi, r13
    mov     esi, H2_CANCEL
    call    uh2_close_stream
    mov     rdi, r13
    mov     esi, 1
    call    uh2_detach
    jmp     .done
.grant:
    mov     rdi, r13
    call    uh2_stream_grant
    jmp     .done
.short:
    mov     rdi, r13
    mov     esi, H2_PROTOCOL_ERROR
    call    uh2_close_stream
    mov     rdi, r13
    mov     esi, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_CONTENT_LENGTH)
    call    uh2_end
    jmp     .done
.no_memory:
    mov     rdi, r13
    mov     esi, H2_INTERNAL_ERROR
    mov     edx, -ENOMEM
    call    uh2_stream_error
.done:
    xor     eax, eax
    add     rsp, DV_FRAME
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; uh2_close_stream: a stream whose answer ended (END_STREAM: its body whole, or short of its content-length) leaves the
;   open list (uh2_unlink); when the request's content was still going, RST_STREAM with the code ends our side too -
;   CANCEL (the answer is final: nothing more of ours is wanted), PROTOCOL_ERROR (a malformed one) - and (C3b) an
;   upload's pieces go back (uh2_upload_stop, -ECANCELED). No room for the reset: the stream ends here all the same,
;   and the server learns from the connection's end.
;   In: rbx = conn, r12 = uh2, rdi = usend (open), esi = the code. Clobbers the caller-saved registers. Keeps rbx, rbp,
;   r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_close_stream:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the calls
    mov     r13, rdi
    mov     r14d, esi
    call    uh2_unlink                      ; (rdi = usend)
    call    uh2_content_wanted              ; (C5)
    test    dword [r13 + usend.h2_flags], UH2S_ENDED_LOCAL
    jnz     .out
    mov     edi, H2_RST_STREAM
    mov     esi, [r13 + usend.h2_id]
    mov     edx, r14d
    call    uh2_control
    ; (C3b) An upload cut short by its answer's end: the pieces it holds go back, -ECANCELED (nothing more of them is
    ; wanted), and those that come later too.
    test    dword [r13 + usend.stream], UST_UPLOAD
    jz      .out
    mov     rdi, r13
    mov     esi, -ECANCELED
    call    uh2_upload_stop
.out:
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; uh2_hold: a streamed body's octets its reader did not take wait in the stream's input (.h2_body: UH2_HOLD octets, made on
;   the first held) after those held already - moved down to the input's start first when its end has no room, and the
;   input made larger when that is not enough. A stream holds no more than its window, which the server may not overrun
;   (uh2_data checks every frame against it) and which is granted back only for octets taken.
;   In: rdi = usend, rsi = the octets, edx = their count (0: nothing). Out: eax = 0, or -ENOMEM (nothing held).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_hold:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the call
    mov     r13, rdi
    mov     r14, rsi
    mov     r15d, edx
    xor     eax, eax
    test    r15d, r15d
    jz      .out
    cmp     qword [r13 + usend.h2_body], 0
    jne     .room
    mov     edi, UH2_HOLD
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [r13 + usend.h2_body], rax      ; (.h2_from and .h2_held are 0: nothing was held before it)
    mov     qword [r13 + usend.h2_body_capacity], UH2_HOLD
.room:
    mov     rax, [r13 + usend.h2_from]
    add     rax, [r13 + usend.h2_held]
    add     rax, r15
    cmp     rax, [r13 + usend.h2_body_capacity]
    jbe     .append
    mov     rdi, [r13 + usend.h2_body]      ; what is held moves to the input's start (forward: the destination below)
    mov     rsi, rdi
    add     rsi, [r13 + usend.h2_from]
    mov     rcx, [r13 + usend.h2_held]
    rep     movsb
    mov     qword [r13 + usend.h2_from], 0
    ; (C4a) And if that is not enough the room grows to twice, or what they need: a stream's window is wider than its first room.
    mov     rax, [r13 + usend.h2_held]
    add     rax, r15
    mov     rsi, [r13 + usend.h2_body_capacity]
    cmp     rax, rsi
    jbe     .append
    add     rsi, rsi
    cmp     rsi, rax
    cmovb   rsi, rax
    mov     [r13 + usend.h2_end], esi       ; (free until a detach writes it: the new room, kept across the call - at most
                                            ; twice a stream's window, far below 2^32)
    mov     rdi, [r13 + usend.h2_body]
    call    realloc wrt ..plt
    test    rax, rax
    jz      .no_memory                      ; (the old room stays the stream's)
    mov     [r13 + usend.h2_body], rax
    mov     ecx, [r13 + usend.h2_end]
    mov     [r13 + usend.h2_body_capacity], rcx
    mov     dword [r13 + usend.h2_end], 0
.append:
    mov     rdi, [r13 + usend.h2_body]
    add     rdi, [r13 + usend.h2_from]
    add     rdi, [r13 + usend.h2_held]
    mov     rsi, r14
    mov     ecx, r15d
    rep     movsb
    add     [r13 + usend.h2_held], r15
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
; uh2_take: the read taken takes what the stream holds - as much as its buffer has room for past what it holds - into
;   its buffer (one copy); an input emptied starts again at its start.
;   In: rdi = usend (a read taken: .lent). Out: rax = the octets taken. Clobbers rcx, rdx, rsi, rdi, r8.
; -----------------------------------------------------------------------------
align 16
uh2_take:
    mov     r8, rdi
    mov     rdx, [r8 + usend.lent_capacity]
    sub     rdx, [r8 + usend.lent_filled]   ; the buffer's room
    mov     rax, [r8 + usend.h2_held]
    cmp     rdx, rax
    cmova   rdx, rax                        ; what it takes
    mov     rdi, [r8 + usend.lent]
    add     rdi, [r8 + usend.lent_filled]
    mov     rsi, [r8 + usend.h2_body]
    add     rsi, [r8 + usend.h2_from]
    mov     rcx, rdx
    rep     movsb
    add     [r8 + usend.lent_filled], rdx
    add     [r8 + usend.h2_from], rdx
    sub     [r8 + usend.h2_held], rdx
    jnz     .taken
    mov     qword [r8 + usend.h2_from], 0   ; emptied: the next octets held start the input
.taken:
    mov     rax, rdx
    ret

; -----------------------------------------------------------------------------
; uh2_answer_read: the read taken gets its answer - the octets its buffer holds (usend.lent_filled) and the status: 0
;   (its caller marks an open stream waiting on it again: uh2_wait_caller), or 1 (the body's end: UST_FINAL first,
;   then the record goes with its HTTP/2 state - uh2_free_stream: its callers take the stream off the connection
;   first).
;   In: rdi = usend (a read taken), esi = the status (0 or 1). Clobbers the caller-saved registers. Keeps rbx, rbp,
;   r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_answer_read:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the calls
    mov     r13, rdi
    mov     r14d, esi
    test    r14d, r14d
    jz      .status
    lock or dword [r13 + usend.stream], UST_FINAL
.status:
    mov     rsi, [r13 + usend.lent]
    mov     rdx, [r13 + usend.lent_filled]
    xor     eax, eax
    mov     [r13 + usend.lent], rax         ; the read is answered: the buffer is its caller's again
    mov     [r13 + usend.lent_filled], rax
    mov     rdi, [r13 + usend.context]
    mov     ecx, r14d
    call    [r13 + usend.on_body]
    test    r14d, r14d
    jz      .out
    mov     rdi, r13
    call    uh2_free_stream
.out:
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; uh2_stream_grant: a streamed body's reader took octets (usend.h2_unacked: those, and the padding of its frames), or asks for more: the
;   server may send more when it is time (uh2_credit). Never called while the stream is paused - the
;   pause holds the server, and the resume grants (uh2_deliver and ha_uh2_control skip it for a call that paused). No
;   room for the frame: the stream fails (INTERNAL_ERROR, -ENOMEM: uh2_stream_error), the connection kept.
;   In: rbx = conn, r12 = uh2, rdi = usend (open, not paused). Out: eax = 0. Clobbers the caller-saved registers. Keeps
;   rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_stream_grant:
    test    dword [r12 + uh2.flags], UH2F_H3
    jnz     ha_uh3_grant                    ; (C4a: a tail call) told to QUIC, which moves the window itself
    push    r13                             ; one push: aligned for the calls
    mov     r13, rdi
    call    uh2_credit
    test    eax, eax
    jz      .granted
    mov     rdi, r13
    mov     esi, H2_INTERNAL_ERROR
    mov     edx, -ENOMEM
    call    uh2_stream_error
.granted:
    xor     eax, eax
    pop     r13
    ret

; -----------------------------------------------------------------------------
; uh2_credit: (C4h) what the server may send on a stream goes up by a WINDOW_UPDATE, once that is worth a quarter of its window. How
;   much depends on how far the server is, which the connection's first credit asks the kernel (uh2_far) - then and not before, so a
;   connection of small answers pays nothing for it.
;   - Next to it a reader's read is its window: the server may send what the read taken has room for, and the stream's window
;     (UH2_STREAM_WINDOW) past that, less what waits here already. All that goes straight into the read's buffer, and a reader that asks
;     for nothing holds no more than the window and what its last read left of its room. A window wider for its own sake costs more here
;     than it saves: what comes before its reader asked is held, copied twice (32 streamed answers of 1 MiB at once cost 1.6 times the
;     CPU with windows that grew by the rule below, measured). One stream read in large pieces cost 1.6 times as much with the window
;     alone. An answer held whole and a pushed body have no reads: their window as it is.
;   - From UH2_FAR_US on, a round trip is what a narrow window costs. A stream goes on with UH2_FAR_WINDOW, later ones begin with it
;     (uh2_start), and it grows while it is what the server waits for: when a quarter of it was taken (usend.h2_unacked: by its reader,
;     by an answer held whole, the padding of its frames) in less than a round trip since the one before (HTTP/3's rule,
;     ha_quic_window_next, in quarters) it doubles, to UH2_WINDOW_MOST at most. Under a slow reader it stays. A stream narrower than
;     what the connection's others came to (uh2.window) takes that over.
;   In: rbx = conn, r12 = uh2, rdi = usend (open). Out: eax = 0, or what uh2_control answers when the frame found no room (the
;   stream then ends: its caller's). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_credit:
    cmp     dword [r12 + uh2.first_window], 0
    jne     .far
    ; Next to the server, or nobody knows yet.
    mov     rax, [rdi + usend.lent_capacity]
    sub     rax, [rdi + usend.lent_filled]
    xor     ecx, ecx
    cmp     [rdi + usend.lent], rcx
    cmove   rax, rcx                        ; (no read taken: no room)
    mov     ecx, UH2_WINDOW_MOST
    cmp     rax, rcx
    cmova   rax, rcx
    mov     ecx, [rdi + usend.h2_window]
    mov     edx, ecx
    shr     edx, 2
    add     rax, rcx
    mov     ecx, [rdi + usend.h2_recv_window]
    sub     rax, rcx
    sub     rax, [rdi + usend.h2_held]
    cmp     rax, rdx
    jl      .none                           ; (signed: below 0 while a read answered short of its room left the server more)
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the calls
    mov     r13, rdi
    mov     r15d, eax
    mov     r14d, [r13 + usend.h2_window]   ; (it stays)
    cmp     dword [r12 + uh2.window], 0
    jne     .send
    call    uh2_far
    cmp     dword [r12 + uh2.first_window], 0
    je      .send
    jmp     .far_due                        ; far, as it turns out: with what was taken, however little, the wider window
.far:
    mov     edx, [rdi + usend.h2_window]
    shr     edx, 2
    cmp     [rdi + usend.h2_unacked], edx
    jb      .none
    push    r13
    push    r14
    push    r15
    mov     r13, rdi
.far_due:
    mov     r15d, [r13 + usend.h2_window]
    mov     r14d, r15d                      ; its window from here on: its own,
    call    ha_up_clock
    mov     rcx, [r13 + usend.h2_credit_us]
    mov     [r13 + usend.h2_credit_us], rax
    cmp     r15d, [r12 + uh2.window]
    jb      .wider
    cmp     r15d, UH2_WINDOW_MOST
    jae     .grown
    sub     rax, rcx                        ; (the first quarter: since the machine started, longer than any round trip)
    cmp     rax, [r12 + uh2.rtt_us]
    jae     .grown                          ; (a round trip or more)
    add     r14d, r14d                      ; or twice that (a power of two of the first, as UH2_WINDOW_MOST is),
    jmp     .grown
.wider:
    mov     r14d, [r12 + uh2.window]        ; or what the connection's widest came to
.grown:
    neg     r15d
    add     r15d, r14d                      ; what it grew by, and what was taken
    add     r15d, [r13 + usend.h2_unacked]
.send:
    mov     edi, H2_WINDOW_UPDATE
    mov     esi, [r13 + usend.h2_id]
    mov     edx, r15d
    call    uh2_control
    test    eax, eax
    jnz     .out
    add     [r13 + usend.h2_recv_window], r15d
    mov     dword [r13 + usend.h2_unacked], 0
    cmp     r14d, [r13 + usend.h2_window]
    je      .out                            ; (eax 0)
    mov     [r13 + usend.h2_window], r14d
    mov     [r12 + uh2.window], r14d        ; (it grew, past every other's: a narrower one takes the widest)
.out:
    pop     r15
    pop     r14
    pop     r13
    ret
.none:
    xor     eax, eax
    ret

; -----------------------------------------------------------------------------
; uh2_far: (C4h) a connection's first credit: how far its server is, by the least round trip the kernel measured on it (TCP_INFO's
;   tcpi_min_rtt), which no thread of ours or the server's holds up. Not by the smoothed one: a server's kernel holds an
;   acknowledgment back for the answer to carry it, so next to a server whose answers take 5 ms that one climbs to 4 ms in a dozen
;   requests. From UH2_FAR_US on its streams begin with UH2_FAR_WINDOW (uh2.first_window), those open take it over (uh2.window), and
;   windows grow by that round trip (uh2.rtt_us); from nearer uh2.window is UH2_STREAM_WINDOW, which says that the kernel was asked. One
;   that does not say (before Linux 4.6, or refused): near. (C5) Through a proxy the kernel's round trip ends there: the server's
;   acknowledgment of our SETTINGS was timed instead (uh2.path), or is out still: as long as that, at least, it is.
;   In: rbx = conn, r12 = uh2 (uh2.window 0). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
TCP_INFO            equ 11          ; IPPROTO_TCP's option: struct tcp_info (connection.asm's ha_conn_way asks it more)
TCPI_MIN_RTT        equ 148         ; its tcpi_min_rtt, us (0xFFFFFFFF: nothing measured, every segment sent twice - far then)
FAR_LENGTH          equ TCPI_MIN_RTT + 4    ; the octets asked for: up to there
FAR_ROOM            equ 168         ; those and the length, 8-aligned and past the return address 16-aligned
align 16
uh2_far:
    sub     rsp, FAR_ROOM
    mov     rax, [r12 + uh2.path]
    test    rax, rax
    jnz     .through
    mov     edi, [rbx + conn.fd]
    mov     esi, IPPROTO_TCP
    mov     edx, TCP_INFO
    mov     r10, rsp
    lea     r8, [rsp + FAR_LENGTH]
    mov     dword [r8], FAR_LENGTH
    mov     dword [rsp + TCPI_MIN_RTT], 0   ; (what a refusal and an older kernel leave; without it what the stack held would be
                                            ; read, which no test sees while that is little: mutation testing's HW24)
    mov     eax, SYS_getsockopt
    syscall
    mov     eax, [rsp + TCPI_MIN_RTT]
    jmp     .known
.through:
    jns     .known
    call    ha_up_clock                     ; (FAR_ROOM leaves rsp aligned)
    add     rax, [r12 + uh2.path]
.known:
    mov     dword [r12 + uh2.window], UH2_STREAM_WINDOW
    cmp     rax, UH2_FAR_US
    jb      .near
    mov     [r12 + uh2.rtt_us], rax
    mov     dword [r12 + uh2.first_window], UH2_FAR_WINDOW
    mov     dword [r12 + uh2.window], UH2_FAR_WINDOW
.near:
    add     rsp, FAR_ROOM
    ret

; -----------------------------------------------------------------------------
; uh2_wait_caller: an open stream's reader now waits on its caller - paused, or no read taken -: counted in uh2.held
;   (UH2S_CALLER), so it holds no response window (uh2_timer) - (step 3) off its connection's timer list. Its callers
;   mark a stream that waited on the server until then - a pulled one whose head just went (no read can come first),
;   one whose read was just answered, one that just paused -, so none is counted twice.
;   In: r12 = uh2, rdi = usend (open, not counted). Clobbers rax, rcx and the flags; keeps rdi.
; -----------------------------------------------------------------------------
align 16
uh2_wait_caller:
    or      dword [rdi + usend.h2_flags], UH2S_CALLER
    inc     dword [r12 + uh2.held]
    btr     dword [rdi + usend.h2_flags], UH2S_READY_BIT
    sbb     dword [r12 + uh2.ready], 0      ; (C4h) its read was answered: one fewer ready, if it was (CF)
    jmp     uh2_untime                      ; (a tail call)

; -----------------------------------------------------------------------------
; uh2_wait_server: an open stream's reader asks for octets again (a resume, a read taken): it waits on the server, and
;   (step 3) its own response window runs from now - last on its connection's timer list (uh2_time) -, as C2's
;   stream_unpause sets an HTTP/1.1 connection's. Counted or not (a resume of a stream that was not paused is the
;   caller's slip, and harmless): one fewer held only when it was - without a branch, the mark's bit itself (btr) the
;   count's decrement.
;   In: r12 = uh2, rdi = usend (open). Clobbers rax, rcx, rdx and the flags; keeps rdi.
; -----------------------------------------------------------------------------
align 16
uh2_wait_server:
    xor     eax, eax
    btr     dword [rdi + usend.h2_flags], UH2S_CALLER_BIT   ; CF: it was counted (and the mark is off)
    setc    al
    sub     [r12 + uh2.held], eax
    jmp     uh2_time                        ; (a tail call)

; -----------------------------------------------------------------------------
; uh2_time: (C3a step 3) a stream starts waiting on the server - its HEADERS went, or its reader asks again -, or a frame
;   of its own came, or (C5) went, while it waits: its response window runs from now (response_ms), and it moves to its connection's
;   timer list's end. Every window is as long, so the list stays in the order the windows end and its first ends first
;   (uh2_timer, ha_uh2_expire) - two links a frame, no search. (C4b: ha_uh2_time to uh3.asm, whose server may stop a stream
;   that waited on its caller.)
;   In: r12 = uh2, rdi = usend (open). Clobbers rax, rcx, rdx and the flags; keeps rdi.
; -----------------------------------------------------------------------------
global ha_uh2_time:function hidden
align 16
ha_uh2_time:
uh2_time:
    call    uh2_untime                      ; off the list when on it (rdi kept)
    mov     rax, [r12 + uh2.conn]
    mov     rcx, [rax + conn.worker]
    mov     rcx, [rcx + worker.now_ms]
    mov     rax, [rax + UPX + upx.pool]
    mov     rax, [rax + upool.upstream]
    mov     eax, [rax + upstream.response_ms]
    add     rax, rcx
    mov     [rdi + usend.h2_due], rax
    mov     qword [rdi + usend.h2_tnext], 0
    mov     rdx, [r12 + uh2.timed_tail]
    mov     [rdi + usend.h2_tprev], rdx
    test    rdx, rdx
    jz      .first
    mov     [rdx + usend.h2_tnext], rdi
    jmp     .tail
.first:
    mov     [r12 + uh2.timed], rdi
.tail:
    mov     [r12 + uh2.timed_tail], rdi
    mov     eax, [rdi + usend.h2_flags]
    and     eax, ~UH2S_WAY                  ; (C5) a window of its own, whatever the last one's end found
    or      eax, UH2S_TIMED
    mov     [rdi + usend.h2_flags], eax
    ret

; -----------------------------------------------------------------------------
; uh2_time_at: (C5) a stream whose window ends at a given time, sooner perhaps than those that began since: its place on the timer list is looked for from
;   the front, where the soonest are, and behind those that end with it.
;   In: r12 = uh2, rdi = usend (open), rsi = the window's end. Clobbers rax, rcx, rdx, r8 and the flags; keeps rdi.
; -----------------------------------------------------------------------------
align 16
uh2_time_at:
    call    uh2_untime
    mov     [rdi + usend.h2_due], rsi
    xor     edx, edx                        ; the one before it
    mov     rax, [r12 + uh2.timed]          ; the one behind it
.look:
    test    rax, rax
    jz      .here
    cmp     [rax + usend.h2_due], rsi
    ja      .here
    mov     rdx, rax
    mov     rax, [rax + usend.h2_tnext]
    jmp     .look
.here:
    mov     [rdi + usend.h2_tnext], rax
    mov     [rdi + usend.h2_tprev], rdx
    lea     rcx, [r12 + uh2.timed]          ; what names it: the one before it, or the list
    lea     r8, [rdx + usend.h2_tnext]
    test    rdx, rdx
    cmovnz  rcx, r8
    mov     [rcx], rdi
    lea     rcx, [r12 + uh2.timed_tail]     ; and backwards
    lea     r8, [rax + usend.h2_tprev]
    test    rax, rax
    cmovnz  rcx, r8
    mov     [rcx], rdi
    or      dword [rdi + usend.h2_flags], UH2S_TIMED
    ret

; -----------------------------------------------------------------------------
; uh2_untime: (C3a step 3) a stream off its connection's timer list, when on it (UH2S_TIMED): it waits on its caller
;   now, or it leaves the connection (uh2_unlink).
;   In: r12 = uh2, rdi = usend. Clobbers rax, rcx and the flags; keeps rdi.
; -----------------------------------------------------------------------------
global ha_uh2_untime:function hidden
align 16
ha_uh2_untime:
uh2_untime:
    test    dword [rdi + usend.h2_flags], UH2S_TIMED
    jz      .out
    and     dword [rdi + usend.h2_flags], ~UH2S_TIMED
    mov     rax, [rdi + usend.h2_tnext]
    mov     rcx, [rdi + usend.h2_tprev]
    test    rcx, rcx
    jz      .first
    mov     [rcx + usend.h2_tnext], rax
    jmp     .back
.first:
    mov     [r12 + uh2.timed], rax
.back:
    test    rax, rax
    jz      .last
    mov     [rax + usend.h2_tprev], rcx
    ret
.last:
    mov     [r12 + uh2.timed_tail], rcx
.out:
    ret

; -----------------------------------------------------------------------------
; uh2_expect: (C3b) a stream whose writer wrote Expect: 100-continue starts holding its content (UH2S_EXPECT): last on
;   its connection's expectation list, its window ending expect_ms from now (the upstream's expect_timeout_ms, 1000 by
;   default: .NET's Expect100ContinueTimeout). Every expectation window is as long, so the list stays in the order they
;   end, as the timer list does with the response windows. The links and the end are the timer list's own fields: a
;   stream is on one of the two lists at most (uh2_continue, uh2_refuse move it to the timer list).
;   In: r12 = uh2, rdi = usend (open, on no timer list). Clobbers rax, rcx, rdx and the flags; keeps rdi.
; -----------------------------------------------------------------------------
align 16
uh2_expect:
    mov     rax, [r12 + uh2.conn]
    mov     rcx, [rax + conn.worker]
    mov     rcx, [rcx + worker.now_ms]
    mov     rax, [rax + UPX + upx.pool]
    mov     rax, [rax + upool.upstream]
    mov     eax, [rax + upstream.expect_ms]
    add     rax, rcx
    mov     [rdi + usend.h2_due], rax
    mov     qword [rdi + usend.h2_tnext], 0
    mov     rdx, [r12 + uh2.expecting_tail]
    mov     [rdi + usend.h2_tprev], rdx
    test    rdx, rdx
    jz      .first
    mov     [rdx + usend.h2_tnext], rdi
    jmp     .tail
.first:
    mov     [r12 + uh2.expecting], rdi
.tail:
    mov     [r12 + uh2.expecting_tail], rdi
    or      dword [rdi + usend.h2_flags], UH2S_EXPECT
    ret

; -----------------------------------------------------------------------------
; uh2_unexpect: (C3b) a stream off its connection's expectation list, when on it (UH2S_EXPECT): its expectation ended
;   (a 100, its window, a final answer), or it leaves the connection (uh2_unlink).
;   In: r12 = uh2, rdi = usend. Clobbers rax, rcx and the flags; keeps rdi.
; -----------------------------------------------------------------------------
align 16
uh2_unexpect:
    test    dword [rdi + usend.h2_flags], UH2S_EXPECT
    jz      .out
    and     dword [rdi + usend.h2_flags], ~UH2S_EXPECT
    mov     rax, [rdi + usend.h2_tnext]
    mov     rcx, [rdi + usend.h2_tprev]
    test    rcx, rcx
    jz      .first
    mov     [rcx + usend.h2_tnext], rax
    jmp     .back
.first:
    mov     [r12 + uh2.expecting], rax
.back:
    test    rax, rax
    jz      .last
    mov     [rax + usend.h2_tprev], rcx
    ret
.last:
    mov     [r12 + uh2.expecting_tail], rcx
.out:
    ret

; -----------------------------------------------------------------------------
; uh2_continue: (C3b) a held content goes - the server's 100 (Continue) for its stream came, or its expectation's window
;   ended (ha_uh2_expire), as .NET's handler sends it then. .hold is 0 for good (a stream that goes again on another
;   connection sends at once, as RFC 9110 10.1.1 lets a client), the stream waits on the server from now (its response
;   window: uh2_time), and an upload's caller hears it may send its pieces (on_sent(context, NULL, 0), before any
;   piece's own: pieces it sent meanwhile are held, in order). The content goes at the turn's pump (uh2_settle).
;   In: r12 = uh2, rdi = usend (UH2S_EXPECT). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_continue:function hidden
align 16
ha_uh2_continue:
uh2_continue:
    push    r13                             ; one push: aligned for the call
    mov     r13, rdi
    call    uh2_unexpect
    mov     qword [r13 + usend.hold], 0
    mov     rdi, r13
    call    uh2_time
    test    dword [r13 + usend.stream], UST_UPLOAD
    jz      .out
    mov     rdi, [r13 + usend.context]
    xor     esi, esi                        ; no piece: the body may come
    xor     edx, edx
    call    [r13 + usend.on_sent]
.out:
    pop     r13
    ret

; -----------------------------------------------------------------------------
; uh2_refuse: (C3b) a final answer came for a stream holding its content, before the server's 100 and before the
;   window ended: the content never goes. .hold is 0 for good, a whole body's rest is dropped (.h2_data_left 0), an
;   upload's pieces go back -ECANCELED - and later ones too (uh2_upload_stop: UST_UNWANTED) -, and the stream waits on
;   the server for the rest of its answer (uh2_time). At the answer's end the stream is reset with CANCEL, its content
;   not ended (uh2_answer, uh2_close_stream), and the connection is kept - where HTTP/1.1 closes it (expect_refuse).
;   In: r12 = uh2, rdi = usend (UH2S_EXPECT). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_refuse:function hidden
align 16
ha_uh2_refuse:
uh2_refuse:
    push    r13                             ; one push: aligned for the calls
    mov     r13, rdi
    call    uh2_unexpect
    xor     eax, eax
    mov     [r13 + usend.hold], rax
    mov     [r13 + usend.h2_data_left], rax
    mov     rdi, r13
    call    uh2_time
    test    dword [r13 + usend.stream], UST_UPLOAD
    jz      .out
    mov     rdi, r13
    mov     esi, -ECANCELED
    call    uh2_upload_stop
.out:
    pop     r13
    ret

; -----------------------------------------------------------------------------
; uh2_touch: (C3a step 3) a frame of a stream's own came - a head (interim ones too), DATA, trailers, a WINDOW_UPDATE
;   for its content -, or (C5) one of its content's went: one waiting on the server has its window run again from now (uh2_time); one
;   waiting on its caller has none to move (its frames are held).
;   In: r12 = uh2, rdi = usend (open). Clobbers rax, rcx, rdx and the flags; keeps rdi.
; -----------------------------------------------------------------------------
global ha_uh2_touch:function hidden
align 16
ha_uh2_touch:
uh2_touch:
    test    dword [rdi + usend.h2_flags], UH2S_TIMED
    jnz     uh2_time                        ; (a tail call)
    ret

; -----------------------------------------------------------------------------
; uh2_end: a request whose stream left the connection fails (a stream's body that ends well ends in uh2_deliver, an
;   answer held whole in uh2_answer). An answer that did not stream (no UST_HEAD) fails now (uh2_fail_request: done()
;   hears it). A streamed body's reader hears it now when it waits on the server with nothing held - pushed and not
;   paused (on_body(NULL, 0, the failure)), or pulled with a read taken (with its buffer and no octets: what a fill read
;   held is dropped, as C2's stream_finish drops it) - both stream_finish's, through uh2_fail_request; (C4h) a plain read that holds
;   octets of this turn is answered with them first, and the failure waits as below; else the record
;   waits detached with what it holds and the failure (uh2_detach) for the reader's next resume or read
;   (ha_uh2_control): a paused or idle reader meets it behind the octets, as it meets an HTTP/1.1 connection's end
;   behind the kernel's. (C3b) An upload's pieces held go back first, with the failure (uh2_upload_stop), whichever
;   way its reader hears it.
;   In: rdi = usend (off the connection's lists), esi = the failure (< 0). Clobbers the caller-saved registers. Keeps
;   rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_end:function hidden
align 16
ha_uh2_end:
uh2_end:
    test    dword [rdi + usend.stream], UST_HEAD
    jz      uh2_fail_request                ; (a tail call) an answer that did not stream
    test    dword [rdi + usend.stream], UST_UPLOAD
    jz      .streamed
    ; (C3b) An upload whose answer streams: the pieces it holds are its caller's again now, with the failure - its
    ; reader may hear the failure later (detached, behind what it holds), its pieces may not wait for that.
    push    rdi
    push    rsi
    sub     rsp, 8                          ; two pushes + 8: aligned for the call
    call    uh2_upload_stop
    add     rsp, 8
    pop     rsi
    pop     rdi
.streamed:
    and     dword [rdi + usend.h2_flags], ~UH2S_CALLER  ; (off the connection: its count went with its list's)
    cmp     qword [rdi + usend.h2_held], 0
    jne     uh2_detach                      ; (a tail call) octets wait for the reader: the failure behind them
    test    dword [rdi + usend.stream], UST_PULL
    jnz     .pulled
    test    dword [rdi + usend.stream], UST_PAUSED
    jnz     uh2_detach                      ; (a tail call) paused: the failure waits for the resume
    jmp     uh2_fail_request                ; (a tail call) pushed, its reader waiting: now
.pulled:
    cmp     qword [rdi + usend.lent], 0
    je      uh2_detach                      ; (a tail call) no read taken: the failure waits for the next
    cmp     qword [rdi + usend.lent_filled], 0
    je      uh2_fail_request                ; (a tail call) the read waiting gets it
    test    dword [rdi + usend.stream], UST_FILL
    jnz     uh2_fail_request                ; (a tail call) likewise, what it holds dropped
    push    rdi
    push    rsi
    sub     rsp, 8                          ; two pushes + 8: aligned for the call
    xor     esi, esi
    call    uh2_answer_read
    add     rsp, 8
    pop     rsi
    pop     rdi
    jmp     uh2_detach                      ; (a tail call) behind them, for the next read

; -----------------------------------------------------------------------------
; uh2_final: a streamed body's final status goes now with no octets, and its record with it: 1 - UST_FINAL first,
;   on_body(NULL, 0, 1), then its HTTP/2 state and the record (uh2_free_stream) -, or a failure through stream_finish
;   (uh2_fail_request: a read taken gets it with its buffer and no octets).
;   In: rdi = usend (off the connection's lists; no read taken when the status is 1), esi = the status.
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_final:
    cmp     esi, 1
    jne     uh2_fail_request                ; (a tail call)
    push    r13                             ; one push: aligned for the call
    mov     r13, rdi
    lock or dword [r13 + usend.stream], UST_FINAL
    mov     rdi, [r13 + usend.context]
    xor     esi, esi
    xor     edx, edx
    mov     ecx, 1
    call    [r13 + usend.on_body]
    mov     rdi, r13
    pop     r13
    jmp     uh2_free_stream                 ; (a tail call)

; -----------------------------------------------------------------------------
; uh2_free_stream: a streamed body's final status went: its HTTP/2 state goes (uh2_release: off its worker's list when
;   detached, its input and blocks freed), then the record (stream_release: unless a resume or read of it is still on
;   the posts' stack, which frees it when taken).
;   In: rdi = usend (UST_FINAL, off the connection's lists). Clobbers the caller-saved registers. Keeps rbx, rbp,
;   r12-r15.
; -----------------------------------------------------------------------------
align 16
uh2_free_stream:
    push    r13                             ; one push: aligned for the call
    mov     r13, rdi
    call    uh2_release
    mov     rdi, r13
    pop     r13
    jmp     ha_up_stream_release            ; (a tail call)

; -----------------------------------------------------------------------------
; uh2_detach: a streamed body whose end - status 1, or a failure - came while its reader waited on its caller, or before
;   it took what the stream holds: the record, off the connection already (its caller unlinked it), waits at the head
;   of its worker's list (worker.up_detached) with its input and its end (.h2_end) for the reader's next resume or read
;   (ha_uh2_control); the worker's end finds it there (ha_uh2_end_detached). Its worker is the post's: only a post's
;   answer streams.
;   In: rdi = usend (off the connection's lists), esi = the end; called with rsp 16-aligned. Clobbers the caller-saved
;   registers but rdi and rsi.
; -----------------------------------------------------------------------------
align 16
uh2_detach:
    cmp     qword [rdi + usend.h3_stream], 0
    je      .left
    ; (C4a) Its connection closed under it (ha_uh2_fail takes the lists, not each stream): the stream's state goes back to
    ; the connection's pool before the record outlives the connection.
    push    rsi                             ; one push: aligned for the call
    call    ha_uh3_leave                    ; (keeps rdi)
    pop     rsi
.left:
    mov     [rdi + usend.h2_end], esi
    and     dword [rdi + usend.h2_flags], ~(UH2S_CALLER | UH2S_TIMED)  ; (off the connection: no list of its holds it)
    or      dword [rdi + usend.h2_flags], UH2S_DETACHED
    mov     qword [rdi + usend.h2_conn], 0
    mov     qword [rdi + usend.h2_prev], 0
    mov     rax, [rdi + usend.worker]
    mov     rcx, [rax + worker.up_detached]
    mov     [rdi + usend.h2_next], rcx
    test    rcx, rcx
    jz      .first
    mov     [rcx + usend.h2_prev], rdi
.first:
    mov     [rax + worker.up_detached], rdi
    ret

; -----------------------------------------------------------------------------
; uh2_undetach: a detached record leaves its worker's list, wherever it is on it (both links); a record that is not
;   detached is left as it is.
;   In: rdi = usend. Clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
align 16
uh2_undetach:
    test    dword [rdi + usend.h2_flags], UH2S_DETACHED
    jz      .out
    and     dword [rdi + usend.h2_flags], ~UH2S_DETACHED
    mov     rax, [rdi + usend.h2_next]
    mov     rcx, [rdi + usend.h2_prev]
    test    rcx, rcx
    jz      .first
    mov     [rcx + usend.h2_next], rax
    jmp     .back
.first:
    mov     rdx, [rdi + usend.worker]
    mov     [rdx + worker.up_detached], rax
.back:
    test    rax, rax
    jz      .unlinked
    mov     [rax + usend.h2_prev], rcx
.unlinked:
    xor     eax, eax
    mov     [rdi + usend.h2_next], rax
    mov     [rdi + usend.h2_prev], rax
.out:
    ret

; -----------------------------------------------------------------------------
; ha_uh2_control: (C3a step 2) stream_control's work for an HTTP/2 stream's resume (pushed) or read (pulled), taken off
;   the posts' stack - the record not final, a read's buffer the worker's (.lent).
;   - On its connection, the reader asks again. A resume delivers what the pause held, in one call (a nonzero return
;     pauses it again); a read takes what is held into its buffer and is answered at once when that satisfies it (a
;     plain read: any octet; a fill read: full) - else it waits for DATA, the stream waiting on the server again
;     (uh2_wait_server: the response window from now). The octets taken are granted back (uh2_stream_grant), and the
;     connection's turn settles (uh2_settle: its WINDOW_UPDATEs out, its timer) - BUSY meanwhile, as in any turn.
;   - Detached (its end came first: uh2_detach), the record alone serves it: what it holds, then the end. A resume: the
;     octets with status 1 in one call when the end is the body's, else the octets (a nonzero return pauses it again,
;     the failure waiting for the next resume) and the failure on its own. A read: what is held into its buffer; still
;     more held, answered 0; else the end - status 1 with the octets the read got, or the failure (a read that got what
;     it wants - any octet, or a fill read's whole room - is answered with it first, the failure left for the next
;     read; one short of it gets the failure, what a fill read got dropped as C2's stream_finish drops it).
;   In: rdi = usend (UST_HEAD, not final). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_control:function hidden (ha_uh2_control.end - ha_uh2_control)
align 16
ha_uh2_control:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; five pushes: aligned for the calls
    mov     r13, rdi
    test    dword [r13 + usend.h2_flags], UH2S_DETACHED
    jnz     .detached
    mov     rbx, [r13 + usend.h2_conn]
    mov     r12, [rbx + UPX + upx.h2]
    or      dword [r12 + uh2.flags], UH2F_BUSY  ; (uh2_settle clears it)
    test    dword [r13 + usend.stream], UST_PULL
    jnz     .read
    ; A resume: what the pause held goes in one call.
    lock and dword [r13 + usend.stream], ~UST_PAUSED
    mov     rdi, r13
    call    uh2_wait_server
    mov     r14, [r13 + usend.h2_held]
    test    r14, r14
    jz      .grant
    mov     rdi, [r13 + usend.context]
    mov     rsi, [r13 + usend.h2_body]
    add     rsi, [r13 + usend.h2_from]
    mov     rdx, r14
    xor     ecx, ecx
    call    [r13 + usend.on_body]
    xor     ecx, ecx
    mov     [r13 + usend.h2_from], rcx
    mov     [r13 + usend.h2_held], rcx
    add     [r13 + usend.h2_unacked], r14d  ; taken
    test    eax, eax
    jz      .grant
    lock or dword [r13 + usend.stream], UST_PAUSED
    mov     rdi, r13
    call    uh2_wait_caller                 ; paused again: granted at the next resume
    jmp     .settle
.read:
    cmp     qword [r13 + usend.h2_held], 0
    je      .asks
    mov     rdi, r13
    call    uh2_take                        ; rax = the octets taken
    add     [r13 + usend.h2_unacked], eax
    mov     eax, 1                          ; what the read wants: its whole room (a fill read), or any octet
    test    dword [r13 + usend.stream], UST_FILL
    cmovnz  rax, [r13 + usend.lent_capacity]
    cmp     [r13 + usend.lent_filled], rax
    jb      .asks                           ; a fill read with room left: the rest from the server
    mov     rdi, r13
    xor     esi, esi
    call    uh2_answer_read                 ; answered from the input: it still waits on its caller
    jmp     .grant
.asks:
    mov     rdi, r13
    call    uh2_wait_server
.grant:
    mov     rdi, r13
    call    uh2_stream_grant
.settle:
    call    uh2_settle                      ; (rbx = conn, r12 = uh2)
    jmp     .out
.detached:
    test    dword [r13 + usend.stream], UST_PULL
    jnz     .detached_read
    lock and dword [r13 + usend.stream], ~UST_PAUSED
    mov     r14, [r13 + usend.h2_held]
    test    r14, r14
    jz      .detached_end
    mov     rdi, [r13 + usend.context]
    mov     rsi, [r13 + usend.h2_body]
    add     rsi, [r13 + usend.h2_from]
    mov     rdx, r14
    xor     ecx, ecx
    cmp     dword [r13 + usend.h2_end], 1
    jne     .detached_octets
    ; The body's end: its last octets with status 1, in one call.
    lock or dword [r13 + usend.stream], UST_FINAL
    mov     ecx, 1
    call    [r13 + usend.on_body]
    mov     rdi, r13
    call    uh2_free_stream
    jmp     .out
.detached_octets:
    call    [r13 + usend.on_body]           ; the octets, status 0: the failure comes on its own after them
    xor     ecx, ecx
    mov     [r13 + usend.h2_from], rcx
    mov     [r13 + usend.h2_held], rcx
    test    eax, eax
    jz      .detached_end
    lock or dword [r13 + usend.stream], UST_PAUSED  ; paused again: the failure waits for the next resume
    jmp     .out
.detached_end:
    mov     rdi, r13
    mov     esi, [r13 + usend.h2_end]
    call    uh2_final                       ; 1: on_body(NULL, 0, 1); a failure: stream_finish's
    jmp     .out
.detached_read:
    mov     rdi, r13
    call    uh2_take
    cmp     qword [r13 + usend.h2_held], 0
    jne     .detached_answer                ; more held: the read is full, answered 0
    cmp     dword [r13 + usend.h2_end], 1
    je      .detached_last
    ; The end is a failure: a read that got what it wants - a plain read any octet, a fill read its whole room - is
    ; answered with it, the failure left for the next read; one short of it gets the failure now (what a fill read
    ; got dropped, as C2's stream_finish drops it).
    mov     eax, 1
    test    dword [r13 + usend.stream], UST_FILL
    cmovnz  rax, [r13 + usend.lent_capacity]
    cmp     [r13 + usend.lent_filled], rax
    jb      .detached_fail
.detached_answer:
    mov     rdi, r13
    xor     esi, esi
    call    uh2_answer_read
    jmp     .out
.detached_last:
    mov     rdi, r13
    mov     esi, 1
    call    uh2_answer_read                 ; the last octets with status 1: the record goes with them
    jmp     .out
.detached_fail:
    mov     rdi, r13
    mov     esi, [r13 + usend.h2_end]
    call    uh2_fail_request                ; (the read answered with the failure and no octets: stream_finish)
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_uh2_drain: (C3a step 2) stream_control's drain of an HTTP/2 stream (httpasm_upstream_drain): the body given up.
;   HTTP/2 keeps its connection whatever one stream does, so nothing is read for it: a stream still open is reset
;   (RST_STREAM CANCEL: what the server still sends for it is dropped, its octets granted with the connection's) and
;   leaves the connection, a detached one leaves its worker's list, what it holds is dropped, and on_body's final
;   status comes now - 1 (given up, the connection kept: max and timeout_ms have nothing left to bound), the failure
;   a detached record waited with, or -ECANCELED when a read the worker took was not answered (the caller's mistake:
;   as C2's drain, the stream ends as a cancel ends it, that read answered with the status).
;   In: rdi = usend (UST_HEAD, not final). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_drain:function hidden (ha_uh2_drain.end - ha_uh2_drain)
align 16
ha_uh2_drain:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; five pushes: aligned for the calls
    mov     r13, rdi
    mov     r14d, 1                         ; the status: given up, the connection kept
    cmp     qword [r13 + usend.lent], 0
    je      .status_known
    mov     r14d, -ECANCELED                ; a read taken and not answered: ended as a cancel ends it
.status_known:
    test    dword [r13 + usend.h2_flags], UH2S_DETACHED
    jnz     .detached
    mov     rbx, [r13 + usend.h2_conn]
    mov     r12, [rbx + UPX + upx.h2]
    or      dword [r12 + uh2.flags], UH2F_BUSY  ; (uh2_settle clears it)
    mov     edi, H2_RST_STREAM
    mov     esi, [r13 + usend.h2_id]
    mov     edx, H2_CANCEL
    call    uh2_control                     ; (no room: the stream ends here all the same)
    mov     rdi, r13
    call    uh2_unlink
    ; (C3b) An upload whose answer is given up while its pieces still go: the reset ends them too - back, -ECANCELED.
    test    dword [r13 + usend.stream], UST_UPLOAD
    jz      .final
    mov     rdi, r13
    mov     esi, -ECANCELED
    call    uh2_upload_stop
.final:
    mov     rdi, r13
    mov     esi, r14d
    call    uh2_final
    call    uh2_settle                      ; the reset out, the timer (rbx = conn, r12 = uh2)
    jmp     .out
.detached:
    ; Given up after its end: the end it waited with (1, or its failure). A detached record never has a read taken -
    ; every read on it is answered as it is taken (ha_uh2_control) - so no -ECANCELED here.
    mov     rdi, r13
    mov     esi, [r13 + usend.h2_end]
    call    uh2_final
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_uh2_end_detached: (C3a step 2) the worker ends (ha_up_free): every stream waiting detached for its reader ends now
;   with -ECANCELED, what it holds dropped - as the streams still on connections end (ha_uh2_fail, UH2_ABORT); each
;   leaves the list in uh2_release (uh2_fail_request's first step), so the list's head is always the next.
;   In: rdi = worker. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_end_detached:function hidden (ha_uh2_end_detached.end - ha_uh2_end_detached)
align 16
ha_uh2_end_detached:
    push    rbx                             ; one push: aligned for the calls
    mov     rbx, rdi
.each:
    mov     rdi, [rbx + worker.up_detached]
    test    rdi, rdi
    jz      .out
    mov     esi, -ECANCELED
    call    uh2_fail_request                ; (its on_body hears it: stream_finish)
    jmp     .each
.out:
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_uh2_cancel_detached: (C4h) up_cancel's last look, once no pool and no connection has the posted request whose callbacks get this
;   context: a streamed answer whose end came before its reader took what it holds. Its caller was told no end yet, so it hears one now, -ECANCELED,
;   and what it holds is dropped - as over HTTP/1.1, where the connection still carries such a body. To leave it, the whole answer being here, was a
;   trap: a caller that gives up reads no more, and waited for a final status that never came, while the record kept what it held.
;   Only posts' answers stream: none is an exchange's.
;   In: rdi = worker, rsi = context. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_uh2_cancel_detached:function hidden (ha_uh2_cancel_detached.end - ha_uh2_cancel_detached)
align 16
ha_uh2_cancel_detached:
    mov     rdi, [rdi + worker.up_detached]
.each:
    test    rdi, rdi
    jz      .out
    cmp     [rdi + usend.context], rsi
    je      .found
    mov     rdi, [rdi + usend.h2_next]
    jmp     .each
.found:
    mov     esi, -ECANCELED
    jmp     uh2_fail_request                ; (a tail call) off the list, and its on_body hears it
.out:
    ret
.end:
