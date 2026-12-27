; =============================================================================
; race.asm - (M5's client, C4c: the owner's pick of 2026-12-22, "Race from the first request"; docs/DESIGN.md section 7,
; "C4c's design") which of HTTP/3 and TCP carries a raced member's requests: a member marked TLS | H3 (HTTP/3, or what TLS
; over TCP chooses) or TLS | H2C | H3 (HTTP/3 or HTTP/2, nothing lower), one address for both, its port UDP's and TCP's.
;
; The two sides of a race are ordinary connections of the engine's on the member's list on the worker (upool.h2): QUIC's
; (uh3.asm) and TCP's (uh2.asm, over TLS until ALPN says what it speaks), tied to each other through uh2.rival. The
; requests that wait for either are on QUIC's queue, as on any connection still dialling, so cancels, windows, stops and
; failures find them as ever. Whichever opens first takes them (ha_race_opened).
;
; What the upstream knows of the member's HTTP/3 (struc uknown, one for all its workers) decides how a dial goes:
;   - nothing yet (.until and .took 0): both sides at once. TCP's holds its TLS handshake from the SYN-ACK for a quarter of
;     the round trip that measured and HA_RACE_GRACE_MS (US_HELD: QUIC's first answer is due then too), once more for a
;     round trip when the server was heard over QUIC meanwhile; so an origin with HTTP/3 spends no second handshake, and
;     one without costs a request a few milliseconds, once;
;   - it worked last time (.took: how long its handshake was): QUIC alone, TCP's side dialled only when this one takes half
;     as long again and HA_RACE_GRACE_MS more, or HA_RACE_JOIN_MS (UH2F_RIVAL_DUE), and then holding nothing;
;   - it failed (.until: when it may be tried again, upstream.quic_rest_ms later): TCP alone, as for a TLS member;
;   - that time came: TCP as if alone, and QUIC beside it in the background.
; Where QUIC's side goes is known there too: the member's own address, or the alternative its origin named (altsvc.asm).
; In the background (UH2F_LATE) a QUIC side takes no request and is last on the list: TCP serves meanwhile. It gets there
; when TCP opens first, too; when it opens in turn it goes first on the list, takes what still waits for a stream, and the
; TCP connections close as their streams end (RFC 7838 2.4: requests are not to wait for an alternative).
;
; Failures: QUIC's costs its requests nothing while TCP's side lives, rests no member, and is remembered (race_quic_failed).
; TCP's leaves QUIC's side twice the time it took and HA_RACE_LAST_MS more, and is the error reported when that fails too:
; it says what is wrong with the origin. A request the server would not serve over HTTP/3 goes again over TCP, marked
; (UST_LOWER) so that no HTTP/3 connection takes it. A member rests when neither side has an answer; TCP failing while HTTP/3
; serves, or leads a dial, rests alone (ha_race_rest), which only marked requests notice.
;
; Everything here runs on a dial's path, a connection's end, or a raced member's dispatch; the other members' requests meet
; one flag test each (upstream.asm's member_h2, uh2.asm's ha_uh2_take).
; =============================================================================
default rel
%include "httpasm.inc"
%include "h2/h2.inc"
%include "internal/driver.inc"

HA_RACE_GRACE_MS    equ 4       ; what a server's handshake may take over the round trip: its signature, its scheduling
HA_RACE_JOIN_MS     equ 250     ; TCP joins a known origin's dial after this at the latest, however long its last handshake
                                ; took (one that lost a datagram waited a second): RFC 8305 8's attempt delay
HA_RACE_QUIC_MS     equ 10000   ; a QUIC side's handshake at most, connect_ms or not: .NET's (msquic's) own limit
HA_RACE_LAST_MS     equ 100     ; what QUIC's side has at least once TCP's failed
HA_SPREAD_LEAST     equ 64      ; (C5) the least share of an upstream's connections that is worth a worker's having (HttpAsmHandler's WorkersEngine.LeastShare)
HA_RACE_AGAIN_MS    equ 250     ; a TCP side this process had no memory or descriptor for: tried again (HA_UP_TICK_MS)
UF_DIAL             equ 1       ; up_fail's kinds (upstream.asm's), as ha_uh2_fail takes them
UF_UNSENT           equ 2

section .text

; =============================================================================
; Which way a request goes
; =============================================================================

; -----------------------------------------------------------------------------
; ha_race_route: a raced member's request, as a stream (ha_uh2_take: on a connection open or dialling, or a dial of the race's)
;   or the HTTP/1.1 way (up_dispatch: an idle connection, or a dial of its own). What is open serves first - HTTP/3 before
;   HTTP/2 (the list's order), an idle HTTP/1.1 connection before any handshake -, then what is on its way. An HTTP/1.1
;   connection is dialled only where TCP's server chose HTTP/1.1 (upool.h1) and QUIC rests or shakes hands in the background.
;   A request TCP serves starts QUIC's dial beside it when that may be tried again (race_background). HTTP/3's connection looks,
;   when something changed, whether it still is where the origin has HTTP/3 (race_moved). One marked UST_LOWER sees TCP's side
;   alone: a connection there is, or a dial unless TCP rests (uknown.tcp_until).
;   In: rdi = pool, esi = member (raced), rdx = usend. Out: eax = 1 (a stream), 0, or 2: it waits for a tick, TCP resting.
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_race_route:function hidden (ha_race_route.end - ha_race_route)
align 16
ha_race_route:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12d, esi
    test    dword [rdx + usend.stream], UST_LOWER
    jnz     .lower
.again:
    mov     rax, [rbx + upool.h2]
    mov     r13, [rax + r12 * 8]            ; its first connection, or 0
    mov     rcx, [rbx + upool.idle]
    test    r13, r13
    jz      .none
    cmp     dword [r13 + conn.state], US_H2
    je      .open
    cmp     qword [rcx + r12 * 8], 0
    jne     .http1                          ; idle: it serves now, a handshake later
    mov     rax, [r13 + UPX + upx.h2]
    test    dword [rax + uh2.flags], UH2F_LATE
    jz      .stream                         ; with the requests that wait for the dial
    mov     rax, [rbx + upool.h1]           ; QUIC alone, in the background: TCP's side is HTTP/1.1's, or gone (then
    cmp     dword [rax + r12 * 4], 0        ; ha_race_dial makes another)
    jne     .http1
.stream:
    mov     eax, 1
    jmp     .out
.open:
    mov     rax, [r13 + UPX + upx.h2]
    test    dword [rax + uh2.flags], UH2F_H3
    jnz     .http3
    call    race_background
    jmp     .stream
.http3:
    mov     rdi, rbx
    mov     esi, r12d
    call    race_known
    mov     eax, [rax + uknown.lock]
    and     eax, ~1
    mov     rcx, [r13 + UPX + upx.h2]
    cmp     eax, [rcx + uh2.known_at]
    je      .stream
    call    race_moved
    test    eax, eax
    jz      .stream
    jmp     .again                          ; it left the list
.none:
    cmp     qword [rcx + r12 * 8], 0
    jne     .beside
    mov     rax, [rbx + upool.h1]
    cmp     dword [rax + r12 * 4], 0
    je      .stream
    mov     rdi, rbx
    mov     esi, r12d
    call    race_known
    cmp     qword [rax + uknown.until], 0
    je      .stream                         ; HTTP/3 worked last time, or was never tried: the dial is the race's
.beside:
    call    race_background
.http1:
    xor     eax, eax
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.lower:
    mov     rcx, [rbx + upool.idle]
    cmp     qword [rcx + r12 * 8], 0
    jne     .http1                          ; an idle HTTP/1.1 connection
    mov     rax, [rbx + upool.h2]
    mov     r13, [rax + r12 * 8]
.lower_each:
    test    r13, r13
    jz      .lower_dial
    mov     rax, [r13 + UPX + upx.h2]
    test    dword [rax + uh2.flags], UH2F_H3
    jz      .stream                         ; a TCP connection for streams, open or shaking hands (ha_race_lower finds it)
    mov     r13, [rax + uh2.sibling]
    jmp     .lower_each
.lower_dial:
    mov     rdi, rbx
    mov     esi, r12d
    call    race_known
    mov     rcx, [rbx + upool.worker]
    mov     rcx, [rcx + worker.now_ms]
    cmp     rcx, [rax + uknown.tcp_until]
    jb      .waits
    mov     rax, [rbx + upool.h1]
    cmp     dword [rax + r12 * 4], 0
    jne     .http1                          ; a dial of its own where TCP speaks HTTP/1.1
    jmp     .stream
.waits:
    mov     eax, 2
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; ha_race_lower: (ha_uh2_take's, for a request marked UST_LOWER) a TCP connection of the member's takes it: the first on the
;   list - its queue, when its streams are all in use -, or one dialled for it alone: HTTP/3 has answered already.
;   In: rdi = pool, esi = member, rdx = usend. Out: as ha_uh2_take. Clobbers the caller-saved registers. Keeps rbx, rbp,
;   r12-r15.
; -----------------------------------------------------------------------------
global ha_race_lower:function hidden (ha_race_lower.end - ha_race_lower)
align 16
ha_race_lower:
    mov     rax, [rdi + upool.h2]
    mov     ecx, esi
    mov     rax, [rax + rcx * 8]
.each:
    test    rax, rax
    jz      .dial
    mov     rcx, [rax + UPX + upx.h2]
    test    dword [rcx + uh2.flags], UH2F_H3
    jz      .attach
    mov     rax, [rcx + uh2.sibling]
    jmp     .each
.attach:
    mov     rsi, rax                        ; (rdi: the pool, rdx: the request)
    jmp     ha_uh2_attach                   ; (a tail call)
.dial:
    push    rbx
    push    r13
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    mov     r13, rdx
    call    ha_uh2_dial                     ; (rdi, esi) eax = 0 with rcx = the connection, or -errno with edx
    test    eax, eax
    jnz     .out
    mov     rbx, rcx
    mov     rdi, rcx
    call    ha_uh2_link
    mov     rdi, [rbx + UPX + upx.h2]
    mov     rsi, r13
    call    ha_uh2_enqueue
    xor     eax, eax
    xor     edx, edx
.out:
    add     rsp, 8
    pop     r13
    pop     rbx
    ret
.end:

; =============================================================================
; The dials
; =============================================================================

; race_known: what the upstream knows of a member's HTTP/3. In: rdi = pool, esi = member. Out: rax = its struc uknown.
; Clobbers rcx.
align 16
race_known:
    mov     rax, [rdi + upool.upstream]
    mov     rax, [rax + upstream.known]
    imul    ecx, esi, uknown_size
    add     rax, rcx
    ret

; -----------------------------------------------------------------------------
; ha_race_dial: a raced member's request, and no connection of it to wait on (ha_uh2_take): the dial this file's header says
;   for what is known of the member's HTTP/3, the request on the queue of the side that leads it - QUIC's, or TCP's when QUIC
;   failed. A QUIC side already there is one in the background whose TCP connection is gone (closed, past its lifetime): it
;   leads again, TCP's side dialled anew beside it.
;   In: rdi = pool, esi = member, rdx = usend. Out: as ha_uh2_take: eax = 0, or TCP's -errno with edx = 1 when the member is
;   at fault. (QUIC's side refused at once - no route for its datagrams - is a failure remembered; this process's own, no
;   memory or descriptor, leaves the request to TCP.) Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_race_dial:function hidden (ha_race_dial.end - ha_race_dial)
align 16
ha_race_dial:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; five pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12d, esi
    mov     r13, rdx
    mov     rax, [rbx + upool.h2]
    mov     r15, [rax + r12 * 8]
    test    r15, r15
    jnz     .late
    call    race_known                      ; (rdi, esi)
    mov     r14, rax
    cmp     qword [r14 + uknown.until], 0
    jne     .tcp
    mov     rdi, rbx
    mov     esi, r12d
    xor     edx, edx                        ; (beside none)
    mov     ecx, 1                          ; (C4e) for this request
    call    ha_uh3_dial                     ; eax = 0 with rcx = the connection, or -errno with edx
    test    eax, eax
    jnz     .no_quic
    mov     r15, rcx
    mov     rdi, rcx
    call    ha_uh2_link
.queue:
    mov     rdi, [r15 + UPX + upx.h2]
    mov     rsi, r13
    call    ha_uh2_enqueue
    mov     rdi, r15
    call    ha_uh2_early
    mov     rdi, r15
    mov     esi, UH2F_HOLD                  ; nothing is known: TCP at once, holding its handshake for QUIC's answer
    test    r14, r14
    jz      .beside                         ; (a late one's: no answer came in time already)
    mov     eax, [r14 + uknown.took]
    test    eax, eax
    jz      .tcp_side
    ; It worked last time: TCP's side only if this handshake takes half as long again, and a little more.
    mov     rcx, [r15 + UPX + upx.h2]
    or      dword [rcx + uh2.flags], UH2F_RIVAL_DUE
    mov     ecx, eax
    shr     ecx, 1
    lea     rsi, [rax + rcx + HA_RACE_GRACE_MS]
    mov     eax, HA_RACE_JOIN_MS
    cmp     rsi, rax
    cmova   rsi, rax
    mov     rax, [rbx + upool.worker]
    add     rsi, [rax + worker.now_ms]
    call    ha_up_heap_set
    jmp     .taken
.beside:
    xor     esi, esi                        ; (what a hold would cost: a quarter of a round trip, seen on slow paths alone)
.tcp_side:
    call    race_tcp
.taken:
    xor     eax, eax
    xor     edx, edx
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.late:
    ; (Mutation testing: with .max_streams as a dial's again, nothing asks for UH2F_LATE before the connection opens, which
    ; clears it too; it goes so that the flag says what is.)
    mov     rax, [r15 + UPX + upx.h2]
    and     dword [rax + uh2.flags], ~UH2F_LATE
    mov     dword [rax + uh2.max_streams], -1
    xor     r14d, r14d
    jmp     .queue
.no_quic:
    test    edx, edx
    jz      .tcp                            ; this process's own: nothing to remember of the origin (mutation testing: the
                                            ; faults program's to make, as at race_tcp's .again)
    mov     rdi, rbx
    mov     esi, r12d
    xor     edx, edx
    call    race_quic_failed
.tcp:
    ; TCP alone, an ordinary dial; QUIC beside it once its rest is over (race_background looks).
    mov     rdi, rbx
    mov     esi, r12d
    call    ha_uh2_dial
    test    eax, eax
    jnz     .out
    mov     r15, rcx
    mov     rdi, rcx
    call    ha_uh2_link
    mov     rdi, [r15 + UPX + upx.h2]
    mov     rsi, r13
    call    ha_uh2_enqueue
    call    race_background
    jmp     .taken
.end:

; -----------------------------------------------------------------------------
; race_tcp: TCP's side of a race, dialled beside QUIC's: behind it on the list, the two tied, no request of its own. Refused
;   at once, TCP has answered (race_tcp_failed); no memory or descriptor for it now: again in a moment (UH2F_RIVAL_DUE).
;   In: rdi = QUIC's side (dialling, no rival), esi = UH2F_HOLD, or 0: its handshake waits for nothing. Clobbers the
;   caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
race_tcp:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.h2]
    mov     r13d, esi
    mov     rdi, [rbx + UPX + upx.pool]
    mov     esi, [rbx + UPX + upx.member]
    call    ha_uh2_dial
    test    eax, eax
    jnz     .failed
    mov     rax, [rcx + UPX + upx.h2]
    or      [rax + uh2.flags], r13d
    mov     [rax + uh2.rival], rbx
    mov     [r12 + uh2.rival], rcx
    mov     rdi, rcx
    call    ha_uh2_link
    jmp     .out
.failed:
    mov     rdi, rbx
    test    edx, edx
    jz      .again
    mov     esi, eax
    mov     edx, UF_DIAL
    xor     ecx, ecx                        ; it took no time
    call    race_tcp_failed
    jmp     .out
.again:
    ; (Mutation testing: only this process's own failure, no memory or no descriptor, comes here: tests/native/faults.c's steps
    ; make it, and see the requests answered all the same, by QUIC's side.)
    or      dword [r12 + uh2.flags], UH2F_RIVAL_DUE
    mov     rax, [rbx + conn.worker]
    mov     rsi, [rax + worker.now_ms]
    add     rsi, HA_RACE_AGAIN_MS
    call    ha_up_heap_set
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; race_background: QUIC's dial beside TCP, which serves already: when it may be tried (uknown.until), and none of the member's
;   HTTP/3 connections is on the list. No request waits for it (UH2F_LATE), and its failure is only remembered - one to dial
;   at all too, whatever its cause: the next request must not try again at once.
;   In: rbx = pool, r12d = member; called with rsp 16-aligned. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
race_background:
    sub     rsp, 8                          ; aligned for the calls
    mov     rdi, rbx
    mov     esi, r12d
    call    race_known
    mov     rcx, [rbx + upool.worker]
    mov     rcx, [rcx + worker.now_ms]
    cmp     rcx, [rax + uknown.until]
    jb      .out
    mov     rax, [rbx + upool.h2]
    mov     rax, [rax + r12 * 8]
.look:
    test    rax, rax
    jz      .dial
    mov     rax, [rax + UPX + upx.h2]
    test    dword [rax + uh2.flags], UH2F_H3
    jnz     .out
    mov     rax, [rax + uh2.sibling]
    jmp     .look
.dial:
    add     rsp, 8
    jmp     race_late                       ; (a tail call)
.out:
    add     rsp, 8
    ret

; race_late: a dial of HTTP/3's that no request waits for, last on the list; its failure is only remembered. In: rbx = pool, r12d =
; member; called with rsp 16-aligned. Clobbers the caller-saved registers.
align 16
race_late:
    sub     rsp, 8                          ; aligned for the calls
    mov     rdi, rbx
    mov     esi, r12d
    xor     edx, edx                        ; (beside none that it is like: it goes where HTTP/3 is now)
    xor     ecx, ecx                        ; (C4e) no request goes in its early data
    call    ha_uh3_dial
    test    eax, eax
    jnz     .failed
    mov     rdi, rcx
    mov     rax, [rcx + UPX + upx.h2]
    or      dword [rax + uh2.flags], UH2F_LATE
    mov     dword [rax + uh2.max_streams], 0    ; it takes no request (ha_uh2_take's walk)
    call    ha_uh2_link
.out:
    add     rsp, 8
    ret
.failed:
    ; (Mutation testing: with a route to the member's TCP there is one for its datagrams, so what fails here is this process's own
    ; memory or descriptor: as in race_tcp, the faults program's to make.)
    mov     rdi, rbx
    mov     esi, r12d
    xor     edx, edx
    call    race_quic_failed
    jmp     .out

; -----------------------------------------------------------------------------
; race_moved: what is known of the member changed since its first connection, HTTP/3's and open, last looked (uh2.known_at). When the
;   origin has HTTP/3 elsewhere, a dial goes there in the background; this connection serves on, and leaves when that one opened
;   (ha_race_opened): "The client does not need to block requests on any existing connection" (RFC 7838 2.4). When it said
;   "clear", this one leaves the list, and closes as its streams end.
;   In: rbx = pool, r12d = member, r13 = conn; called with rsp 16-aligned. Out: eax = 1: it left the list; 0: it serves.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
race_moved:
    sub     rsp, 8                          ; aligned for the calls
    mov     rax, [r13 + UPX + upx.h2]
.look:
    test    dword [rax + uh2.flags], UH2F_LATE
    jnz     .serves                         ; a dial in the background already: what comes of it is what there will be to see
    mov     rax, [rax + uh2.sibling]
    test    rax, rax
    jz      .none
    mov     rax, [rax + UPX + upx.h2]
    jmp     .look
.none:
    mov     rdi, r13
    call    ha_alt_look
    cmp     eax, 1
    jb      .serves
    je      .cleared
    call    race_late
.serves:
    xor     eax, eax
    add     rsp, 8
    ret
.cleared:
    mov     rdi, r13
    call    ha_uh2_stop
    mov     eax, 1
    add     rsp, 8
    ret

; =============================================================================
; The timers
; =============================================================================

; -----------------------------------------------------------------------------
; ha_race_hold: TCP's side connected while nothing is known of the member's HTTP/3 (UH2F_HOLD): the SYN-ACK measured the
;   round trip, which is when QUIC's first answer is due too. TLS waits a quarter of it and HA_RACE_GRACE_MS (US_HELD:
;   readable means the server closed, and the handshake finds that out).
;   In: rdi = conn (US_CONNECTING, connected). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_race_hold:function hidden (ha_race_hold.end - ha_race_hold)
align 16
ha_race_hold:
    push    rbx                             ; one push: aligned for the call
    mov     rbx, rdi
    mov     dword [rbx + conn.state], US_HELD
    mov     rax, [rbx + conn.worker]
    mov     rsi, [rax + worker.now_ms]
    mov     rax, rsi
    sub     rax, [rbx + UPX + upx.born_ms]
    mov     rcx, [rbx + UPX + upx.h2]
    mov     [rcx + uh2.race_rtt], eax
    shr     rax, 2
    lea     rsi, [rsi + rax + HA_RACE_GRACE_MS]
    call    ha_up_heap_set
    mov     rdi, rbx
    pop     rbx
    jmp     ha_set_interest                 ; (a tail call) IN: OUT is there for good now
.end:

; -----------------------------------------------------------------------------
; ha_race_tls: TCP's side holds no longer: TLS's handshake starts, its timer the dial's window again - (C5) or what is left of its time, when
;   the request that began the race left it meanwhile (uh2_left).
;   In: rdi = conn (US_HELD). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_race_tls:function hidden (ha_race_tls.end - ha_race_tls)
align 16
ha_race_tls:
    push    rbx                             ; one push: aligned for the call
    mov     rbx, rdi
    mov     rax, [rbx + UPX + upx.pool]
    mov     rax, [rax + upool.upstream]
    mov     esi, [rax + upstream.connect_ms]
    add     rsi, [rbx + UPX + upx.born_ms]
    mov     rcx, [rbx + UPX + upx.h2]
    mov     rcx, [rcx + uh2.left_due]
    test    rcx, rcx
    jz      .window
    cmp     rsi, rcx
    cmova   rsi, rcx
.window:
    call    ha_up_heap_set
    mov     rdi, rbx
    pop     rbx
    jmp     ha_up_tls_start                 ; (a tail call; it may fail there: up_fail)
.end:

; -----------------------------------------------------------------------------
; ha_race_window: a QUIC side's timer is its handshake's window: connect_ms from its dial, HA_RACE_QUIC_MS at most - a caller
;   with no connect timeout would leave one in the background there for ever.
;   In: rdi = conn. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_race_window:function hidden (ha_race_window.end - ha_race_window)
align 16
ha_race_window:
    mov     rax, [rdi + UPX + upx.pool]
    mov     rax, [rax + upool.upstream]
    mov     esi, [rax + upstream.connect_ms]
    mov     eax, HA_RACE_QUIC_MS
    cmp     esi, eax
    cmova   esi, eax
    add     rsi, [rdi + UPX + upx.born_ms]
    jmp     ha_up_heap_set                  ; (a tail call)
.end:

; -----------------------------------------------------------------------------
; ha_race_timer: a raced connection's timer while it dials (ha_up_expire, which took it off the heap) may be the race's: a
;   held handshake's (it starts, or holds once more, for the round trip a server heard over QUIC may still need), or the
;   moment a known origin's TCP side is due.
;   In: rdi = conn (dialling, its block UH2F_RACE). Out: eax = 1 (the race's: the dial goes on) or 0 (its window ended).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_race_timer:function hidden (ha_race_timer.end - ha_race_timer)
align 16
ha_race_timer:
    push    rbx                             ; one push: aligned for the calls
    mov     rbx, rdi
    mov     rax, [rbx + UPX + upx.h2]
    cmp     dword [rbx + conn.state], US_HELD
    je      .held
    test    dword [rax + uh2.flags], UH2F_RIVAL_DUE
    jz      .over
    and     dword [rax + uh2.flags], ~UH2F_RIVAL_DUE
    call    ha_race_window                  ; (rdi)
    mov     rdi, rbx
    xor     esi, esi
    call    race_tcp
    jmp     .on
.held:
    test    dword [rax + uh2.flags], UH2F_HOLD
    jz      .tls                            ; it held once more already
    and     dword [rax + uh2.flags], ~UH2F_HOLD
    mov     rcx, [rax + uh2.rival]
    test    rcx, rcx
    jz      .tls
    mov     rcx, [rcx + UPX + upx.h2]
    cmp     qword [rcx + uh2.heard_ms], 0
    je      .tls                            ; nothing came over QUIC
    mov     ecx, [rax + uh2.race_rtt]
    mov     eax, ecx
    shr     eax, 2
    lea     rsi, [rcx + rax + HA_RACE_GRACE_MS]
    mov     rax, [rbx + conn.worker]
    add     rsi, [rax + worker.now_ms]
    call    ha_up_heap_set
    jmp     .on
.tls:
    call    ha_race_tls                     ; (rdi)
.on:
    mov     eax, 1
    pop     rbx
    ret
.over:
    xor     eax, eax
    pop     rbx
    ret
.end:

; =============================================================================
; A side opened
; =============================================================================

; -----------------------------------------------------------------------------
; race_take_queue: the requests waiting on one connection wait on another, in their order - but one marked UST_LOWER never
;   for HTTP/3: it stays. (C4e) What went in the early data of one still shaking hands waits, too (ha_uh2_unstart).
;   In: rdi = the connection that takes them, rsi = the one that gives them. Clobbers the caller-saved registers. Keeps rbx,
;   rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
race_take_queue:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     r13, rdi
    mov     rbx, rsi
    mov     r12, [rbx + UPX + upx.h2]
    test    dword [r12 + uh2.flags], UH2F_EARLY
    jz      .waiting
    call    ha_uh2_unstart
.waiting:
    mov     rbx, [r13 + UPX + upx.h2]
    xor     eax, eax
    mov     r13, [r12 + uh2.queue]
    mov     [r12 + uh2.queue], rax
    mov     [r12 + uh2.queue_tail], rax
    mov     [r12 + uh2.queued], eax
.next:
    test    r13, r13
    jz      .out
    mov     rsi, r13
    mov     r13, [r13 + usend.h2_next]
    mov     rdi, rbx
    test    dword [rbx + uh2.flags], UH2F_H3
    jz      .take
    test    dword [rsi + usend.stream], UST_LOWER
    cmovnz  rdi, r12
.take:
    call    ha_uh2_enqueue
    jmp     .next
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; race_front: a TCP connection that opened goes first on its member's list - not one that takes no new request (a stop, its
; lifetime), which left it for good. (Mutation testing: back on the list it would leave it at the next request all the same, for
; ha_uh2_take retires it anew.) In: rdi = conn. Clobbers the caller-saved registers.
align 16
race_front:
    mov     rax, [rdi + UPX + upx.h2]
    test    dword [rax + uh2.flags], UH2F_CLOSING
    jnz     .out
    push    rdi                             ; one push: aligned for the calls
    call    ha_uh2_leave
    call    ha_uh2_counts                   ; (C5) it is back on it in a moment
    pop     rdi
    mov     rax, [rdi + UPX + upx.h2]
    mov     rcx, [rdi + UPX + upx.pool]
    mov     rcx, [rcx + upool.h2]
    mov     edx, [rdi + UPX + upx.member]
    lea     rcx, [rcx + rdx * 8]
    mov     rdx, [rcx]
    mov     [rax + uh2.sibling], rdx
    mov     [rcx], rdi
.out:
    ret

; -----------------------------------------------------------------------------
; ha_race_opened: a connection's handshake ended well, its protocol one its member may speak. One of a race's sides (else
;   nothing): the requests that waited on the other are its own from here.
;   - QUIC's: how long it took is remembered, for the next dial. Every TCP connection of the member, and every HTTP/3 one to an
;     endpoint the origin has left, leaves the list and gives up what waits there - but a request sent lower, which TCP's stays
;     for -: one still dialling closes, one with streams as they end. (C4d) Not the dial in the background, when this one was one
;     more beside a full one: it goes where HTTP/3 is now. The member rests no longer, should TCP's failure have begun
;     that. Requests waiting on the pool - for an HTTP/1.1 connection, for the rest's end - become streams here.
;   - TCP's: it goes first on the member's list, before QUIC's side, which goes on in the background - or closes, when a stop
;     or its lifetime retired it already.
;   In: rdi = conn (US_H2, or TCP's before its protocol starts). Clobbers the caller-saved registers. Keeps rbx, rbp,
;   r12-r15.
; -----------------------------------------------------------------------------
global ha_race_opened:function hidden (ha_race_opened.end - ha_race_opened)
align 16
ha_race_opened:
    mov     rax, [rdi + UPX + upx.h2]
    test    dword [rax + uh2.flags], UH2F_RACE
    jz      .none
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, rax
    and     dword [r12 + uh2.flags], ~(UH2F_LATE | UH2F_HOLD | UH2F_RIVAL_DUE)
    xor     eax, eax
    mov     r13, [r12 + uh2.rival]
    mov     [r12 + uh2.rival], rax
    test    r13, r13
    jz      .untied
    mov     rcx, [r13 + UPX + upx.h2]
    mov     [rcx + uh2.rival], rax
    mov     rdi, rbx
    mov     rsi, r13
    call    race_take_queue
.untied:
    test    dword [r12 + uh2.flags], UH2F_H3
    jz      .tcp
    mov     dword [r12 + uh2.max_streams], -1   ; (0 in the background; from the first pump on QUIC's own: ha_uh3_room.
                                            ; Before that only the kick below asks for it, for requests that wait because the
                                            ; member has all its connections: no other would be dialled for them either)
    mov     rdi, rbx
    call    ha_race_gather
    mov     rdi, rbx
    call    ha_alt_opened
    mov     rax, [rbx + UPX + upx.pool]
    mov     rax, [rax + upool.upstream]
    mov     rax, [rax + upstream.down_until]
    mov     ecx, [rbx + UPX + upx.member]
    mov     qword [rax + rcx * 8], 0        ; a rest TCP's failure began, HTTP/3 in the background then, is over
    test    r13, r13
    jz      .others
    mov     rdi, r13                        ; its rival, on the list or (retired) off it
    call    ha_uh2_stop
.others:
    mov     rax, [rbx + UPX + upx.pool]
    mov     rax, [rax + upool.h2]
    mov     ecx, [rbx + UPX + upx.member]
    mov     r13, [rax + rcx * 8]
.other:
    test    r13, r13
    jz      .kick
    mov     rdx, [r13 + UPX + upx.h2]
    mov     rcx, r13
    mov     r13, [rdx + uh2.sibling]
    test    dword [rdx + uh2.flags], UH2F_H3
    jz      .leaves
    test    dword [rdx + uh2.flags], UH2F_LATE
    jnz     .other
    HA_ENDPOINTS_DIFFER rdx + uh3.path + httpasm_quic_path.remote, r12 + uh3.path + httpasm_quic_path.remote
    jz      .other                          ; this one, or another beside it
.leaves:
    push    rcx
    sub     rsp, 8                          ; aligned
    mov     rdi, rbx
    mov     rsi, rcx
    call    race_take_queue
    add     rsp, 8
    pop     rdi
    call    ha_uh2_stop                     ; off the list; its sibling was read first
    jmp     .other
.kick:
    mov     rdi, [rbx + UPX + upx.pool]
    call    ha_up_pool_kick
    jmp     .out
.tcp:
    test    r13, r13
    jz      .out                            ; it raced no one: dialled where TCP alone would do, or its rival failed
    mov     rax, [r13 + UPX + upx.h2]
    test    dword [rax + uh2.flags], UH2F_CLOSING
    jnz     .no_use
    or      dword [rax + uh2.flags], UH2F_LATE
    mov     dword [rax + uh2.max_streams], 0
    jmp     .tcp_front
.no_use:
    mov     rdi, r13
    call    ha_up_close
.tcp_front:
    mov     rdi, rbx
    call    race_front
.out:
    pop     r13
    pop     r12
    pop     rbx
.none:
    ret
.end:

; =============================================================================
; On one worker, or on all
; =============================================================================

; -----------------------------------------------------------------------------
; ha_race_spread: (C4d) a raced member's server chose HTTP/1.1, in an upstream kept on one worker (HTTPASM_UPSTREAM_ONE_WORKER) for its
;   streams' sake: one connection for all requests. HTTP/1.1 takes a connection a request, and one thread would carry them all for
;   nothing. So its posts go to every worker in turn from here on, each worker within its share of max_connections: what an upstream
;   made without the flag has, and just that is written - the flag's bit, and the limit -, for a post and a dispatch read no more
;   than those. Two workers that learn at once leave either's words.
;   (C5) Not where that share is below HA_SPREAD_LEAST. A request stays with the worker that its post went to, so one whose few connections
;   are taken for long, by answers that last, would keep it waiting though the others had room - and with fewer connections than workers
;   each had one all the same, more together than the caller had allowed. The upstream's one worker goes on, within the whole.
;   In: rdi = conn. Clobbers rax, rcx, rdx, r8.
; -----------------------------------------------------------------------------
global ha_race_spread:function hidden (ha_race_spread.end - ha_race_spread)
align 16
ha_race_spread:
    mov     rdx, [rdi + UPX + upx.pool]
    mov     rcx, [rdx + upool.upstream]
    test    dword [rcx + upstream.flags], HTTPASM_UPSTREAM_ONE_WORKER
    jz      .out                            ; on all of them already, or never asked for one
    mov     eax, [rcx + upstream.one_worker]        ; (mutation testing: .max_conns is the same here, but where another worker writes its share just now)
    mov     r8, [rdx + upool.worker]
    mov     r8, [r8 + worker.server]
    xor     edx, edx
    div     dword [r8 + server.worker_count]
    cmp     eax, HA_SPREAD_LEAST
    jb      .out
    mov     [rcx + upstream.max_conns], eax
    lock and dword [rcx + upstream.flags], ~HTTPASM_UPSTREAM_ONE_WORKER
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_race_gather: (C4d) ... and speaks in streams again: HTTP/3 opened, or TLS chose h2. The posts go to the upstream's one worker, which
;   holds the whole limit; connections other workers have serve what is theirs, and close as they idle.
;   In: rdi = conn. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
global ha_race_gather:function hidden (ha_race_gather.end - ha_race_gather)
align 16
ha_race_gather:
    mov     rcx, [rdi + UPX + upx.pool]
    mov     rcx, [rcx + upool.upstream]
    mov     eax, [rcx + upstream.one_worker]
    test    eax, eax
    jz      .out
    test    dword [rcx + upstream.flags], HTTPASM_UPSTREAM_ONE_WORKER
    jnz     .out                            ; there already: the usual case (mutation testing: the same words written again)
    mov     [rcx + upstream.max_conns], eax
    lock or dword [rcx + upstream.flags], HTTPASM_UPSTREAM_ONE_WORKER
.out:
    ret
.end:

; =============================================================================
; A side failed
; =============================================================================

; -----------------------------------------------------------------------------
; race_quic_failed: a member's HTTP/3 failed: no dial of it for upstream.quic_rest_ms, on any worker (ha_alt_failed) - unless
;   another of its HTTP/3 connections to that endpoint is open here: then the failure says nothing of the origin (a second
;   connection it would not take).
;   In: rdi = pool, esi = member, rdx = the connection that failed (0: it was never made).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
race_quic_failed:
    test    rdx, rdx
    jz      ha_alt_failed                   ; (a tail call) none beside it is there: it would have carried the request
    mov     r11, [rdx + UPX + upx.h2]
    mov     rcx, [rdi + upool.h2]
    mov     eax, esi
    mov     rcx, [rcx + rax * 8]
.look:
    test    rcx, rcx
    jz      ha_alt_failed                   ; (a tail call)
    mov     r10, [rcx + UPX + upx.h2]
    cmp     r10, r11
    je      .next                           ; itself
    cmp     dword [rcx + conn.state], US_H2
    jne     .next
    test    dword [r10 + uh2.flags], UH2F_H3
    jz      .next
    HA_ENDPOINTS_DIFFER r10 + uh3.path + httpasm_quic_path.remote, r11 + uh3.path + httpasm_quic_path.remote
    jz      .out
.next:
    mov     rcx, [r10 + uh2.sibling]
    jmp     .look
.out:
    ret

; -----------------------------------------------------------------------------
; ha_race_rest: (member_rest's, in an upstream with raced members) a dial to the member failed. While an HTTP/3 connection of it
;   is open on this worker, or leads a dial, TCP alone rests, as long as the member would have: requests sent lower wait
;   for it (ha_race_route), the others never ask. (Mutation testing found the need, 2026-12-23: a TCP server that hung up on
;   a request sent lower rested the member for 30 s under HTTP/3's own.) Else the member rests, as any would: HTTP/3 in the
;   background may still open, and ends the rest then (ha_race_opened).
;   In: rdi = pool, esi = member, rdx = the connection whose dial failed, or 0. Clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
global ha_race_rest:function hidden (ha_race_rest.end - ha_race_rest)
align 16
ha_race_rest:
    mov     rax, [rdi + upool.h2]
    mov     ecx, esi
    mov     rax, [rax + rcx * 8]
.look:
    test    rax, rax
    jz      ha_up_rest                      ; (a tail call)
    cmp     rax, rdx
    je      .next                           ; the one that failed, still on the list
    mov     rcx, [rax + UPX + upx.h2]
    mov     ecx, [rcx + uh2.flags]
    and     ecx, UH2F_RACE | UH2F_H3 | UH2F_LATE
    cmp     ecx, UH2F_RACE | UH2F_H3        ; (a member of HTTP/3 alone rests as ever)
    je      .served
.next:
    mov     rax, [rax + UPX + upx.h2]
    mov     rax, [rax + uh2.sibling]
    jmp     .look
.served:
    call    race_known                      ; (rdi, esi)
    mov     rcx, [rdi + upool.upstream]
    mov     ecx, [rcx + upstream.fail_ms]
    mov     rdx, [rdi + upool.worker]
    add     rcx, [rdx + worker.now_ms]
    mov     [rax + uknown.tcp_until], rcx
    ret
.end:

; -----------------------------------------------------------------------------
; race_tcp_failed: TCP's side failed while QUIC's still shakes hands: its failure is kept there - the one reported should QUIC's
;   fail too - and QUIC's side has twice the time TCP's took and HA_RACE_LAST_MS more, within its own window: requests to an
;   origin that is down fail about as soon as they would without HTTP/3.
;   In: rdi = QUIC's side, esi = the error, edx = its kind, ecx = how long TCP's took, ms. Clobbers the caller-saved
;   registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
race_tcp_failed:
    mov     rax, [rdi + UPX + upx.h2]
    mov     [rax + uh2.rival_error], esi
    mov     [rax + uh2.rival_kind], edx
    mov     rax, [rdi + conn.worker]
    mov     rax, [rax + worker.now_ms]
    lea     rsi, [rax + rcx * 2 + HA_RACE_LAST_MS]
    cmp     rsi, [rdi + conn.deadline]
    jae     .out                            ; its window ends sooner
    jmp     ha_up_heap_set                  ; (a tail call)
.out:
    ret

; -----------------------------------------------------------------------------
; ha_race_failed: a raced connection fails (ha_uh2_fail, whose registers these are): what its requests do next, when the race
;   still has an answer for them.
;   - QUIC's side, dialling: remembered. Its requests go to TCP's side, which holds its handshake no longer; with none dialled
;     yet (a known origin's), one is now. In the background it only closes. When TCP failed first, they fail as TCP did.
;   - TCP's side, QUIC's still dialling: race_tcp_failed. What waits here for TCP alone (UST_LOWER) fails with it.
;   - An HTTP/3 connection that opened and ended before it answered anything, streams waiting: remembered as a failure too,
;     and what may be repeated goes again over TCP (ha_race_lowered).
;   In: rbx = conn, r12 = its block (UH2F_RACE), r14 = its pool, ebp = the error, r15d = the kind; called with rsp
;   16-aligned. Out: eax = 1: done, the connection closed; 0: ha_uh2_fail goes on, with ebp and r15d - TCP's error and kind
;   where they are the ones to report. Clobbers the caller-saved registers; keeps rbx, r12, r13, r14.
; -----------------------------------------------------------------------------
global ha_race_failed:function hidden (ha_race_failed.end - ha_race_failed)
align 16
ha_race_failed:
    push    r13                             ; one push: aligned for the calls
    cmp     r15d, UH2_ABORT
    je      .engine                         ; the worker ends: every request with it, and none is dialled for any more (mutation
                                            ; testing: judged as a failure they would end -ECANCELED too, a dial later)
    mov     r13, [r12 + uh2.rival]
    test    dword [r12 + uh2.flags], UH2F_H3
    jz      .tcp
    cmp     dword [rbx + conn.state], US_H2
    je      .open
    mov     rdi, r14
    mov     esi, [rbx + UPX + upx.member]
    mov     rdx, rbx
    call    race_quic_failed
    test    r13, r13
    jz      .alone
    mov     rdi, r13
    mov     rsi, rbx
    call    race_take_queue
    mov     rax, [r13 + UPX + upx.h2]
    and     dword [rax + uh2.flags], ~UH2F_HOLD
    mov     rdi, rbx
    call    ha_up_close                     ; (and unties the two)
    cmp     dword [r13 + conn.state], US_HELD
    jne     .done
    mov     rdi, r13
    call    ha_race_tls
    jmp     .done
.alone:
    mov     eax, [r12 + uh2.rival_error]
    test    eax, eax
    jnz     .both
    cmp     qword [r12 + uh2.queue], 0
    je      .quiet                          ; in the background, or every request cancelled: no one waits
    mov     rdi, r14
    mov     esi, [rbx + UPX + upx.member]
    call    ha_uh2_dial
    test    eax, eax
    jnz     .no_tcp
    mov     r13, rcx
    mov     rdi, rcx
    call    ha_uh2_link
    mov     rdi, r13
    mov     rsi, rbx
    call    race_take_queue
.quiet:
    mov     rdi, rbx
    call    ha_up_close
.done:
    mov     rdi, r14
    call    ha_up_pool_kick                 ; a request waiting for a connection may take its room
    mov     eax, 1
    pop     r13
    ret
.no_tcp:
    ; (Mutation testing: the member's fault taken for this side's, a refusal at once would only be asked for once more.)
    mov     ebp, eax
    mov     r15d, UF_DIAL                   ; the member's
    mov     eax, UF_UNSENT                  ; this side's: they go again
    test    edx, edx
    cmovz   r15d, eax
    jmp     .engine
.both:
    mov     ebp, eax
    mov     r15d, [r12 + uh2.rival_kind]
.engine:
    xor     eax, eax
    pop     r13
    ret
.tcp:
    test    r13, r13
    jz      .engine                         ; no race any more: an ordinary connection's failure
    mov     rdi, r13
    mov     rsi, rbx
    call    race_take_queue                 ; (its own are the ones attached to it when QUIC's side was retired, or marked)
    mov     rdi, r13
    mov     esi, ebp
    mov     edx, r15d
    mov     rax, [rbx + conn.worker]
    mov     rcx, [rax + worker.now_ms]
    sub     rcx, [rbx + UPX + upx.born_ms]
    call    race_tcp_failed
    cmp     qword [r12 + uh2.queue], 0
    jne     .engine                         ; marked requests, which QUIC's side cannot take: they fail, or go again, with
    jmp     .quiet                          ; this connection
.open:
    test    dword [r12 + uh2.flags], UH2F_ANSWERED
    jnz     .engine
    cmp     dword [r12 + uh2.active], 0
    je      .engine                         ; it carried nothing: no failure of the origin's
    call    ha_race_lowered
    jmp     .engine
.end:

; -----------------------------------------------------------------------------
; ha_race_lowered: an open HTTP/3 connection of a raced member ends as one that cannot serve it - it answered nothing
;   (ha_race_failed), or its server closed it with H3_VERSION_FALLBACK (uh3_closed) -: HTTP/3 rests, and the requests it left
;   unanswered that may be repeated go again (UH2F_ANSWERED: ha_uh2_fail's rule for a proven connection) - over TCP whatever
;   another HTTP/3 connection says (UST_LOWER), or a server that takes one connection and ends every other would have them
;   dial again and again.
;   In: rbx = conn, r12 = its block. Clobbers rax, rcx, rdx, rsi, rdi, r8.
; -----------------------------------------------------------------------------
global ha_race_lowered:function hidden (ha_race_lowered.end - ha_race_lowered)
align 16
ha_race_lowered:
    or      dword [r12 + uh2.flags], UH2F_ANSWERED
    mov     rax, [r12 + uh2.streams]
.stream:
    test    rax, rax
    jz      .rest
    lock or dword [rax + usend.stream], UST_LOWER
    mov     rax, [rax + usend.h2_next]
    jmp     .stream
.rest:
    mov     rdi, [rbx + UPX + upx.pool]
    mov     esi, [rbx + UPX + upx.member]
    mov     rdx, rbx
    jmp     race_quic_failed                ; (a tail call)
.end:
