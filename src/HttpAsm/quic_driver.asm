; =============================================================================
; quic_driver.asm - the QUIC driver (M4 step 6b; docs/DESIGN.md, M4's datapath): a worker's QUIC connections over its
; UDP sockets (udp.asm) - routing each datagram to its connection, starting connections, the stateless replies, the
; timers (timers.asm), handing datagrams to the worker that owns them, sending, and the stop. The application over a
; connection is chosen by ALPN (h3.asm: HTTP/3, M4 step 7c; hq.asm: hq-interop), and qconn.app_kind says which for
; every hook after (events, busy, end).
;
; Routing. Every datagram's first packet header is read by the core (httpasm_quic_header) and its Destination
; Connection ID looked up in the worker's ID table: every ID of every connection the worker holds - its handshake ID,
; each one it issued (NEW_ID, out again at RETIRED_ID), and the client's original Destination ID until the handshake
; completes (a client's retransmitted Initials and 0-RTT packets carry it). The table is keyed by SipHash-1-3 under a
; key drawn at each start: a client chooses its original ID, and an unkeyed hash would let it pile them on one slot.
; Linear probing; a removal shifts the cluster after it back (no tombstones). (2027-01-01) Its size follows what is in it: QD_TABLE_FIRST slots
; before the first client, twice as many whenever more than half would be taken, half as many once a sixteenth is left (qd_table_room, qd_remove). Until
; then it was made for twice the IDs that the worker's connection cap could ever hold, and every start cleared it, which took its memory
; for real: 40 MiB a worker with the 65,536 connections that the ASP.NET Core server allows each, before anybody had come.
;
; A datagram for no connection: an 8-octet ID that names another worker under this start's steering (the classic BPF
; program sent it here anyway - coalesced by GRO with another connection's, a group a restart reordered) is handed to
; that worker (a lock-free stack per worker, the worker woken as answers wake it) - except (M4 step 11b) an Initial
; that came off an AF_XDP socket's ring (QD_XSK_BIT), which starts its connection where it came: the NIC's hash keeps
; the flow on that socket's queue, and only a peer that moves is handed over after; a long header of a version the
; configuration does not accept gets a Version Negotiation (from a datagram of 1,200 octets or more); a client's
; Initial (1,200 octets at least) starts a connection - or, under HTTPASM_SERVER_QUIC_RETRY or past quic_retry_above
; handshakes (nothing said: once they hold half of the places that established connections leave), without a token that
; proves its address, gets a Retry first (RFC 9000 8.1.2); a short header whose ID could be ours gets a
; stateless reset (RFC 9000 10.3: the token from the ID under the configuration's static key, the reset smaller than
; what it answers). (M4 step 12a) A client's Initial the worker will not take - past its connection cap, while it stops,
; with no memory for one - gets CONNECTION_REFUSED in an Initial (RFC 9000 5.2.2-5: httpasm_quic_send_refusal), (M5's
; client, C5) and so does what else comes of that client within QD_HELLO_FOR, room or not. Version
; Negotiations, refusals and resets come from a bucket of QD_REPLY_BURST, refilled at QD_REPLY_RATE a second: a flood of
; spoofed datagrams gets no more answers than that, so the server is no amplifier. A Retry is
; smaller than the Initial that asked for it and needs no bucket. Anything else is dropped.
;
; A connection's calls. Each datagram goes to httpasm_quic_receive; each timer that came due to httpasm_quic_expire;
; their events to the driver (IDs, the end) and the application (streams). The connection then joins the turn's send
; list; at the turn's end every connection on it sends until it has nothing due (httpasm_quic_send, each burst one
; message of the worker's send area), and its next deadline goes into the heap. The timer pass takes a due connection
; out of the heap before expiring it and only the send pass puts it back: a pacer's deadline at now means "send", which
; expire cannot do, and would otherwise be met again and again within one pass.
;
; The end. When the core reports a connection ended (CLOSED, or a call answering -1), the driver keeps it until the
; core's state is CLOSED (its closing or draining period answering what comes), then takes its IDs out of the table,
; ends its application (h3.asm's or hq.asm's: exchanges still owed by other threads detached) and frees it - or, while answers are
; still owed (qconn.deferred), keeps its memory as a zombie for them (ha_qd_release frees it after the last).
;
; A client's certificate (2026-12-31). Where the server has someone to judge them (options.tls_judge) the program is asked as the handshake ends (qd_ask),
; before the application opens. Until its word comes the connection goes on - the client's SETTINGS and QPACK are taken, its packets acknowledged -, but
; no request reaches the program: those that are whole wait on their streams (h3_dispatch, ha_h3_let_in). A refused client's connection closes with
; its alert as RFC 9001 4.8 has it, CRYPTO_ERROR. The program's time for that is part of the handshake's, and a stop closes such a connection as one that is idle: nobody is
; served yet.
;
; What a client is waited for (2027-01-01; clock.asm has the rules, which are TCP's, and the time is the clients': quicw.clients). A connection is looked at when something may be late (qconn.look,
; qd_judge): the handshake, the next
; request, and what the application says of each stream (ha_h3_expire). It is a time of the heap's like the core's own, and the earlier of the two is the key; so an early look costs the core a
; question, for each of its timers looks at the clock itself, and nobody has a second heap. Nobody who starts to wait has to say so: a connection that has a request is looked at each time that
; the shortest of a request's times may have run out (server.quic_look_ms), and an idle one once its time is over.
;
; The stop (ha_qd_stop): no new connections; a connection with no exchange in progress is closed at once
; (CONNECTION_CLOSE, NO_ERROR); the others when their exchanges end, or at the grace's end (ha_qd_force); a closing
; connection is freed as soon as its close went out - a stopping server does not wait out closing periods.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

extern ha_quic_room                         ; random.asm: httpasm_quic_room, hidden - its address taken PC-relatively
extern ha_heap_set
extern ha_heap_remove
extern ha_heap_top
extern ha_udp_areas
extern ha_udp_slot
extern ha_udp_commit
extern ha_udp_flush
extern ha_hq_open
extern ha_hq_event
extern ha_hq_end
extern ha_hq_busy
extern ha_h3_open                           ; h3.asm (M4 step 7c): HTTP/3's own hooks, called by qconn.app_kind
extern ha_h3_event
extern ha_h3_end
extern ha_h3_sent                           ; (rbx = worker, r13 = connection): how much of its answers in parts has left, for whoever makes them
extern ha_h3_busy
extern ha_h3_goaway                         ; (the stop: GOAWAY first)
extern ha_h3_context                        ; (create: HTTP/3's settings as the 0-RTT context)
extern ha_notify_worker
extern httpasm_tls13_alpn                   ; (c, &name): the protocol ALPN chose, its octets

    times -(HTTPASM_NO_LIMIT != 0xFFFFFFFF) db 0    ; (the largest number of ms there is: no time is longer)

extern ha_tls_forget_chain                  ; engine.asm: (rdi = a connected server's TLS connection), clobbers nothing

QD_CRYPTO_ERROR     equ 0x100   ; RFC 9001 4.8: this and an alert are the code that a connection closes with where TLS ends it
QD_STRAY_BIT        equ 0x100   ; ha_qd_datagram's ecx: the datagram was handed over already - never again
QD_SIP_V0           equ 0x736f6d6570736575  ; SipHash's initial constants ("somepseudorandomlygeneratedbytes")
QD_SIP_V1           equ 0x646f72616e646f6d
QD_SIP_V2           equ 0x6c7967656e657261
QD_SIP_V3           equ 0x7465646279746573
QD_STREAMS_ROOM     equ 1500    ; a send's room when GSO is off: one datagram (a PLPMTU is 1,472 at most on IPv4)

section .rodata
hq_interop:         db "hq-interop"
HQ_INTEROP_LENGTH   equ $ - hq_interop
H3_ALPN             equ 'h3'        ; (M4 step 7c) HTTP/3's ALPN token (RFC 9114 3.1, 11.1), its two octets as one word

section .text

; (M4 step 11b) ha_qd_datagram's ecx carries the ECN mark (its two low bits), QD_STRAY_BIT and QD_XSK_BIT (driver.inc):
; none may overlap. Checked when assembling (a negative count fails the build), not by %if: the coverage build
; preprocesses each source alone, where an %if over equ symbols cannot be evaluated and the file would go unmarked.
    times -(((QD_STRAY_BIT & QD_XSK_BIT) | (QD_XSK_BIT & 3) | (QD_STRAY_BIT & 3)) != 0) db 0

; -----------------------------------------------------------------------------
; SIPROUND: one SipHash round over v0-v3 in r8-r11.
; -----------------------------------------------------------------------------
%macro SIPROUND 0
    add     r8, r9
    rol     r9, 13
    xor     r9, r8
    rol     r8, 32
    add     r10, r11
    rol     r11, 16
    xor     r11, r10
    add     r8, r11
    rol     r11, 21
    xor     r11, r8
    add     r10, r9
    rol     r9, 17
    xor     r9, r10
    rol     r10, 32
%endmacro

; -----------------------------------------------------------------------------
; qd_hash: SipHash-1-3 (one compression round, three finalization rounds) of an ID under the worker's key: a keyed
; hash whose outputs a client cannot steer without the key, which it never sees.
;   In: rdi = the key (two qwords), rsi = the ID, edx = its length (0-20). Out: rax. A leaf: clobbers rcx, rdx, rsi,
;   rdi, r8-r11. Reads no octet past the ID's end.
; -----------------------------------------------------------------------------
align 16
qd_hash:
    mov     rax, [rdi]                      ; k0
    mov     rcx, [rdi + 8]                  ; k1
    mov     r8, QD_SIP_V0
    xor     r8, rax
    mov     r9, QD_SIP_V1
    xor     r9, rcx
    mov     r10, QD_SIP_V2
    xor     r10, rax
    mov     r11, QD_SIP_V3
    xor     r11, rcx
    mov     edi, edx                        ; the length, for the last block's top octet
.block:
    cmp     edx, 8
    jb      .tail
    mov     rax, [rsi]
    xor     r11, rax
    SIPROUND
    xor     r8, rax
    add     rsi, 8
    sub     edx, 8
    jmp     .block
.tail:
    ; The last block: the 0-7 octets left, little-endian, under the length's low octet.
    xor     eax, eax
    mov     ecx, edx
.octet:
    test    ecx, ecx
    jz      .last
    dec     ecx
    shl     rax, 8
    movzx   edx, byte [rsi + rcx]
    or      rax, rdx
    jmp     .octet
.last:
    shl     rdi, 56
    or      rax, rdi
    xor     r11, rax
    SIPROUND
    xor     r8, rax
    xor     r10, 0xFF
    SIPROUND
    SIPROUND
    SIPROUND
    mov     rax, r8
    xor     rax, r9
    xor     rax, r10
    xor     rax, r11
    ret

; -----------------------------------------------------------------------------
; qd_probe: the ID table's slot of an ID, or the empty slot where it would go.
;   In: r12 = the quicw, rdi = the ID, esi = its length (1-20). Out: rax = the slot, edx = 1 when it holds the ID, 0
;   when it is the empty slot that ends its cluster; ecx = the ID's hash (its low 32 bits); r11 = the slot's index (a
;   removal shifts the cluster after it by index: qd_remove). Keeps rbx, rbp, r12-r15. Clobbers the other caller-saved
;   registers.
; -----------------------------------------------------------------------------
QP_ID       equ 0
QP_LENGTH   equ 8
QP_HASH     equ 12
QP_FRAME    equ 24      ; entered at 8 past 16: 24 more is 16-aligned (qd_hash is a leaf anyway)

align 16
qd_probe:
    sub     rsp, QP_FRAME
    mov     [rsp + QP_ID], rdi
    mov     [rsp + QP_LENGTH], esi
    mov     edx, esi
    mov     rsi, rdi
    lea     rdi, [r12 + quicw.table_key]
    call    qd_hash
    mov     [rsp + QP_HASH], eax
    mov     rcx, [r12 + quicw.table_mask]
    and     rax, rcx                        ; the home slot
    mov     r8, [r12 + quicw.table]
.slot:
    lea     r9, [rax + rax*4]
    lea     r9, [r8 + r9*8]                 ; QSLOT_SIZE (40) octets a slot: index x 5 x 8
    movzx   edx, byte [r9 + qslot.length]
    test    edx, edx
    jz      .empty
    cmp     edx, [rsp + QP_LENGTH]
    jne     .next
    mov     edx, [r9 + qslot.hash]
    cmp     edx, [rsp + QP_HASH]
    jne     .next
    mov     rsi, [rsp + QP_ID]
    xor     r10d, r10d
.compare:
    cmp     r10d, [rsp + QP_LENGTH]
    jae     .found
    movzx   r11d, byte [rsi + r10]
    cmp     r11b, [r9 + qslot.id + r10]
    jne     .next
    inc     r10d
    jmp     .compare
.next:
    inc     rax
    and     rax, rcx
    jmp     .slot
.found:
    mov     r11, rax                        ; the index
    mov     rax, r9
    mov     edx, 1
    mov     ecx, [rsp + QP_HASH]
    add     rsp, QP_FRAME
    ret
.empty:
    mov     r11, rax
    mov     rax, r9
    xor     edx, edx
    mov     ecx, [rsp + QP_HASH]
    add     rsp, QP_FRAME
    ret

; -----------------------------------------------------------------------------
; qd_lookup: the connection an ID routes to, or 0.
;   In: r12 = the quicw, rdi = the ID, esi = its length (0 never routes: our IDs are 8 octets, a client's original
;   one at least 8). Out: rax. Keeps rbx, rbp, r12-r15. Clobbers the other caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qd_lookup:
    xor     eax, eax
    test    esi, esi
    jz      .out
    cmp     esi, 20
    ja      .out
    sub     rsp, 8                          ; aligned for the call
    call    qd_probe
    add     rsp, 8
    test    edx, edx
    jz      .absent
    mov     rax, [rax + qslot.conn]
    ret
.absent:
    xor     eax, eax
.out:
    ret

; -----------------------------------------------------------------------------
; qd_table_resize: the ID table gets another size: a new one, what is in the old one put there, the old one freed.
; The old slots are gone through in their order, and nothing is hashed again. An ID's home in a table of twice the size is its
; old one or lies just the old size behind it, and in one of half the size two stretches of the old one become one: so both tables are
; walked from their beginning to their end, which the processor foresees, and not from one cache miss to the next. The worker serves nobody
; meanwhile, and most of that is the kernel's, which gives the new table its pages as they are touched: on the lab's Xeon E5-2690 v2, in a virtual machine, 0.25 ms at the 1,025th ID, 4 ms at the 16,385th and 14 ms at the 65,537th, which is the 32,769th client's with two IDs each, as most have; 29 ms at the 131,073rd, where clients have four.
;   In: r12 = the quicw, rdi = its slots from now on: a power of two, more than there are IDs in it. Out: eax 0, or -1: no memory, and the
;   table is as it was. Keeps rbx, rbp, r12-r15. Clobbers the other caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qd_table_resize:
    push    rbx                             ; (rsp aligned for the calls)
    mov     rbx, rdi
    mov     esi, QSLOT_SIZE
    call    calloc wrt ..plt                ; (every slot empty)
    test    rax, rax
    jz      .no_memory
    lea     rcx, [rbx - 1]                  ; the new mask
    mov     rdi, [r12 + quicw.table]        ; an old slot
    mov     rsi, [r12 + quicw.table_mask]
    inc     rsi
    imul    rsi, rsi, QSLOT_SIZE
    add     rsi, rdi                        ; the old ones' end
.slot:
    cmp     byte [rdi + qslot.length], 0
    je      .next
    mov     edx, [rdi + qslot.hash]
    and     rdx, rcx                        ; its home in the new one
.probe:
    lea     r8, [rdx + rdx*4]
    lea     r8, [rax + r8*8]                ; QSLOT_SIZE (40) octets a slot
    cmp     byte [r8 + qslot.length], 0
    je      .empty
    inc     rdx
    and     rdx, rcx
    jmp     .probe
.empty:
    movdqu  xmm0, [rdi]
    movdqu  [r8], xmm0
    movdqu  xmm0, [rdi + 16]
    movdqu  [r8 + 16], xmm0
    mov     r9, [rdi + 32]
    mov     [r8 + 32], r9
.next:
    add     rdi, QSLOT_SIZE
    cmp     rdi, rsi
    jb      .slot
    mov     rdi, [r12 + quicw.table]
    mov     [r12 + quicw.table], rax
    mov     [r12 + quicw.table_mask], rcx
    call    free wrt ..plt
    xor     eax, eax
    pop     rbx
    ret
.no_memory:
    mov     eax, -1
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; qd_table_room: room in the ID table for IDs that are about to come: half of its slots at the most are taken then, so that an ID is found in the first or the second slot that is looked at, as
; a rule. Where there is no memory for a larger one, three quarters will do, and there is no room beyond that: the probes grow long then, and a full table would have no end for them.
;   In: r12 = the quicw, edi = how many are to come: 1 or 2 (twice the slots are enough for those, whatever the size was). Out: eax 0, or -1: no room. Keeps rbx, rbp, r12-r15. Clobbers the other
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qd_table_room:
    push    rbx                             ; (rsp aligned for the call)
    mov     ebx, edi
    add     ebx, [r12 + quicw.table_count]  ; so many there will be
    mov     rdi, [r12 + quicw.table_mask]
    lea     rdi, [rdi + rdi + 2]            ; twice the slots that it has
    lea     rax, [rbx*4]
    cmp     rax, rdi
    jbe     .room
    call    qd_table_resize
    test    eax, eax
    jz      .room
    mov     rax, [r12 + quicw.table_mask]
    lea     rax, [rax + rax*2 + 3]
    shr     rax, 2                          ; three quarters of the slots
    cmp     rax, rbx
    sbb     eax, eax                        ; (-1 where they are fewer than there would be)
    pop     rbx
    ret
.room:
    xor     eax, eax
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; qd_insert: an ID routes to a connection from now on. An ID already in the table is refused (the core draws ours
; distinct from every ID in use, and a client's original one routes to the connection it started), as is one for which the table has no room and the
; machine no memory (qd_table_room).
;   In: r12 = the quicw, rdi = the ID, esi = its length (1-20), rdx = the connection. Out: eax 0, or -1 (refused).
;   Keeps rbx, rbp, r12-r15. Clobbers the other caller-saved registers.
; -----------------------------------------------------------------------------
QI_ID       equ 0
QI_LENGTH   equ 8
QI_CONN     equ 16
QI_FRAME    equ 24

align 16
qd_insert:
    sub     rsp, QI_FRAME
    mov     [rsp + QI_ID], rdi
    mov     [rsp + QI_LENGTH], esi
    mov     [rsp + QI_CONN], rdx
    mov     eax, -1
    lea     ecx, [rsi - 1]
    cmp     ecx, 19
    ja      .out                            ; 0 or past 20 octets: no ID of QUIC's
    mov     edi, 1
    call    qd_table_room
    test    eax, eax
    jnz     .out
    mov     rdi, [rsp + QI_ID]
    mov     esi, [rsp + QI_LENGTH]
    call    qd_probe
    test    edx, edx
    mov     edx, -1
    jnz     .refused                        ; in the table already
    mov     [rax + qslot.hash], ecx
    mov     rdx, [rsp + QI_CONN]
    mov     [rax + qslot.conn], rdx
    mov     ecx, [rsp + QI_LENGTH]
    mov     [rax + qslot.length], cl
    mov     rsi, [rsp + QI_ID]
    xor     edx, edx
.copy:
    movzx   r8d, byte [rsi + rdx]
    mov     [rax + qslot.id + rdx], r8b
    inc     edx
    cmp     edx, ecx
    jb      .copy
    inc     dword [r12 + quicw.table_count]
    xor     eax, eax
    jmp     .out
.refused:
    mov     eax, edx
.out:
    add     rsp, QI_FRAME
    ret

; -----------------------------------------------------------------------------
; qd_remove: an ID routes nowhere from now on; nothing when it was not in the table. The cluster after the freed slot
; shifts back (each entry moved into the hole when its home is not between the hole and itself), so every probe still
; finds what it looks for without tombstones. A table of which less than a sixteenth is taken then gets half its size, so that what a crowd took does not stay taken: an eighth is taken
; after that, as a quarter is once it has grown, both far from where it would change again, so nobody who comes and goes moves it up and down.
;   In: r12 = the quicw, rdi = the ID, esi = its length. Keeps rbx, rbp, r12-r15. Clobbers the other caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
qd_remove:
    lea     eax, [rsi - 1]
    cmp     eax, 19
    ja      .out
    sub     rsp, 8
    call    qd_probe
    add     rsp, 8
    test    edx, edx
    jz      .out
    dec     dword [r12 + quicw.table_count]
    mov     r8, [r12 + quicw.table]
    mov     rcx, [r12 + quicw.table_mask]
    mov     rax, r11                        ; i: the hole's index (qd_probe's)
    mov     rdx, rax                        ; j: the entry looked at
.scan:
    inc     rdx
    and     rdx, rcx
    lea     r9, [rdx + rdx*4]
    lea     r9, [r8 + r9*8]                 ; slot j (QSLOT_SIZE octets each)
    cmp     byte [r9 + qslot.length], 0
    je      .clear                          ; the cluster ends: the hole stays empty
    mov     r10d, [r9 + qslot.hash]
    and     r10, rcx                        ; j's home
    ; j may move into the hole i when (j - home) mod n >= (j - i) mod n: its home is not after the hole.
    mov     r11, rdx
    sub     r11, r10
    and     r11, rcx                        ; how far j sits from its home
    mov     rsi, rdx
    sub     rsi, rax
    and     rsi, rcx                        ; how far j sits from the hole
    cmp     r11, rsi
    jb      .scan                           ; its home lies between the hole and it: it stays
    lea     r10, [rax + rax*4]
    lea     r10, [r8 + r10*8]               ; slot i
    movdqu  xmm0, [r9]                      ; the QSLOT_SIZE (40) octets of j into i
    movdqu  [r10], xmm0
    movdqu  xmm0, [r9 + 16]
    movdqu  [r10 + 16], xmm0
    mov     r11, [r9 + 32]
    mov     [r10 + 32], r11
    mov     rax, rdx                        ; j is the hole now
    jmp     .scan
.clear:
    lea     rax, [rax + rax*4]
    lea     rax, [r8 + rax*8]
    mov     byte [rax + qslot.length], 0
    lea     rdi, [rcx + 1]                  ; its slots
    cmp     rdi, QD_TABLE_FIRST
    jbe     .out
    mov     eax, [r12 + quicw.table_count]
    shl     rax, 4
    cmp     rax, rdi
    jae     .out
    shr     rdi, 1
    jmp     qd_table_resize                 ; (where there is no memory for that it stays as it is, and the next removal asks again)
.out:
    ret

; -----------------------------------------------------------------------------
; qd_remember: an ID of ours the connection is routed by, kept in its list so its end takes it out of the table; a
; full list (QCONN_IDS: the handshake's and HTTPASM_QUIC_IDS_MAX issued) keeps nothing more - the core issues no
; more than that.
;   In: r13 = the connection, rdi = the ID, esi = its length (1-20). Clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
align 16
qd_remember:
    mov     eax, [r13 + qconn.id_count]
    cmp     eax, QCONN_IDS
    jae     .out
    inc     dword [r13 + qconn.id_count]
    imul    eax, eax, QCONN_ID
    lea     rax, [r13 + qconn.ids + rax]
    mov     [rax], sil
    xor     ecx, ecx
.copy:
    movzx   edx, byte [rdi + rcx]
    mov     [rax + 4 + rcx], dl
    inc     ecx
    cmp     ecx, esi
    jb      .copy
.out:
    ret

; -----------------------------------------------------------------------------
; qd_forget: an ID leaves the connection's list (the peer retired it); the last entry fills its place.
;   In: r13 = the connection, rdi = the ID, esi = its length. Clobbers rax, rcx, rdx, r8, r9.
; -----------------------------------------------------------------------------
align 16
qd_forget:
    xor     eax, eax
.entry:
    cmp     eax, [r13 + qconn.id_count]
    jae     .out
    imul    r8d, eax, QCONN_ID
    lea     r8, [r13 + qconn.ids + r8]
    movzx   ecx, byte [r8]
    cmp     ecx, esi
    jne     .next
    xor     ecx, ecx
.compare:
    cmp     ecx, esi
    jae     .found
    movzx   edx, byte [rdi + rcx]
    cmp     dl, [r8 + 4 + rcx]
    jne     .next
    inc     ecx
    jmp     .compare
.next:
    inc     eax
    jmp     .entry
.found:
    mov     ecx, [r13 + qconn.id_count]
    dec     ecx
    mov     [r13 + qconn.id_count], ecx
    imul    ecx, ecx, QCONN_ID
    lea     r9, [r13 + qconn.ids + rcx]     ; the last entry
    movdqu  xmm0, [r9]
    movdqu  [r8], xmm0
    mov     rcx, [r9 + 16]
    mov     [r8 + 16], rcx
.out:
    ret

; -----------------------------------------------------------------------------
; ha_qd_table_insert, ha_qd_table_remove, ha_qd_table_lookup: the ID table's three operations with the System V ABI,
; for tests/fuzz/quic_table.c's differential check alone - the driver calls qd_insert, qd_remove and qd_lookup with the
; quicw in r12. The harness makes a quicw-sized record holding a table (ha_qd_table_layout names the fields) and checks
; every answer, and every ID still routed, against a model after each operation: removals' cluster shifts, a table that grows and shrinks, and that
; finds no memory to, refusals past three quarters then, IDs whose keyed hashes collide. Hidden: libhttpasm.so exports none of them.
;   ha_qd_table_insert(quicw *w, const uint8_t *id, uint32_t length, void *conn): qd_insert's 0, or -1 (refused).
;   ha_qd_table_remove(quicw *w, const uint8_t *id, uint32_t length): qd_remove.
;   ha_qd_table_lookup(quicw *w, const uint8_t *id, uint32_t length): qd_lookup's connection, or NULL.
;   Each keeps rbx, rbp, r12-r15 (r12 saved: the push also aligns rsp for the call).
; -----------------------------------------------------------------------------
global ha_qd_table_insert:function hidden (ha_qd_table_insert.end - ha_qd_table_insert)
align 16
ha_qd_table_insert:
    push    r12
    mov     r12, rdi
    mov     rdi, rsi
    mov     esi, edx
    mov     rdx, rcx
    call    qd_insert
    pop     r12
    ret
.end:

global ha_qd_table_remove:function hidden (ha_qd_table_remove.end - ha_qd_table_remove)
align 16
ha_qd_table_remove:
    push    r12
    mov     r12, rdi
    mov     rdi, rsi
    mov     esi, edx
    call    qd_remove
    pop     r12
    ret
.end:

global ha_qd_table_lookup:function hidden (ha_qd_table_lookup.end - ha_qd_table_lookup)
align 16
ha_qd_table_lookup:
    push    r12
    mov     r12, rdi
    mov     rdi, rsi
    mov     esi, edx
    call    qd_lookup
    pop     r12
    ret
.end:

section .rodata
; ha_qd_table_layout: for tests/fuzz/quic_table.c - struc quicw's size, the offsets of its table, table_mask, table_key
; and table_count, a slot's octets, and the slots that a table begins with, each a qword: the harness's records follow the library's layout, whatever it is.
global ha_qd_table_layout:data hidden (ha_qd_table_layout.end - ha_qd_table_layout)
align 8
ha_qd_table_layout:
    dq      quicw_size, quicw.table, quicw.table_mask, quicw.table_key, quicw.table_count, QSLOT_SIZE, QD_TABLE_FIRST
.end:
section .text

; -----------------------------------------------------------------------------
; ha_qd_create: the server's QUIC side at create (httpasm_server_create), when the options carry a configuration: it
; is checked - a server's, with its TLS configuration, 8-octet IDs or the default, steering left to the server, (M4 step
; 7c) when it offers "h3", parameters that let the client open HTTP/3's three unidirectional streams with 1,024 octets
; each (RFC 9114 6.2) - its settings then written as the workers' early-data context (server.h3_context) -, no
; application context of the caller's (the server sets it), and a trial httpasm_quic_config_init of a copy (steered,
; when there are workers to steer to, and with that context) that must accept it - and each
; worker gets its state: the quicw, its receive and send areas, the ID table as it begins, and the heap's array, sized to the
; connection cap (of which nobody touches more than the connections that there are). A Retry asked for needs the token key; where nothing is said of it the server sends them by itself
; under load, if it has that key (server.quic_retry_above). Without a configuration, QUIC's own options (the Retry flag,
; quic_connections, quic_retry_above) are refused: they would be ignored.
;   In: rdi = the server (workers allocated, its flags copied), rsi = the options. Out: eax 0, or -EINVAL / -ENOMEM
;   (what was made stays for free_server, which ha_qd_free each worker). Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
QC_TRIAL    equ 0                           ; a scratch configuration (httpasm_quic_config_size)
QC_FRAME    equ (httpasm_quic_config_size + 15) / 16 * 16 + 8   ; four pushes and this: rsp aligned

global ha_qd_create:function hidden (ha_qd_create.end - ha_qd_create)
align 16
ha_qd_create:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, QC_FRAME
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, [r12 + httpasm_server_options.quic]
    test    r13, r13
    jnz     .quic
    ; TCP alone. QUIC's options without a configuration would be ignored silently - a caller asking for a Retry or a
    ; connection cap that never applies - so they are refused, as a flag this library does not know is; (M4 step 7d)
    ; HTTPASM_SERVER_NO_ALT_SVC with them: with no HTTP/3 there is no advertisement to turn off.
    xor     eax, eax
    test    dword [rbx + server.flags], HTTPASM_SERVER_QUIC_RETRY | HTTPASM_SERVER_NO_ALT_SVC
    jnz     .no_quic
    mov     ecx, [r12 + httpasm_server_options.quic_connections]
    or      ecx, [r12 + httpasm_server_options.quic_retry_above]
    jz      .out
.no_quic:
    mov     eax, -EINVAL
    jmp     .out
.quic:
    mov     eax, -EINVAL
    ; The role first, said for its own sake: a client's configuration would be refused anyway - with its own TLS
    ; configuration tls_server is 0 (below), and with a server's the trial init refuses a role holding the other's
    ; (mutation testing's C1 of step 6b: equivalent).
    test    dword [r13 + httpasm_quic_config.flags], HTTPASM_QUIC_CF_SERVER
    jz      .out
    cmp     qword [r13 + httpasm_quic_config.tls_server], 0
    je      .out
    mov     ecx, [r13 + httpasm_quic_config.cid_length]
    test    ecx, ecx
    jz      .cid_ok
    cmp     ecx, HTTPASM_QUIC_DEFAULT_CID
    jne     .out                            ; the steering program reads 8-octet IDs alone
.cid_ok:
    cmp     dword [r13 + httpasm_quic_config.steer], 0
    jne     .out                            ; the server steers: the caller leaves it
    ; The configuration's word for a Retry to every client is the flag's: one switch from here on, looked at before a connection is made.
    test    dword [r13 + httpasm_quic_config.flags], HTTPASM_QUIC_CF_RETRY
    jz      .retry_told
    or      dword [rbx + server.flags], HTTPASM_SERVER_QUIC_RETRY
.retry_told:
    ; A Retry seals its token with the token key, so who asks for one, always or past a number of handshakes, has to give
    ; it. Nothing said and HTTPASM_QUIC_RETRY_NEVER ask for none: 0 and the largest number, which less 1 are the two largest.
    test    dword [rbx + server.flags], HTTPASM_SERVER_QUIC_RETRY
    jnz     .needs_key
    mov     ecx, [r12 + httpasm_server_options.quic_retry_above]
    dec     ecx
    cmp     ecx, HTTPASM_QUIC_RETRY_NEVER - 1
    jae     .key_ok
.needs_key:
    cmp     qword [r13 + httpasm_quic_config.token_key], 0
    je      .out
.key_ok:
    ; (M4 step 7c) A server that offers HTTP/3 - "h3" among its TLS configuration's ALPN names - must let the client open
    ; its three unidirectional streams, the control stream and QPACK's two (RFC9114-6.2-5#1), with 1,024 octets of credit
    ; each (#2, a SHOULD this server keeps by refusing less): both parameters sent (present), each at least that. Refused
    ; here, where the caller learns it at once, rather than met at every connection - a client that cannot open its
    ; control stream gets nowhere, and its connection idles out. The names are walked with their bounds checked
    ; (whatever the list holds, nothing past its end is read: the TLS configuration's own init checks its syntax, but
    ; this runs before anything proves that init ran); eax stays -EINVAL for the refusals.
    mov     rcx, [r13 + httpasm_quic_config.tls_server]
    mov     rsi, [rcx + httpasm_tls13_server_config.alpn]
    mov     edx, [rcx + httpasm_tls13_server_config.alpn_length]
    add     rdx, rsi                        ; the list's end
.protocol:
    lea     rcx, [rsi + 3]
    cmp     rcx, rdx
    ja      .h3_ready                       ; under three octets left: no "h3" fits (its length octet and two)
    movzx   ecx, byte [rsi]                 ; a name's octets
    cmp     ecx, 2
    jne     .next_protocol
    cmp     word [rsi + 1], H3_ALPN
    je      .h3_offered
.next_protocol:
    lea     rsi, [rsi + rcx + 1]
    jmp     .protocol
.h3_offered:
    mov     rcx, [r13 + httpasm_quic_config.params + httpasm_quic_params.present]
    and     ecx, (1 << HTTPASM_QUIC_TP_UNI) | (1 << HTTPASM_QUIC_TP_STREAMS_UNI)
    cmp     ecx, (1 << HTTPASM_QUIC_TP_UNI) | (1 << HTTPASM_QUIC_TP_STREAMS_UNI)
    jne     .out                            ; one not sent: the client reads 0 for it
    cmp     qword [r13 + httpasm_quic_config.params + httpasm_quic_params.initial_max_streams_uni], 3
    jb      .out
    cmp     qword [r13 + httpasm_quic_config.params + httpasm_quic_params.initial_max_stream_data_uni], 1024
    jb      .out
    ; Its settings become the early-data context every worker's copy carries (ha_h3_context: 0-RTT only under a
    ; ticket of the same settings, RFC9114-7.2.4.2-7).
    mov     rdi, rbx
    lea     rsi, [rbx + server.h3_context]
    call    ha_h3_context
    mov     [rbx + server.h3_context_length], eax
    mov     eax, -EINVAL                    ; (the refusals' answer again, for the one below)
.h3_ready:
    ; The application's context is the server's to set (the copies get HTTP/3's, or none): one of the caller's would
    ; be overwritten, or - with no "h3" - carried into 0-RTT's judgement by no rule of this server's, so it is refused.
    cmp     dword [r13 + httpasm_quic_config.context_length], 0
    jne     .out
    ; (M4 step 7d) HTTPASM_SERVER_NO_ALT_SVC turns off an advertisement that would go otherwise: "h3" offered (its
    ; context written above) and TLS on TCP (the HTTPS answers that carry it). Without either there is none to turn
    ; off, and the flag - ignored - is refused, as QUIC's options are without QUIC.
    test    dword [rbx + server.flags], HTTPASM_SERVER_NO_ALT_SVC
    jz      .alt_svc_judged
    cmp     dword [rbx + server.h3_context_length], 0
    je      .out
    cmp     qword [rbx + server.tls], 0
    je      .out
.alt_svc_judged:
    ; The trial: a copy initialized as a worker's will be (steered by a valid M and S when there are several
    ; workers, so a configuration the steering refuses - IDs under 4 octets - is refused here, not at a start), its
    ; context the one the workers' will carry (config_init takes its octets from the parameters' room).
    lea     rdi, [rsp + QC_TRIAL]
    mov     rsi, r13
    mov     ecx, httpasm_quic_config_size
    rep     movsb
    lea     rax, [rbx + server.h3_context]
    mov     [rsp + QC_TRIAL + httpasm_quic_config.context], rax
    mov     eax, [rbx + server.h3_context_length]
    mov     [rsp + QC_TRIAL + httpasm_quic_config.context_length], eax
    mov     dword [rsp + QC_TRIAL + httpasm_quic_config.cid_length], HTTPASM_QUIC_DEFAULT_CID
    cmp     dword [rbx + server.worker_count], 1
    jbe     .trial
    mov     dword [rsp + QC_TRIAL + httpasm_quic_config.steer], 1
    mov     word [rsp + QC_TRIAL + httpasm_quic_config.steer_shift], 1
.trial:
    lea     rdi, [rsp + QC_TRIAL]
    call    httpasm_quic_config_init
    test    eax, eax
    mov     eax, -EINVAL
    jnz     .out
    mov     [rbx + server.quic], r13
    mov     eax, [r12 + httpasm_server_options.quic_connections]
    mov     ecx, QD_CONNECTIONS
    test    eax, eax
    cmovz   eax, ecx
    mov     [rbx + server.quic_connections], eax
    ; (With a key 0 stays 0, by which qd_start_connection asks for a Retry by itself. Without one nothing was said, or never:
    ; a number was refused above.)
    mov     eax, [r12 + httpasm_server_options.quic_retry_above]
    cmp     qword [r13 + httpasm_quic_config.token_key], 0
    jne     .retry_above
    mov     eax, HTTPASM_QUIC_RETRY_NEVER
.retry_above:
    mov     [rbx + server.quic_retry_above], eax
    ; Each worker's state.
    xor     r14d, r14d
.worker:
    cmp     r14d, [rbx + server.worker_count]
    jae     .made
    mov     edi, 1
    mov     esi, quicw_size
    call    calloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    imul    rcx, r14, worker_size
    add     rcx, [rbx + server.workers]
    mov     [rcx + worker.quic], rax
    mov     r12, rax
    mov     [r12 + quicw.index], r14d
    mov     dword [r12 + quicw.udp4], -1
    mov     dword [r12 + quicw.udp6], -1
    mov     rdi, r12
    call    ha_udp_areas
    test    eax, eax
    jnz     .no_memory
    ; The heap's array: one slot a connection.
    mov     edi, [rbx + server.quic_connections]
    mov     [r12 + quicw.heap + qheap.capacity], edi
    mov     esi, 8
    call    calloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [r12 + quicw.heap + qheap.items], rax
    ; The ID table as it begins (qd_table_room).
    mov     qword [r12 + quicw.table_mask], QD_TABLE_FIRST - 1
    mov     edi, QD_TABLE_FIRST
    mov     esi, QSLOT_SIZE
    call    calloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [r12 + quicw.table], rax
    inc     r14d
    jmp     .worker
.made:
    xor     eax, eax
    jmp     .out
.no_memory:
    mov     eax, -ENOMEM
.out:
    add     rsp, QC_FRAME
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; qd_free_strays: datagrams handed to a worker that will never take them, freed. A worker exits once it holds nothing,
; and another still in its stop's grace may hand it one after that (a datagram for a connection it no longer has); the
; next start (ha_qd_start) or the server's end (ha_qd_free) frees them - both run while no worker does, so no push can
; race the take.
;   In: r12 = the quicw. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qd_free_strays:
    push    r13                             ; (one push: rsp aligned for the calls)
    xor     eax, eax
    xchg    rax, [r12 + quicw.strays]
    mov     r13, rax
.next:
    test    r13, r13
    jz      .out
    mov     rdi, r13
    mov     r13, [r13 + stray.next]
    call    free wrt ..plt
    jmp     .next
.out:
    mov     dword [r12 + quicw.stray_count], 0
    pop     r13
    ret

; -----------------------------------------------------------------------------
; ha_qd_free: a worker's QUIC state freed (free_server: the server stopped, or a create failed). Its connections are
; gone by then but for zombies whose answers never came, which leak as an unanswered TCP exchange's connection does
; (httpasm.h's destroy); datagrams still handed to it are freed (qd_free_strays). A worker never given QUIC state
; (worker.quic 0: TCP alone, or a create that failed before it) is left alone; a quicw whose areas, table or heap a
; failed create never made frees their 0 pointers, which free() ignores.
;   In: rdi = the worker. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_qd_free:function hidden (ha_qd_free.end - ha_qd_free)
align 16
ha_qd_free:
    push    rbx
    push    r12
    sub     rsp, 8                          ; (two pushes and 8: rsp aligned for the calls)
    mov     rbx, rdi
    mov     r12, [rbx + worker.quic]
    test    r12, r12
    jz      .out
    mov     qword [rbx + worker.quic], 0
    call    qd_free_strays
    mov     rdi, [r12 + quicw.rx]
    call    free wrt ..plt
    mov     rdi, [r12 + quicw.tx]
    call    free wrt ..plt
    mov     rdi, [r12 + quicw.table]
    call    free wrt ..plt
    mov     rdi, [r12 + quicw.heap + qheap.items]
    call    free wrt ..plt
    mov     rdi, r12
    call    free wrt ..plt
.out:
    add     rsp, 8
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_qd_start: each start's QUIC setup, before the workers open: a new secret odd multiplier M (when there are workers
; to steer to; one worker steers nothing) and shift S = 32 - b, b the bits that name the workers; each worker's copy of
; the configuration (its IDs 8 octets, steered to it, (M4 step 7c) its early-data context the server's HTTP/3
; settings, server.h3_context) initialized; each worker's table key drawn, its table and heap
; emptied, its counters reset. The random source is the configuration's.
;   In: rdi = the server. Out: eax 0, or -EINVAL (the random source failed, or a copy refused: the configuration was
;   edited after create). Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
QS_RANDOM   equ 0       ; four octets drawn
QS_FRAME    equ 8       ; four pushes and 8: rsp aligned

global ha_qd_start:function hidden (ha_qd_start.end - ha_qd_start)
align 16
ha_qd_start:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, QS_FRAME
    mov     rbx, rdi
    xor     eax, eax
    mov     r13, [rbx + server.quic]
    test    r13, r13
    jz      .out
    ; M and S: b = the bits that name worker_count workers (the least b with 2^b >= count).
    mov     dword [rbx + server.steer], 0
    mov     dword [rbx + server.steer_shift], 0
    mov     eax, [rbx + server.worker_count]
    cmp     eax, 1
    jbe     .configs
    dec     eax
    bsr     ecx, eax
    inc     ecx                             ; b
    mov     eax, 32
    sub     eax, ecx
    mov     [rbx + server.steer_shift], eax
    mov     rdi, [r13 + httpasm_quic_config.random_context]
    lea     rsi, [rsp + QS_RANDOM]
    mov     edx, 4
    call    [r13 + httpasm_quic_config.random]
    test    eax, eax
    mov     eax, -EINVAL
    jnz     .out
    mov     eax, [rsp + QS_RANDOM]
    or      eax, 1                          ; odd: an inverse exists mod 2^32
    mov     [rbx + server.steer], eax
.configs:
    xor     r14d, r14d
.worker:
    cmp     r14d, [rbx + server.worker_count]
    jae     .done
    imul    rcx, r14, worker_size
    add     rcx, [rbx + server.workers]
    mov     r12, [rcx + worker.quic]
    lea     rdi, [r12 + quicw.config]
    mov     rsi, r13
    mov     ecx, httpasm_quic_config_size
    rep     movsb
    ; (M4 step 7c) The server's application context (HTTP/3's settings, written at create; 0 octets: none).
    lea     rax, [rbx + server.h3_context]
    mov     [r12 + quicw.config + httpasm_quic_config.context], rax
    mov     eax, [rbx + server.h3_context_length]
    mov     [r12 + quicw.config + httpasm_quic_config.context_length], eax
    mov     dword [r12 + quicw.config + httpasm_quic_config.cid_length], HTTPASM_QUIC_DEFAULT_CID
    ; (M5's client, C4g) Memory for what comes out of order: the heap's, where the caller named none.
    cmp     qword [r12 + quicw.config + httpasm_quic_config.room], 0
    jne     .roomy
    lea     rax, [rel ha_quic_room]
    mov     [r12 + quicw.config + httpasm_quic_config.room], rax
.roomy:
    mov     eax, [rbx + server.steer]
    mov     [r12 + quicw.config + httpasm_quic_config.steer], eax
    mov     eax, [rbx + server.steer_shift]
    mov     [r12 + quicw.config + httpasm_quic_config.steer_shift], ax
    mov     [r12 + quicw.config + httpasm_quic_config.worker], r14w
    lea     rdi, [r12 + quicw.config]
    call    httpasm_quic_config_init
    test    eax, eax
    mov     eax, -EINVAL
    jnz     .out
    ; What each connection's memory is, and its handshake's (qd_new).
    lea     rdi, [r12 + quicw.config]
    xor     esi, esi
    xor     edx, edx
    call    ha_quic_layout
    mov     [r12 + quicw.own_octets], rdx
    sub     rax, rdx
    mov     [r12 + quicw.handshake_octets], rax
    ; The table key: 16 random octets (a client's chosen IDs must not pick their slots).
    mov     rdi, [r13 + httpasm_quic_config.random_context]
    lea     rsi, [r12 + quicw.table_key]
    mov     edx, 16
    call    [r13 + httpasm_quic_config.random]
    test    eax, eax
    mov     eax, -EINVAL
    jnz     .out
    ; Empty: the table's slots, the heap, the lists and counters (a stop left none behind but zombies, which are
    ; on no list), and datagrams handed to the worker after its last run ended (qd_free_strays: they name the last
    ; run's connections, which are gone). Only a race leaves any - another worker, still in its stop's grace,
    ; handing this one a datagram after its last turn - and left on the stack the new run would take them as handed
    ; over: their IDs route nothing now, so each would get what an unknown datagram gets (a stateless reset, a Version
    ; Negotiation, a new connection) on a path of the last run's (mutation testing's P7 of step 6b: a race no test
    ; can stage).
    call    qd_free_strays
    mov     rdi, [r12 + quicw.table]
    mov     rcx, [r12 + quicw.table_mask]
    inc     rcx
    imul    rcx, rcx, QSLOT_SIZE            ; the slots' octets
    xor     eax, eax
    rep     stosb
    xor     eax, eax
    mov     [r12 + quicw.table_count], eax
    mov     [r12 + quicw.heap + qheap.count], eax
    mov     [r12 + quicw.conns], eax
    mov     [r12 + quicw.handshakes], eax
    mov     [r12 + quicw.tx_count], eax
    mov     [r12 + quicw.flags], eax
    mov     [r12 + quicw.pending], rax
    mov     [r12 + quicw.all], rax
    mov     dword [r12 + quicw.tokens], QD_REPLY_BURST
    mov     [r12 + quicw.refilled], rax
    ; The UDP rest's end cleared (server.asm's ha_udp_rest). Left from a rest of the last run's that a restart followed
    ; within its HA_ACCEPT_PAUSE_MS (100 ms), the new sockets would count as resting until that end: under io_uring
    ; their polls not armed again after their first completions (a delay of the datagrams after the first), under
    ; epoll a second receive failure for memory not resting them (a spin of at most the rest's length) - epoll watches
    ; them from their registration whatever this says. Mutation testing's C12 of step 6b: rare, a restart inside a
    ; rest's 100 ms after a receive failed for memory, which no test stages.
    mov     [r12 + quicw.resume], rax       ; (watched from the start: a rest of the last run's is over)
    mov     dword [r12 + quicw.udp4], -1
    mov     dword [r12 + quicw.udp6], -1
    inc     r14d
    jmp     .worker
.done:
    xor     eax, eax
.out:
    add     rsp, QS_FRAME
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_qd_now: the worker's QUIC clock read again: CLOCK_MONOTONIC in microseconds (the vDSO's, no system call; the
; coarse clock the TCP side reads ticks in milliseconds, too coarse for pacing and acknowledgment delays).
; And the clients' time with it: as now, without the time for which the worker had been held up before this turn (worker.held_ms), and a tick behind the turn's start at the most, for that is all
; that read_clock will count of a turn that takes longer. So it never goes back.
;   In: rbx = the worker (with QUIC; its .now_ms and .held_ms as read_clock left them). Out: rax = now (also in quicw.now; the clients' in quicw.clients). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_qd_now:function hidden (ha_qd_now.end - ha_qd_now)
align 16
ha_qd_now:
    sub     rsp, 24                         ; a timespec; rsp aligned for the call
    mov     edi, CLOCK_MONOTONIC
    mov     rsi, rsp
    call    clock_gettime wrt ..plt
    mov     rax, [rsp + 8]                  ; nanoseconds
    xor     edx, edx
    mov     ecx, 1000
    div     rcx
    imul    rcx, [rsp], 1000000
    add     rax, rcx
    mov     rcx, [rbx + worker.quic]
    mov     [rcx + quicw.now], rax
    mov     rdx, [rbx + worker.now_ms]
    add     rdx, HA_TICK_MS
    imul    rdx, rdx, 1000
    cmp     rdx, rax
    cmova   rdx, rax
    imul    r8, [rbx + worker.held_ms], 1000
    sub     rdx, r8
    mov     [rcx + quicw.clients], rdx
    add     rsp, 24
    ret
.end:

; -----------------------------------------------------------------------------
; qd_reply_allowed: takes a token from the worker's stateless reply bucket (refilled at QD_REPLY_RATE a second up to
; QD_REPLY_BURST) - a Version Negotiation, (M4 step 12a) a refusal or a stateless reset goes only with one.
;   In: r12 = the quicw. Out: eax 1 (send it), 0 (the bucket is empty: drop the datagram). Clobbers rcx, rdx.
; -----------------------------------------------------------------------------
align 16
qd_reply_allowed:
    mov     rax, [r12 + quicw.now]
    sub     rax, [r12 + quicw.refilled]
    imul    rax, rax, QD_REPLY_RATE         ; tokens earned since, times a million (us x per second)
    xor     edx, edx
    mov     ecx, 1000000
    div     rcx
    test    rax, rax
    jz      .take                           ; less than one earned: the refill time stays where it was
    mov     rcx, [r12 + quicw.now]
    mov     [r12 + quicw.refilled], rcx
    add     eax, [r12 + quicw.tokens]
    cmp     eax, QD_REPLY_BURST
    jbe     .stored
    mov     eax, QD_REPLY_BURST
.stored:
    mov     [r12 + quicw.tokens], eax
.take:
    xor     eax, eax
    cmp     dword [r12 + quicw.tokens], 0
    je      .out
    dec     dword [r12 + quicw.tokens]
    inc     eax
.out:
    ret

; -----------------------------------------------------------------------------
; qd_named: the worker an 8-octet ID names under this start's steering ((f x M) mod 2^32 >> S, f its first four octets
; big-endian - the classic BPF program's own reading), or -1: no steering (one worker), another length, or an index
; past the group (the program left such a datagram to the kernel's hash).
;   In: rbx = the worker, rsi = the ID, ecx = its length. Out: eax. A leaf: clobbers rcx, rdx.
; -----------------------------------------------------------------------------
align 16
qd_named:
    mov     rdx, [rbx + worker.server]
    mov     eax, [rdx + server.steer]
    test    eax, eax
    jz      .none
    cmp     ecx, HTTPASM_QUIC_DEFAULT_CID
    jne     .none
    mov     ecx, [rsi]
    bswap   ecx
    imul    eax, ecx
    mov     ecx, [rdx + server.steer_shift]
    shr     eax, cl
    cmp     eax, [rdx + server.worker_count]
    jae     .none
    ret
.none:
    mov     eax, -1
    ret

; -----------------------------------------------------------------------------
; ha_qd_datagram: one datagram from the network (udp.asm), or one another worker handed over (ecx's QD_STRAY_BIT): to
; its connection, to the worker that owns it, a stateless reply, a new connection, or nowhere (this file's header).
;   In: rbx = the worker (with QUIC), rdi = the datagram (opened in place: its octets are the connection's to change),
;   esi = its octets, rdx = the path it came on, ecx = its ECN mark (low two bits; QD_STRAY_BIT when handed over;
;   (M4 step 11b) QD_XSK_BIT when it came off an AF_XDP socket: an Initial for no connection then starts one here).
;   Out: (M4 step 11b) eax 1 when the datagram went to another worker (qd_hand_over: copied there, or dropped with its
;   stack full), else 0 - AF_XDP's count of datagrams its queues brought to the wrong worker (xsk.handed); udp.asm's
;   caller ignores it. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
DG_VIEW     equ 0       ; httpasm_quic_header_view (56)
DG_DATA     equ 56
DG_PATH     equ 64
DG_SIZE     equ 72
DG_ECN      equ 76
DG_TOKEN    equ 80      ; a reset token (16)
DG_BURST    equ 96      ; an httpasm_quic_burst for a reply (48)
DG_VERSIONS equ 144     ; the configuration's versions' count
DG_NAMED    equ 148     ; the worker the ID names (qd_named), or -1
DG_RANDOM   equ 152     ; a Version Negotiation's random octets (4)
DG_FRAME    equ 160     ; five pushes and 160: rsp aligned for the calls

global ha_qd_datagram:function hidden (ha_qd_datagram.end - ha_qd_datagram)
align 16
ha_qd_datagram:
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    sub     rsp, DG_FRAME
    mov     r12, [rbx + worker.quic]
    mov     [rsp + DG_DATA], rdi
    mov     [rsp + DG_SIZE], esi
    mov     [rsp + DG_PATH], rdx
    mov     [rsp + DG_ECN], ecx
    ; The first packet's header: its form, version, type and Destination Connection ID (a short header's is ours: 8
    ; octets). A header the core cannot read is dropped with the rest of the datagram.
    mov     edx, HTTPASM_QUIC_DEFAULT_CID
    lea     rcx, [rsp + DG_VIEW]
    call    httpasm_quic_header
    test    eax, eax
    jnz     .done
    mov     rdi, [rsp + DG_VIEW + httpasm_quic_header_view.dcid]
    movzx   esi, byte [rsp + DG_VIEW + httpasm_quic_header_view.dcid_length]
    call    qd_lookup
    test    rax, rax
    jz      .unrouted
    ; A connection's (a closing one's too: the core answers what comes while it closes).
    mov     r13, rax
    mov     rdi, [rsp + DG_DATA]
    mov     esi, [rsp + DG_SIZE]
    mov     rdx, [rsp + DG_PATH]
    mov     ecx, [rsp + DG_ECN]
    and     ecx, 3
    call    qd_receive
    jmp     .done
.unrouted:
    mov     rsi, [rsp + DG_VIEW + httpasm_quic_header_view.dcid]
    movzx   ecx, byte [rsp + DG_VIEW + httpasm_quic_header_view.dcid_length]
    call    qd_named
    mov     [rsp + DG_NAMED], eax
    ; Another worker's? Handed over - unless it was handed over already (two workers never pass one back and forth).
    ; The stray bit's test is that rule said outright: the worker a datagram goes to computes the same name for it
    ; (qd_named is a function of the ID and the start's steering, the same for every worker), so the index compare
    ; below keeps it there already (mutation testing's R1 and R5 of step 6b: equivalent). Without the index compare
    ; (R2) a datagram of this worker's own would be handed to itself - copied onto its own stack, taken in the same
    ; turn (ha_qd_input, after the events) with the stray bit, kept then: a copy's cost, the outcome the same (one
    ; turn's receives, QD_RECEIVE_BUDGET x QD_BATCH = 256 a socket, cannot fill QD_STRAYS alone).
    test    dword [rsp + DG_ECN], QD_STRAY_BIT
    jnz     .ours
    ; (M4 step 11b) An Initial off an AF_XDP socket's ring is this worker's, whatever its client-chosen ID names: the
    ; NIC's hash brought the flow to this socket's queue and keeps it there, so the connection's IDs will name this
    ; worker and its datagrams come straight to it (QD_XSK_BIT's note, driver.inc). Only the Initial: every later
    ; packet carries an ID this worker issued, and a Handshake or short header for no connection still goes by name
    ; (a peer that moved to another queue - its connection's owner is the worker its ID names).
    test    dword [rsp + DG_ECN], QD_XSK_BIT
    jz      .named
    cmp     byte [rsp + DG_VIEW + httpasm_quic_header_view.type], HTTPASM_QUIC_PACKET_INITIAL
    je      .ours
.named:
    cmp     eax, -1
    je      .ours
    cmp     eax, [r12 + quicw.index]
    je      .ours
    mov     rcx, [rbx + worker.server]
    imul    rdi, rax, worker_size
    add     rdi, [rcx + server.workers]
    mov     rsi, [rsp + DG_DATA]
    mov     edx, [rsp + DG_SIZE]
    mov     rcx, [rsp + DG_PATH]
    mov     r8d, [rsp + DG_ECN]
    call    qd_hand_over
    mov     eax, 1                          ; (M4 step 11b) another worker's: AF_XDP counts it (xsk.handed)
    jmp     .out
.ours:
    movzx   eax, byte [rsp + DG_VIEW + httpasm_quic_header_view.type]
    cmp     eax, HTTPASM_QUIC_PACKET_1RTT
    je      .reset
    cmp     eax, HTTPASM_QUIC_PACKET_UNKNOWN
    je      .negotiate
    cmp     eax, HTTPASM_QUIC_PACKET_INITIAL
    jne     .done                           ; 0-RTT or Handshake for no connection; a Retry or a VN at a server
    ; An Initial of version 1 or 2: one the configuration accepts starts a connection, another gets a VN. The scan's
    ; stop at the list's 0 is for its cost alone: every entry after a 0 is 0 as well (the worker's copy passed
    ; httpasm_quic_config_init, which refuses a version after the list's end) and no Initial's version is 0 (a
    ; Version Negotiation's) - mutation testing's R12 of step 6b, equivalent.
    mov     eax, [rsp + DG_VIEW + httpasm_quic_header_view.version]
    lea     rcx, [r12 + quicw.config + httpasm_quic_config.versions]
    xor     edx, edx
.accepted:
    cmp     edx, HTTPASM_QUIC_VERSIONS_MAX
    jae     .negotiate
    cmp     dword [rcx + rdx*4], 0
    je      .negotiate
    cmp     [rcx + rdx*4], eax
    je      .initial
    inc     edx
    jmp     .accepted
.initial:
    lea     rdi, [rsp + DG_VIEW]
    mov     rsi, [rsp + DG_DATA]
    mov     edx, [rsp + DG_SIZE]
    mov     rcx, [rsp + DG_PATH]
    mov     r8d, [rsp + DG_ECN]
    and     r8d, 3
    call    qd_start_connection
    jmp     .done
.negotiate:
    ; A version this server does not accept: a Version Negotiation listing ours, when the bucket allows (the core
    ; answers nothing to a datagram under 1,200 octets, or to a packet that starts no connection).
    call    qd_reply_allowed
    test    eax, eax
    jz      .done
    lea     rcx, [r12 + quicw.config + httpasm_quic_config.versions]
    xor     edx, edx
.count:
    cmp     edx, HTTPASM_QUIC_VERSIONS_MAX
    jae     .counted
    cmp     dword [rcx + rdx*4], 0
    je      .counted
    inc     edx
    jmp     .count
.counted:
    mov     [rsp + DG_VERSIONS], edx
    mov     dword [rsp + DG_RANDOM], 0
    mov     rdi, [r12 + quicw.config + httpasm_quic_config.random_context]
    lea     rsi, [rsp + DG_RANDOM]
    mov     edx, 4
    call    [r12 + quicw.config + httpasm_quic_config.random]   ; (a failure leaves 0: the reserved version's bits
                                                                ; need no quality)
    call    ha_udp_slot
    lea     rdi, [rsp + DG_VIEW]
    mov     esi, [rsp + DG_SIZE]
    lea     rdx, [r12 + quicw.config + httpasm_quic_config.versions]
    mov     ecx, [rsp + DG_VERSIONS]
    mov     r8d, [rsp + DG_RANDOM]
    mov     r9, rax
    sub     rsp, 16
    mov     qword [rsp], QD_SEND_ROOM       ; the 7th argument: capacity
    call    httpasm_quic_version_negotiation
    add     rsp, 16
    test    rax, rax
    jle     .done
    jmp     .reply
.reset:
    ; A short header for no connection: a stateless reset when the ID could be ours - one this worker's steering
    ; names (with one worker, any) - and the bucket allows; the core makes it smaller than the datagram, and none for
    ; one of 21 octets or fewer.
    mov     rcx, [rbx + worker.server]
    cmp     dword [rcx + server.steer], 0
    je      .reset_ours
    mov     eax, [rsp + DG_NAMED]
    cmp     eax, [r12 + quicw.index]
    jne     .done                           ; another worker's ID, or none any worker issues
.reset_ours:
    call    qd_reply_allowed
    test    eax, eax
    jz      .done
    mov     rdi, [r12 + quicw.config + httpasm_quic_config.reset_key]
    mov     esi, 32
    mov     rdx, [rsp + DG_VIEW + httpasm_quic_header_view.dcid]
    movzx   ecx, byte [rsp + DG_VIEW + httpasm_quic_header_view.dcid_length]
    lea     r8, [rsp + DG_TOKEN]
    call    httpasm_quic_reset_token
    call    ha_udp_slot
    lea     rdi, [rsp + DG_TOKEN]
    mov     esi, [rsp + DG_SIZE]
    mov     rdx, [r12 + quicw.config + httpasm_quic_config.random]
    mov     rcx, [r12 + quicw.config + httpasm_quic_config.random_context]
    mov     r8, rax
    mov     r9d, QD_SEND_ROOM
    call    httpasm_quic_stateless_reset
    test    rax, rax
    jle     .done
.reply:
    ; A stateless reply: one datagram, Not-ECT, back the way the datagram came (to its source, from the address it
    ; came to).
    mov     [rsp + DG_BURST + httpasm_quic_burst.size], rax
    mov     qword [rsp + DG_BURST + httpasm_quic_burst.count], 1
    mov     [rsp + DG_BURST + httpasm_quic_burst.length], rax
    mov     dword [rsp + DG_BURST + httpasm_quic_burst.ecn], 0
    mov     rcx, [rsp + DG_PATH]
    mov     [rsp + DG_BURST + httpasm_quic_burst.path], rcx
    lea     rdi, [rsp + DG_BURST]
    mov     esi, eax
    call    ha_udp_commit
.done:
    xor     eax, eax                        ; (M4 step 11b) this worker's, whatever became of it
.out:
    add     rsp, DG_FRAME
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; qd_hand_over: a datagram goes to the worker its ID names: copied into a record pushed onto that worker's lock-free
; stack, the worker woken when it sleeps (ha_notify_worker, as answers from other threads wake it); it takes the stack
; at its turn's end. Past QD_STRAYS records waiting there, or with no memory, the datagram is dropped - QUIC's
; recovery has the peer send it again.
;   In: rbx = this worker, rdi = the worker that owns it, rsi = the datagram, edx = its octets, rcx = its path, r8d =
;   its ECN mark. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
HO_WORKER   equ 0
HO_DATA     equ 8
HO_SIZE     equ 16
HO_PATH     equ 24
HO_ECN      equ 32
HO_FRAME    equ 40      ; entered at 8 past 16: 40 more is 16-aligned

align 16
qd_hand_over:
    sub     rsp, HO_FRAME
    mov     [rsp + HO_WORKER], rdi
    mov     [rsp + HO_DATA], rsi
    mov     [rsp + HO_SIZE], edx
    mov     [rsp + HO_PATH], rcx
    mov     [rsp + HO_ECN], r8d
    mov     rax, [rdi + worker.quic]
    mov     ecx, 1
    lock xadd [rax + quicw.stray_count], ecx
    cmp     ecx, QD_STRAYS
    jae     .full
    mov     edi, [rsp + HO_SIZE]
    add     edi, stray_size
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     rsi, [rsp + HO_PATH]            ; the record: its path, ECN mark, size, then the octets
    mov     ecx, httpasm_quic_path_size / 8
    lea     rdi, [rax + stray.path]
.path:
    mov     rdx, [rsi]
    mov     [rdi], rdx
    add     rsi, 8
    add     rdi, 8
    dec     ecx
    jnz     .path
    mov     ecx, [rsp + HO_ECN]
    and     ecx, 3
    mov     [rax + stray.ecn], ecx
    mov     ecx, [rsp + HO_SIZE]
    mov     [rax + stray.size], ecx
    lea     rdi, [rax + stray_size]
    mov     rsi, [rsp + HO_DATA]
    mov     r8, rax
    COPY_OCTETS
    mov     rdi, [rsp + HO_WORKER]
    mov     rcx, [rdi + worker.quic]
.push:
    mov     rax, [rcx + quicw.strays]
    mov     [r8 + stray.next], rax
    lock cmpxchg [rcx + quicw.strays], r8
    jnz     .push
    call    ha_notify_worker                ; rdi = the owner (a busy one takes its stack at its turn's end)
    jmp     .out
.no_memory:
.full:
    mov     rax, [rsp + HO_WORKER]
    mov     rax, [rax + worker.quic]
    lock dec dword [rax + quicw.stray_count]
.out:
    add     rsp, HO_FRAME
    ret

; -----------------------------------------------------------------------------
; qd_take_strays: the datagrams other workers handed to this one, taken at once and dispatched in arrival order, each
; marked so it is never handed over again (the rule said outright: ha_qd_datagram's index compare keeps such a datagram
; already, every worker naming it alike - mutation testing's R5 of step 6b, equivalent).
;   In: rbx = the worker (with QUIC), r12 = its quicw. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qd_take_strays:
    push    r13
    push    r14
    sub     rsp, 8
    cmp     qword [r12 + quicw.strays], 0
    je      .out
    xor     eax, eax
    xchg    rax, [r12 + quicw.strays]       ; the whole stack at once
    xor     r13d, r13d                      ; newest first: reversed into arrival order
.reverse:
    test    rax, rax
    jz      .reversed
    mov     rcx, [rax + stray.next]
    mov     [rax + stray.next], r13
    mov     r13, rax
    mov     rax, rcx
    jmp     .reverse
.reversed:
    test    r13, r13
    jz      .out
    mov     r14, r13
    mov     r13, [r13 + stray.next]
    lea     rdi, [r14 + stray_size]
    mov     esi, [r14 + stray.size]
    lea     rdx, [r14 + stray.path]
    mov     ecx, [r14 + stray.ecn]
    or      ecx, QD_STRAY_BIT
    call    ha_qd_datagram
    mov     rdi, r14
    call    free wrt ..plt
    lock dec dword [r12 + quicw.stray_count]
    jmp     .reversed
.out:
    add     rsp, 8
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; qd_new: a connection's memory - the driver's header, then (64-aligned) the core's connection, then the part of the
; configuration's .memory octets that it needs while it lives - the header cleared, out of the heap and every list; and a buffer of the
; worker's for the rest, which its handshake needs (.lent): a round trip later the next connection has it, its pages already there.
;   In: rbx = the worker, r12 = its quicw. Out: rax = the qconn, or 0 (no memory). Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
qd_new:
    sub     rsp, 24                         ; posix_memalign's answer, the buffer, its octets; rsp aligned
    mov     rdi, rbx
    mov     rsi, [r12 + quicw.handshake_octets]
    call    ha_buffer_take
    test    rax, rax
    jz      .no_memory
    mov     [rsp + 8], rax
    mov     [rsp + 16], rdx
    lea     rdi, [rsp]
    mov     esi, 64
    mov     rdx, [r12 + quicw.own_octets]
    add     rdx, QCONN_SIZE + HTTPASM_QUIC_CONNECTION_SIZE
    call    posix_memalign wrt ..plt
    test    eax, eax
    jnz     .no_connection
    mov     rdi, [rsp]
    xor     eax, eax
    mov     ecx, QCONN_SIZE
    rep     stosb                           ; the header cleared
    mov     rax, [rsp]
    mov     [rax + qconn.worker], rbx
    lea     rcx, [rax + QCONN_SIZE]
    mov     [rax + qconn.quic], rcx
    mov     dword [rax + qconn.heap_index], HA_HEAP_NONE
    mov     qword [rax + qconn.deadline], -1
    mov     qword [rax + qconn.look], -1
    mov     rcx, [rsp + 8]
    mov     [rax + qconn.lent], rcx
    mov     rcx, [rsp + 16]
    mov     [rax + qconn.lent_octets], rcx
    add     rsp, 24
    ret
.no_connection:
    mov     rdi, rbx
    mov     rsi, [rsp + 8]
    mov     rdx, [rsp + 16]
    call    ha_buffer_give
.no_memory:
    xor     eax, eax
    add     rsp, 24
    ret

; -----------------------------------------------------------------------------
; qd_lent_back: the memory that a connection's handshake had, back to the worker (buffers.asm: kept for the next, its pages the kernel's again
;   once nobody asked for them for a while).
;   In: rbx = the worker, r13 = the connection, .lent not 0 and nothing of the core's in it any more: ha_quic_handshake_over gave it back, the
;   connection was wiped, or it never started. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qd_lent_back:
    mov     rdi, rbx
    mov     rsi, [r13 + qconn.lent]
    mov     rdx, [r13 + qconn.lent_octets]
    mov     qword [r13 + qconn.lent], 0
    jmp     ha_buffer_give                  ; (a tail call)

; -----------------------------------------------------------------------------
; qd_hello_note: a client's hello was answered without a connection: what else comes of it within QD_HELLO_FOR is known from here on (qd_hello_known).
;   In: r12 = the quicw, rdi = the client (qhello.client), rsi = the list (struc qhellos: quicw.refused or .asked). Clobbers rax, rdx.
; qd_hello_known: whether a hello is one that was answered so lately.
;   In: the same. Out: eax = 1: it is, or 0. Clobbers rcx, rdx, rsi.
; -----------------------------------------------------------------------------
align 16
qd_hello_note:
    mov     edx, [rsi + qhellos.next]
    inc     dword [rsi + qhellos.next]
    and     edx, QD_HELLOS - 1
    shl     edx, QHELLO_SHIFT
    mov     rax, [r12 + quicw.now]
    add     rax, QD_HELLO_FOR
    mov     [rsi + qhellos.last + rdx + qhello.client], rdi
    mov     [rsi + qhellos.last + rdx + qhello.until], rax
    mov     [rsi + qhellos.until], rax
    ret

align 16
qd_hello_known:
    xor     eax, eax
    mov     rcx, [r12 + quicw.now]
    cmp     rcx, [rsi + qhellos.until]
    jae     .out                            ; nobody was
    lea     rdx, [rsi + qhellos_size]
    add     rsi, qhellos.last
.look:
    cmp     [rsi + qhello.client], rdi
    jne     .other
    cmp     rcx, [rsi + qhello.until]
    jb      .known
.other:
    add     rsi, qhello_size
    cmp     rsi, rdx
    jb      .look
.out:
    ret
.known:
    inc     eax
    ret

; -----------------------------------------------------------------------------
; qd_handshaken: a connection's handshake is over, or given up: it is no more one of those that may come from invented addresses.
;   In: rbx = the worker, r12 = its quicw, r13 = the connection, with QF_HANDSHAKE. Clobbers rax.
; -----------------------------------------------------------------------------
align 16
qd_handshaken:
    and     dword [r13 + qconn.flags], ~QF_HANDSHAKE
    dec     dword [r12 + quicw.handshakes]
    test    dword [r13 + qconn.flags], QF_COUNTED
    jz      .out
    mov     rax, [rbx + worker.server]
    lock dec dword [rax + server.open + HA_OPEN_HANDSHAKES * 4]
.out:
    ret

; -----------------------------------------------------------------------------
; qd_start_connection: a client's first Initial (of a version the configuration accepts). (M4 step 12a) Refused while the
; worker stops, holds its cap of connections or has no memory for one - with an Initial carrying CONNECTION_CLOSE,
; CONNECTION_REFUSED (RFC 9000 5.2.2-5: httpasm_quic_send_refusal), when the stateless reply bucket allows, so its
; client ends at once rather than sending its Initial again into silence; (M5's client, C5) refused as well while its
; client is one refused lately (quicw.refused): a hello with a post-quantum key share takes two datagrams, as a
; browser's does, and a slot may be free again between the two. The second alone opened a connection then, for a client
; that had been told to go, and that held the slot until the configuration's idle timeout (until 2026-12-27; in 11 of
; 64,000 rounds in which clients came to a server of one connection until its slot was free); answered with a Retry when
; the server asks
; every client for one (HTTPASM_SERVER_QUIC_RETRY) or holds quic_retry_above handshakes, and the Initial carries no
; token that proves its address (a Retry's or a NEW_TOKEN's, which the core judges: ha_quic_accept_lent's -3; until 2026-12-30 any
; octets in the token field passed for one); else a connection (httpasm_quic_accept), routed by its handshake ID and the client's
; original Destination ID.
;   (2026-12-30) Where nothing was said of Retries (server.quic_retry_above 0) they begin once the handshakes in progress
; hold half of the places that established connections leave: a well-formed first packet takes no secret, only 1,200
; octets, so quic_connections of them from invented addresses had filled a worker until the configuration's idle timeout,
; and the next client was refused. Of the places, not of the cap: beside 600 established connections of 1,024 invented
; ones would have the other 424 before they were 512. With C places, c connections and h handshakes among them
; that is h >= (C - (c - h)) / 2, or h >= C - c.
;   (2027-01-01) The server as a whole may have a limit too (server.max_connections), which every worker counts in: one client more is refused as at the cap. Nor do invented
; addresses get the last of these places, whatever was said of Retries but HTTPASM_QUIC_RETRY_NEVER: the same sum with the places that the server has left, and with the handshakes
; of all workers (HA_OPEN_HANDSHAKES), for one that knew its own alone would let in as many again as there are others. Who is refused for want of a place, the worker's or the server's, is
; counted, and told of (ha_place_refused), once: what else comes of its hello is known by then.
;   (2027-01-01) Nor does the rest of a hello open a connection whose beginning was asked for a Retry (quicw.asked): its client starts anew under the ID that the Retry gave it, and would
; never go on with that one. It held its place until the handshake's time was over, where the server had no reason to ask any more as it came: one that stood just at the number of handshakes
; where the asking begins, or had one place left. It is asked again, which its client passes over (RFC 9000 17.2.5.2). Nor is that client told of as refused then, which comes back in a moment.
;   In: rbx = the worker, r12 = its quicw, rdi = the header view, rsi = the datagram, edx = its octets, rcx = its path,
;   r8d = its ECN mark. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
SC_VIEW     equ 0
SC_DATA     equ 8
SC_SIZE     equ 16
SC_PATH     equ 24
SC_ECN      equ 32
SC_PROVE    equ 36      ; not 0: its address has to be proven first
SC_BURST    equ 40      ; an httpasm_quic_burst for a Retry (48)
SC_SCID     equ 88      ; httpasm_quic_scid's pointer
SC_FULL     equ 96      ; not 0: there is no place for it
SC_CLIENT   equ 104     ; who it is (qhello.client)
SC_FRAME    equ 112     ; one push and 112: rsp aligned for the calls

align 16
qd_start_connection:
    push    r13
    sub     rsp, SC_FRAME
    mov     [rsp + SC_VIEW], rdi
    mov     [rsp + SC_DATA], rsi
    mov     [rsp + SC_SIZE], edx
    mov     [rsp + SC_PATH], rcx
    mov     [rsp + SC_ECN], r8d
    mov     dword [rsp + SC_PROVE], 0
    mov     rax, [rdi + httpasm_quic_header_view.dcid]
    mov     rax, [rax]                      ; (whatever the ID's length: a datagram that starts a connection has 1,200 octets)
    mov     [rsp + SC_CLIENT], rax
    cmp     dword [rbx + worker.stopping], 0
    jne     .refuse                         ; a stopping worker starts nothing
    mov     rax, [rbx + worker.server]
    xor     edx, edx                        ; (1 where a place is missing)
    mov     ecx, [r12 + quicw.conns]
    cmp     ecx, [rax + server.quic_connections]
    setae   dl                              ; the worker is at the cap
    mov     ecx, [rax + server.max_connections]
    test    ecx, ecx
    jz      .counted
    cmp     [rax + server.open + HA_OPEN_QUIC * 4], ecx
    jb      .counted
    mov     edx, 1                          ; or the server at its limit
.counted:
    mov     [rsp + SC_FULL], edx
    mov     rdi, [rsp + SC_CLIENT]          ; (C5) Somebody may have been refused lately: is it this one's hello that goes on?
    lea     rsi, [r12 + quicw.refused]
    call    qd_hello_known
    test    eax, eax
    jnz     .refuse_again                   ; (not noted anew: once there is room, nobody is refused for longer than that)
    cmp     dword [rsp + SC_FULL], 0
    jne     .full
    mov     rax, [rbx + worker.server]
    ; A Retry first?
    test    dword [rax + server.flags], HTTPASM_SERVER_QUIC_RETRY
    jnz     .retry_asked
    mov     ecx, [rax + server.quic_retry_above]
    cmp     ecx, HTTPASM_QUIC_RETRY_NEVER
    je      .accept
    test    ecx, ecx
    jnz     .retry_judged
    mov     ecx, [rax + server.quic_connections]
    sub     ecx, [r12 + quicw.conns]        ; (1 at the least: the cap is looked at above, so the first client is never asked)
.retry_judged:
    cmp     [r12 + quicw.handshakes], ecx
    jae     .retry_asked
    mov     ecx, [rax + server.max_connections]
    test    ecx, ecx
    jz      .accept
    sub     ecx, [rax + server.open + HA_OPEN_QUIC * 4]     ; (0 where another worker's client took the last one just now: by the time that this one has proven its address there may be another)
    cmp     [rax + server.open + HA_OPEN_HANDSHAKES * 4], ecx
    jb      .accept
.retry_asked:
    mov     dword [rsp + SC_PROVE], 1
    mov     rdi, [rsp + SC_VIEW]
    cmp     qword [rdi + httpasm_quic_header_view.token_length], 0
    jne     .judge_token                    ; a token came: the core says whether it proves anything (.unproven)
.ask:
    mov     rdi, [rsp + SC_CLIENT]          ; (2027-01-01) known from here on, as who is refused
    lea     rsi, [r12 + quicw.asked]
    call    qd_hello_note
.ask_again:
    call    ha_udp_slot
    lea     rdi, [r12 + quicw.config]
    mov     rsi, [rsp + SC_VIEW]
    mov     rdx, [rsp + SC_PATH]
    mov     rcx, [r12 + quicw.now]
    mov     r8, rax
    mov     r9d, QD_SEND_ROOM
    call    httpasm_quic_send_retry
.reply:
    ; A stateless reply (a Retry, or a refusal): one datagram, Not-ECT, back the way the Initial came.
    test    rax, rax
    jle     .out
    mov     [rsp + SC_BURST + httpasm_quic_burst.size], rax
    mov     qword [rsp + SC_BURST + httpasm_quic_burst.count], 1
    mov     [rsp + SC_BURST + httpasm_quic_burst.length], rax
    mov     dword [rsp + SC_BURST + httpasm_quic_burst.ecn], 0
    mov     rcx, [rsp + SC_PATH]
    mov     [rsp + SC_BURST + httpasm_quic_burst.path], rcx
    lea     rdi, [rsp + SC_BURST]
    mov     esi, eax
    call    ha_udp_commit
    jmp     .out
.accept:
    ; Nobody need prove an address just now. But who was asked to a moment ago is on the way with that: this is the rest of the hello from before.
    mov     rdi, [rsp + SC_CLIENT]
    lea     rsi, [r12 + quicw.asked]
    call    qd_hello_known
    test    eax, eax
    jnz     .ask_again
.judge_token:
    mov     edi, 2                          ; (2027-01-01) Room for its two IDs, ours and its client's first, before there is anything to take back: one that only some of its datagrams found would hold its place in vain.
    call    qd_table_room
    test    eax, eax
    jnz     .refuse                         ; no memory: as just below
    call    qd_new
    test    rax, rax
    ; (Mutation testing: a survivor - no test can fail this allocation; tests/native/faults.c's sweep does, and
    ; requires only that every child ends: dropped instead of refused, the client's next Initial is served.)
    jz      .refuse                         ; no memory: refused, as at the cap
    mov     r13, rax
    sub     rsp, 32                         ; the 7th to 9th arguments (path, ecn, now), rsp kept aligned
    mov     rax, [rsp + 32 + SC_PATH]
    mov     [rsp], rax
    mov     eax, [rsp + 32 + SC_ECN]
    mov     [rsp + 8], rax
    mov     rax, [r12 + quicw.now]
    mov     [rsp + 16], rax
    mov     rdi, [r13 + qconn.quic]
    lea     rsi, [r12 + quicw.config]
    lea     rdx, [rdi + HTTPASM_QUIC_CONNECTION_SIZE]   ; its own memory, right after the connection
    mov     rcx, [r12 + quicw.own_octets]
    mov     r8, [rsp + 32 + SC_DATA]
    mov     r9d, [rsp + 32 + SC_SIZE]
    mov     r10, [r13 + qconn.lent]         ; and its handshake's
    mov     r11d, [rsp + 32 + SC_PROVE]
    call    ha_quic_accept_lent
    add     rsp, 32
    cmp     eax, -1
    je      .not_started
    cmp     eax, -3
    je      .unproven
    cmp     eax, -2
    je      .started                        ; (it goes with this turn's sends: it needs no place)
    ; (2027-01-01) A place, where the server has only so many, and not before its datagram opened: noise that had one for as long as it takes to find that out could send another worker's client away.
    mov     rdi, [rbx + worker.server]
    mov     esi, HA_OPEN_QUIC
    mov     ecx, [rdi + server.max_connections]
    call    ha_place_take
    test    eax, eax
    js      .outrun
    neg     eax
    and     eax, QF_COUNTED
    mov     [r13 + qconn.flags], eax        ; its to give back, where anybody counts (qd_new: no other flag so far)
    xor     eax, eax                        ; (accept's answer again)
.started:
    ; Started: counted, listed, routed. (-2: started and closing already - its close goes out with the send pass,
    ; which then ends it.) The list's head goes through rcx: eax still holds accept's answer for the test below - until
    ; 2026-12-08 the head went through rax, the test compared the old head's low half with -2, and a connection the
    ; core refused at its first Initial (no cipher suite in common) was counted as a handshake, routed and kept for its
    ; whole closing period (about 3 s), holding a cap's slot (QuicServerTests.RefusesAClientWithNoCommonSuite: a cap
    ; of one, the next client served at once; the coverage gate saw .closing go unreached).
    inc     dword [r12 + quicw.conns]
    mov     rcx, [r12 + quicw.all]
    mov     [r13 + qconn.all_next], rcx
    mov     qword [r13 + qconn.all_prev], 0
    test    rcx, rcx
    jz      .listed
    mov     [rcx + qconn.all_prev], r13
.listed:
    mov     [r12 + quicw.all], r13
    cmp     eax, -2
    je      .closing
    or      dword [r13 + qconn.flags], QF_HANDSHAKE
    inc     dword [r12 + quicw.handshakes]
    mov     rax, [rbx + worker.server]
    test    dword [r13 + qconn.flags], QF_COUNTED
    jz      .handshake_counted
    lock inc dword [rax + server.open + HA_OPEN_HANDSHAKES * 4]
.handshake_counted:
    ; From here on its handshake is waited for. (Looked at once the shortest of all times is over: who is through by then has all of the next one.)
    mov     rcx, [r12 + quicw.clients]
    mov     [r13 + qconn.since], rcx
    mov     edx, [rax + server.clock_ms + CK_HANDSHAKE * 4]
    mov     esi, [rax + server.quic_look_ms]
    cmp     edx, esi
    cmova   edx, esi
    imul    rdx, rdx, 1000
    add     rdx, [r12 + quicw.now]
    mov     [r13 + qconn.look], rdx
    cmp     qword [rax + server.tls_judge], 0
    je      .tickets_told
    mov     rdi, [r13 + qconn.quic]         ; (its TLS connection is its first member) Who judges certificates also says who gets a ticket for the next time.
    call    httpasm_tls13_hold_tickets      ; They are made as the client's Finished comes, which no first datagram brings
.tickets_told:
    ; Its handshake ID (sequence 0) and the client's original Destination ID route to it.
    mov     rdi, [r13 + qconn.quic]
    lea     rsi, [rsp + SC_SCID]
    call    httpasm_quic_scid
    mov     esi, eax
    mov     rdi, [rsp + SC_SCID]
    mov     rdx, r13
    push    rsi
    push    rdi
    call    qd_insert
    pop     rdi
    pop     rsi
    test    eax, eax
    jnz     .unroutable
    call    qd_remember
    mov     rax, [rsp + SC_VIEW]
    mov     rdi, [rax + httpasm_quic_header_view.dcid]
    movzx   esi, byte [rax + httpasm_quic_header_view.dcid_length]
    mov     [r13 + qconn.odcid_length], esi
    xor     ecx, ecx
.odcid:
    movzx   edx, byte [rdi + rcx]
    mov     [r13 + qconn.odcid + rcx], dl
    inc     ecx
    cmp     ecx, esi
    jb      .odcid
    mov     rdx, r13
    call    qd_insert
    test    eax, eax
    jz      .routed
    ; Refused - rare: equal to the ID just drawn for this connection (about 2^-62); one equal to another connection's
    ; routed ID never gets here, its datagram having gone to that connection (ha_qd_datagram's lookup). Routed by ours
    ; alone then, and with nothing of the client's for CONNECTED or the end to remove: the length cleared, or their
    ; qd_remove would take our own ID's route. Mutation testing's S7 of step 6b: no test can draw that ID.
    mov     dword [r13 + qconn.odcid_length], 0     ; (refused: routed by ours alone)
.routed:
    call    qd_pend
    jmp     .out
.unroutable:
    ; Our own ID refused by the table (it had room for it, .judge_token: so the ID just drawn is another connection's too, about 2^-62): the connection closes.
    mov     rdi, [r13 + qconn.quic]
    mov     esi, 0x01                       ; INTERNAL_ERROR
    xor     edx, edx
    xor     ecx, ecx
    xor     r8d, r8d
    call    httpasm_quic_close
.closing:
    or      dword [r13 + qconn.flags], QF_ENDED | QF_DISCARD
    call    qd_pend
    jmp     .out
.not_started:
    ; -1: no connection started (httpasm.h) - the core refused before writing a secret, or scrubbed what it wrote
    ; (quic_conn.asm's .refused) - so there is nothing to wipe: httpasm_quic_wipe here would read the never-initialized
    ; connection's pointers (qd_new clears only the driver's header), as the QUIC fuzzer found in its first minutes.
    call    qd_lent_back
    mov     rdi, r13
    call    free wrt ..plt
    jmp     .out
.unproven:
    ; -3: its token is none of ours, too old, another address's or taken before, and this client's address has to be proven. No connection, and
    ; nothing to wipe, as above: asked for a Retry as if it had brought none (RFC 9000 8.1.3-10#2), which an honest client answers.
    call    qd_lent_back
    mov     rdi, r13
    call    free wrt ..plt
    jmp     .ask
.outrun:
    ; Another worker's client has taken the last place since the server's were counted above. This one's connection had begun, and has secrets.
    call    qd_wipe
    mov     rdi, r13
    call    free wrt ..plt
.full:
    ; No place. Whoever is on the way with a proof of its address learns that once it is back, if there is none by then either.
    mov     rdi, [rsp + SC_CLIENT]
    lea     rsi, [r12 + quicw.asked]
    call    qd_hello_known
    test    eax, eax
    jnz     .ask_again
    ; The program hears of it, and who it was - by an address that nobody has proven.
    mov     rdi, [rbx + worker.server]
    mov     rsi, [rsp + SC_PATH]
    add     rsi, httpasm_quic_path.remote
    mov     edx, HTTPASM_REFUSED_QUIC
    call    ha_place_refused
.refuse:
    ; (C5) Known from here on, whether the bucket lets it be told or not.
    mov     rdi, [rsp + SC_CLIENT]
    lea     rsi, [r12 + quicw.refused]
    call    qd_hello_note
.refuse_again:
    ; (M4 step 12a) Refused: CONNECTION_REFUSED in an Initial of ours (RFC 9000 5.2.2-5), when the stateless reply
    ; bucket allows - a flood of spoofed Initials earns no more replies than the bucket, each far smaller than what it
    ; answers.
    call    qd_reply_allowed
    test    eax, eax
    jz      .out
    call    ha_udp_slot
    lea     rdi, [r12 + quicw.config]
    mov     rsi, [rsp + SC_VIEW]
    mov     rdx, rax
    mov     ecx, QD_SEND_ROOM
    call    httpasm_quic_send_refusal
    jmp     .reply
.out:
    add     rsp, SC_FRAME
    pop     r13
    ret

; -----------------------------------------------------------------------------
; qd_pend: the connection joins the turn's send list (once).
;   In: r12 = the quicw, r13 = the connection. Clobbers rax.
; -----------------------------------------------------------------------------
align 16
qd_pend:
    test    dword [r13 + qconn.flags], QF_PENDING
    jnz     .out
    or      dword [r13 + qconn.flags], QF_PENDING
    mov     rax, [r12 + quicw.pending]
    mov     [r13 + qconn.pending_next], rax
    mov     [r12 + quicw.pending], r13
.out:
    ret

; -----------------------------------------------------------------------------
; ha_qd_pend: qd_pend for the application (hq.asm): a stream written outside the driver's calls - a deferred answer -
; has its connection send at the turn's end.
;   In: rdi = the connection. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
global ha_qd_pend:function hidden (ha_qd_pend.end - ha_qd_pend)
align 16
ha_qd_pend:
    test    dword [rdi + qconn.flags], QF_PENDING | QF_ZOMBIE
    jnz     .out
    or      dword [rdi + qconn.flags], QF_PENDING
    mov     rcx, [rdi + qconn.worker]
    mov     rcx, [rcx + worker.quic]
    mov     rax, [rcx + quicw.pending]
    mov     [rdi + qconn.pending_next], rax
    mov     [rcx + quicw.pending], rdi
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; qd_receive: a datagram for a connection: httpasm_quic_receive, its events, then the events that waited for room
; (httpasm_quic_deadline 0: httpasm_quic_expire gives them), and the connection joins the send list. Where that datagram ended the handshake, its
; memory goes back to the worker, once the events were acted on: one may point into it.
;   In: rbx = the worker, r12 = its quicw, r13 = the connection, rdi = the datagram, esi = its octets, rdx = its path,
;   ecx = its ECN mark. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qd_receive:
    push    r14
    sub     rsp, 16                         ; the 7th and 8th arguments: events, capacity (rsp aligned)
    lea     rax, [r12 + quicw.events]
    mov     [rsp], rax
    mov     qword [rsp + 8], QD_EVENTS
    mov     r8d, ecx                        ; ecn
    mov     rcx, rdx                        ; path
    mov     edx, esi                        ; size
    mov     rsi, rdi                        ; datagram
    mov     rdi, [r13 + qconn.quic]
    mov     r9, [r12 + quicw.now]
    call    httpasm_quic_receive
    add     rsp, 16
    test    rax, rax
    js      .ended
    mov     edi, eax
    call    qd_events
    mov     r14d, 16                        ; (a bound on the waiting events' rounds: each gives QD_EVENTS)
.waiting:
    mov     rdi, [r13 + qconn.quic]
    call    httpasm_quic_deadline
    test    rax, rax
    jnz     .pend
    dec     r14d
    jz      .pend
    call    qd_expire
    jmp     .waiting
.ended:
    or      dword [r13 + qconn.flags], QF_ENDED
.pend:
    cmp     qword [r13 + qconn.lent], 0
    jne     .handshake
.settled:
    call    qd_pend
    pop     r14
    ret
.handshake:
    mov     rdi, [r13 + qconn.quic]
    call    ha_quic_handshake_over
    test    rax, rax
    jz      .settled                        ; (not over; or with a certificate of the client's in it, which stays readable)
    call    qd_lent_back
    jmp     .settled

; -----------------------------------------------------------------------------
; qd_expire: httpasm_quic_expire for a connection and its events.
;   In: rbx, r12, r13 as qd_receive's. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qd_expire:
    sub     rsp, 8
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r12 + quicw.now]
    lea     rdx, [r12 + quicw.events]
    mov     ecx, QD_EVENTS
    call    httpasm_quic_expire
    add     rsp, 8
    test    rax, rax
    js      .ended
    mov     edi, eax
    jmp     qd_events                       ; (a tail call)
.ended:
    or      dword [r13 + qconn.flags], QF_ENDED
    ret

; -----------------------------------------------------------------------------
; qd_events: what a call reported, in order: the IDs routed or not (NEW_ID, RETIRED_ID), the handshake's end
; (CONNECTED: the client's original ID routes nowhere from now on, the application opens by ALPN), the end (CLOSED),
; and the streams' events for the application. An application's events before CONNECTED (0-RTT) open it first.
;   In: rbx, r12, r13 as qd_receive's, edi = the events' count. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
qd_events:
    push    r14
    push    r15
    sub     rsp, 8
    mov     r15d, edi                       ; the count
    xor     r14d, r14d                      ; the index
.event:
    cmp     r14d, r15d
    jae     .out
    imul    rax, r14, httpasm_quic_event_size
    lea     rdi, [r12 + quicw.events + rax]
    inc     r14d
    mov     eax, [rdi + httpasm_quic_event.kind]
    cmp     eax, HTTPASM_QUIC_EVENT_NEW_ID
    je      .new_id
    cmp     eax, HTTPASM_QUIC_EVENT_RETIRED_ID
    je      .retired_id
    cmp     eax, HTTPASM_QUIC_EVENT_CONNECTED
    je      .connected
    cmp     eax, HTTPASM_QUIC_EVENT_CLOSED
    je      .closed
    cmp     eax, HTTPASM_QUIC_EVENT_STREAM
    jb      .event                          ; NEW_TOKEN, SESSION: a client's
    cmp     eax, HTTPASM_QUIC_EVENT_ACKED
    ja      .event                          ; STREAMS, DATAGRAM, PATH_VALIDATED, MIGRATED: nothing to do here
    ; STREAM, STREAM_RESET, STOP_SENDING, ACKED: the application's.
    cmp     qword [r13 + qconn.app], 0
    jne     .application
    mov     [rsp], rdi                      ; (the event, across the call)
    call    qd_open_application
    mov     rdi, [rsp]
    cmp     qword [r13 + qconn.app], 0
    je      .event                          ; none could open: the connection closes
.application:
    cmp     dword [r13 + qconn.app_kind], QA_H3
    je      .h3
    call    ha_hq_event                     ; (rbx, r13, rdi the event)
    jmp     .event
.h3:
    call    ha_h3_event                     ; (M4 step 7c; rbx, r13, rdi the event)
    jmp     .event
.new_id:
    test    dword [r13 + qconn.flags], QF_ENDED
    jnz     .event
    mov     rsi, [rdi + httpasm_quic_event.length]
    mov     rdi, [rdi + httpasm_quic_event.data]
    mov     rdx, r13
    push    rdi
    push    rsi
    call    qd_insert
    pop     rsi
    pop     rdi
    test    eax, eax
    jnz     .event                          ; (refused: the peer can still use the IDs it has)
    call    qd_remember
    jmp     .event
.retired_id:
    mov     rsi, [rdi + httpasm_quic_event.length]
    mov     rdi, [rdi + httpasm_quic_event.data]
    push    rdi
    push    rsi
    call    qd_remove
    pop     rsi
    pop     rdi
    call    qd_forget
    jmp     .event
.connected:
    test    dword [r13 + qconn.flags], QF_HANDSHAKE
    jz      .handshaken
    call    qd_handshaken
.handshaken:
    mov     esi, [r13 + qconn.odcid_length]
    test    esi, esi
    jz      .opened
    mov     dword [r13 + qconn.odcid_length], 0
    lea     rdi, [r13 + qconn.odcid]
    call    qd_remove
.opened:
    cmp     qword [r13 + qconn.app], 0
    jne     .through                        ; (open since its early data: a session that goes on, about whose client nobody is asked)
    call    qd_ask
    call    qd_open_application             ; (none for a client that was refused: it closes)
.through:
    test    dword [r13 + qconn.flags], QF_HELD
    jnz     .event                          ; (not over before the program's word is there: ha_qd_judged)
    mov     rax, [r12 + quicw.clients]
    mov     [r13 + qconn.since], rax
    jmp     .event
.closed:
    or      dword [r13 + qconn.flags], QF_ENDED
    jmp     .event
.out:
    add     rsp, 8
    pop     r15
    pop     r14
    ret

; -----------------------------------------------------------------------------
; qd_ask: the handshake is over, and the client may have shown a certificate, whose key it proved to hold: the program is asked what it thinks of it
; (options.tls_judge), as tls.asm's tls_ask does over TCP. Nobody is asked where the server has nobody to ask, about a client that showed none, and about a
; session that goes on. The connection is held before the program hears of the question (QF_HELD), for it may answer from another thread before this one is back; its
; word comes through the worker's queue (ha_qd_judged), unless the call itself says it. Without memory for the question the client is refused.
;   In: rbx, r12, r13 as qd_receive's. Afterwards the connection goes on, held (QF_HELD) or not, or it was refused and closes (QF_CLOSING). Keeps rbx, rbp, r12-r15. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qd_ask:
    push    r14                             ; (aligned for the calls)
    mov     rax, [rbx + worker.server]
    cmp     qword [rax + server.tls_judge], 0
    je      .go_on
    mov     rdi, [r13 + qconn.quic]         ; its TLS connection is its first member
    xor     esi, esi
    xor     edx, edx
    call    httpasm_tls13_peer_certificates
    test    eax, eax
    jle     .go_on                          ; none asked for, or none shown
    mov     edi, 1
    mov     esi, tlsq_size
    call    calloc wrt ..plt
    mov     esi, HTTPASM_TLS_ALERT_INTERNAL_ERROR
    test    rax, rax
    jz      .refused
    mov     r14, rax
    mov     dword [r14 + tlsq.posted + completion.kind], EK_TLS_QUIC
    mov     [r14 + tlsq.posted + completion.conn], r13
    or      dword [r13 + qconn.flags], QF_HELD
    inc     dword [r13 + qconn.deferred]
    mov     rax, [rbx + worker.server]
    mov     rdi, [rax + server.tls_judge_context]
    mov     rsi, r14
    mov     rdx, [r13 + qconn.quic]
    mov     rcx, [rdx + httpasm_tls13_connection.config]
    call    [rax + server.tls_judge]
    test    eax, eax
    js      .go_on
    ; It said so at once, and nobody else has the question.
    and     dword [r13 + qconn.flags], ~QF_HELD
    dec     dword [r13 + qconn.deferred]
    mov     rdi, r14
    mov     r14d, eax
    call    free wrt ..plt
    mov     esi, r14d
    test    esi, esi
    jz      .go_on
.refused:
    call    qd_refuse
.go_on:
    pop     r14
    ret

; -----------------------------------------------------------------------------
; qd_refuse: a client whose certificate the program does not want: its connection closes with that alert (RFC 9001 4.8). A number that is no alert is internal_error's, as over
; TCP: who was refused does not come in because the program misspoke. Its first requests may lie in the very datagram that ended its handshake, and be the next events: from
; here on no application opens for it (qd_open_application) and none is handed over (h3_dispatch).
;   In: r12, r13 as qd_receive's, esi = the alert. Called from a frame aligned at 16. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qd_refuse:
    sub     rsp, 8
    or      dword [r13 + qconn.flags], QF_CLOSING
    mov     eax, HTTPASM_TLS_ALERT_INTERNAL_ERROR
    cmp     esi, 255
    cmova   esi, eax
    add     esi, QD_CRYPTO_ERROR
    mov     rdi, [r13 + qconn.quic]
    xor     edx, edx                        ; a transport error's close (0x1c)
    xor     ecx, ecx
    xor     r8d, r8d
    call    httpasm_quic_close              ; (-1: it closes already, and that goes out)
    call    qd_pend
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; ha_qd_judged: what the program said of the certificate of a client over QUIC came to its connection's worker (handle_completions), or behind the worker's end to the
; thread that destroys the server (drain_queues). What the program keeps with the connection is the connection's from here on, whatever became of its client.
; One that ended meanwhile left its memory for the certificate's sake (qd_end): it is wiped now and goes. One that may go on gets its tickets if the
; program says so, gives its handshake's memory back if nobody reads the certificate any more, and its requests that waited go to the handler.
;   In: rdi = the question (struc tlsq; the caller frees it). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_qd_judged:function hidden (ha_qd_judged.end - ha_qd_judged)
align 16
ha_qd_judged:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, 8                          ; (four pushes and 8: aligned for the calls)
    mov     r14, rdi
    mov     r13, [r14 + tlsq.posted + completion.conn]
    mov     rbx, [r13 + qconn.worker]
    mov     r12, [rbx + worker.quic]
    mov     rax, [r14 + tlsq.kept]
    mov     [r13 + qconn.kept], rax
    dec     dword [r13 + qconn.deferred]
    and     dword [r13 + qconn.flags], ~QF_HELD
    test    dword [r13 + qconn.flags], QF_ZOMBIE
    jnz     .gone
    test    dword [r13 + qconn.flags], QF_ENDED | QF_CLOSING
    jnz     .out                            ; it closes: nobody is to be let in or refused
    mov     esi, [r14 + tlsq.alert]
    test    esi, esi
    jnz     .refused
    test    dword [r14 + tlsq.flags], HTTPASM_TLS_TICKETS
    jz      .tickets_done
    mov     rdi, [r13 + qconn.quic]
    call    ha_quic_tickets
    mov     esi, HTTPASM_TLS_ALERT_INTERNAL_ERROR
    test    eax, eax
    jnz     .refused                        ; (the random source: TLS failed with it)
.tickets_done:
    test    dword [r14 + tlsq.flags], HTTPASM_TLS_FORGET
    jz      .let_in
    mov     rdi, [r13 + qconn.quic]
    call    ha_tls_forget_chain
    mov     rdi, [r13 + qconn.quic]
    call    ha_quic_handshake_over          ; (.lent is there still: a certificate that may be read keeps it. Not over yet - tickets that wait to go -, the next
    test    rax, rax                        ; datagram asks again)
    jz      .let_in
    call    qd_lent_back
.let_in:
    mov     rax, [r12 + quicw.clients]
    mov     [r13 + qconn.since], rax        ; its handshake is over now, and its next request waited for
    cmp     qword [r13 + qconn.app], 0
    je      .sent                           ; (none could open: the connection closes)
    call    ha_h3_let_in                    ; (HTTP/3's: a held connection opens no other, qd_open_application)
.sent:
    call    qd_pend
    jmp     .out
.refused:
    call    qd_refuse
    jmp     .out
.gone:
    call    qd_wipe
    mov     rdi, r13
    call    ha_qd_release                   ; (the only answer that was owed on it: no request had gone to the program)
.out:
    add     rsp, 8
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; qd_wipe: a connection that ended loses its secrets, and what it was lent for its handshake is the worker's again.
;   In: rbx = the worker, r13 = the connection. Called from a frame aligned at 16. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qd_wipe:
    sub     rsp, 8
    mov     rdi, [r13 + qconn.quic]
    call    httpasm_quic_wipe
    cmp     qword [r13 + qconn.lent], 0
    je      .returned
    call    qd_lent_back                    ; its handshake was not over
.returned:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; qd_open_application: the application for the protocol the handshake chose (ALPN): HTTP/3 for "h3" (h3.asm, M4 step
; 7c), hq-interop for "hq-interop" (hq.asm) - qconn.app_kind then says which, for every hook after. Any other - one the
; TLS configuration offers that this server does not run - closes the connection with TLS's no_application_protocol
; (CRYPTO_ERROR 0x100 + 120, RFC 9001 8.1), as no memory for the application closes it with INTERNAL_ERROR.
;   In: rbx, r12, r13 as qd_receive's. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
OA_NAME     equ 0
OA_FRAME    equ 8       ; entered at 8 past 16: 8 more is 16-aligned

align 16
qd_open_application:
    sub     rsp, OA_FRAME
    test    dword [r13 + qconn.flags], QF_ENDED | QF_CLOSING
    jnz     .out                            ; over, or closing with its client refused: nobody is served
    mov     rdi, [r13 + qconn.quic]         ; its TLS connection is its first member
    lea     rsi, [rsp + OA_NAME]
    call    httpasm_tls13_alpn
    cmp     rax, 2
    je      .h3
    cmp     rax, HQ_INTEROP_LENGTH
    jne     .unknown
    mov     rsi, [rsp + OA_NAME]
    lea     rdi, [rel hq_interop]
    xor     ecx, ecx
.compare:
    movzx   edx, byte [rsi + rcx]
    cmp     dl, [rdi + rcx]
    jne     .unknown
    inc     ecx
    cmp     ecx, HQ_INTEROP_LENGTH
    jb      .compare
    test    dword [r13 + qconn.flags], QF_HELD
    jnz     .unknown                        ; its requests would not wait for the program's word, as HTTP/3's do: a client that is still judged has no such protocol
    call    ha_hq_open                      ; (rbx, r13): 0, or -ENOMEM
    test    eax, eax
    jnz     .no_memory
    mov     dword [r13 + qconn.app_kind], QA_HQ
    jmp     .out
.h3:
    mov     rsi, [rsp + OA_NAME]
    cmp     word [rsi], H3_ALPN
    jne     .unknown                        ; two octets, not "h3"
    call    ha_h3_open                      ; (rbx, r13): 0 (open, or closing: the peer allows too few streams), or -ENOMEM
    ; (Ignored, -ENOMEM would leave the connection open with no application: the next event tries to open it again,
    ; the events before it dropped unanswered. Under the fault program's single failed allocation the retry succeeds
    ; or the client's step times out - outcomes it accepts, as it judges that each failure is survived, not what it
    ; answers: mutation testing's QD18 of step 7c, rare. The close says at once what happened.)
    test    eax, eax
    jnz     .no_memory
    mov     dword [r13 + qconn.app_kind], QA_H3
    jmp     .out
.no_memory:
    mov     esi, 0x01                       ; INTERNAL_ERROR
    jmp     .close
.unknown:
    mov     esi, 0x100 + 120                ; CRYPTO_ERROR(no_application_protocol)
.close:
    mov     rdi, [r13 + qconn.quic]
    xor     edx, edx
    xor     ecx, ecx
    xor     r8d, r8d
    call    httpasm_quic_close
.out:
    add     rsp, OA_FRAME
    ret

; -----------------------------------------------------------------------------
; qd_send: a connection sends until it has nothing due - each burst written into a slot of the send area and made a
; message - then its next deadline goes into the heap, the core's or when its judge has to come. A connection the core says is CLOSED ends; so does one that
; closes while the worker stops (its close went out: a stopping server waits out no closing period), and one started
; and closed at once (QF_DISCARD).
;   In: rbx = the worker, r12 = its quicw, r13 = the connection (off the send list). Keeps rbx, rbp, r12-r15. Clobbers
;   the caller-saved registers.
; -----------------------------------------------------------------------------
SN_BURST    equ 0       ; httpasm_quic_burst (48)
SN_FRAME    equ 48      ; one push and 48: rsp aligned for the calls

align 16
qd_send:
    push    r14
    sub     rsp, SN_FRAME
.burst:
    call    ha_udp_slot
    mov     rsi, rax
    mov     rdi, [r13 + qconn.quic]
    mov     edx, QD_SEND_ROOM
    test    dword [r12 + quicw.flags], QW_GSO_OFF
    jz      .room
    mov     edx, QD_STREAMS_ROOM            ; one datagram a burst
.room:
    mov     rcx, [r12 + quicw.now]
    lea     r8, [rsp + SN_BURST]
    call    httpasm_quic_send
    test    rax, rax
    jle     .sent
    lea     rdi, [rsp + SN_BURST]
    mov     esi, eax
    call    ha_udp_commit
    jmp     .burst
.sent:
    cmp     dword [r13 + qconn.app_kind], QA_H3     ; (known once its state is there, which lasts until the connection's end)
    jne     .told
    mov     rax, [r13 + qconn.app]
    cmp     dword [rax + h3conn.parts], 0
    je      .told
    call    ha_h3_sent                      ; whoever makes an answer in parts hears how much of it has left
.told:
    mov     rdi, [r13 + qconn.quic]
    call    httpasm_quic_state
    cmp     eax, HTTPASM_QUIC_STATE_CLOSED
    je      .end
    test    dword [r13 + qconn.flags], QF_DISCARD
    jnz     .end
    cmp     eax, HTTPASM_QUIC_STATE_CLOSING
    jb      .deadline
    ; It is over, but for the three probe timeouts in which it answers what is still on its way (RFC 9000 10.2): its place is another's, unless the program still has a request
    ; of its.
    cmp     dword [r13 + qconn.deferred], 0
    jne     .place_kept
    mov     rdi, r13
    call    qd_uncount
.place_kept:
    cmp     dword [rbx + worker.stopping], 0
    jne     .end                            ; closing or draining while the worker stops: done
.deadline:
    mov     rdi, [r13 + qconn.quic]
    call    httpasm_quic_deadline
    mov     rdx, [r13 + qconn.look]
    cmp     rax, rdx
    cmovb   rdx, rax                        ; the core's, or its judge's
    lea     rdi, [r12 + quicw.heap]
    mov     rsi, r13
    call    ha_heap_set
    jmp     .out
.end:
    call    qd_end
.out:
    add     rsp, SN_FRAME
    pop     r14
    ret

; -----------------------------------------------------------------------------
; qd_end: a connection the core is done with leaves every structure - its IDs the table, the heap, the worker's list -
; its application ends (hq.asm: streams whose answers other threads still owe are detached), its secrets are wiped, and
; its memory is freed; while answers are still owed (qconn.deferred), the memory stays as a zombie for them
; (ha_qd_release frees it after the last), counted with the TCP side's zombies so a stop waits for them. One that is held (QF_HELD) keeps
; its TLS unwiped until the program's word (ha_qd_judged): somebody may be reading the client's certificate in it.
;   In: rbx = the worker, r12 = its quicw, r13 = the connection (off the send list). Keeps rbx, rbp, r12-r15. Clobbers
;   the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qd_end:
    push    r14
    ; Its IDs, and the client's original one while it was still routed.
.ids:
    mov     eax, [r13 + qconn.id_count]
    test    eax, eax
    jz      .odcid
    dec     eax
    mov     [r13 + qconn.id_count], eax
    imul    eax, eax, QCONN_ID
    lea     rdi, [r13 + qconn.ids + rax + 4]
    movzx   esi, byte [r13 + qconn.ids + rax]
    call    qd_remove
    jmp     .ids
.odcid:
    mov     esi, [r13 + qconn.odcid_length]
    test    esi, esi
    jz      .unlisted
    mov     dword [r13 + qconn.odcid_length], 0
    lea     rdi, [r13 + qconn.odcid]
    call    qd_remove
.unlisted:
    lea     rdi, [r12 + quicw.heap]
    mov     rsi, r13
    call    ha_heap_remove
    mov     rax, [r13 + qconn.all_next]
    mov     rcx, [r13 + qconn.all_prev]
    test    rcx, rcx
    jz      .head
    mov     [rcx + qconn.all_next], rax
    jmp     .next_linked
.head:
    mov     [r12 + quicw.all], rax
.next_linked:
    test    rax, rax
    jz      .application
    mov     [rax + qconn.all_prev], rcx
.application:
    cmp     qword [r13 + qconn.app], 0
    je      .counted
    cmp     dword [r13 + qconn.app_kind], QA_H3
    je      .h3_end
    call    ha_hq_end                       ; (rbx, r13): streams freed or detached; app 0
    jmp     .counted
.h3_end:
    call    ha_h3_end                       ; (M4 step 7c; likewise)
.counted:
    test    dword [r13 + qconn.flags], QF_HANDSHAKE
    jz      .handshake_counted
    call    qd_handshaken
.handshake_counted:
    dec     dword [r12 + quicw.conns]
    test    dword [r13 + qconn.flags], QF_HELD
    jnz     .wiped
    call    qd_wipe
.wiped:
    cmp     dword [r13 + qconn.deferred], 0
    je      .free
    or      dword [r13 + qconn.flags], QF_ZOMBIE
    inc     qword [rbx + worker.zombies]
    jmp     .out
.free:
    mov     rdi, r13
    call    ha_qd_gone
.out:
    pop     r14
    ret

; -----------------------------------------------------------------------------
; qd_uncount: a connection over QUIC gives its place back (ha_place_take), if it has one: once, however often it is asked. One that closes in its handshake is none of the server's handshakes
; either from here on.
;   In: rdi = the connection. Clobbers rax.
; -----------------------------------------------------------------------------
align 16
qd_uncount:
    test    dword [rdi + qconn.flags], QF_COUNTED
    jz      .out
    and     dword [rdi + qconn.flags], ~QF_COUNTED
    mov     rax, [rdi + qconn.worker]
    mov     rax, [rax + worker.server]
    lock dec dword [rax + server.open + HA_OPEN_QUIC * 4]
    test    dword [rdi + qconn.flags], QF_HANDSHAKE
    jz      .out
    lock dec dword [rax + server.open + HA_OPEN_HANDSHAKES * 4]
.out:
    ret

; -----------------------------------------------------------------------------
; ha_qd_release: a zombie connection's last owed answer came (handle_completions): its memory goes.
;   In: rdi = the connection (QF_ZOMBIE, deferred 0). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_qd_release:function hidden (ha_qd_release.end - ha_qd_release)
align 16
ha_qd_release:
    mov     rax, [rdi + qconn.worker]
    dec     qword [rax + worker.zombies]
    ; (falls into ha_qd_gone)
.end:

; -----------------------------------------------------------------------------
; ha_qd_gone: nobody names the connection any more: its place is another's, where it has that still (it closed in the middle of a request), what the program kept
; with it goes back to it (options.connection_end), as a TCP connection's does in ha_conn_free, and the memory goes.
;   In: rdi = the connection (its TLS wiped). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_qd_gone:function hidden (ha_qd_gone.end - ha_qd_gone)
ha_qd_gone:
    times -(ha_qd_gone - ha_qd_release.end != 0) db 0   ; (ha_qd_release runs on into this: what came between the two would end it, and nobody would free the connection)
    push    rdi                             ; (aligned for the calls)
    call    qd_uncount
    mov     rsi, [rdi + qconn.kept]
    test    rsi, rsi
    jz      .free
    mov     rax, [rdi + qconn.worker]
    mov     rax, [rax + worker.server]
    cmp     qword [rax + server.connection_end], 0
    je      .free
    mov     rdi, [rax + server.connection_end_context]
    call    [rax + server.connection_end]
.free:
    pop     rdi
    jmp     free wrt ..plt                  ; (a tail call)
.end:

; -----------------------------------------------------------------------------
; ha_qd_input: a turn's QUIC input, after its events (worker_main's .events_done): the clock read again, the datagrams
; other workers handed over, then every timer that came due - each connection out of the heap, expired, its events
; taken, what its client owes judged where that is due, on the send list. It runs before the turn's ring delivery, so a request either completes (a stray's, a
; timer's events that waited for room) is published with the turn's; and before its answers, so a stream an answer
; writes is the one these left.
;   In: rbx = the worker (with QUIC). Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_qd_input:function hidden (ha_qd_input.end - ha_qd_input)
align 16
ha_qd_input:
    push    r12
    push    r13
    sub     rsp, 8
    mov     r12, [rbx + worker.quic]
    call    ha_qd_now                       ; (the events may have taken long: a timer is judged by the clock now)
    call    qd_take_strays
.timers:
    lea     rdi, [r12 + quicw.heap]
    call    ha_heap_top
    test    rax, rax
    jz      .out
    mov     rcx, [r12 + quicw.now]
    cmp     [rax + qconn.deadline], rcx
    ja      .out                            ; the earliest is still to come
    mov     r13, rax
    lea     rdi, [r12 + quicw.heap]
    mov     rsi, r13
    call    ha_heap_remove                  ; out until its send pass puts it back (this file's header)
    call    qd_expire
    mov     rax, [r12 + quicw.now]
    cmp     [r13 + qconn.look], rax
    ja      .judged
    call    qd_judge                        ; (what came in this turn is read: who is late only because its worker was busy has all of it counted)
.judged:
    call    qd_pend
    jmp     .timers
.out:
    add     rsp, 8
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_qd_output: a turn's QUIC output, after its answers (worker_main's .answers_taken): the clock read again - every
; packet is stamped with it, and a clock left at the wake would lengthen each RTT sample by the turn's work so far, on
; loopback many times the path's own - then every connection on the send list sends, its next deadline back in the
; heap, and the send area goes to the kernel. The clock's read is for the samples' accuracy, which no test sees: the
; API reports no RTT, and samples longer by a turn's work only lengthen loss detection's thresholds and the probe
; timeout (mutation testing's P3 of step 6b: accuracy, not outcome).
;   In: rbx = the worker (with QUIC). Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_qd_output:function hidden (ha_qd_output.end - ha_qd_output)
align 16
ha_qd_output:
    push    r12
    push    r13
    sub     rsp, 8
    mov     r12, [rbx + worker.quic]
    call    ha_qd_now
.sends:
    mov     r13, [r12 + quicw.pending]
    test    r13, r13
    jz      .flush
    mov     rax, [r13 + qconn.pending_next]
    mov     [r12 + quicw.pending], rax
    and     dword [r13 + qconn.flags], ~QF_PENDING
    call    qd_send
    jmp     .sends
.flush:
    ; (M4 step 11b) The send area's messages, or the frames an AF_XDP socket queued (they add no message): either
    ; asks for the flush.
    mov     eax, [r12 + quicw.tx_count]
    or      eax, [r12 + quicw.xsk_pending]
    jz      .out
    call    ha_udp_flush
.out:
    add     rsp, 8
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_qd_timeout: how long the worker may wait for its QUIC timers: the earliest deadline's distance from now, in
; microseconds; 0 when one is due or datagrams were handed over to it; -1 when no connection has a timer.
; The hand-overs' test is the last look after the sleep's announcement (worker_main's .quic_wait): a datagram handed
; over between the turn's take of the stack and that announcement rang nothing (ha_notify_worker saw the worker
; awake), and only this test turns the wait into a poll - without it the datagram would wait for the worker's next
; wake, a timer or another event (mutation testing's R8 of step 6b: a race whose window is a few instructions wide;
; no test can place a hand-over in it, and coverage lists the branch as such).
;   In: rbx = the worker (with QUIC). Out: rax. Clobbers rcx, rdx, rdi.
; -----------------------------------------------------------------------------
global ha_qd_timeout:function hidden (ha_qd_timeout.end - ha_qd_timeout)
align 16
ha_qd_timeout:
    mov     rdx, [rbx + worker.quic]
    xor     eax, eax
    cmp     qword [rdx + quicw.strays], 0
    jne     .out                            ; handed-over datagrams wait: no sleep
    cmp     qword [rdx + quicw.pending], 0
    jne     .out
    mov     rax, -1
    cmp     dword [rdx + quicw.heap + qheap.count], 0
    je      .out
    mov     rcx, [rdx + quicw.heap + qheap.items]
    mov     rcx, [rcx]
    mov     rax, [rcx + qconn.deadline]
    sub     rax, [rdx + quicw.now]
    jae     .out
    xor     eax, eax                        ; due already
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; qd_judge: what a connection's client has owed for too long. The handshake, with the program's word on the client's certificate in it (QF_HELD), has server.clock_ms's CK_HANDSHAKE; the rest
; is the application's to say: each stream its own time, and an idle client the one until its next request (ha_h3_expire, ha_hq_expire). A connection whose time is over closes as one of a stop
; does (qd_close), and nothing new is dispatched on it.
;   One that closes already has no time: the core's closing period ends it.
;   In: rbx = the worker, r12 = its quicw, r13 = the connection (its events taken). Out: qconn.look says when to come again. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qd_judge:
    push    r14                             ; (aligned for the calls)
    mov     qword [r13 + qconn.look], -1
    test    dword [r13 + qconn.flags], QF_ENDED | QF_CLOSING
    jnz     .out
    mov     rcx, [rbx + worker.server]
    mov     r14d, HTTPASM_NO_LIMIT          ; nobody has asked for another look yet
    test    dword [r13 + qconn.flags], QF_HANDSHAKE | QF_HELD
    jz      .application
    mov     r14d, [rcx + server.quic_look_ms]   ; it may be over at any moment
    mov     r8d, [rcx + server.clock_ms + CK_HANDSHAKE * 4]
    cmp     r8d, HTTPASM_NO_LIMIT
    je      .application
    mov     rax, [r12 + quicw.clients]
    sub     rax, [r13 + qconn.since]
    xor     edx, edx
    mov     ecx, 1000
    div     rcx
    sub     r8, rax
    jle     .close
    cmp     r8, r14
    cmovb   r14, r8
.application:
    cmp     qword [r13 + qconn.app], 0
    je      .later                          ; none yet (or none that could open: that connection closes)
    cmp     dword [r13 + qconn.app_kind], QA_H3
    je      .h3
    call    ha_hq_expire
    jmp     .said
.h3:
    call    ha_h3_expire
.said:
    test    edx, edx
    jnz     .close
    cmp     rax, r14
    cmovb   r14, rax
.later:
    imul    r14, r14, 1000                  ; (HTTPASM_NO_LIMIT as well: then it is looked at in 49 days)
    add     r14, [r12 + quicw.now]          ; (the clients' time never goes faster than this: nobody is late before)
    mov     [r13 + qconn.look], r14
.out:
    pop     r14
    ret
.close:
    or      dword [r13 + qconn.flags], QF_CLOSING
    call    qd_close
    jmp     .out

; -----------------------------------------------------------------------------
; ha_qd_idles: what is left of the time that an idle client has for its next request (server.clock_ms's CK_IDLE): since its last stream left, or since its handshake was over.
;   In: rbx = the worker, r13 = the connection, rax = when its last stream left (by the clients' time, us), or 0. Out: rax = ms, or 0: it is over. Clobbers rcx, rdx and the flags.
; -----------------------------------------------------------------------------
global ha_qd_idles:function hidden (ha_qd_idles.end - ha_qd_idles)
align 16
ha_qd_idles:
    mov     rcx, [r13 + qconn.since]
    cmp     rax, rcx
    cmovb   rax, rcx
    mov     rcx, [rbx + worker.quic]
    mov     rcx, [rcx + quicw.clients]
    sub     rcx, rax
    mov     rax, rcx
    xor     edx, edx
    mov     ecx, 1000
    div     rcx
    mov     rcx, rax
    mov     rdx, [rbx + worker.server]
    mov     eax, [rdx + server.clock_ms + CK_IDLE * 4]
    cmp     eax, HTTPASM_NO_LIMIT
    je      .out
    sub     rax, rcx
    jns     .out
    xor     eax, eax
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; qd_close: a connection the driver closes (the stop's, or its judge's): an HTTP/3 connection with H3_NO_ERROR as the application's
; error (RFC9114-5.2-11#2: a graceful shutdown ends so; M4 step 7c), any other with QUIC's NO_ERROR.
;   In: r13 = the connection. Out: eax the core's answer (-1 when closing already: its close goes out anyway). Clobbers
;   the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qd_close:
    mov     rdi, [r13 + qconn.quic]
    xor     esi, esi                        ; NO_ERROR
    xor     edx, edx                        ; QUIC's own (CONNECTION_CLOSE 0x1c)
    cmp     dword [r13 + qconn.app_kind], QA_H3
    jne     .close
    mov     esi, HTTPASM_H3_NO_ERROR
    mov     edx, 1                          ; the application's (0x1d)
.close:
    xor     ecx, ecx
    xor     r8d, r8d
    jmp     httpasm_quic_close              ; (a tail call)

; -----------------------------------------------------------------------------
; ha_qd_stop: the stop begins for the worker's QUIC side (begin_stop): no connection starts from now on
; (qd_start_connection reads worker.stopping); every connection with no exchange in progress closes at once (NO_ERROR),
; the others as their exchanges end (ha_qd_settle) or at the grace's end (ha_qd_force). (M4 step 7c) An HTTP/3
; connection first gets GOAWAY (ha_h3_goaway: requests past it rejected from then on), and closes - H3_NO_ERROR (qd_close)
; - once the client acknowledged it and its exchanges ended.
;   In: rbx = the worker (with QUIC). Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; ha_qd_settle: the same pass, called on every turn of the stop (worker_main's .expired) - one body, two names, so
;   each call site says which moment it is.
; -----------------------------------------------------------------------------
global ha_qd_stop:function hidden (ha_qd_settle.end - ha_qd_stop)     ; (the local labels below are ha_qd_settle's)
global ha_qd_settle:function hidden (ha_qd_settle.end - ha_qd_settle)
align 16
ha_qd_stop:
ha_qd_settle:
    push    r12
    push    r13
    push    r14
    mov     r12, [rbx + worker.quic]
    mov     r13, [r12 + quicw.all]
.connection:
    test    r13, r13
    jz      .out
    mov     r14, [r13 + qconn.all_next]
    test    dword [r13 + qconn.flags], QF_CLOSING | QF_ENDED
    jnz     .next
    cmp     qword [r13 + qconn.app], 0
    je      .close                          ; no application yet: nothing in progress
    test    dword [r13 + qconn.flags], QF_HELD
    jnz     .close                          ; its client is not let in yet: nobody is served (as over TCP)
    cmp     dword [r13 + qconn.app_kind], QA_H3
    je      .h3_busy
    call    ha_hq_busy                      ; (r13) eax 1 while an exchange is in progress
    jmp     .busy_known
.h3_busy:
    call    ha_h3_goaway                    ; (M4 step 7c: the stop's first turn sends it; later ones find it sent)
    call    ha_h3_busy                      ; (r13) eax 1 until the GOAWAY is acknowledged and no exchange remains
.busy_known:
    test    eax, eax
    jnz     .next
.close:
    or      dword [r13 + qconn.flags], QF_CLOSING
    call    qd_close
    call    qd_pend
.next:
    mov     r13, r14
    jmp     .connection
.out:
    pop     r14
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_qd_force: the stop's grace is over: every connection still held closes (qd_close: NO_ERROR, an HTTP/3 one's
; H3_NO_ERROR; its exchanges abandoned - their answers, when they come, are dropped), sends its close and ends at once. QF_DISCARD says that end for this caller
; outright: qd_send ends a closing connection anyway while its worker stops (worker.stopping, set before any grace
; begins), so the flag writes the rule where it acts (mutation testing's P6 of step 6b: equivalent).
;   In: rbx = the worker (with QUIC). Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_qd_force:function hidden (ha_qd_force.end - ha_qd_force)
align 16
ha_qd_force:
    push    r12
    push    r13
    sub     rsp, 8
    mov     r12, [rbx + worker.quic]
    call    ha_qd_now
    ; The send list first emptied: every connection below leaves through qd_send, which takes none off a list.
.unpend:
    mov     r13, [r12 + quicw.pending]
    test    r13, r13
    jz      .connection
    mov     rax, [r13 + qconn.pending_next]
    mov     [r12 + quicw.pending], rax
    and     dword [r13 + qconn.flags], ~QF_PENDING
    jmp     .unpend
.connection:
    mov     r13, [r12 + quicw.all]
    test    r13, r13
    jz      .flush
    call    qd_close                        ; (-1 when closing already: its close goes out anyway)
    or      dword [r13 + qconn.flags], QF_DISCARD
    call    qd_send                         ; its close, then its end (QF_DISCARD): off quicw.all
    jmp     .connection
.flush:
    ; (M4 step 11b) The send area's messages, or the frames an AF_XDP socket queued (they add no message): either
    ; asks for the flush.
    mov     eax, [r12 + quicw.tx_count]
    or      eax, [r12 + quicw.xsk_pending]
    jz      .out
    call    ha_udp_flush
.out:
    add     rsp, 8
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_qd_held: the QUIC connections the worker still holds (a stopping worker exits at none, as at no TCP connection).
;   In: rbx = the worker. Out: eax (0 without QUIC). A leaf: clobbers rax.
; -----------------------------------------------------------------------------
global ha_qd_held:function hidden (ha_qd_held.end - ha_qd_held)
align 16
ha_qd_held:
    mov     rax, [rbx + worker.quic]
    test    rax, rax
    jz      .out
    mov     eax, [rax + quicw.conns]
.out:
    ret
.end:
