; =============================================================================
; sessions.asm - (M5's client, C4e; docs/DESIGN.md section 7, "C4e's design") what a member's QUIC connections were given for later
; ones, kept for all of its upstream's workers: TLS's sessions, one a ticket (a SESSION event), whose handshake proves no
; certificate again, and address tokens (NEW_TOKEN), with which a server believes our address at once: no Retry, no waiting
; for its flight's rest behind the amplification limit.
;
; Each is used once: "Clients SHOULD NOT reuse a ticket for multiple connections" (RFC 9846 C.4), nor a token (RFC 9000 8.1.3) -
; who watches the network could tell the connections for one client's. A dial takes the newest (uh3.asm's ha_uh3_dial): the one
; whose key the server holds longest still. What a dial took and could not use is gone with it.
;
; They are the server's at one endpoint: what is kept is of the endpoint that gave the newest, and goes when another gives one
; (a raced member's HTTP/3 moves: altsvc.asm). And a handshake that failed with a session offered takes the other sessions
; with it: whatever it failed for, the next dial does not try the next one on.
;
; One small lock a member, as uknown's (altsvc.asm), held for a few instructions: at a dial, and when something comes to be kept - a
; time or two a connection. A session is a secret, the key of the next connection: every block is wiped before it is freed.
; =============================================================================
default rel
%include "httpasm.inc"
%include "h2/h2.inc"
%include "internal/driver.inc"

section .text

; KEPT_HOLD: the member's keeping place, its lock held. In: rdi = pool, esi = member. Out: r9 = struc ukept, or 0: this upstream
; keeps nothing (ZF set). Clobbers rax, rcx, rsi, rdi, r11.
; KEPT_HOLD keeps: the same for a caller that knows this upstream to keep: r9 is a place, the flags say nothing.
%macro KEPT_HOLD 0-1
    mov     r9, [rdi + upool.upstream]
    mov     r9, [r9 + upstream.kept]
%if %0 = 0
    test    r9, r9
    jz      %%out
%endif
    imul    esi, esi, ukept_size
    add     r9, rsi                         ; (never 0: ZF clear for the caller)
    lea     rdi, [r9 + ukept.lock - uknown.lock]
    call    ha_known_lock
%if %0 = 0
    test    r9, r9
%%out:
%endif
%endmacro
; KEPT_LET_GO: the lock given back. A plain store: others only ever set the bit, which is set.
%macro KEPT_LET_GO 0
    mov     dword [r9 + ukept.lock], 0
%endmacro

; -----------------------------------------------------------------------------
; ha_kept_take: the newest of a kind kept for a member - the caller's from here on, to be offered once -, when it came from the endpoint
;   that is dialled now: another server's ticket or token would only make the hello longer.
;   In: rdi = pool, esi = member, rdx = the endpoint (struct httpasm_address, what its family leaves unused zero), r10d = ukept.sessions
;   or ukept.tokens. Out: rax = struc ukeep, or 0. Clobbers rcx, rdx, rsi, rdi, r8, r9, r11.
; -----------------------------------------------------------------------------
global ha_kept_take:function hidden (ha_kept_take.end - ha_kept_take)
align 16
ha_kept_take:
    KEPT_HOLD
    jz      .nothing
    HA_ENDPOINTS_DIFFER rdx, r9 + ukept.place
    mov     eax, 0                          ; (the flags stay)
    jnz     .let_go
    mov     rax, [r9 + r10 + ukinds.first]
    test    rax, rax
    jz      .let_go
    mov     rcx, [rax + ukeep.next]
    mov     [r9 + r10 + ukinds.first], rcx
    dec     dword [r9 + r10 + ukinds.count]
.let_go:
    KEPT_LET_GO
    ret
.nothing:
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; ha_kept_keep: a connection's server gave something for a later connection: a copy is kept, the newest of its kind, US_KEPT of them at
;   most - the oldest goes. What another endpoint gave goes, all of it: HTTP/3 is here now. With no memory for the copy nothing is
;   kept: the next handshake is a full one.
;   In: rdi = conn (an HTTP/3 connection), rsi = the octets, rdx = their count, ecx = ukept.sessions or ukept.tokens. With it goes its
;   server's field section limit, as far as that is told by now (ha_kept_limit). Clobbers the caller-saved registers. Keeps rbx,
;   rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_kept_keep:function hidden (ha_kept_keep.end - ha_kept_keep)
align 16
ha_kept_keep:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 8                          ; six pushes + 8: aligned for the calls
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, rdx
    mov     r14d, ecx
    mov     rbp, [rbx + UPX + upx.h2]
    mov     rax, [rbx + UPX + upx.pool]
    mov     rax, [rax + upool.upstream]
    cmp     qword [rax + upstream.kept], 0
    je      .out                            ; HTTPASM_UPSTREAM_NO_RESUMPTION
    lea     rdi, [r13 + ukeep.octets]
    call    malloc wrt ..plt
    test    rax, rax
    jz      .out
    mov     r15, rax
    mov     [r15 + ukeep.length], r13
    mov     rax, [rbp + uh3.side + h3c.peer_field_limit]
    mov     [r15 + ukeep.field_limit], rax
    lea     rdi, [r15 + ukeep.octets]
    mov     rsi, r12
    mov     rcx, r13
    rep     movsb
    mov     rdi, [rbx + UPX + upx.pool]
    mov     esi, [rbx + UPX + upx.member]
    KEPT_HOLD keeps
    mov     rax, [rbp + uh3.giver]          ; the connection's number, from the first it gives on
    test    rax, rax
    jnz     .numbered
    inc     qword [r9 + ukept.givers]
    mov     rax, [r9 + ukept.givers]
    mov     [rbp + uh3.giver], rax
.numbered:
    mov     [r15 + ukeep.giver], rax
    xor     r12d, r12d                      ; what goes: a list, and another
    xor     r13d, r13d
    lea     rbx, [rbp + uh3.path + httpasm_quic_path.remote]
    HA_ENDPOINTS_DIFFER rbx, r9 + ukept.place
    jz      .here
    mov     r12, [r9 + ukept.sessions + ukinds.first]
    mov     r13, [r9 + ukept.tokens + ukinds.first]
    xor     eax, eax
    mov     [r9 + ukept.sessions + ukinds.first], rax
    mov     [r9 + ukept.sessions + ukinds.count], eax
    mov     [r9 + ukept.tokens + ukinds.first], rax
    mov     [r9 + ukept.tokens + ukinds.count], eax
    movdqu  xmm0, [rbx]
    mov     rax, [rbx + 16]
    movdqu  [r9 + ukept.place], xmm0
    mov     [r9 + ukept.place + 16], rax
.here:
    mov     rax, [r9 + r14 + ukinds.first]
    mov     [r15 + ukeep.next], rax
    mov     [r9 + r14 + ukinds.first], r15
    inc     dword [r9 + r14 + ukinds.count]
    cmp     dword [r9 + r14 + ukinds.count], US_KEPT
    jbe     .kept
    ; One too many: the last on the list goes (what another endpoint left went whole: none of this list goes twice).
    mov     dword [r9 + r14 + ukinds.count], US_KEPT
.last:
    mov     rcx, r15
    mov     r15, [r15 + ukeep.next]
    cmp     qword [r15 + ukeep.next], 0
    jne     .last
    mov     qword [rcx + ukeep.next], 0
    mov     r12, r15
.kept:
    KEPT_LET_GO
    mov     rdi, r12
    call    kept_drop_all
    mov     rdi, r13
    call    kept_drop_all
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
; ha_kept_limit: a connection's server told its SETTINGS: the sessions it gave before them go by their field section limit from here on. A
;   server sends its tickets as soon as the handshake ended, and its SETTINGS may come after them; a client is to remember "the
;   settings the server provided in the HTTP/3 connection where resumption information was provided" (RFC 9114 7.2.4.2).
;   In: rdi = conn (an HTTP/3 connection). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_kept_limit:function hidden (ha_kept_limit.end - ha_kept_limit)
align 16
ha_kept_limit:
    mov     rdx, [rdi + UPX + upx.h2]
    mov     r10, [rdx + uh3.giver]
    test    r10, r10
    jz      .out                            ; it gave none yet: what comes later has the limit from the start
    mov     rdx, [rdx + uh3.side + h3c.peer_field_limit]
    mov     esi, [rdi + UPX + upx.member]
    mov     rdi, [rdi + UPX + upx.pool]
    KEPT_HOLD keeps                         ; (one that gave is of an upstream that keeps)
    mov     rax, [r9 + ukept.sessions + ukinds.first]
.each:
    test    rax, rax
    jz      .let_go
    cmp     [rax + ukeep.giver], r10
    jne     .next
    mov     [rax + ukeep.field_limit], rdx
.next:
    mov     rax, [rax + ukeep.next]
    jmp     .each
.let_go:
    KEPT_LET_GO
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_kept_forget: a member's sessions go: a connection made with one failed before it opened, or TLS ended one with an alert - a
;   connection so ended leaves none that should be used (RFC 9846 6). Its tokens stay: they say where we are, and to a server that
;   will not have one they are as good as none (RFC 9000 8.1.3).
;   In: rdi = conn (an HTTP/3 connection). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_kept_forget:function hidden (ha_kept_forget.end - ha_kept_forget)
align 16
ha_kept_forget:
    mov     esi, [rdi + UPX + upx.member]
    mov     rdi, [rdi + UPX + upx.pool]
    KEPT_HOLD
    jz      .out
    xor     eax, eax
    mov     rdi, [r9 + ukept.sessions + ukinds.first]
    mov     [r9 + ukept.sessions + ukinds.first], rax
    mov     [r9 + ukept.sessions + ukinds.count], eax
    KEPT_LET_GO
    jmp     kept_drop_all                   ; (a tail call)
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_kept_free: an upstream goes (upstream_free: no reference holds it): everything kept for its members with it.
;   In: rdi = upstream. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_kept_free:function hidden (ha_kept_free.end - ha_kept_free)
align 16
ha_kept_free:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     r13, [rdi + upstream.kept]
    test    r13, r13
    jz      .out
    mov     r12d, [rdi + upstream.member_count]
    mov     rbx, r13
.member:
    mov     rdi, [rbx + ukept.sessions + ukinds.first]
    call    kept_drop_all
    mov     rdi, [rbx + ukept.tokens + ukinds.first]
    call    kept_drop_all
    add     rbx, ukept_size
    dec     r12d
    jnz     .member
    mov     rdi, r13
    call    free wrt ..plt
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; kept_drop_all: a list of blocks goes (ha_kept_drop each). In: rdi = the first, or 0; called with rsp 8 past a 16-octet boundary, as any
; routine. Clobbers the caller-saved registers.
align 16
kept_drop_all:
    push    rbx                             ; one push: aligned for the call
.each:
    test    rdi, rdi
    jz      .out
    mov     rbx, [rdi + ukeep.next]
    call    ha_kept_drop
    mov     rdi, rbx
    jmp     .each
.out:
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; ha_kept_drop: a block goes: wiped - a session's holds a key -, then freed.
;   In: rdi = struc ukeep (on no list), or 0. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_kept_drop:function hidden (ha_kept_drop.end - ha_kept_drop)
align 16
ha_kept_drop:
    test    rdi, rdi
    jz      .out
    mov     rcx, [rdi + ukeep.length]
    mov     rdx, rdi
    add     rdi, ukeep.octets
    xor     eax, eax
    rep     stosb                           ; (mutation testing: the block is the allocator's next: no test can miss the wipe)
    mov     rdi, rdx
    jmp     free wrt ..plt                  ; (a tail call)
.out:
    ret
.end:
