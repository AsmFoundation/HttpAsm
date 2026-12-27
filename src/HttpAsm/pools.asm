; =============================================================================
; pools.asm - (M5's client, C5) a worker's pools: one for each upstream that it has a connection to or a request for, and for no other
; (docs/DESIGN.md section 7, "C5, a handler forgets the servers that nobody asks for any more"). Until C5 a pool stayed as long as its
; upstream had an owner, on one list that three places walked from end to end: every request to find its own, every wait for the next
; moment, every turn for what was due. A client that had reached 16,000 servers took six times as long for each request to one of them.
;
; What replaces the walks:
;   - A pool is found by its upstream's address (ha_pool_find): a table of slots, each a chain (upool.same), twice as many of them whenever
;     the pools outnumber them. A worker has eight of its own (worker.pool_first), so one that knows few upstreams allocates none.
;   - What is due is marked by whoever makes it due (ha_pool_due, worker.pools_due): a request that waits for a connection, a last
;     connection that closed, a pool that was just made and may have got neither. The turn's end looks at those alone (ha_pools_turn), and
;     the wait asks them alone for their moment (ha_up_deadline).
;   - An upstream loses its last owner on any thread, or is retired there: that marks nothing of a worker's. It counts (ha_orphans), and each
;     worker that finds the count changed looks through its pools once.
;
; What a pool knows goes with it, and is no loss: which of its connections idle (none does), and which TLS member's server chose HTTP/1.1,
; which the next connection finds out again. What an upstream learned is the upstream's: a member's rest, where its HTTP/3 is, its sessions.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

section .bss
alignb 64
global ha_orphans:data hidden (8)
ha_orphans:         resq 1                  ; upstreams that lost their last owner while a worker held them, so far (httpasm_upstream_destroy), or were retired
                    resq 7                  ; (every worker reads it at every turn, and hardly anything writes it: nothing else is beside it)

section .text

; POOL_SLOT worker, upstream: an upstream's slot in the worker's table, its address into rdx. (Fibonacci hashing: the product's high bits,
; for an address that malloc gives has none of worth at its low end.) Clobbers rcx.
%macro POOL_SLOT 2
    mov     rdx, 0x9E3779B97F4A7C15
    imul    rdx, %2
    mov     ecx, [%1 + worker.pool_shift]
    shr     rdx, cl
    mov     rcx, [%1 + worker.pool_slots]
    lea     rdx, [rcx + rdx * 8]
%endmacro

; -----------------------------------------------------------------------------
; ha_pools_open: a worker begins, or begins again after a stop: it has no pools, and its own few slots for them.
;   In: rdi = worker. Clobbers rax.
; -----------------------------------------------------------------------------
global ha_pools_open:function hidden (ha_pools_open.end - ha_pools_open)
align 16
ha_pools_open:
    lea     rax, [rdi + worker.pool_first]
    mov     [rdi + worker.pool_slots], rax
    mov     dword [rdi + worker.pool_shift], 64 - HA_POOL_FIRST_BITS
    ret
.end:

; -----------------------------------------------------------------------------
; ha_pool_find: the worker's pool for an upstream, made on its first use, with what it keeps of each member behind it in the same block:
;   the idle lists' heads, (C3a) the HTTP/2 connections, the open connections' counts, (C3a step 4) the marks of HTTP/1.1, (C5) the counts of
;   the connections that take requests. A new pool takes a reference to the upstream (phase G2: upstream.refs' low half), so the upstream
;   outlives every worker that may still touch it, whatever its owners do meanwhile. It is looked at when the turn ends: a request whose dial
;   could not even begin leaves it empty.
;   In: rdi = worker, rsi = upstream. Out: rax = the pool, or 0 (no memory).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_pool_find:function hidden (ha_pool_find.end - ha_pool_find)
align 16
ha_pool_find:
    POOL_SLOT rdi, rsi
    mov     rax, [rdx]
.scan:
    test    rax, rax
    jz      .new
    cmp     [rax + upool.upstream], rsi
    je      .found
    mov     rax, [rax + upool.same]
    jmp     .scan
.found:
    ret
.new:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13d, [r12 + upstream.member_count]
    mov     edi, 1
    imul    esi, r13d, 28                   ; 28 octets a member (at most 64 of them)
    add     esi, upool_size
    call    calloc wrt ..plt
    test    rax, rax
    jz      .out
    mov     [rax + upool.upstream], r12
    mov     [rax + upool.worker], rbx
    lea     rcx, [rax + upool_size]
    mov     [rax + upool.idle], rcx
    lea     rcx, [rcx + r13 * 8]
    mov     [rax + upool.h2], rcx
    lea     rcx, [rcx + r13 * 8]
    mov     [rax + upool.open], rcx
    lea     rcx, [rcx + r13 * 4]
    mov     [rax + upool.h1], rcx
    lea     rcx, [rcx + r13 * 4]
    mov     [rax + upool.taking], rcx
    lock inc qword [r12 + upstream.refs]    ; the pool's reference (ha_pool_drop gives it back)
    mov     r13, rax                        ; the pool, from here on
    mov     rcx, [rbx + worker.pools]
    mov     [r13 + upool.next], rcx
    test    rcx, rcx
    jz      .alone
    mov     [rcx + upool.prev], r13
.alone:
    mov     [rbx + worker.pools], r13
    ; Its slot. More pools than slots: twice the slots first - and where there is no memory for them, longer chains, which are no error.
    ; (Mutation testing: a table that never grows shows in time alone, a chain of 2,000 pools behind each of the eight slots at 16,000 servers.)
    inc     dword [rbx + worker.pool_count]
    mov     eax, 1
    mov     ecx, 64
    sub     ecx, [rbx + worker.pool_shift]
    shl     eax, cl                         ; the slots
    cmp     [rbx + worker.pool_count], eax
    jbe     .slot
    call    pools_grow                      ; (rbx, eax; r13's pool is on the list, and gets its slot with the others)
    test    eax, eax
    jnz     .placed
.slot:
    POOL_SLOT rbx, r12
    mov     rax, [rdx]
    mov     [r13 + upool.same], rax
    mov     [rdx], r13
.placed:
    mov     rdi, r13
    call    ha_pool_due
    mov     rax, r13
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; pools_grow: twice as many slots, and every pool of the worker's list in its new one.
;   In: rbx = worker, eax = the slots it has. Out: eax = 1; 0: no memory, and nothing changed. Clobbers the caller-saved registers.
align 16
pools_grow:
    sub     rsp, 8                          ; aligned for the calls
    mov     edi, eax
    add     edi, edi
    mov     esi, 8
    call    calloc wrt ..plt
    test    rax, rax
    jz      .out
    mov     rdi, [rbx + worker.pool_slots]  ; the old ones, to be freed
    mov     [rbx + worker.pool_slots], rax
    ; (Mutation testing: without this the pools stay in the first half, and each further one has the table made anew: time alone, too.)
    dec     dword [rbx + worker.pool_shift]
    mov     r8, [rbx + worker.pools]
.each:
    mov     r9, [r8 + upool.upstream]       ; (there is one at least)
    POOL_SLOT rbx, r9
    mov     rax, [rdx]
    mov     [r8 + upool.same], rax
    mov     [rdx], r8
    mov     r8, [r8 + upool.next]
    test    r8, r8
    jnz     .each
    call    pools_slots_free
    mov     eax, 1
.out:
    add     rsp, 8
    ret

; pools_slots_free: slots that no pool is in any more: freed, or where they are the worker's own, emptied for the next use.
;   In: rbx = worker, rdi = the slots. Clobbers the caller-saved registers.
align 16
pools_slots_free:
    lea     rax, [rbx + worker.pool_first]
    cmp     rdi, rax
    je      .own
    jmp     free wrt ..plt                  ; (a tail call)
.own:
    xor     eax, eax
    mov     ecx, 1 << HA_POOL_FIRST_BITS
    rep     stosq
    ret

; -----------------------------------------------------------------------------
; ha_pool_due: a pool is to be looked at when the turn ends (ha_pools_turn): once, however often it is said.
;   In: rdi = pool. Clobbers rax, rcx. Keeps the rest.
; -----------------------------------------------------------------------------
global ha_pool_due:function hidden (ha_pool_due.end - ha_pool_due)
align 16
ha_pool_due:
    cmp     dword [rdi + upool.due], 0
    jne     .out
    mov     dword [rdi + upool.due], 1
    mov     rax, [rdi + upool.worker]
    mov     rcx, [rax + worker.pools_due]
    mov     [rdi + upool.next_due], rcx
    mov     [rax + worker.pools_due], rdi
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_pool_drop: a worker's pool goes - off its list and out of its slot, then its block - and with it the pool's reference to its upstream,
;   which frees the upstream when it was the last (no owner left, no other worker's pool). Every connection of its is closed, and nothing
;   waits in it.
;   In: rdi = pool (on no list of the due any more, or its worker ends). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_pool_drop:function hidden (ha_pool_drop.end - ha_pool_drop)
align 16
ha_pool_drop:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     r12, rdi
    mov     rbx, [r12 + upool.worker]
    mov     r13, [r12 + upool.upstream]
    mov     rax, [r12 + upool.next]
    mov     rcx, [r12 + upool.prev]
    lea     rdx, [rbx + worker.pools]       ; what points at it: the list's head
    test    rcx, rcx
    jz      .linked
    lea     rdx, [rcx + upool.next]         ; or the one before it
.linked:
    mov     [rdx], rax
    test    rax, rax
    jz      .last
    mov     [rax + upool.prev], rcx
.last:
    POOL_SLOT rbx, r13
.scan:
    mov     rax, [rdx]                      ; (it is there)
    cmp     rax, r12
    je      .found
    lea     rdx, [rax + upool.same]
    jmp     .scan
.found:
    mov     rax, [r12 + upool.same]
    mov     [rdx], rax
    ; The worker's last: the slots that many pools at once needed go too.
    dec     dword [rbx + worker.pool_count]
    jnz     .block
    lea     rax, [rbx + worker.pool_first]
    mov     rdi, [rbx + worker.pool_slots]
    cmp     rdi, rax
    je      .block
    mov     [rbx + worker.pool_slots], rax
    mov     dword [rbx + worker.pool_shift], 64 - HA_POOL_FIRST_BITS
    call    free wrt ..plt
.block:
    mov     rdi, r12
    call    free wrt ..plt
    mov     rax, -1
    lock xadd [r13 + upstream.refs], rax    ; the pool's reference
    cmp     rax, 1
    jne     .out
    mov     rdi, r13                        ; it was the last: no owner, no other pool
    call    ha_upstream_free
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_pools_turn: the end of a worker's turn, for its pools: each one that is due is looked at. Requests that wait there are placed again when
;   their moment came. (Phase G2) One whose upstream no owner holds any more closes its idle connections - nothing can send to it again -,
;   (C3a) and its HTTP/2 connections as they empty (ha_uh2_stop); (C5) and so does one whose upstream is retired, but for the connections that
;   wait for a request: that one may still come. And one that has neither a connection nor a request that waits goes.
;   In: rdi = worker. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_pools_turn:function hidden (ha_pools_turn.end - ha_pools_turn)
align 16
ha_pools_turn:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; five pushes: aligned for the calls
    mov     rbx, rdi
    ; An upstream lost its last owner since this worker looked, or was retired: perhaps one of its own. (The reference went first, then the
    ; count: whoever sees the count sees that the reference is gone.)
    mov     rax, [ha_orphans]
    cmp     rax, [rbx + worker.orphans]
    je      .due
    mov     [rbx + worker.orphans], rax
    mov     r12, [rbx + worker.pools]
.look:
    test    r12, r12
    jz      .due
    mov     rax, [r12 + upool.upstream]
    cmp     dword [rax + upstream.retired], 0
    jne     .mark
    mov     rax, [rax + upstream.refs]
    shr     rax, 32
    jnz     .owned
.mark:
    mov     rdi, r12
    call    ha_pool_due
.owned:
    mov     r12, [r12 + upool.next]
    jmp     .look
.due:
    ; The marks are taken off all at once: what is marked from here on, by a done() among others, is for the next turn.
    mov     r12, [rbx + worker.pools_due]
    mov     qword [rbx + worker.pools_due], 0
.pool:
    test    r12, r12
    jz      .out
    mov     r13, [r12 + upool.next_due]     ; (first: the pool may go. Its mark stays while it is looked at: what happens to it in here is seen below)
    ; (Mutation testing: tried at every turn, whatever its moment, a request finds no more than it does then: time alone.)
    mov     rax, [r12 + upool.retry_at]
    test    rax, rax
    jz      .owner
    cmp     rax, [rbx + worker.now_ms]
    ja      .owner
    mov     rdi, r12
    call    ha_up_pool_tick
.owner:
    xor     r15d, r15d                      ; 1: no owner holds its upstream; 2: one does, and keeps no connection of it
    mov     rax, [r12 + upool.upstream]
    mov     rcx, [rax + upstream.refs]
    shr     rcx, 32
    jz      .orphan
    cmp     dword [rax + upstream.retired], 0
    je      .empty
    mov     r15d, 2
    jmp     .close
.orphan:
    mov     r15d, 1
    mov     rdi, r12
    call    ha_pin_close                    ; those that wait for a request, too: nobody can name one any more
.close:
    ; Its idle connections close now, as ha_up_stop closes them.
    xor     r14d, r14d                      ; the member
.member:
    mov     rax, [r12 + upool.upstream]
    cmp     r14d, [rax + upstream.member_count]
    jae     .empty
.idle:
    mov     rax, [r12 + upool.idle]
    mov     rdi, [rax + r14 * 8]
    test    rdi, rdi
    jz      .h2
    call    ha_up_close                     ; (unlinks it: the head moves on)
    jmp     .idle
.h2:
    ; (C3a) The member's HTTP/2 connections: each closed now when it carries nothing, else out of its slot to close once its streams end
    ; (ha_uh2_stop) - so the pool can empty, as with idle connections. (Step 3: a list with HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS;
    ; every stop takes its connection off it, so its first is the next.)
    mov     rax, [r12 + upool.h2]
    mov     rdi, [rax + r14 * 8]
    test    rdi, rdi
    jz      .next_member
    call    ha_uh2_stop
    jmp     .h2
.next_member:
    inc     r14d
    jmp     .member
.empty:
    ; No connection open - a request on its way keeps its own - and none waiting: it goes. But not while a post is on its way for a connection that
    ; the worker told of (idle.asm): what the two have said would never come right again, for the count is the upstream's and stays. (That post is an
    ; owner: without any, there is none.)
    cmp     qword [r12 + upool.waiting], 0
    jne     .stays
    cmp     dword [r12 + upool.told], 0
    je      .alone
    cmp     r15d, 1
    jne     .stays
.alone:
    mov     rax, [r12 + upool.upstream]
    mov     ecx, [rax + upstream.member_count]
    mov     rdx, [r12 + upool.open]
.open:
    dec     ecx
    js      .goes
    cmp     dword [rdx + rcx * 4], 0
    je      .open
.stays:
    ; Looked at again after the next turn while a request waits in it, or while it has no owner, or is retired, and a connection still carries
    ; something: that one idles in a later turn, and closes at its end.
    mov     dword [r12 + upool.due], 0
    cmp     qword [r12 + upool.retry_at], 0
    jne     .again
    test    r15d, r15d
    jz      .next
.again:
    mov     rdi, r12
    call    ha_pool_due
    jmp     .next
.goes:
    mov     rdi, r12
    call    ha_pool_drop
.next:
    mov     r12, r13
    jmp     .pool
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:
