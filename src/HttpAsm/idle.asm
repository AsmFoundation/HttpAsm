; =============================================================================
; idle.asm - (M5's client, C5) a posted request goes to a worker where a connection idles, when there is one.
;
; Each worker has connections of its own, and posts take the workers in turn. So a program that asked one request after the other opened a connection
; at every worker before it used the first one again, and one that asks less often than an idle connection lives, times the workers, found none, ever:
; each request had its handshakes. Here the workers say where something idles, and a post looks there before it takes its turn.
;
; How it fits the engine (upstream.asm), which calls in here:
;   - An upstream has a count for each worker (struc uidle): how many connections to it idle there that no post has gone for yet.
;   - A post takes one off the first count that has any, from its turn on, around the end (ha_idle_claim), and its record says so (UST_CLAIMED). So each
;     goes for a connection of its own, however many come at once, and none dials while something idles. Where nothing does, it takes its turn.
;   - A worker keeps for itself what it said (upool.told): what its count would be, had no post taken anything off it. A request whose post did ends that
;     claim when it arrives (ha_idle_posted), so one on its way is never taken for a connection that is still to be told of. The worker changes its
;     count by the difference between what idles and what it said, wherever there may be one (ha_idle_tell): when an answer is whole, before its caller
;     hears of it, for a program that asks one after the other posts its next request then (up_ending, ha_idle_soon); when a connection comes to idle
;     (up_idle) or closes (up_close); and when a request was placed (up_dispatch), which may have taken a connection that no post went for, or none -
;     again before its caller hears, where it got none and fails.
;   - The counts are made when the first posted request comes to a worker. The requests of a gateway stay on the worker that read them
;     (httpasm_exchange_send), and a server's only worker needs to tell nobody: neither has any.
;
; Why a count, and not one bit a worker, "something idles here": with a bit, posts that come at once all go for what may be one connection, or the worker
; says nothing while a request waits there, and posts dial beside connections that idle. Both were built and measured beside this (docs/DESIGN.md,
; section 7, "C5: a posted request goes where a connection idles").
;
; All of this is a hint. A wrong one - the server closed that connection meanwhile - costs the dial that the turn would have cost. Servers that share an
; upstream share its counts: a post to one may go for a connection of the other's worker of the same number, and dial there; what the two said stays
; right together.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

HA_IDLE_TRIES       equ 16      ; the looks a post has beyond one at each sixteen workers: at the first sixteen's other part, and again where others were faster
HA_IDLE_MOST        equ 127     ; the most one worker tells of: two servers that share an upstream find room for both in an octet

section .text

; -----------------------------------------------------------------------------
; ha_idle_claim: a post is about to take its turn: whether some worker has a connection for it.
;   In: rbx = server, rbp = upstream, r12 = the post's record (known to no other thread yet), eax = its turn (any number).
;   Out: eax = a number whose remainder by the workers' count is the worker to post to: one off whose count this took one, and the record says so
;   (UST_CLAIMED), or the turn as it came. Clobbers rcx, rdx, rsi, rdi, r8-r11, xmm0, xmm1.
; -----------------------------------------------------------------------------
global ha_idle_claim:function hidden (ha_idle_claim.end - ha_idle_claim)
align 16
ha_idle_claim:
    mov     r10, [rbp + upstream.idle]
    test    r10, r10
    jz      .out                            ; the server's only worker, or nothing posted has come to one yet
    mov     r11d, [rbx + server.worker_count]
    cmp     r11d, 1
    je      .out                            ; (the counts are another server's, which shares the upstream)
    mov     ecx, [r10 + uidle.count]
    cmp     r11d, ecx
    cmova   r11d, ecx                       ; (another's again: it has fewer workers)
    add     r11d, 15
    and     r11d, -16                       ; so many counts are looked at, sixteen at once
    add     r10, uidle.units
    ; Does anything idle anywhere? While requests are on their way over every connection there is: no, and that is all it costs them.
    pxor    xmm0, xmm0
    pxor    xmm1, xmm1
    mov     ecx, r11d
.any:
    por     xmm1, [r10 + rcx - 16]
    sub     ecx, 16
    jnz     .any
    pcmpeqb xmm1, xmm0
    pmovmskb ecx, xmm1
    xor     ecx, 0xFFFF
    jz      .out
    mov     r8d, eax                        ; the turn, for when it comes to nothing after all
    xor     edx, edx
    div     dword [rbx + server.worker_count]
    xor     ecx, ecx
    cmp     edx, r11d
    cmovae  edx, ecx                        ; (more workers than counts)
    mov     edi, edx
    and     edi, -16                        ; the sixteen among which is the worker whose turn it is
    mov     ecx, edx
    and     ecx, 15
    mov     esi, 0xFFFF
    shl     esi, cl                         ; of these, at first only that one and those after it
    mov     edx, r11d
    shr     edx, 4
    add     edx, HA_IDLE_TRIES
.look:
    movdqa  xmm1, [r10 + rdi]
    pcmpeqb xmm1, xmm0
    pmovmskb ecx, xmm1
    xor     ecx, 0xFFFF
    and     ecx, esi                        ; those with something
    jz      .next
    bsf     ecx, ecx
    add     ecx, edi                        ; its worker
    cmp     ecx, [rbx + server.worker_count]
    jae     .next                           ; none of this server's
    movzx   eax, byte [r10 + rcx]
.take:
    test    eax, eax
    jz      .again                          ; other posts were faster: the same sixteen once more
    lea     r9d, [rax - 1]
    lock cmpxchg [r10 + rcx], r9b           ; (al: what the count is, where another post or its worker changed it)
    jne     .take
    or      dword [r12 + usend.stream], UST_CLAIMED
    mov     eax, ecx
.out:
    ret
.next:
    mov     esi, 0xFFFF                     ; the sixteens after the first are looked at whole, and the first once more, at the end
    add     edi, 16
    xor     ecx, ecx
    cmp     edi, r11d
    cmove   edi, ecx
.again:
    dec     edx
    jnz     .look
    mov     eax, r8d
    ret
.end:

; -----------------------------------------------------------------------------
; ha_idle_posted: a posted request came to a pool. From the first one on its worker tells what idles there; and one that claimed a connection has
;   arrived for it.
;   In: rdi = pool, rsi = the request's record; both kept. Clobbers the other caller-saved registers.
; -----------------------------------------------------------------------------
global ha_idle_posted:function hidden (ha_idle_posted.end - ha_idle_posted)
align 16
ha_idle_posted:
    cmp     qword [rdi + upool.tells_at], 0
    je      .first                          ; (known once, it stays: asking again would find the same)
.known:
    test    dword [rsi + usend.stream], UST_CLAIMED
    jz      .out
    dec     dword [rdi + upool.told]        ; (below 0 where it claimed one of another server's: that one's stays as much too high)
    cmp     dword [rdi + upool.idle_all], 0
    je      ha_pool_due                     ; what it came for is gone, and the pool was perhaps kept for it alone: looked at when the turn ends (a tail call)
.out:
    ret
.first:
    mov     rax, [rdi + upool.worker]
    mov     rdx, [rax + worker.server]
    cmp     dword [rdx + server.worker_count], 1
    je      .out                            ; nobody looks anywhere: there is one worker
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, [rdi + upool.upstream]
    mov     rax, [r13 + upstream.idle]
    test    rax, rax
    jnz     .made                           ; (else this worker would make some too, and give them back below)
    ; The upstream's first: the counts, all 0, in cache lines of their own.
    mov     eax, [rdx + server.worker_count]
    add     eax, uidle.units + 63
    and     eax, -64
    sub     rsp, 16                         ; posix_memalign's answer, and the octets
    mov     [rsp + 8], rax
    mov     rdi, rsp
    mov     esi, 64
    mov     rdx, rax
    call    posix_memalign wrt ..plt
    mov     rdx, [rsp]                      ; (unset when it failed: not used then)
    mov     rcx, [rsp + 8]
    add     rsp, 16
    test    eax, eax
    jnz     .told                           ; no memory for a hint: the next request tries again
    mov     r8, rcx
    mov     rdi, rdx
    xor     eax, eax                        ; (all of rax: what the exchange below expects to find, too)
    rep     stosb
    sub     r8d, uidle.units
    mov     [rdx + uidle.count], r8d
    lock cmpxchg [r13 + upstream.idle], rdx
    je      .mine
    push    rax                             ; another worker's first request was faster: its counts are the upstream's
    sub     rsp, 8
    mov     rdi, rdx
    call    free wrt ..plt
    add     rsp, 8
    pop     rax
    jmp     .made
.mine:
    mov     rax, rdx
.made:
    mov     rcx, rax                        ; the counts
    mov     rax, [rbx + upool.worker]
    mov     rdx, [rax + worker.server]
    sub     rax, [rdx + server.workers]
    xor     edx, edx
    mov     r8d, worker_size
    div     r8                              ; the worker's number
    cmp     eax, [rcx + uidle.count]
    jae     .told                           ; (another server made them, which has fewer workers: nobody looks for this one)
    lea     rax, [rcx + rax + uidle.units]
    mov     [rbx + upool.tells_at], rax
.told:
    mov     rdi, rbx
    mov     rsi, r12
    pop     r13
    pop     r12
    pop     rbx
    jmp     .known
.end:

; -----------------------------------------------------------------------------
; ha_idle_tell: a pool's connections changed, or its requests: what idles for a post now, told where that is news.
; ha_idle_soon: the same with one more than idles: the one whose answer is whole, before the answer's caller hears of it.
;   In: rdi = pool. Clobbers rax, rcx, rdx, rsi. A leaf.
; -----------------------------------------------------------------------------
global ha_idle_soon:function hidden (ha_idle_soon.end - ha_idle_soon)
align 16
ha_idle_soon:
    mov     esi, 1
    jmp     ha_idle_tell.with
.end:

global ha_idle_tell:function hidden (ha_idle_tell.end - ha_idle_tell)
align 16
ha_idle_tell:
    xor     esi, esi
.with:
    mov     rdx, [rdi + upool.tells_at]
    test    rdx, rdx
    jz      .out                            ; nobody looks
    add     esi, [rdi + upool.idle_all]
    mov     eax, HA_IDLE_MOST
    cmp     esi, eax
    cmova   esi, eax
    xor     eax, eax
    cmp     [rdi + upool.waiting], rax
    cmovne  esi, eax                        ; requests wait here for a connection: what idles next is theirs
    sub     esi, [rdi + upool.told]
    jz      .out                            ; nothing new: where the request that claimed a connection took it, too
    js      .fewer
    add     [rdi + upool.told], esi
    mov     eax, esi
    lock add [rdx], al
.out:
    ret
.fewer:                                     ; so many less (esi, negative): taken back, but for those that posts have claimed, whose requests are on their way
    movzx   eax, byte [rdx]
.back:
    mov     ecx, eax
    add     ecx, esi
    jns     .left
    xor     ecx, ecx
.left:
    cmp     ecx, eax
    je      .out                            ; all of them are claimed: there is nothing to take back, and no line to ask for
    lock cmpxchg [rdx], cl
    jne     .back                           ; a post took one off meanwhile: al is what the count is
    sub     ecx, eax
    add     [rdi + upool.told], ecx
    ret
.end:
