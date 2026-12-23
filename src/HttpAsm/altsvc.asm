; =============================================================================
; altsvc.asm - (M5's client, C4c) where a raced member's HTTP/3 is, as its origin says it (RFC 7838; docs/DESIGN.md section 7,
; "C4c's design, Alt-Svc"): the Alt-Svc fields and HTTP/2's ALTSVC frames of its answers, read by the worker that gets them, one
; alternative a member kept for all the workers (struc uknown), and what a 421, a "clear", another network and a caller that
; resolved a host do to it. race.asm dials what is known here.
;
; A member's HTTP/3 has one target at a time: the alternative while it is fresh, else the member's own address. A failure is
; the target's, and HTTP/3 rests for upstream.quic_rest_ms after it - or until the origin names another endpoint. An origin says
; the same on every answer, also to a client whose network drops UDP, so naming the one that failed ends no rest.
;
; What is taken of a value: the first "h3" that is fresh still (its ma less the answer's Age, 30 days at most) and whose host is
; the origin's own - none named, or the name it goes by (alt_origin) -, at the member's address then; or another host's, when the
; caller resolves them (httpasm_upstream_options.on_alternative), at the address it gives. Whatever the endpoint, TLS sends the origin's
; name and judges the certificate by it: the reasonable assurance of RFC 7838 2.1. A value that names no such alternative
; forgets the one there was ("invalidates and replaces", 3); "clear" does, and HTTP/3 rests until an "h3" is named again; one
; that cannot be read changes nothing. Alt-Svc in a 421 is ignored (6).
;
; One small lock a member (uknown.lock), held for a few dozen instructions: at HTTP/3's dials and their ends, and when a
; connection hears a value it did not hear within the last second. No other request takes it. Its count tells an open
; HTTP/3 connection, which remembers it (uh2.known_at), that there is something to look at (race.asm's race_moved).
; =============================================================================
default rel
%include "httpasm.inc"
%include "h2/h2.inc"
%include "internal/driver.inc"
extern httpasm_xxh64                    ; (rdi = octets, rsi = their count, rdx = the seed) -> rax

HA_ALT_AGAIN_MS equ 1000                ; a connection reads a value it has just heard again after this: until then only its
                                        ; freshness could have moved
ALT_FRESH_MOST  equ 30 * 86400          ; the seconds an alternative is kept at most, .NET's: one that changed is found out
ALT_SPINS       equ 64                  ; looks at the lock before its holder - off its CPU, then - is given this one
ALT_HTTPS_PORT  equ 443

section .rodata
alt_https:      db "https://"
ALT_HTTPS_LENGTH equ $ - alt_https

section .text

; =============================================================================
; The lock, and where HTTP/3 is
; =============================================================================

; -----------------------------------------------------------------------------
; ha_known_lock: a member's knowledge is this thread's until ALT_RELEASE. Its holders are quick, so this spins; one the
;   scheduler took away gets the CPU (mutation testing: a wait that never gives it up only takes longer).
;   In: rdi = struc uknown. Clobbers rax, rcx, r11 (sched_yield's); keeps everything else.
; -----------------------------------------------------------------------------
global ha_known_lock:function hidden (ha_known_lock.end - ha_known_lock)
align 16
ha_known_lock:
    mov     ecx, ALT_SPINS
.look:
    lock bts dword [rdi + uknown.lock], 0
    jnc     .taken
    pause
    dec     ecx
    jnz     .look
    mov     eax, SYS_sched_yield
    syscall
    jmp     ha_known_lock
.taken:
    ret
.end:

; ALT_RELEASE known, reg32: gives the lock back; reg = 1: something changed that open HTTP/3 connections have to look at (the
; count above the lock's bit moves on), 0: nothing did. No lock prefix: others only ever set the bit, which is set. Clobbers reg.
; (Mutation testing: a count that moves for nothing, one a dial does not note, one a look does not: each costs an open connection a
; look at its next request, which finds nothing. What must not happen is the other way round: a change that no count tells.)
%macro ALT_RELEASE 2
    lea     %2, [%2 * 2 - 1]
    add     [%1 + uknown.lock], %2
%endmacro

; -----------------------------------------------------------------------------
; ha_alt_target: where a raced member's HTTP/3 is now: the alternative while it is fresh, else its own address.
;   In: rdi = upstream, esi = member, rdx = now (worker.now_ms), the lock held. Out: rax = struc uknown, rcx = the endpoint
;   (struc httpasm_address), good for as long as the lock is held. A leaf: clobbers nothing else.
; -----------------------------------------------------------------------------
global ha_alt_target:function hidden (ha_alt_target.end - ha_alt_target)
align 16
ha_alt_target:
    imul    eax, esi, uknown_size
    add     rax, [rdi + upstream.known]
    lea     rcx, [rax + uknown.alt + alt_service.endpoint]
    cmp     rdx, [rax + uknown.alt + alt_service.until]
    jb      .out
    imul    ecx, esi, httpasm_upstream_member_size
    add     rcx, [rdi + upstream.members]
.out:
    ret
.end:
    times -(httpasm_upstream_member.address != 0) db 0  ; (an assembly-time check: a member is its address first)

; -----------------------------------------------------------------------------
; ha_alt_dial: where a raced member's HTTP/3 is dialled now, for the connection that dials it (uh3.asm's ha_uh3_dial: not for one more
;   beside a full one, which goes where that one is). (C4d) A dial after a rest - none comes here during one (race.asm) - finds out for
;   every worker whether it is over: it goes on for the others until this one opened.
;   In: rdi = pool, esi = member, rdx = the connection's block (struc uh3). Out: its path's remote endpoint, its Alt-Used value
;   (none for the member's own address) and the count it saw (uh2.known_at). Clobbers rax, rcx, rdx, rsi, rdi, r8-r11.
; -----------------------------------------------------------------------------
global ha_alt_dial:function hidden (ha_alt_dial.end - ha_alt_dial)
align 16
ha_alt_dial:
    mov     r9, rdx
    mov     r8, [rdi + upool.worker]
    mov     r8, [r8 + worker.now_ms]
    mov     r10, [rdi + upool.upstream]
    imul    edi, esi, uknown_size
    add     rdi, [r10 + upstream.known]
    call    ha_known_lock                   ; (r11 and rax, rcx alone)
    mov     rdi, r10
    mov     rdx, r8
    call    ha_alt_target
    cmp     qword [rax + uknown.until], 0
    je      .count
    mov     r11, r9
    mov     r9, r10
    mov     r10, rax
    call    alt_rest                        ; (r10, rcx, rdx, r9) as if it had failed there already
    mov     rax, r10
    mov     r9, r11
.count:
    mov     edx, [rax + uknown.lock]
    and     edx, ~1
    mov     [r9 + uh2.known_at], edx
    mov     r8, rax
    mov     rdx, rcx
    mov     rsi, rcx
    lea     rdi, [r9 + uh3.path + httpasm_quic_path.remote]
    mov     ecx, httpasm_address_size
    rep     movsb
    call    alt_name
    xor     edx, edx
    ALT_RELEASE r8, edx
    ret
.end:

; alt_name: what a connection's requests say of the service they go to (Alt-Used): the alternative's name, or nothing over the
; member's own address, which is no alternative. In: r8 = struc uknown, held, rdx = the target (ha_alt_target's), r9 = the
; connection's block. Clobbers rcx, rdx, rsi, rdi.
align 16
alt_name:
    lea     rsi, [r8 + uknown.alt + alt_service.endpoint]
    xor     ecx, ecx
    cmp     rdx, rsi
    cmove   ecx, [r8 + uknown.alt + alt_service.used_length]
    mov     [r9 + uh3.alt_used_length], ecx
    lea     rsi, [r8 + uknown.alt + alt_service.used]
    lea     rdi, [r9 + uh3.alt_used]
    rep     movsb
    ret

; -----------------------------------------------------------------------------
; ha_alt_look: what changed since an open HTTP/3 connection of a raced member's last looked (uh2.known_at is not the count any
;   more). A failure's rest says nothing to a connection that is open, wherever it leads: it goes on, and looks again when
;   something else changes. One that is where HTTP/3 is may be so by another name now, which its requests say from here on.
;   In: rdi = conn. Out: eax = 0: it goes on; 1: the origin said "clear"; 2: HTTP/3 is at another endpoint now, and may be
;   dialled there. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_alt_look:function hidden (ha_alt_look.end - ha_alt_look)
align 16
ha_alt_look:
    push    rbx                             ; one push: aligned for the calls
    mov     rbx, rdi
    call    alt_enter                       ; r10 = the knowledge, held; rcx = the target; rdx = now
    mov     r11, [rbx + UPX + upx.h2]
    cmp     rdx, [r10 + uknown.until]
    jae     .target
    mov     esi, 1
    cmp     word [r10 + uknown.failed + httpasm_address.family], 0
    je      .out
    jmp     .goes_on
.target:
    mov     esi, 2
    HA_ENDPOINTS_DIFFER rcx, r11 + uh3.path + httpasm_quic_path.remote
    jnz     .out
    mov     rdx, rcx
    mov     r8, r10
    mov     r9, r11
    call    alt_name
.goes_on:
    mov     eax, [r10 + uknown.lock]
    and     eax, ~1
    mov     [r11 + uh2.known_at], eax
    xor     esi, esi
.out:
    xor     edx, edx
    ALT_RELEASE r10, edx
    mov     eax, esi
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_alt_opened: an HTTP/3 connection's handshake ended well: it works at that endpoint, and how long it took is remembered for
;   the next dial there. An endpoint that is the target no more says nothing of it; and a "clear" that came meanwhile stands: the
;   connection finds it at its next request.
;   In: rdi = conn. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_alt_opened:function hidden (ha_alt_opened.end - ha_alt_opened)
align 16
ha_alt_opened:
    push    rbx                             ; one push: aligned for the calls
    mov     rbx, rdi
    call    alt_enter                       ; r10 = the knowledge, held; rcx = the target; rdx = now
    mov     r11, [rbx + UPX + upx.h2]
    HA_ENDPOINTS_DIFFER rcx, r11 + uh3.path + httpasm_quic_path.remote
    jnz     .out
    cmp     rdx, [r10 + uknown.until]
    jae     .works
    cmp     word [r10 + uknown.failed + httpasm_address.family], 0
    je      .out
.works:
    sub     rdx, [rbx + UPX + upx.born_ms]
    inc     edx                             ; (at least 1: it worked)
    mov     [r10 + uknown.took], edx
    mov     qword [r10 + uknown.until], 0
.out:
    xor     edx, edx
    ALT_RELEASE r10, edx
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_alt_failed: an HTTP/3 connection failed, or could not be made: HTTP/3 rests for upstream.quic_rest_ms, on every worker, if
;   it was the target's.
;   In: rdi = pool, esi = member, rdx = the connection, or 0: the target's dial failed at once.
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_alt_failed:function hidden (ha_alt_failed.end - ha_alt_failed)
align 16
ha_alt_failed:
    push    rbx                             ; one push: aligned for the calls
    mov     rbx, rdx
    call    alt_enter.member                ; r10, rcx, rdx; r9 = the upstream
    test    rbx, rbx
    jz      .rests
    mov     r11, [rbx + UPX + upx.h2]
    HA_ENDPOINTS_DIFFER rcx, r11 + uh3.path + httpasm_quic_path.remote
    jnz     .out                            ; an address the member's HTTP/3 has left
.rests:
    call    alt_rest
.out:
    xor     edx, edx
    ALT_RELEASE r10, edx
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_alt_misdirected: a 421 (Misdirected Request) came over HTTP/3 (RFC 7838 6; RFC 9110 15.5.20): the server there does not speak
;   for the origin. The alternative is forgotten when it was one, HTTP/3 rests, and the connection takes no new request.
;   In: rdi = conn (HTTP/3, in its own turn). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_alt_misdirected:function hidden (ha_alt_misdirected.end - ha_alt_misdirected)
align 16
ha_alt_misdirected:
    push    rbx                             ; one push: aligned for the calls
    mov     rbx, rdi
    call    alt_enter                       ; r10, rcx, rdx; r9
    mov     r11, [rbx + UPX + upx.h2]
    lea     rcx, [r11 + uh3.path + httpasm_quic_path.remote]    ; (the target or not: this one is what failed)
    HA_ENDPOINTS_DIFFER rcx, r10 + uknown.alt + alt_service.endpoint
    jnz     .rests
    mov     qword [r10 + uknown.alt + alt_service.until], 0
.rests:
    call    alt_rest
    xor     edx, edx
    ALT_RELEASE r10, edx
    mov     rdi, rbx
    pop     rbx
    jmp     ha_uh2_stop                     ; (a tail call)
.end:

; alt_rest: HTTP/3 rests, for this endpoint's failure. In: r10 = the knowledge, held, rcx = the endpoint, rdx = now, r9 = the
; upstream. Clobbers rax, rdx.
align 16
alt_rest:
    mov     eax, [r9 + upstream.quic_rest_ms]
    add     rdx, rax
    mov     [r10 + uknown.until], rdx
    mov     dword [r10 + uknown.took], 0
    movdqu  xmm0, [rcx]
    mov     rax, [rcx + 16]
    movdqu  [r10 + uknown.failed], xmm0
    mov     [r10 + uknown.failed + 16], rax
    ret

; alt_enter: takes a member's knowledge and says where its HTTP/3 is. In: rdi = one of its connections; at .member rdi = pool,
; esi = member. Out: r10 = struc uknown, its lock held, rcx = the target (ha_alt_target's), rdx = now, r9 = the upstream. Clobbers
; rax, rsi, rdi, r11.
align 16
alt_enter:
    mov     esi, [rdi + UPX + upx.member]
    mov     rdi, [rdi + UPX + upx.pool]
.member:
    mov     r9, [rdi + upool.upstream]
    mov     rdx, [rdi + upool.worker]
    mov     rdx, [rdx + worker.now_ms]
    imul    edi, esi, uknown_size
    add     rdi, [r9 + upstream.known]
    mov     r10, rdi
    call    ha_known_lock
    mov     rdi, r9
    jmp     ha_alt_target                   ; (a tail call)

; =============================================================================
; What an answer says
; =============================================================================

; -----------------------------------------------------------------------------
; ha_alt_heard: a final answer of a raced member's: its Alt-Svc fields, if it has any - what most answers of an origin with
;   HTTP/3 have, the same each time, so a connection that heard these octets within HA_ALT_AGAIN_MS stops at their hash.
;   In: rdi = conn, rsi = the head (struc httpasm_response_head, its records there still).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_alt_heard:function hidden (ha_alt_heard.end - ha_alt_heard)
align 16
ha_alt_heard:
    cmp     word [rsi + httpasm_response_head.status], 421
    je      .out                            ; "An Alt-Svc header field in a 421 (Misdirected Request) response MUST be ignored"
    mov     edx, [rsi + httpasm_response_head.field_count]
    mov     rsi, [rsi + httpasm_response_head.fields]
    mov     ecx, edx
    mov     rax, rsi
.look:
    dec     ecx
    js      .out                            ; none
    cmp     word [rax + httpasm_field.id], HA_FIELD_ALT_SVC
    lea     rax, [rax + httpasm_field_size]
    jne     .look
    jmp     alt_learn                       ; (a tail call)
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; alt_learn: the Alt-Svc values among some records - an answer's fields, or the one an ALTSVC frame carries - made the member's
;   knowledge. Several fields are one list, in their order; a malformed member ends its own field alone.
;   In: rdi = conn, rsi = the records, edx = their count (one of them Alt-Svc at least).
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
AL_CHOSEN   equ 0                               ; httpasm_alt_svc: the alternative taken
AL_NEXT     equ AL_CHOSEN + httpasm_alt_svc_size    ; those after it, read only for a "clear" among them
AL_NEW      equ AL_NEXT + httpasm_alt_svc_size  ; alt_service: what is kept of it
AL_OFFSET   equ (AL_NEW + alt_service_size + 7) & ~7    ; httpasm_alt_svc_next's place in the value
AL_RECORDS  equ AL_OFFSET + 8
AL_COUNT    equ AL_RECORDS + 8
AL_AGE      equ AL_COUNT + 4                    ; the answer's Age, seconds
AL_FRAME    equ ((AL_AGE + 4 + 15) & ~15) + 8   ; six pushes + this: aligned for the calls
    times -((48 + 8 + AL_FRAME) % 16 != 0) db 0 ; (an assembly-time check: emits nothing)
ALT_READ    equ 1                               ; ebp: a whole alternative was read
ALT_CHOSEN  equ 2                               ;      one was taken
ALT_OTHER   equ 4                               ;      ... of another host
align 16
alt_learn:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, AL_FRAME
    mov     rbx, rdi
    mov     r15, [rbx + UPX + upx.pool]
    mov     r15, [r15 + upool.upstream]
    mov     r12, rsi
    mov     r13d, edx
    mov     [rsp + AL_RECORDS], rsi
    mov     [rsp + AL_COUNT], edx
    ; The values' hash, and the answer's age beside it.
    xor     r14d, r14d
    mov     dword [rsp + AL_AGE], 0
.hash:
    movzx   eax, word [r12 + httpasm_field.id]
    cmp     eax, HA_FIELD_AGE
    je      .age
    cmp     eax, HA_FIELD_ALT_SVC
    jne     .hash_next
    mov     rdi, [r12 + httpasm_field.value]
    mov     esi, [r12 + httpasm_field.value_length]
    mov     rdx, r14
    call    httpasm_xxh64
    mov     r14, rax
.hash_next:
    add     r12, httpasm_field_size
    dec     r13d
    jnz     .hash
    mov     rax, [rbx + conn.worker]
    mov     rax, [rax + worker.now_ms]
    cmp     r14, [rbx + UPX + upx.alt_hash]
    jne     .new
    mov     rcx, rax
    sub     rcx, [rbx + UPX + upx.alt_ms]
    cmp     rcx, HA_ALT_AGAIN_MS
    jb      .out
.new:
    mov     [rbx + UPX + upx.alt_hash], r14
    mov     [rbx + UPX + upx.alt_ms], rax
    mov     r12, [rsp + AL_RECORDS]
    xor     ebp, ebp
    lea     r14, [rsp + AL_CHOSEN]          ; where the next alternative is read to
.field:
    cmp     word [r12 + httpasm_field.id], HA_FIELD_ALT_SVC
    jne     .field_next
    mov     qword [rsp + AL_OFFSET], 0
.alternative:
    mov     rdi, [r12 + httpasm_field.value]
    mov     esi, [r12 + httpasm_field.value_length]
    lea     rdx, [rsp + AL_OFFSET]
    mov     rcx, r14
    call    httpasm_alt_svc_next
    cmp     eax, 1
    jl      .field_next                     ; the value's end, or a malformed member: what came before it stands
    jg      .clear
    or      ebp, ALT_READ
    test    ebp, ALT_CHOSEN
    jnz     .alternative
    cmp     byte [r14 + httpasm_alt_svc.protocol_length], 2
    jne     .alternative
    cmp     word [r14 + httpasm_alt_svc.protocol], 'h3'
    jne     .alternative
    mov     eax, [r14 + httpasm_alt_svc.max_age]
    sub     eax, [rsp + AL_AGE]
    jbe     .alternative                    ; its time is over
    mov     ecx, ALT_FRESH_MOST
    cmp     eax, ecx
    cmova   eax, ecx
    mov     [r14 + httpasm_alt_svc.max_age], eax
    ; The origin's own host, or another?
    movzx   ecx, byte [r14 + httpasm_alt_svc.host_length]
    test    ecx, ecx
    jz      .own
    mov     rax, r15
    call    alt_origin                      ; rsi, edx (0, a length no host named here has: it has none)
    cmp     ecx, edx
    jne     .another
    lea     rdi, [r14 + httpasm_alt_svc.host]
    call    ha_ieq
    test    eax, eax
    jnz     .own
.another:
    cmp     qword [r15 + upstream.on_alternative], 0
    je      .alternative                    ; no one resolves it: the next one, perhaps
    or      ebp, ALT_OTHER
.own:
    or      ebp, ALT_CHOSEN
    lea     r14, [rsp + AL_NEXT]
    jmp     .alternative
.age:
    ; delta-seconds (RFC 9111 1.2.2), 2^31 at most; anything else is no age.
    mov     rsi, [r12 + httpasm_field.value]
    mov     ecx, [r12 + httpasm_field.value_length]
    xor     eax, eax
    mov     edi, 0x80000000
.age_digit:
    test    ecx, ecx
    jz      .age_read
    movzx   edx, byte [rsi]
    sub     edx, '0'
    cmp     edx, 9
    ja      .hash_next
    lea     rax, [rax + rax * 4]
    lea     rax, [rdx + rax * 2]
    cmp     rax, rdi
    cmova   rax, rdi
    inc     rsi
    dec     ecx
    jmp     .age_digit
.age_read:
    mov     [rsp + AL_AGE], eax
    jmp     .hash_next
.field_next:
    add     r12, httpasm_field_size
    dec     dword [rsp + AL_COUNT]
    jnz     .field
    ; The value read whole: what it makes known.
    test    ebp, ebp
    jz      .out                            ; nothing of it could be read: as if it had not come
    test    ebp, ALT_CHOSEN
    jz      .forget
    lea     r12, [rsp + AL_CHOSEN]
    mov     rax, [rbx + conn.worker]
    mov     rax, [rax + worker.now_ms]
    mov     ecx, [r12 + httpasm_alt_svc.max_age]
    imul    rcx, rcx, 1000
    add     rcx, rax
    mov     [rsp + AL_NEW + alt_service.until], rcx
    movzx   ecx, byte [r12 + httpasm_alt_svc.persist]
    mov     [rsp + AL_NEW + alt_service.persist], ecx
    lea     rdi, [rsp + AL_NEW + alt_service.used]
    lea     rsi, [r12 + httpasm_alt_svc.host]
    movzx   edx, byte [r12 + httpasm_alt_svc.host_length]
    test    ebp, ALT_OTHER
    jnz     .text
    ; The origin's own host, by the name it goes by (none: no Alt-Used), at the member's address.
    mov     rax, r15
    call    alt_origin
.text:
    movzx   ecx, word [r12 + httpasm_alt_svc.port]
    call    alt_text
    mov     [rsp + AL_NEW + alt_service.used_length], eax
    test    ebp, ALT_OTHER
    jnz     .other
    imul    ecx, [rbx + UPX + upx.member], httpasm_upstream_member_size
    add     rcx, [r15 + upstream.members]
    movdqu  xmm0, [rcx]
    mov     rdx, [rcx + 16]
    movdqu  [rsp + AL_NEW + alt_service.endpoint], xmm0
    mov     [rsp + AL_NEW + alt_service.endpoint + 16], rdx
    movzx   eax, word [r12 + httpasm_alt_svc.port]
    mov     [rsp + AL_NEW + alt_service.endpoint + httpasm_address.port], ax
    mov     rdi, r15
    mov     esi, [rbx + UPX + upx.member]
    lea     rdx, [rsp + AL_NEW]
    mov     rcx, [rbx + conn.worker]
    mov     rcx, [rcx + worker.now_ms]
    call    alt_set
    jmp     .out
.other:
    ; Another host. The one that is known already - its text is the same - is fresh again; else the caller is told, and what
    ; there was is no longer said.
    mov     rdi, rbx
    call    alt_enter                       ; r10, rcx, rdx = now; r9
    lea     rdi, [r10 + uknown.alt]
    cmp     rdx, [rdi + alt_service.until]
    jae     .tell
    mov     ecx, [rdi + alt_service.used_length]
    cmp     ecx, [rsp + AL_NEW + alt_service.used_length]
    jne     .tell
    lea     r11, [rdi + alt_service.until]
    lea     rdi, [rdi + alt_service.used]
    lea     rsi, [rsp + AL_NEW + alt_service.used]
    repe    cmpsb
    jne     .tell
    mov     rax, [rsp + AL_NEW + alt_service.until]
    mov     [r11], rax
    mov     eax, [rsp + AL_NEW + alt_service.persist]
    mov     [r10 + uknown.alt + alt_service.persist], eax
    xor     edx, edx
    ALT_RELEASE r10, edx
    jmp     .out
.tell:
    call    alt_drop                        ; (r10, rdx) the lock is given back
    mov     rdi, [r15 + upstream.alternative_context]
    mov     rsi, r15
    mov     edx, [rbx + UPX + upx.member]
    mov     rcx, r12
    call    [r15 + upstream.on_alternative]
    jmp     .out
.forget:
    mov     rdi, rbx
    call    alt_enter
    call    alt_drop
    jmp     .out
.clear:
    ; "The origin requests all alternatives for that origin to be invalidated": HTTP/3 rests too, no endpoint named as what
    ; failed, so that any "h3" the origin names later ends that. Said again, it only rests longer.
    mov     rdi, rbx
    call    alt_enter
    mov     eax, [r9 + upstream.quic_rest_ms]
    add     rdx, rax
    mov     [r10 + uknown.until], rdx
    xor     eax, eax
    mov     [r10 + uknown.took], eax
    mov     [r10 + uknown.alt + alt_service.until], rax
    mov     [r10 + uknown.failed], rax
    mov     [r10 + uknown.failed + 8], rax
    mov     [r10 + uknown.failed + 16], rax
    inc     eax                             ; (said again too: no HTTP/3 connection is open then that would look for nothing)
    ALT_RELEASE r10, eax
.out:
    add     rsp, AL_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; alt_drop: the member's alternative is forgotten, and its lock given back. In: r10 = the knowledge, held, rdx = now. Clobbers
; rax, rdx.
align 16
alt_drop:
    xor     eax, eax
    cmp     rdx, [r10 + uknown.alt + alt_service.until]
    setb    al                              ; 1: it was fresh, so HTTP/3 is elsewhere now
    mov     qword [r10 + uknown.alt + alt_service.until], 0
    test    eax, eax
    jz      .same
    mov     dword [r10 + uknown.took], 0    ; (another endpoint's)
.same:
    ALT_RELEASE r10, eax
    ret

; -----------------------------------------------------------------------------
; alt_set: the member's HTTP/3 is at an endpoint the origin names, for as long as it says.
;   In: rdi = upstream, esi = member, rdx = struc alt_service (its endpoint's unused octets zero), rcx = now.
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
alt_set:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, rdx
    mov     r13, rcx
    imul    edi, esi, uknown_size
    add     rdi, [rbx + upstream.known]
    call    ha_known_lock
    mov     rdi, rbx
    mov     rdx, r13
    call    ha_alt_target                   ; rax = the knowledge, rcx = where it was until now
    mov     r10, rax
    mov     r13d, esi                       ; the member (the time was asked for)
    xor     r11d, r11d
    HA_ENDPOINTS_DIFFER rcx, r12 + alt_service.endpoint
    setnz   r11b                            ; 1: another place
    mov     r9d, r11d                       ; 1: open connections have to look: for that, or
    jnz     .named                          ; (the moves keep the flags)
    mov     ecx, [r12 + alt_service.used_length]
    cmp     ecx, [r10 + uknown.alt + alt_service.used_length]
    jne     .renamed
    lea     rsi, [r12 + alt_service.used]
    lea     rdi, [r10 + uknown.alt + alt_service.used]
    repe    cmpsb
    je      .named
.renamed:
    mov     r9d, 1                          ; for the same place's other name
.named:
    ; Its own address needs no alternative: whatever there was is replaced.
    imul    ecx, r13d, httpasm_upstream_member_size
    add     rcx, [rbx + upstream.members]
    mov     qword [r10 + uknown.alt + alt_service.until], 0
    HA_ENDPOINTS_DIFFER rcx, r12 + alt_service.endpoint
    jz      .kept
    mov     rsi, r12
    lea     rdi, [r10 + uknown.alt]
    mov     ecx, alt_service_size / 8
    rep     movsq
.kept:
    ; HTTP/3's rest was another endpoint's: over.
    cmp     qword [r10 + uknown.until], 0
    je      .rested
    HA_ENDPOINTS_DIFFER r10 + uknown.failed, r12 + alt_service.endpoint
    jz      .rested                         ; the one that failed, named again
    mov     qword [r10 + uknown.until], 0
    mov     r9d, 1                          ; or for the rest's end
.rested:
    test    r11d, r11d
    jz      .same
    mov     dword [r10 + uknown.took], 0    ; (another endpoint's; a rest began with none)
.same:
    ALT_RELEASE r10, r9d
    pop     r13
    pop     r12
    pop     rbx
    ret
    times -(alt_service_size % 8 != 0) db 0 ; (an assembly-time check: emits nothing)

; alt_origin: the name a member's origin goes by, a uri-host: what its certificate is judged by, the URI's host as the caller gave
; it (httpasm_tls13_client_options.identity), or TLS's server name where that is both. In: rax = upstream. Out: rsi = its octets, edx =
; their count; 0: none - no options, no name in them, or an IPv6 address without the brackets a uri-host has. Clobbers rax, r8.
align 16
alt_origin:
    xor     edx, edx
    mov     rax, [rax + upstream.tls_options]
    test    rax, rax
    jz      .out
    mov     rsi, [rax + httpasm_tls13_client_options.server_name]
    mov     edx, [rax + httpasm_tls13_client_options.server_name_length]
    mov     r8d, [rax + httpasm_tls13_client_options.identity_length]
    test    r8d, r8d
    jz      .out
    mov     rsi, [rax + httpasm_tls13_client_options.identity]
    mov     edx, r8d
    cmp     byte [rsi], '['
    je      .out
.octet:
    cmp     byte [rsi + r8 - 1], ':'
    je      .bare
    dec     r8d
    jnz     .octet
.out:
    ret
.bare:
    xor     edx, edx
    ret

; -----------------------------------------------------------------------------
; alt_text: an alternative as Alt-Used names it (RFC 7838 5: uri-host [ ":" port ]), https's own port left out.
;   In: rdi = where (HA_ALT_USED octets), rsi = the host, edx = its octets (255 at most; 0: no host, no text), ecx = the port.
;   Out: eax = the text's octets. Clobbers rcx, rdx, rsi, rdi, r8, r9.
; -----------------------------------------------------------------------------
align 16
alt_text:
    mov     r8, rdi
    mov     eax, ecx
    mov     ecx, edx
    test    edx, edx
    jz      .out
    rep     movsb
    cmp     eax, ALT_HTTPS_PORT
    je      .out
    ; The digits, last first, into a register that holds them in the order they are written, ":" before them.
    xor     r9d, r9d
    mov     esi, 10
    mov     ecx, 1
.digit:
    xor     edx, edx
    div     esi
    shl     r9, 8
    lea     r9, [r9 + rdx + '0']
    inc     ecx
    test    eax, eax
    jnz     .digit
    shl     r9, 8
    or      r9, ':'
    mov     [rdi], r9                       ; (eight octets: 255 and these are within HA_ALT_USED)
    add     rdi, rcx
.out:
    mov     rax, rdi
    sub     rax, r8
    ret
    times -(HA_ALT_USED < 255 + 8) db 0     ; (an assembly-time check: emits nothing)

; -----------------------------------------------------------------------------
; ha_alt_frame: HTTP/2's ALTSVC frame on a raced member's connection (RFC 7838 4): Origin-Len (16), Origin, and the field's
;   value. Heard when it speaks for the origin the member serves: on stream 0 it names it - "https://", the name it goes by
;   (alt_origin), the member's port unless it is 443 -, on a request's stream it names none. Any other is ignored, a frame too short
;   for what it declares too: an extension's frame is no reason to end a connection.
;   In: rbx = conn, r12 = its block, rdi = the payload, esi = its octets, edx = the stream.
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
AF_RECORD   equ 0                               ; the field it stands for
AF_ORIGIN   equ AF_RECORD + httpasm_field_size  ; the origin as we would write it
AF_FRAME    equ ((AF_ORIGIN + ALT_HTTPS_LENGTH + HA_ALT_USED + 15) & ~15) + 8  ; two pushes + this: aligned for the calls
    times -((16 + 8 + AF_FRAME) % 16 != 0) db 0 ; (an assembly-time check: emits nothing)
global ha_alt_frame:function hidden (ha_alt_frame.end - ha_alt_frame)
align 16
ha_alt_frame:
    push    r13
    push    r14
    sub     rsp, AF_FRAME
    mov     r13, rdi
    cmp     esi, 2                          ; (mutation testing: the check below refuses these too; this one keeps the read of the
    jb      .out                            ; length inside the frame)
    movzx   r14d, word [r13]
    rol     r14w, 8                         ; the Origin's octets
    lea     eax, [r14 + 2]
    sub     esi, eax
    jb      .out                            ; more than there are
    lea     rcx, [r13 + rax]
    mov     [rsp + AF_RECORD + httpasm_field.value], rcx
    mov     [rsp + AF_RECORD + httpasm_field.value_length], esi
    mov     word [rsp + AF_RECORD + httpasm_field.id], HA_FIELD_ALT_SVC
    test    edx, edx
    jz      .connection
    ; On a stream: its request's origin, which every request of the member's has.
    test    r14d, r14d
    jnz     .out                            ; "... containing non-empty "Origin" information is invalid and MUST be ignored"
    mov     edi, edx
    call    ha_uh2_find
    test    rax, rax
    jz      .out                            ; no request of ours that waits for its answer
    jmp     .heard
.connection:
    ; Ours is what the certificate was judged by: any other this connection may not speak for.
    mov     rcx, [rbx + UPX + upx.pool]
    mov     rcx, [rcx + upool.upstream]
    mov     rax, rcx
    call    alt_origin                      ; rsi, edx (keeps rcx)
    test    edx, edx
    jz      .out
    imul    eax, [rbx + UPX + upx.member], httpasm_upstream_member_size
    mov     rcx, [rcx + upstream.members]
    add     rcx, rax
    movzx   ecx, word [rcx + httpasm_address.port]
    mov     rax, [rel alt_https]
    mov     [rsp + AF_ORIGIN], rax
    lea     rdi, [rsp + AF_ORIGIN + ALT_HTTPS_LENGTH]
    call    alt_text
    lea     ecx, [rax + ALT_HTTPS_LENGTH]
    cmp     ecx, r14d
    jne     .out                            ; (an empty one among them: "invalid and MUST be ignored")
    lea     rdi, [rsp + AF_ORIGIN]
    lea     rsi, [r13 + 2]
    call    ha_ieq
    test    eax, eax
    jz      .out
.heard:
    mov     rdi, rbx
    lea     rsi, [rsp + AF_RECORD]
    mov     edx, 1
    call    alt_learn
.out:
    add     rsp, AF_FRAME
    pop     r14
    pop     r13
    ret
.end:
    times -(ALT_HTTPS_LENGTH != 8) db 0     ; (an assembly-time check: it goes as one quadword)

; =============================================================================
; What a caller says
; =============================================================================

; alt_raced: a member a caller names, if it is raced. In: rdi = upstream, esi = member. Out: CF clear, or set: it is not, or there is
; none of that number. Clobbers rax, rcx.
align 16
alt_raced:
    cmp     esi, [rdi + upstream.member_count]
    jae     .no
    imul    eax, esi, httpasm_upstream_member_size
    mov     rcx, [rdi + upstream.members]
    mov     eax, [rcx + rax + httpasm_upstream_member.flags]
    not     eax
    test    eax, HTTPASM_UPSTREAM_MEMBER_TLS | HTTPASM_UPSTREAM_MEMBER_H3
    jnz     .no
    ret                                     ; (test cleared CF)
.no:
    stc
    ret

; -----------------------------------------------------------------------------
; int httpasm_upstream_alternative(httpasm_upstream *upstream, uint32_t member, const httpasm_alt_svc *alternative,
;                                  const httpasm_address *address)
;   (httpasm.h) From any thread. Out: eax = 0, or -EINVAL.
; -----------------------------------------------------------------------------
AS_NEW      equ 0                               ; alt_service
AS_FRAME    equ (alt_service_size + 15) & ~15   ; five pushes + this: aligned for the calls
    times -((40 + 8 + AS_FRAME) % 16 != 0) db 0 ; (an assembly-time check: emits nothing)
global httpasm_upstream_alternative:function (httpasm_upstream_alternative.end - httpasm_upstream_alternative)
align 16
httpasm_upstream_alternative:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, AS_FRAME
    mov     rbx, rdi
    mov     r12d, esi
    mov     r13, rdx
    mov     r14, rcx
    test    rdi, rdi
    jz      .invalid
    call    alt_raced
    jc      .invalid
    call    ha_monotonic_ms
    mov     r15, rax
    test    r13, r13
    jz      .forget
    test    r14, r14
    jz      .invalid
    ; HTTP/3's alone, at an endpoint of a family this library dials.
    cmp     byte [r13 + httpasm_alt_svc.protocol_length], 2
    jne     .invalid
    cmp     word [r13 + httpasm_alt_svc.protocol], 'h3'
    jne     .invalid
    movzx   ecx, word [r14 + httpasm_address.port]
    test    ecx, ecx
    jz      .invalid
    cmp     word [r14 + httpasm_address.family], AF_INET
    je      .four
    cmp     word [r14 + httpasm_address.family], AF_INET6
    jne     .invalid
    movdqu  xmm0, [r14]
    mov     rax, [r14 + 16]
    jmp     .endpoint
.four:
    ; (its other octets the caller may have left as they were: zeros in ours, so that two endpoints compare whole)
    mov     eax, [r14 + httpasm_address.address]
    movq    xmm0, rax
    pslldq  xmm0, 8
    mov     eax, [r14]
    movq    xmm1, rax
    por     xmm0, xmm1
    xor     eax, eax
.endpoint:
    movdqu  [rsp + AS_NEW + alt_service.endpoint], xmm0
    mov     [rsp + AS_NEW + alt_service.endpoint + 16], rax
    mov     eax, [r13 + httpasm_alt_svc.max_age]
    mov     ecx, ALT_FRESH_MOST             ; (mutation testing: no test waits thirty days to see that a longer one ended)
    cmp     eax, ecx
    cmova   eax, ecx
    imul    rax, rax, 1000
    add     rax, r15
    mov     [rsp + AS_NEW + alt_service.until], rax
    movzx   eax, byte [r13 + httpasm_alt_svc.persist]
    mov     [rsp + AS_NEW + alt_service.persist], eax
    lea     rdi, [rsp + AS_NEW + alt_service.used]
    lea     rsi, [r13 + httpasm_alt_svc.host]
    movzx   edx, byte [r13 + httpasm_alt_svc.host_length]
    movzx   ecx, word [r13 + httpasm_alt_svc.port]
    call    alt_text
    mov     [rsp + AS_NEW + alt_service.used_length], eax
    mov     rdi, rbx
    mov     esi, r12d
    lea     rdx, [rsp + AS_NEW]
    mov     rcx, r15
    call    alt_set
    xor     eax, eax
    jmp     .out
.forget:
    test    r14, r14
    jnz     .invalid
    imul    edi, r12d, uknown_size
    add     rdi, [rbx + upstream.known]
    mov     r10, rdi
    call    ha_known_lock
    mov     rdx, r15
    call    alt_drop
    xor     eax, eax
    jmp     .out
.invalid:
    mov     eax, -EINVAL
.out:
    add     rsp, AS_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_upstream_network_changed(httpasm_upstream *upstream)
;   (httpasm.h) From any thread. RFC 7838 2.2: "clients SHOULD remove from cache all alternative services that lack the "persist"
;   flag with the value "1" when they detect such a change"; and what failed on the network before may work on this one.
; -----------------------------------------------------------------------------
global httpasm_upstream_network_changed:function (httpasm_upstream_network_changed.end - httpasm_upstream_network_changed)
align 16
httpasm_upstream_network_changed:
    test    rdi, rdi
    jz      .out
    mov     r8, rdi
    mov     r9d, [r8 + upstream.member_count]
    ; The members' rests, TCP's failures.
    mov     rdi, [r8 + upstream.down_until]
    mov     ecx, r9d
    xor     eax, eax
    rep     stosq
    mov     rdi, [r8 + upstream.known]
    test    rdi, rdi
    jz      .out
.member:
    call    ha_known_lock
    xor     eax, eax
    cmp     dword [rdi + uknown.alt + alt_service.persist], 0
    jne     .persists
    mov     [rdi + uknown.alt + alt_service.until], rax
.persists:
    mov     [rdi + uknown.until], rax
    mov     [rdi + uknown.took], eax
    mov     [rdi + uknown.tcp_until], rax
    inc     eax
    ALT_RELEASE rdi, eax
    add     rdi, uknown_size
    dec     r9d
    jnz     .member
.out:
    ret
.end:
