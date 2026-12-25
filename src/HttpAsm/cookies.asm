; =============================================================================
; cookies.asm - (M5's client, C5) a cookie store: RFC 6265's storage model (5.3) and its Cookie header (5.4), over the grammar in the
; core (semantics/cookie.asm). httpasm.h's section "Cookies" has the contract.
;
; WHO WAITS FOR WHOM. A request's cookies are asked for with every request, from any thread, and change rarely. So a reader takes no
; lock and writes nothing that others read, but for a cookie's last access, once a second:
;   - a store without cookies answers by its count, one load;
;   - else a reader notes .version, walks what it needs, and looks at .version again: an odd one, or another one than it noted, and
;     what it read may be of two states, so it starts over. Writers, one at a time under .lock, make .version odd while they
;     change what readers walk, and even again after. Loads are not reordered with loads, nor stores with stores (x86's TSO), which is
;     all this needs;
;   - what a reader follows may be stale, so it must never fault: every pointer in the store leads to a block of the store, for good. A
;     block that was a cookie is a cookie's again, of the same size, or waits for that; a domain's likewise; and all of them go with
;     the store. A length is believed only after .version was looked at once more: then it is the length that its block was made for.
;   A reader that keeps finding a writer takes the lock after CK_TRIES of them.
;
; THE STORE. Domains in a hash table (the hash keyed with random octets: a server names its own domains, and must not choose who shares a
; bucket), each with its cookies in the order they are sent in: longer paths first, then older ones (5.4's step 2). A request
; asks for its host and for each domain above it, and takes the best of what these lists begin with, one after another. All
; cookies are on a ring besides, by their creation, for whoever goes through them all.
;
; WHAT GOES WHEN. An expired cookie is gone from the first call on that knows the time (5.3: "MUST evict all expired cookies"): the store
; keeps the moment the first one expires at, and who comes later than that sweeps. Past a limit the least recently used goes
; (5.3's order): of its domain when that has too many, else of all.
;
; BEYOND RFC 6265, each for a site's safety (docs/DESIGN.md, "C5, redirects and cookies", says what was weighed):
;   - a cookie that did not come over https never sets a Secure one, nor one that would be sent before a Secure one of its name, nor
;     pushes a Secure one out;
;   - "__Secure-" and "__Host-" names keep what they promise;
;   - a Domain of one label is a public suffix, and the caller may name others.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

extern ha_host_is_address                   ; semantics/cookie.asm: (rdi = host, rsi = octets) -> eax 1 an address, 0 a name
extern ha_copy_short                        ; crypto/sha256.asm: rcx octets rsi -> rdi; keeps all but rax, rdx, xmm0

CK_NAME_MOST    equ 255                     ; a host's or a domain's octets (DNS has 253)
CK_NAME_ROOM    equ 288                     ; one in lower case, zeros behind it as far as a 16-octet step or the hash looks
CK_LISTS        equ 256                     ; the domains a host can have cookies for: one for each octet it could begin at
CK_TRIES        equ 64                      ; a reader's tries before it waits for the lock as a writer does
CK_LOOKS        equ 64                      ; looks at the lock before its holder - off its CPU, then - is given this one
CK_LEAST        equ 128                     ; the smallest block of a cookie; each class is twice the one before
CK_CLASSES      equ 12                      ; the largest: a name and a value of 64 KiB, and a path as long
CK_OCTETS_MOST  equ 65536                   ; httpasm_cookies_options.max_octets' most
CK_CHUNK_FIRST  equ 4096                    ; the memory blocks are cut from: a chunk, each next one twice as large ...
CK_CHUNK_MOST   equ 65536                   ; ... to this
CK_BUCKETS_LEAST equ 16
CK_BUCKETS_MOST equ 65536

; The store.
struc ck
    ; what readers look at
    .count:         resd 1                  ; the cookies kept
    .version:       resd 1                  ; odd while a change is being made
    .soonest:       resq 1                  ; ms: no cookie expires before; the largest there is when none does
    .buckets:       resq 1                  ; struc cd *[mask + 1], as long as the store lives
    .mask:          resd 1
    .pad:           resd 1
    .seed:          resq 2
    .pad_line:      resb 16
    ; what only the lock's holder looks at
    .lock:          resd 1                  ; bit 0: somebody holds it (ck_lock)
    .secure:        resd 1                  ; how many of the cookies are Secure
    .ring:          resq 2                  ; as a cookie's .older and .newer: the newest, the oldest
    .next_id:       resq 1
    .max_cookies:   resd 1
    .max_per_domain: resd 1
    .max_octets:    resd 1
    .pad_limits:    resd 1
    .public_suffix: resq 1
    .context:       resq 1
    .chunks:        resq 1                  ; the memory of all blocks: a list through each chunk's first octets
    .chunk_at:      resq 1                  ; what is not cut yet of the newest
    .chunk_left:    resq 1
    .chunk_size:    resq 1
    .free_domains:  resq 1                  ; blocks to use again: a list through each one's first octets
    .free:          resq CK_CLASSES
endstruc

; A domain that has cookies.
struc cd
    .next:          resq 1                  ; in its bucket (or among the free ones)
    .hash:          resq 1
    .cookies:       resq 1                  ; struc co: the first to be sent
    .count:         resd 1
    .length:        resd 1
    .link:          resq 1                  ; where the pointer to it is
    .text:          resb CK_NAME_ROOM - 8   ; lower case, zeros behind it to the next 8 octets
endstruc
CD_BLOCK        equ (cd_size + 63) & ~63

; A cookie.
struc co
    ; what readers look at
    .next:          resq 1                  ; the next to be sent of its domain (or among the free ones of its size)
    .created:       resq 1
    .id:            resq 1                  ; the order of creation where the clock said the same
    .accessed:      resq 1                  ; ms, whole seconds. Readers write it, the one thing they do
    .path_length:   resd 1
    .pair_length:   resd 1                  ; "name=value"
    .flags:         resd 1                  ; HTTPASM_COOKIE_*
    .name_length:   resd 1
    ; what only the lock's holder looks at
    .expires:       resq 1
    .domain:        resq 1
    .link:          resq 1                  ; where the pointer to it is
    .older:         resq 1                  ; the ring
    .newer:         resq 1
    .class:         resd 1
    .pad:           resd 1
    .text:                                  ; the pair, then the path
endstruc

; What ck_match goes through: the lists of one request's domains (in its caller's frame).
struc cm
    .request:       resq 1                  ; httpasm_cookie_request *
    .path_end:      resq 1                  ; the request path's octets, once somebody asked: + 1, 0 before
    .lists:         resd 1                  ; how many are left
    .version:       resd 1                  ; the store's, as they were found
    .length:        resd 1                  ; the host's octets
    .address:       resd 1                  ; 1: it is an address
    .host:          resb CK_NAME_ROOM
    .list:          resq CK_LISTS           ; struc co *, + 1 for a domain above the host
endstruc

; A cookie on its way into the store, or what is looked for there (in its caller's frame).
struc cp
    .cookie:        resb httpasm_cookie_size
    .now:           resq 1
    .secure:        resd 1                  ; HTTPASM_COOKIE_SECURE: it came over https, or from the program itself
    .length:        resd 1                  ; the domain's octets
    .domain:        resb CK_NAME_ROOM       ; lower case
endstruc

; CK_CHANGE store / CK_CHANGED store: around what readers may see half done. The store's lock is held, so nobody else writes .version:
; no lock prefix, and the stores between stay between.
%macro CK_CHANGE 1
    inc     dword [%1 + ck.version]
%endmacro
%macro CK_CHANGED 1
    inc     dword [%1 + ck.version]
%endmacro

; CK_UNLOCK store: what ck_lock took.
%macro CK_UNLOCK 1
    mov     dword [%1 + ck.lock], 0         ; (a plain store: others only ever set the bit, which is set)
%endmacro

; CK_SAME a, b, n, t8: ZF set when the n octets at a and at b are the same; n, a 64-bit register, is 1 or more. From the last one down: names of
; one site differ at their ends. Clobbers n and t8.
%macro CK_SAME 4
%%octet:
    mov     %4, [%1 + %3 - 1]
    cmp     %4, [%2 + %3 - 1]
    jne     %%differ
    dec     %3
    jnz     %%octet
%%differ:
%endmacro

; CK_SOONEST: the cookie in rbp's struc cp is about to be in the store, rbx: what expires first there. Before it is, so that nobody comes past its
; time and finds it; and should it not come in after all, somebody sweeps for nothing. Clobbers rax.
%macro CK_SOONEST 0
    test    dword [rbp + cp.cookie + httpasm_cookie.flags], HTTPASM_COOKIE_PERSISTENT
    jz      %%no
    mov     rax, [rbp + cp.cookie + httpasm_cookie.expires]
    cmp     rax, [rbx + ck.soonest]
    jge     %%no
    mov     [rbx + ck.soonest], rax
%%no:
%endmacro

; CK_RECOUNT cookie: the cookie in rbp's struc cp takes the place of this one: one Secure cookie more, or less, or as many. Clobbers rax, rcx.
%macro CK_RECOUNT 1
    mov     eax, [rbp + cp.cookie + httpasm_cookie.flags]
    and     eax, HTTPASM_COOKIE_SECURE
    mov     ecx, [%1 + co.flags]
    and     ecx, HTTPASM_COOKIE_SECURE
    sub     eax, ecx
    sar     eax, 1
    times -(HTTPASM_COOKIE_SECURE != 2) db 0
    add     [rbx + ck.secure], eax
%endmacro

; CK_SECOND now, out: a time in ms (a qword in memory, not relative to rax, rcx or rdx) without what is less than a second. By the
; reciprocal, since a division would cost as much as the rest of a short answer. out is a 64-bit register but rax, rcx, rdx.
; Clobbers rax, rcx, rdx.
%macro CK_SECOND 2
    mov     rcx, 0x20C49BA5E353F7CF         ; 2^71 / 1000, rounded up
    mov     rax, %1
    mov     %2, rax
    imul    rcx
    sar     rdx, 7
    shr     %2, 63
    add     rdx, %2                         ; (the quotient of a negative time is one too low so far)
    imul    %2, rdx, 1000
%endmacro

section .rodata
ck_root:            db "/"

section .text
    times -(co.newer != co.older + 8 || co_size != 96 || cp.cookie != 0) db 0   ; (assembly-time checks: nothing emitted)
    times -(ck.lock != 64) db 0             ; (on another cache line than what readers look at)

; =============================================================================
; The lock, names, domains and memory
; =============================================================================

; -----------------------------------------------------------------------------
; ck_lock: the store is this thread's to change, until CK_UNLOCK. Its holders are quick, so whoever waits looks again and again, by loads
;   alone: a try would take the lock's cache line from the holder, who needs it to let go. When it takes long the holder has lost its CPU,
;   and gets this one.
;   In: rbx = store. Clobbers rax, rcx, r11.
; -----------------------------------------------------------------------------
align 16
ck_lock:
    lock bts dword [rbx + ck.lock], 0
    jc      .wait
    ret
.wait:
    mov     ecx, CK_LOOKS
.look:
    pause
    cmp     dword [rbx + ck.lock], 0
    je      ck_lock
    dec     ecx
    jnz     .look
    mov     eax, SYS_sched_yield
    syscall
    jmp     .wait

; -----------------------------------------------------------------------------
; ck_name: a host's or a domain's name in lower case, zeros behind it.
;   In: rsi = the name, rcx = its octets (1 to CK_NAME_MOST), rdi = CK_NAME_ROOM octets. Clobbers rax, rdx, xmm0-xmm4. Reads the name only.
; -----------------------------------------------------------------------------
align 16
ck_name:
    call    ha_copy_short
    pxor    xmm0, xmm0
    movdqu  [rdi + rcx], xmm0               ; (255 + 16 fit)
    ; "A" to "Z", 16 octets at a time: moved to the lowest signed values, where one comparison finds them, and 0x20 set
    mov     eax, 0x3F3F3F3F                 ; 0x80 - "A"
    movd    xmm1, eax
    pshufd  xmm1, xmm1, 0
    mov     eax, 0x99999999                 ; "Z", moved
    movd    xmm2, eax
    pshufd  xmm2, xmm2, 0
    mov     eax, 0x20202020
    movd    xmm3, eax
    pshufd  xmm3, xmm3, 0
    xor     edx, edx
.step:
    movdqu  xmm0, [rdi + rdx]
    movdqa  xmm4, xmm0
    paddb   xmm4, xmm1
    pcmpgtb xmm4, xmm2                      ; 0xFF where it is no capital
    pandn   xmm4, xmm3
    por     xmm0, xmm4
    movdqu  [rdi + rdx], xmm0
    add     edx, 16
    cmp     edx, ecx
    jb      .step
    ret

; -----------------------------------------------------------------------------
; ck_labels: ZF set when a name is one label, a "." behind it or not: nobody's own domain, but for the host that it is.
;   In: rdi = the name, ecx = its octets (1 or more). Clobbers rcx.
; -----------------------------------------------------------------------------
align 16
ck_labels:
    dec     ecx                             ; the last octet does not count
    jz      .one
.octet:
    dec     ecx
    cmp     byte [rdi + rcx], '.'
    je      .more
    test    ecx, ecx
    jnz     .octet
.one:
    ret                                     ; (ZF set: ecx came to 0)
.more:
    or      ecx, 1                          ; ZF clear
    ret

; -----------------------------------------------------------------------------
; ck_hash: a name's hash, 8 octets a step, keyed. In: rbx = store, rsi = the name (ck_name's, or a part of it to its end), ecx = its octets
;   (1 or more). Out: rax. Clobbers rdx, r8, r9; keeps rcx, rsi.
; -----------------------------------------------------------------------------
align 16
ck_hash:
    mov     r8, [rbx + ck.seed]
    xor     r8, rcx
    xor     r9d, r9d
.step:
    mov     rax, [rsi + r9]                 ; (the last one holds zeros behind the name)
    xor     rax, r8
    mul     qword [rbx + ck.seed + 8]
    xor     rax, rdx
    mov     r8, rax
    add     r9d, 8
    cmp     r9d, ecx
    jb      .step
    ret

; CK_FIND [stale]: the domain of a name, in its bucket. In: rbx = store, rsi = the name, ecx = its octets, rax = its hash. Out: rdi = struc
; cd, or 0. With stale, for a reader: r11d = the version it goes by, and another one jumps there. Clobbers rdx, r8, r9.
%macro CK_FIND 0-1
    mov     edx, [rbx + ck.mask]
    and     edx, eax
    mov     rdi, [rbx + ck.buckets]
    mov     rdi, [rdi + rdx * 8]
%%domain:
%if %0
    ; What was loaded is believed once the version still stands: rdi is a domain of this bucket then, or its end. (ck_gather looks again when it has
    ; all of its lists, and that would do. But a walk that ends at the first change follows no writer from block to block.)
    cmp     r11d, [rbx + ck.version]
    jne     %1
%endif
    test    rdi, rdi
    jz      %%found
    cmp     rax, [rdi + cd.hash]
    jne     %%next
    cmp     ecx, [rdi + cd.length]
    jne     %%next
    xor     r9d, r9d
%%octets:
    mov     r8, [rsi + r9]                  ; (zeros behind both)
    cmp     r8, [rdi + cd.text + r9]
    jne     %%next
    add     r9d, 8
    cmp     r9d, ecx
    jb      %%octets
    jmp     %%found
%%next:
    mov     rdi, [rdi + cd.next]
    jmp     %%domain
%%found:
%endmacro

; -----------------------------------------------------------------------------
; ck_carve: a new piece of the store's memory, for good. In: rbx = store, rsi = its octets, a multiple of 64. Out: rax = it, 64-aligned, or
;   0: no memory. Clobbers the caller-saved registers. rsp 16-aligned at the call.
; -----------------------------------------------------------------------------
align 16
ck_carve:
    cmp     rsi, [rbx + ck.chunk_left]
    ja      .chunk
.carve:
    mov     rax, [rbx + ck.chunk_at]
    add     [rbx + ck.chunk_at], rsi
    sub     [rbx + ck.chunk_left], rsi
    ret
.chunk:
    ; (what the old one has left is not used again: less than one block)
    push    r12
    push    r13
    sub     rsp, 8                          ; [rsp]: the new chunk
    mov     r12, rsi
    mov     r13, [rbx + ck.chunk_size]
    lea     rax, [rsi + 64]
    cmp     r13, rax
    cmovb   r13, rax
    mov     rdi, rsp
    mov     esi, 64
    mov     rdx, r13
    call    posix_memalign wrt ..plt
    test    eax, eax
    jnz     .none
    mov     rax, [rsp]
    mov     rcx, [rbx + ck.chunks]
    mov     [rax], rcx
    mov     [rbx + ck.chunks], rax
    add     rax, 64
    mov     [rbx + ck.chunk_at], rax
    sub     r13, 64
    mov     [rbx + ck.chunk_left], r13
    mov     rcx, [rbx + ck.chunk_size]
    cmp     rcx, CK_CHUNK_MOST
    jae     .grown
    add     rcx, rcx
    mov     [rbx + ck.chunk_size], rcx
.grown:
    mov     rsi, r12
    add     rsp, 8
    pop     r13
    pop     r12
    jmp     .carve
.none:
    xor     eax, eax
    add     rsp, 8
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ck_remove: a cookie leaves the store, its domain with it when it was the last one; their blocks wait to be used again. In: rbx = store, rdi =
;   the cookie, a change under way. Clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
align 16
ck_remove:
    mov     rax, [rdi + co.next]
    mov     rcx, [rdi + co.link]
    mov     [rcx], rax
    test    rax, rax
    jz      .last
    mov     [rax + co.link], rcx
.last:
    mov     rax, [rdi + co.older]
    mov     rcx, [rdi + co.newer]
    mov     [rax + co.newer], rcx
    mov     [rcx + co.older], rax
    dec     dword [rbx + ck.count]
    test    dword [rdi + co.flags], HTTPASM_COOKIE_SECURE
    jz      .domain
    dec     dword [rbx + ck.secure]
.domain:
    mov     rdx, [rdi + co.domain]
    dec     dword [rdx + cd.count]
    jnz     .block
    mov     rax, [rdx + cd.next]
    mov     rcx, [rdx + cd.link]
    mov     [rcx], rax
    test    rax, rax
    jz      .domain_last
    mov     [rax + cd.link], rcx
.domain_last:
    mov     rax, [rbx + ck.free_domains]
    mov     [rdx + cd.next], rax
    mov     [rbx + ck.free_domains], rdx
.block:
    mov     ecx, [rdi + co.class]
    mov     rax, [rbx + ck.free + rcx * 8]
    mov     [rdi + co.next], rax
    mov     [rbx + ck.free + rcx * 8], rdi
    ret

; -----------------------------------------------------------------------------
; ck_sweep: every cookie that has expired goes, and .soonest is the first expiry of those that stay (5.3-p44). In: rbx = store, its lock held,
;   rsi = now. Clobbers rax, rcx, rdx, rdi, r8-r10; keeps rsi.
; -----------------------------------------------------------------------------
align 16
ck_sweep:
    CK_CHANGE rbx
    mov     r8, -1
    shr     r8, 1                           ; the first expiry so far: none
    lea     r9, [rbx + ck.ring - co.older]  ; the ring's own place, a cookie that is none
    mov     rdi, [r9 + co.newer]
.cookie:
    cmp     rdi, r9
    je      .swept
    mov     r10, [rdi + co.newer]
    test    dword [rdi + co.flags], HTTPASM_COOKIE_PERSISTENT
    jz      .next
    mov     rax, [rdi + co.expires]
    cmp     rax, rsi
    jg      .stays
    call    ck_remove
    jmp     .next
.stays:
    cmp     rax, r8
    cmovl   r8, rax
.next:
    mov     rdi, r10
    jmp     .cookie
.swept:
    mov     [rbx + ck.soonest], r8
    CK_CHANGED rbx
    ret

; =============================================================================
; A cookie into the store, and out of it
; =============================================================================

; -----------------------------------------------------------------------------
; ck_lookup: the cookie with a name, a domain and a path (5.3's step 11: there is one at most). In: rbx = store, its lock held, rbp = struc cp.
;   Out: r12 = the domain, or 0; r13 = the cookie, or 0; rax = the domain's hash. Clobbers rcx, rdx, rsi, rdi, r8-r10.
; -----------------------------------------------------------------------------
align 16
ck_lookup:
    lea     rsi, [rbp + cp.domain]
    mov     ecx, [rbp + cp.length]
    call    ck_hash
    CK_FIND
    mov     r12, rdi
    mov     r10, rax
    xor     r13d, r13d
    test    r12, r12
    jz      .out
    mov     r13, [r12 + cd.cookies]
    mov     r8d, [rbp + cp.cookie + httpasm_cookie.path_length]
    mov     r9d, [rbp + cp.cookie + httpasm_cookie.name_length]
.cookie:
    ; (longer paths come first, so a shorter one ends the search)
    test    r13, r13
    jz      .out
    cmp     [r13 + co.path_length], r8d
    jb      .none
    ja      .next
    cmp     [r13 + co.name_length], r9d
    jne     .next
    lea     rsi, [r13 + co.text]
    mov     rdi, [rbp + cp.cookie + httpasm_cookie.name]
    mov     ecx, r9d
    CK_SAME rsi, rdi, rcx, al
    jne     .next
    mov     ecx, [r13 + co.pair_length]
    lea     rsi, [r13 + co.text + rcx]
    mov     rdi, [rbp + cp.cookie + httpasm_cookie.path]
    mov     ecx, r8d
    CK_SAME rsi, rdi, rcx, al
    je      .out
.next:
    mov     r13, [r13 + co.next]
    jmp     .cookie
.none:
    xor     r13d, r13d
.out:
    mov     rax, r10
    ret

; -----------------------------------------------------------------------------
; ck_put: 5.3 from its step 11 on, with what goes beyond it: the cookie in rbp's struc cp - its domain, its path and its flags settled, no
;   octet of it outside what a store keeps - takes the place of the one with its name, domain and path, whose creation it keeps,
;   or a place of its own.
;   In: rbx = store, rbp = struc cp. Out: eax = HTTPASM_SET_COOKIE_KEPT, _EXPIRED, _SHADOWS, _FULL, or -ENOMEM (nothing changed). Clobbers
;   the caller-saved registers; keeps the others. rsp 16-aligned at the call.
; -----------------------------------------------------------------------------
PUT_RESULT  equ 0
PUT_HASH    equ 8
PUT_CLASS   equ 16
PUT_FRAME   equ 24                          ; (four pushes, the return address and it: rsp 16-aligned at the calls)
align 16
ck_put:
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, PUT_FRAME
    call    ck_lock
    mov     rsi, [rbp + cp.now]
    cmp     rsi, [rbx + ck.soonest]
    jl      .fresh
    call    ck_sweep
.fresh:
    ; What came in the clear (it is not Secure then) must not stand before what came over https: a client would send both, and a server take
    ; the first (the draft's 5.7, step 16). Nor may it take one away, so this comes before what an expired one does.
    test    dword [rbp + cp.secure], HTTPASM_COOKIE_SECURE
    jnz     .identity
    cmp     dword [rbx + ck.secure], 0
    je      .identity
    call    ck_shadows
    mov     dword [rsp + PUT_RESULT], HTTPASM_SET_COOKIE_SHADOWS
    jc      .answer
.identity:
    call    ck_lookup                       ; r12: its domain, r13: the one it takes the place of
    mov     [rsp + PUT_HASH], rax
    ; ---- over already? What it names goes, and it is not kept (Max-Age=0, an Expires in the past: how a server takes a cookie back)
    test    dword [rbp + cp.cookie + httpasm_cookie.flags], HTTPASM_COOKIE_PERSISTENT
    jz      .victim
    mov     rax, [rbp + cp.cookie + httpasm_cookie.expires]
    cmp     rax, [rbp + cp.now]
    jg      .victim
    mov     dword [rsp + PUT_RESULT], HTTPASM_SET_COOKIE_EXPIRED
    test    r13, r13
    jz      .answer
    CK_CHANGE rbx
    mov     rdi, r13
    call    ck_remove
    CK_CHANGED rbx
    jmp     .answer
.victim:
    ; ---- r14: the one that goes for it, when it is one too many: the least recently used of its domain, or of all (5.3's order: the
    ; expired went above)
    xor     r14d, r14d
    test    r13, r13
    jnz     .renew                          ; it takes a place that is there
    test    r12, r12
    jz      .total
    mov     eax, [r12 + cd.count]
    cmp     eax, [rbx + ck.max_per_domain]
    jb      .total
    mov     r14, [r12 + cd.cookies]
    mov     rdi, r14
.domain_cookie:
    mov     rdi, [rdi + co.next]
    test    rdi, rdi
    jz      .judge
    call    .older
    jmp     .domain_cookie
.total:
    mov     eax, [rbx + ck.count]
    cmp     eax, [rbx + ck.max_cookies]
    jb      .block
    lea     r9, [rbx + ck.ring - co.older]
    mov     r14, [r9 + co.newer]
    mov     rdi, r14
.any_cookie:
    mov     rdi, [rdi + co.newer]
    cmp     rdi, r9
    je      .judge
    call    .older
    jmp     .any_cookie
.judge:
    ; What came in the clear pushes no Secure cookie out: anyone on the path can send as many as it takes. It is the new one that goes then,
    ; which 5.3's step 1 allows, and the order of eviction holds.
    test    dword [r14 + co.flags], HTTPASM_COOKIE_SECURE
    jz      .block
    test    dword [rbp + cp.secure], HTTPASM_COOKIE_SECURE
    jnz     .block
    mov     dword [rsp + PUT_RESULT], HTTPASM_SET_COOKIE_FULL
    jmp     .answer
.renew:
    ; ---- a new value for a cookie that is there, which is what most Set-Cookie fields are: when the size of its block fits still, into that one. Then
    ; no pointer in the store changes, and no cache line but the cookie's own and the version's leaves the other CPUs that have them.
    call    .class
    cmp     ecx, [r13 + co.class]
    jne     .block
    CK_SOONEST
    CK_CHANGE rbx
    CK_RECOUNT r13
    mov     eax, [rbp + cp.cookie + httpasm_cookie.flags]
    mov     [r13 + co.flags], eax
    mov     rax, [rbp + cp.cookie + httpasm_cookie.expires]
    mov     [r13 + co.expires], rax
    mov     rax, [rbp + cp.cookie + httpasm_cookie.accessed]
    mov     [r13 + co.accessed], rax
    ; (its name is the same: the value from behind the "=" on, then the path, which moves with the value's end)
    mov     eax, [r13 + co.name_length]
    lea     rdi, [r13 + co.text + rax + 1]
    mov     rsi, [rbp + cp.cookie + httpasm_cookie.value]
    mov     ecx, [rbp + cp.cookie + httpasm_cookie.value_length]
    lea     eax, [rax + rcx + 1]
    mov     [r13 + co.pair_length], eax
    call    ha_copy_short
    add     rdi, rcx
    mov     rsi, [rbp + cp.cookie + httpasm_cookie.path]
    mov     ecx, [r13 + co.path_length]
    call    ha_copy_short
    CK_CHANGED rbx
    jmp     .kept
.block:
    ; ---- r15: a block that holds it, r12 a domain when it has none yet; whatever memory it takes is had before anything changes
    call    .class
    mov     [rsp + PUT_CLASS], ecx
    mov     rax, [rbx + ck.free + rcx * 8]
    test    rax, rax
    jz      .new_block
    mov     rdx, [rax + co.next]
    mov     [rbx + ck.free + rcx * 8], rdx
    jmp     .have_block
.new_block:
    mov     esi, CK_LEAST
    shl     rsi, cl
    call    ck_carve
    test    rax, rax
    jz      .no_memory
.have_block:
    mov     r15, rax
    test    r12, r12
    jnz     .fill
    mov     rax, [rbx + ck.free_domains]
    test    rax, rax
    jz      .new_domain
    mov     rdx, [rax + cd.next]
    mov     [rbx + ck.free_domains], rdx
    jmp     .name_domain
.new_domain:
    mov     esi, CD_BLOCK
    call    ck_carve
    test    rax, rax
    jz      .no_domain
.name_domain:
    ; (no reader knows this block, or one that does goes by a version that is over: it is filled in the open)
    mov     r12, rax
    mov     rax, [rsp + PUT_HASH]
    mov     [r12 + cd.hash], rax
    mov     qword [r12 + cd.cookies], 0
    mov     dword [r12 + cd.count], 0
    mov     ecx, [rbp + cp.length]
    mov     [r12 + cd.length], ecx
    lea     rsi, [rbp + cp.domain]
    lea     rdi, [r12 + cd.text]
    add     ecx, 8                          ; the zeros behind it too, as many as a comparison looks at
    call    ha_copy_short
.fill:
    ; ---- the cookie
    mov     eax, [rsp + PUT_CLASS]
    mov     [r15 + co.class], eax
    mov     [r15 + co.domain], r12
    mov     eax, [rbp + cp.cookie + httpasm_cookie.flags]
    mov     [r15 + co.flags], eax
    mov     rax, [rbp + cp.cookie + httpasm_cookie.expires]
    mov     [r15 + co.expires], rax
    mov     rax, [rbp + cp.cookie + httpasm_cookie.accessed]
    mov     [r15 + co.accessed], rax
    lea     rdi, [r15 + co.text]
    mov     rsi, [rbp + cp.cookie + httpasm_cookie.name]
    mov     ecx, [rbp + cp.cookie + httpasm_cookie.name_length]
    mov     [r15 + co.name_length], ecx
    call    ha_copy_short
    add     rdi, rcx
    mov     byte [rdi], '='
    inc     rdi
    lea     r8d, [rcx + 1]
    mov     rsi, [rbp + cp.cookie + httpasm_cookie.value]
    mov     ecx, [rbp + cp.cookie + httpasm_cookie.value_length]
    call    ha_copy_short
    add     rdi, rcx
    add     r8d, ecx
    mov     [r15 + co.pair_length], r8d
    mov     rsi, [rbp + cp.cookie + httpasm_cookie.path]
    mov     ecx, [rbp + cp.cookie + httpasm_cookie.path_length]
    mov     [r15 + co.path_length], ecx
    call    ha_copy_short
    CK_SOONEST
    test    r13, r13
    jz      .insert
    ; ---- in the old one's place: its creation (11.3), and so its place on both lists
    mov     rax, [r13 + co.created]
    mov     [r15 + co.created], rax
    mov     rax, [r13 + co.id]
    mov     [r15 + co.id], rax
    mov     rdx, [r13 + co.link]
    mov     rcx, [r13 + co.next]
    mov     [r15 + co.link], rdx
    mov     [r15 + co.next], rcx
    mov     rsi, [r13 + co.older]
    mov     rdi, [r13 + co.newer]
    mov     [r15 + co.older], rsi
    mov     [r15 + co.newer], rdi
    ; (The first store alone needs no word to the readers: the new block is whole, and whoever follows the pointer has one state or the other.
    ; What comes behind it does, up to the old block, whose octets are another cookie's soon.)
    CK_CHANGE rbx
    mov     [rdx], r15
    test    rcx, rcx
    jz      .replaced_last
    lea     rax, [r15 + co.next]
    mov     [rcx + co.link], rax
.replaced_last:
    mov     [rsi + co.newer], r15
    mov     [rdi + co.older], r15
    CK_RECOUNT r13
    mov     ecx, [r13 + co.class]
    mov     rax, [rbx + ck.free + rcx * 8]
    mov     [r13 + co.next], rax
    mov     [rbx + ck.free + rcx * 8], r13
    CK_CHANGED rbx
    jmp     .kept
.insert:
    ; ---- a place of its own: behind the last one that is sent before it, and on the ring behind the last one that is no younger
    mov     rax, [rbp + cp.cookie + httpasm_cookie.created]
    mov     [r15 + co.created], rax
    mov     rcx, [rbx + ck.next_id]
    mov     [r15 + co.id], rcx
    inc     rcx
    mov     [rbx + ck.next_id], rcx
    mov     ecx, [r15 + co.path_length]
    lea     rdx, [r12 + cd.cookies]         ; where the pointer to it goes
.before:
    mov     rdi, [rdx]
    test    rdi, rdi
    jz      .found
    cmp     [rdi + co.path_length], ecx
    jb      .found
    ja      .before_next
    cmp     [rdi + co.created], rax
    jg      .found
.before_next:
    lea     rdx, [rdi + co.next]
    jmp     .before
.found:
    mov     [r15 + co.next], rdi
    mov     [r15 + co.link], rdx
    lea     r9, [rbx + ck.ring - co.older]
    mov     rsi, r9
.younger:
    mov     rsi, [rsi + co.older]
    cmp     rsi, r9
    je      .ring
    cmp     [rsi + co.created], rax
    jg      .younger
.ring:
    mov     r8, [rsi + co.newer]
    mov     [r15 + co.older], rsi
    mov     [r15 + co.newer], r8
    CK_CHANGE rbx
    cmp     dword [r12 + cd.count], 0
    jne     .linked
    ; its domain is new: into its bucket
    mov     eax, [rbx + ck.mask]
    and     eax, [r12 + cd.hash]
    mov     rcx, [rbx + ck.buckets]
    lea     rcx, [rcx + rax * 8]
    mov     rax, [rcx]
    mov     [r12 + cd.next], rax
    mov     [r12 + cd.link], rcx
    mov     [rcx], r12
    test    rax, rax
    jz      .linked
    lea     rcx, [r12 + cd.next]
    mov     [rax + cd.link], rcx
.linked:
    inc     dword [r12 + cd.count]
    mov     [rdx], r15
    test    rdi, rdi
    jz      .sent_last
    lea     rax, [r15 + co.next]
    mov     [rdi + co.link], rax
.sent_last:
    mov     [rsi + co.newer], r15
    mov     [r8 + co.older], r15
    inc     dword [rbx + ck.count]
    mov     eax, [r15 + co.flags]
    and     eax, HTTPASM_COOKIE_SECURE
    shr     eax, 1
    add     [rbx + ck.secure], eax
    ; (after it is in: its domain, which the other one may be the last cookie of, stays)
    test    r14, r14
    jz      .inserted
    mov     rdi, r14
    call    ck_remove
.inserted:
    CK_CHANGED rbx
.kept:
    mov     dword [rsp + PUT_RESULT], HTTPASM_SET_COOKIE_KEPT
    jmp     .answer
.no_domain:
    ; the cookie's block goes back
    mov     ecx, [rsp + PUT_CLASS]
    mov     rax, [rbx + ck.free + rcx * 8]
    mov     [r15 + co.next], rax
    mov     [rbx + ck.free + rcx * 8], r15
.no_memory:
    mov     dword [rsp + PUT_RESULT], -ENOMEM
.answer:
    CK_UNLOCK rbx
    mov     eax, [rsp + PUT_RESULT]
    add     rsp, PUT_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret

; .class: ecx = the size of block that holds the cookie in rbp's struc cp: CK_LEAST octets doubled so many times. Clobbers rax.
.class:
    mov     eax, [rbp + cp.cookie + httpasm_cookie.name_length]
    add     eax, [rbp + cp.cookie + httpasm_cookie.value_length]
    add     eax, [rbp + cp.cookie + httpasm_cookie.path_length]
    add     eax, co.text                    ; (+ 1 for the "=", - 1 for the logarithm)
    bsr     ecx, eax
    sub     ecx, 6                          ; 0: up to 128 octets
    ret

; .older: r14 = the cookie to go, of r14 and rdi: the one with the earlier last access, or creation when that is one second. Clobbers rax.
.older:
    mov     rax, [rdi + co.accessed]
    cmp     rax, [r14 + co.accessed]
    jl      .takes
    jg      .stays
    mov     rax, [rdi + co.created]
    cmp     rax, [r14 + co.created]
    jl      .takes
    jg      .stays
    mov     rax, [rdi + co.id]
    cmp     rax, [r14 + co.id]
    jae     .stays
.takes:
    mov     r14, rdi
.stays:
    ret

; -----------------------------------------------------------------------------
; ck_shadows: whether a Secure cookie of a new one's name would be sent behind it, or in its place: one whose domain covers the new one's, or
;   the other way round, on whose path the new one's path lies (the draft's 5.7, step 16). In: rbx = store, its lock held, rbp = struc
;   cp. Out: CF set when there is one. Clobbers the caller-saved registers and r12.
; -----------------------------------------------------------------------------
align 16
ck_shadows:
    lea     r12, [rbx + ck.ring - co.older]
.cookie:
    mov     r12, [r12 + co.newer]
    lea     rax, [rbx + ck.ring - co.older]
    cmp     r12, rax
    je      .clear
    test    dword [r12 + co.flags], HTTPASM_COOKIE_SECURE
    jz      .cookie
    mov     ecx, [r12 + co.name_length]
    cmp     ecx, [rbp + cp.cookie + httpasm_cookie.name_length]
    jne     .cookie
    lea     rsi, [r12 + co.text]
    mov     rdi, [rbp + cp.cookie + httpasm_cookie.name]
    CK_SAME rsi, rdi, rcx, al
    jne     .cookie
    mov     rax, [r12 + co.domain]
    lea     rdi, [rax + cd.text]
    mov     esi, [rax + cd.length]
    lea     rdx, [rbp + cp.domain]
    mov     ecx, [rbp + cp.length]
    call    httpasm_cookie_domain_match
    test    eax, eax
    jnz     .path
    mov     rax, [r12 + co.domain]
    lea     rdi, [rbp + cp.domain]
    mov     esi, [rbp + cp.length]
    lea     rdx, [rax + cd.text]
    mov     ecx, [rax + cd.length]
    call    httpasm_cookie_domain_match
    test    eax, eax
    jz      .cookie
.path:
    mov     rdi, [rbp + cp.cookie + httpasm_cookie.path]
    mov     esi, [rbp + cp.cookie + httpasm_cookie.path_length]
    mov     eax, [r12 + co.pair_length]
    lea     rdx, [r12 + co.text + rax]
    mov     ecx, [r12 + co.path_length]
    call    httpasm_cookie_path_match
    test    eax, eax
    jz      .cookie
    stc
    ret
.clear:
    clc
    ret

; -----------------------------------------------------------------------------
; int httpasm_cookies_receive(httpasm_cookies *cookies, const httpasm_cookie_request *from, const uint8_t *value, size_t length)
;   One Set-Cookie value of an answer to the request from: 5.2 and 5.3 (httpasm.h). Returns HTTPASM_SET_COOKIE_*, or -EINVAL (a host of no
;   octet or more than 255), -ENOMEM (nothing changed).
;   In: rdi, rsi, rdx, rcx. Clobbers the caller-saved registers. The caller's public_suffix is asked with no lock held.
; -----------------------------------------------------------------------------
RV_PUT      equ 0
RV_HOST     equ RV_PUT + cp_size
RV_FRAME    equ (RV_HOST + CK_NAME_ROOM + 15) & ~15     ; (five pushes and the return address before it: aligned)
global httpasm_cookies_receive:function (httpasm_cookies_receive.end - httpasm_cookies_receive)
align 16
httpasm_cookies_receive:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    sub     rsp, RV_FRAME
    mov     rbx, rdi
    mov     r12, rsi                        ; the request
    mov     eax, [r12 + httpasm_cookie_request.host_length]
    dec     eax
    cmp     eax, CK_NAME_MOST
    mov     eax, -EINVAL
    jae     .out
    lea     rbp, [rsp + RV_PUT]
    mov     rdi, rbp
    mov     rsi, rdx
    mov     rdx, rcx
    mov     rcx, [r12 + httpasm_cookie_request.now]
    mov     [rbp + cp.now], rcx
    call    httpasm_cookie_read
    test    eax, eax
    jnz     .out
    ; ---- the path: its own, or the default-path (5.3's step 7). r13d: 1 when it named none, which "__Host-" does not forgive
    xor     r13d, r13d
    cmp     qword [rbp + cp.cookie + httpasm_cookie.path], 0
    jne     .lengths
    mov     rdi, [r12 + httpasm_cookie_request.target]
    mov     esi, [r12 + httpasm_cookie_request.target_length]
    call    httpasm_cookie_default_path
    lea     rcx, [ck_root]
    mov     edx, 1
    mov     r13d, edx
    test    rax, rax
    cmovnz  rcx, [r12 + httpasm_cookie_request.target]
    cmovnz  rdx, rax
    mov     [rbp + cp.cookie + httpasm_cookie.path], rcx
    mov     [rbp + cp.cookie + httpasm_cookie.path_length], edx
.lengths:
    ; ---- what is too long is not kept at all: half a cookie, or one without its path, would be another one
    mov     ecx, [rbx + ck.max_octets]
    mov     eax, [rbp + cp.cookie + httpasm_cookie.name_length]
    mov     edx, [rbp + cp.cookie + httpasm_cookie.value_length]
    add     rax, rdx
    cmp     rax, rcx
    mov     eax, HTTPASM_SET_COOKIE_TOO_LONG
    ja      .out
    cmp     [rbp + cp.cookie + httpasm_cookie.path_length], ecx
    ja      .out
    ; ---- the domain (steps 4 to 6): the host's own, or the attribute's where it covers the host
    mov     rsi, [r12 + httpasm_cookie_request.host]
    mov     ecx, [r12 + httpasm_cookie_request.host_length]
    lea     rdi, [rsp + RV_HOST]
    call    ck_name
    mov     ecx, [rbp + cp.cookie + httpasm_cookie.domain_length]
    test    ecx, ecx
    jz      .host_only
    mov     eax, HTTPASM_SET_COOKIE_DOMAIN
    cmp     ecx, CK_NAME_MOST
    ja      .out                            ; (longer than any host it could cover)
    mov     rsi, [rbp + cp.cookie + httpasm_cookie.domain]
    lea     rdi, [rbp + cp.domain]
    call    ck_name
    mov     [rbp + cp.length], ecx
    lea     rdi, [rsp + RV_HOST]
    mov     esi, [r12 + httpasm_cookie_request.host_length]
    lea     rdx, [rbp + cp.domain]
    call    httpasm_cookie_domain_match
    mov     r14d, eax
    ; One label alone, a "." behind it or not: a site under it cannot set a cookie for all the others; the host that is the label itself
    ; ("localhost") keeps its cookie to itself (step 5).
    lea     rdi, [rbp + cp.domain]
    mov     ecx, [rbp + cp.length]
    call    ck_labels
    jz      .suffix
    mov     eax, HTTPASM_SET_COOKIE_DOMAIN
    test    r14d, r14d
    jz      .out
    ; And the caller's own list, when it has one - for a name, not for an address, under which nobody registers.
    cmp     qword [rbx + ck.public_suffix], 0
    je      .domain_done
    lea     rdi, [rsp + RV_HOST]
    mov     esi, [r12 + httpasm_cookie_request.host_length]
    call    ha_host_is_address
    test    eax, eax
    jnz     .domain_done
    ; An absolute name's trailing "." is left out, as in an identity's: "a.co.uk." is below "co.uk.", which no list has, so it would say no.
    mov     rdi, [rbx + ck.context]
    lea     rsi, [rbp + cp.domain]
    mov     edx, [rbp + cp.length]
    xor     eax, eax
    cmp     byte [rsi + rdx - 1], '.'
    sete    al
    sub     rdx, rax                        ; (two labels: more than the "." is left)
    call    [rbx + ck.public_suffix]
    test    eax, eax
    jz      .domain_done
.suffix:
    mov     eax, HTTPASM_SET_COOKIE_PUBLIC_SUFFIX
    test    r14d, r14d
    jz      .out
    mov     ecx, [rbp + cp.length]
    cmp     ecx, [r12 + httpasm_cookie_request.host_length]
    jne     .out                            ; (as long as the host, which it covers: the host itself)
.host_only:
    or      dword [rbp + cp.cookie + httpasm_cookie.flags], HTTPASM_COOKIE_HOST_ONLY
    lea     rsi, [rsp + RV_HOST]
    lea     rdi, [rbp + cp.domain]
    mov     ecx, [r12 + httpasm_cookie_request.host_length]
    mov     [rbp + cp.length], ecx
    add     ecx, 16                         ; the zeros behind it too
    call    ha_copy_short
.domain_done:
    ; ---- what only https may set (the draft's 5.7, step 13), and what a name promises (steps 20 and 21)
    mov     r14d, [rbp + cp.cookie + httpasm_cookie.flags]
    mov     edx, [r12 + httpasm_cookie_request.flags]
    mov     [rbp + cp.secure], edx
    mov     eax, HTTPASM_SET_COOKIE_INSECURE
    test    r14d, HTTPASM_COOKIE_SECURE
    jz      .prefix
    test    edx, HTTPASM_COOKIE_SECURE
    jz      .out
.prefix:
    call    ck_prefix                       ; eax: 0 no such name, 1 "__Secure-", 2 "__Host-"
    test    eax, eax
    jz      .put
    mov     ecx, eax
    mov     eax, HTTPASM_SET_COOKIE_PREFIX
    test    r14d, HTTPASM_COOKIE_SECURE
    jz      .out
    dec     ecx
    jz      .put
    test    r14d, HTTPASM_COOKIE_HOST_ONLY
    jz      .out
    test    r13d, r13d
    jnz     .out                            ; the default-path, whatever it is
    cmp     dword [rbp + cp.cookie + httpasm_cookie.path_length], 1
    jne     .out
.put:
    CK_SECOND [rbp + cp.now], r8
    mov     [rbp + cp.cookie + httpasm_cookie.accessed], r8
    call    ck_put
.out:
    add     rsp, RV_FRAME
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; ck_prefix: which of the two promises a cookie's name makes, whatever its letters' case (the draft's 5.4: a server that reads names without
; regard to it would believe "__SECURE-"). In: rbp = struc cp. Out: eax = 0, 1 for "__Secure-", 2 for "__Host-". Clobbers rcx, rdx, rsi.
align 16
ck_prefix:
    mov     rsi, [rbp + cp.cookie + httpasm_cookie.name]
    mov     ecx, [rbp + cp.cookie + httpasm_cookie.name_length]
    xor     eax, eax
    cmp     ecx, 7
    jb      .out
    mov     edx, [rsi]
    cmp     dx, '__'
    jne     .out
    shr     edx, 16
    or      edx, 0x2020
    cmp     edx, 'ho'
    je      .host
    cmp     edx, 'se'
    jne     .out
    cmp     ecx, 9
    jb      .out
    mov     edx, [rsi + 4]
    or      edx, 0x20202020
    cmp     edx, 'cure'
    jne     .out
    cmp     byte [rsi + 8], '-'
    jne     .out
    inc     eax
    ret
.host:
    movzx   edx, word [rsi + 4]
    or      edx, 0x2020
    cmp     edx, 'st'
    jne     .out
    cmp     byte [rsi + 6], '-'
    jne     .out
    mov     eax, 2
.out:
    ret

; -----------------------------------------------------------------------------
; int httpasm_cookies_set(httpasm_cookies *cookies, const httpasm_cookie *cookie, int64_t now)
;   A cookie of the program's own (httpasm.h): no server's word, so 5.2 and the rules for servers do not speak of it; what it is made of must
;   still go out in a field and come back the same. Returns HTTPASM_SET_COOKIE_KEPT, _EXPIRED or _TOO_LONG, -EINVAL, -ENOMEM.
;   In: rdi, rsi, rdx. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
ST_FRAME    equ (cp_size + 15) & ~15        ; (three pushes and the return address before it: aligned)
global httpasm_cookies_set:function (httpasm_cookies_set.end - httpasm_cookies_set)
align 16
httpasm_cookies_set:
    push    rbx
    push    rbp
    push    r12
    sub     rsp, ST_FRAME
    mov     rbx, rdi
    mov     rbp, rsp
    mov     [rbp + cp.now], rdx
    mov     dword [rbp + cp.secure], HTTPASM_COOKIE_SECURE
    call    ck_given
    jc      .invalid
    mov     eax, [rbp + cp.cookie + httpasm_cookie.flags]
    test    eax, ~HTTPASM_COOKIE_FLAGS
    jnz     .invalid
    cmp     dword [rbp + cp.cookie + httpasm_cookie.reserved], 0
    jne     .invalid
    test    eax, HTTPASM_COOKIE_PERSISTENT
    jnz     .lifetime
    mov     rcx, HTTPASM_COOKIE_NEVER
    mov     [rbp + cp.cookie + httpasm_cookie.expires], rcx
.lifetime:
    ; its value: what a field may hold, but for the ";" that would end it
    mov     rsi, [rbp + cp.cookie + httpasm_cookie.value]
    mov     ecx, [rbp + cp.cookie + httpasm_cookie.value_length]
    mov     edx, (';' << 8) | ';'
    call    ck_octets
    jc      .invalid
    ; one label is no domain to share: the cookie is that host's alone, as one it set itself would be
    lea     rdi, [rbp + cp.domain]
    mov     ecx, [rbp + cp.length]
    call    ck_labels
    jnz     .times
    or      dword [rbp + cp.cookie + httpasm_cookie.flags], HTTPASM_COOKIE_HOST_ONLY
.times:
    ; when it was created and last sent, for a store that is filled again from what another one listed; 0: now
    mov     rdx, [rbp + cp.now]
    mov     rax, [rbp + cp.cookie + httpasm_cookie.created]
    test    rax, rax
    cmovz   rax, rdx
    mov     [rbp + cp.cookie + httpasm_cookie.created], rax
    mov     rax, [rbp + cp.cookie + httpasm_cookie.accessed]
    test    rax, rax
    cmovz   rax, rdx
    mov     [rbp + cp.cookie + httpasm_cookie.accessed], rax
    CK_SECOND [rbp + cp.cookie + httpasm_cookie.accessed], r8
    mov     [rbp + cp.cookie + httpasm_cookie.accessed], r8
    mov     ecx, [rbx + ck.max_octets]
    mov     eax, [rbp + cp.cookie + httpasm_cookie.name_length]
    mov     edx, [rbp + cp.cookie + httpasm_cookie.value_length]
    add     rax, rdx
    cmp     rax, rcx
    mov     eax, HTTPASM_SET_COOKIE_TOO_LONG
    ja      .out
    cmp     [rbp + cp.cookie + httpasm_cookie.path_length], ecx
    ja      .out
    call    ck_put
    jmp     .out
.invalid:
    mov     eax, -EINVAL
.out:
    add     rsp, ST_FRAME
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ck_given: a caller's httpasm_cookie into a struc cp, and what names it judged and brought to the store's form: its name (an octet at least, no
;   "="), its domain (1 to 255 octets, a "." before them dropped, lower case) and its path (0: "/"; else it begins with one).
;   In: rsi = the cookie, rbp = struc cp. Out: CF set when it names none. Clobbers the caller-saved registers and r12.
; -----------------------------------------------------------------------------
align 16
ck_given:
    movdqu  xmm0, [rsi]
    movdqu  xmm1, [rsi + 16]
    movdqu  xmm2, [rsi + 32]
    movdqu  xmm3, [rsi + 48]
    movdqu  xmm4, [rsi + 64]
    movdqu  [rbp + cp.cookie], xmm0
    movdqu  [rbp + cp.cookie + 16], xmm1
    movdqu  [rbp + cp.cookie + 32], xmm2
    movdqu  [rbp + cp.cookie + 48], xmm3
    movdqu  [rbp + cp.cookie + 64], xmm4
    mov     rsi, [rbp + cp.cookie + httpasm_cookie.name]
    mov     ecx, [rbp + cp.cookie + httpasm_cookie.name_length]
    test    ecx, ecx
    jz      .invalid
    mov     edx, (';' << 8) | '='
    call    ck_octets
    jc      .out
    mov     rsi, [rbp + cp.cookie + httpasm_cookie.domain]
    mov     ecx, [rbp + cp.cookie + httpasm_cookie.domain_length]
    test    ecx, ecx
    jz      .invalid
    cmp     byte [rsi], '.'
    jne     .domain
    inc     rsi
    dec     ecx
    jz      .invalid
.domain:
    cmp     ecx, CK_NAME_MOST
    ja      .invalid
    mov     [rbp + cp.length], ecx
    mov     r12, rsi
    mov     edx, (';' << 8) | ' '
    call    ck_octets
    jc      .out
    mov     rsi, r12
    mov     ecx, [rbp + cp.length]
    lea     rdi, [rbp + cp.domain]
    call    ck_name
    mov     rsi, [rbp + cp.cookie + httpasm_cookie.path]
    mov     ecx, [rbp + cp.cookie + httpasm_cookie.path_length]
    test    rsi, rsi
    jnz     .path
    lea     rsi, [ck_root]
    mov     ecx, 1
    mov     [rbp + cp.cookie + httpasm_cookie.path], rsi
    mov     [rbp + cp.cookie + httpasm_cookie.path_length], ecx
.path:
    test    ecx, ecx
    jz      .invalid
    cmp     byte [rsi], '/'
    jne     .invalid
    ; No Path attribute can say a ";", but a request's path can hold one ("/app;v=1/login"), and so the default-path of a cookie that names none: what the store has taken from
    ; an answer it must know again.
    xor     edx, edx                        ; (NUL, a control: refused anyway)
    call    ck_octets
    ret
.invalid:
    stc
.out:
    ret

; ck_octets: CF set when a part of a cookie could not go into a field, or would not come back from a Set-Cookie value as it is: a control
; character in it, one of the two octets in dl and dh, or whitespace at an end. In: rsi = it, rcx = its octets (0: well). Clobbers the caller-saved registers.
align 16
ck_octets:
    test    rcx, rcx
    jz      .well                           ; (CF clear)
    movzx   eax, byte [rsi]
    cmp     al, ' '
    je      .bad
    cmp     al, 9
    je      .bad
    movzx   eax, byte [rsi + rcx - 1]
    cmp     al, ' '
    je      .bad
    cmp     al, 9
    je      .bad
    xor     r8d, r8d
.octet:
    movzx   eax, byte [rsi + r8]
    cmp     al, dh
    je      .bad
    cmp     al, dl
    je      .bad
    inc     r8
    cmp     r8, rcx
    jb      .octet
    push    rcx
    mov     rdi, rsi
    mov     rsi, rcx
    call    httpasm_field_value_scan
    pop     rcx
    cmp     rax, rcx                        ; CF: one before the end
.well:
    ret
.bad:
    stc
    ret

; -----------------------------------------------------------------------------
; int httpasm_cookies_remove(httpasm_cookies *cookies, const httpasm_cookie *cookie)
;   The cookie of a name, a domain and a path goes (httpasm.h). Returns 1; 0: there is none. In: rdi, rsi. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_cookies_remove:function (httpasm_cookies_remove.end - httpasm_cookies_remove)
align 16
httpasm_cookies_remove:
    push    rbx
    push    rbp
    push    r12
    push    r13
    sub     rsp, ST_FRAME + 8
    mov     rbx, rdi
    mov     rbp, rsp
    call    ck_given
    jc      .none                           ; (what no cookie is named)
    call    ck_lock
    call    ck_lookup
    test    r13, r13
    jz      .unlock
    CK_CHANGE rbx
    mov     rdi, r13
    call    ck_remove
    CK_CHANGED rbx
.unlock:
    CK_UNLOCK rbx
    xor     eax, eax
    test    r13, r13
    setnz   al
    jmp     .out
.none:
    xor     eax, eax
.out:
    add     rsp, ST_FRAME + 8
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_cookies_clear(httpasm_cookies *cookies, uint32_t flags)
;   Every cookie goes, or with HTTPASM_COOKIES_SESSION those without a lifetime of their own ("the current session is over", 5.3-p52).
;   Returns how many; -EINVAL: another flag. In: rdi, esi. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_cookies_clear:function (httpasm_cookies_clear.end - httpasm_cookies_clear)
align 16
httpasm_cookies_clear:
    test    esi, ~HTTPASM_COOKIES_SESSION
    jnz     .invalid
    push    rbx
    mov     rbx, rdi
    mov     r8d, esi
    call    ck_lock
    CK_CHANGE rbx
    lea     r9, [rbx + ck.ring - co.older]
    mov     rdi, [r9 + co.newer]
    mov     esi, [rbx + ck.count]
.cookie:
    cmp     rdi, r9
    je      .cleared
    mov     r10, [rdi + co.newer]
    test    r8d, r8d
    jz      .goes
    test    dword [rdi + co.flags], HTTPASM_COOKIE_PERSISTENT
    jnz     .next
.goes:
    call    ck_remove
.next:
    mov     rdi, r10
    jmp     .cookie
.cleared:
    CK_CHANGED rbx
    sub     esi, [rbx + ck.count]
    CK_UNLOCK rbx
    mov     eax, esi
    pop     rbx
    ret
.invalid:
    mov     eax, -EINVAL
    ret
.end:

; -----------------------------------------------------------------------------
; uint32_t httpasm_cookies_count(const httpasm_cookies *cookies)
;   How many cookies it keeps, those among them that expired since anybody told it the time (httpasm.h). In: rdi. Out: eax. Clobbers nothing.
; -----------------------------------------------------------------------------
global httpasm_cookies_count:function (httpasm_cookies_count.end - httpasm_cookies_count)
align 16
httpasm_cookies_count:
    mov     eax, [rdi + ck.count]
    ret
.end:

; =============================================================================
; A request's cookies
; =============================================================================

; -----------------------------------------------------------------------------
; ck_begin: the request's host, once for however many tries. In: rbp = struc cm, .request set and its host 1 to CK_NAME_MOST octets.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ck_begin:
    mov     rax, [rbp + cm.request]
    mov     rsi, [rax + httpasm_cookie_request.host]
    mov     ecx, [rax + httpasm_cookie_request.host_length]
    mov     [rbp + cm.length], ecx
    mov     qword [rbp + cm.path_end], 0
    lea     rdi, [rbp + cm.host]
    call    ck_name
    mov     esi, ecx
    call    ha_host_is_address
    mov     [rbp + cm.address], eax
    ret

; -----------------------------------------------------------------------------
; ck_gather: the lists that may hold cookies for the request: its host's, and those of the domains above it - of two labels at least, since
;   no cookie is kept for fewer but a host's own -; none above an address (5.1.3).
;   In: rbx = store, rbp = struc cm (ck_begin's), its .version an even one. Out: .list and .lists; CF set when the store changed meanwhile.
;   Clobbers rax, rcx, rdx, rsi, rdi, r8-r11.
; -----------------------------------------------------------------------------
align 16
ck_gather:
    push    r12
    push    r13
    mov     r11d, [rbp + cm.version]
    xor     r12d, r12d                      ; the lists found
    lea     rsi, [rbp + cm.host]
    mov     ecx, [rbp + cm.length]
    xor     r13d, r13d                      ; 1 above the host
.domain:
    call    ck_hash
    CK_FIND .stale
    test    rdi, rdi
    jz      .above
    mov     rax, [rdi + cd.cookies]
    or      rax, r13
    mov     [rbp + cm.list + r12 * 8], rax
    inc     r12d
.above:
    cmp     dword [rbp + cm.address], 0
    jne     .gathered
    ; past the next ".", unless what follows is one label
.label:
    dec     ecx
    jz      .gathered
    inc     rsi
    cmp     byte [rsi - 1], '.'
    jne     .label
    mov     r13d, 1
    mov     rdi, rsi
    mov     r10d, ecx
    call    ck_labels
    mov     ecx, r10d
    jnz     .domain
.gathered:
    mov     [rbp + cm.lists], r12d
    cmp     r11d, [rbx + ck.version]
    jne     .stale
    pop     r13
    pop     r12
    clc
    ret
.stale:
    pop     r13
    pop     r12
    stc
    ret

; -----------------------------------------------------------------------------
; ck_match: the next cookie to be sent (5.4's steps 1 and 2): of what each list begins with, the one with the longest path, then the one created
;   first; passed over when it is another host's own, Secure for a request that is not, or of a path that does not cover the request's.
;   In: rbx = store, rbp = struc cm (ck_gather's). Out: rax = struc co, or 0: no more; ecx = its .pair_length; CF set when the store changed
;   meanwhile (rax means nothing then). Clobbers rdx, rsi, rdi, r8-r11.
; -----------------------------------------------------------------------------
align 16
ck_match:
    mov     r11d, [rbp + cm.version]
.again:
    mov     ecx, [rbp + cm.lists]
    test    ecx, ecx
    jz      .none
    xor     esi, esi                        ; the best so far: its list
    dec     ecx
    jz      .chosen
    ; (more lists than one: every pointer in them was found under this version, and leads to a cookie whatever became of it since; the
    ; values compared are of one state when the version still stands below)
.compare:
    mov     rax, [rbp + cm.list + rsi * 8]
    mov     rdx, [rbp + cm.list + rcx * 8]
    and     rax, ~1
    and     rdx, ~1
    mov     r8d, [rdx + co.path_length]
    cmp     r8d, [rax + co.path_length]
    jb      .worse
    ja      .better
    mov     r8, [rdx + co.created]
    cmp     r8, [rax + co.created]
    jg      .worse
    jl      .better
    mov     r8, [rdx + co.id]
    cmp     r8, [rax + co.id]
    ja      .worse
.better:
    mov     esi, ecx
.worse:
    dec     ecx
    jnz     .compare
.chosen:
    mov     rdi, [rbp + cm.list + rsi * 8]
    mov     r10, rdi
    and     r10d, 1                         ; 1: of a domain above the host
    sub     rdi, r10
    mov     rdx, [rdi + co.next]
    mov     r8d, [rdi + co.path_length]
    mov     ecx, [rdi + co.pair_length]
    mov     r9d, [rdi + co.flags]
    ; From here on: a cookie, and lengths that are its block's. (The look at the end, .none's, finds every change too; by then the lengths of two cookies
    ; that had this block one after the other, mixed, would have led past its end, and past the store's memory: tests/native/cookies.c.)
    cmp     r11d, [rbx + ck.version]
    jne     .stale
    ; its list goes on with the next, or is over: the last list takes its place
    test    rdx, rdx
    jz      .list_over
    or      rdx, r10
    jmp     .list_next
.list_over:
    mov     eax, [rbp + cm.lists]
    dec     eax
    mov     [rbp + cm.lists], eax
    mov     rdx, [rbp + cm.list + rax * 8]
.list_next:
    mov     [rbp + cm.list + rsi * 8], rdx
    ; is it for this request?
    mov     rsi, [rbp + cm.request]
    test    r9d, HTTPASM_COOKIE_HOST_ONLY
    jz      .secure
    test    r10d, r10d
    jnz     .again
.secure:
    test    r9d, HTTPASM_COOKIE_SECURE
    jz      .path
    test    dword [rsi + httpasm_cookie_request.flags], HTTPASM_COOKIE_SECURE
    jz      .again
.path:
    cmp     r8d, 1
    jne     .path_match                     ; ("/" covers every path)
.matches:
    mov     rax, rdi
    clc
    ret
.path_match:
    ; The request's path ends at its "?". Looked for once, by the first cookie that asks: most have no path but "/".
    mov     r10, [rbp + cm.path_end]
    mov     rdx, [rsi + httpasm_cookie_request.target]
    test    r10, r10
    jnz     .path_known
    mov     esi, [rsi + httpasm_cookie_request.target_length]
.question:
    cmp     r10, rsi
    jae     .path_ended
    cmp     byte [rdx + r10], '?'
    je      .path_ended
    inc     r10
    jmp     .question
.path_ended:
    inc     r10
    mov     [rbp + cm.path_end], r10
.path_known:
    ; path-match (5.1.4): the cookie's path a prefix, and nothing behind it, or a "/", or its own last octet a "/"
    dec     r10
    cmp     r8, r10
    ja      .again
    lea     rsi, [rdi + co.text + rcx]
    mov     rax, r8
.octet:
    dec     rax
    movzx   r9d, byte [rdx + rax]
    cmp     r9b, [rsi + rax]
    jne     .again
    test    rax, rax
    jnz     .octet
    cmp     r8, r10
    je      .matches
    cmp     byte [rdx + r8], '/'
    je      .matches
    cmp     byte [rsi + r8 - 1], '/'
    je      .matches
    jmp     .again
.none:
    cmp     r11d, [rbx + ck.version]
    jne     .stale
    xor     eax, eax                        ; (CF clear)
    ret
.stale:
    stc
    ret

; -----------------------------------------------------------------------------
; int64_t httpasm_cookies_write(httpasm_cookies *cookies, const httpasm_cookie_request *to, uint8_t *out, size_t capacity)
;   The cookie-string of a request (5.4) into out: its octets, 0 for none, whatever the capacity; past it nothing in out means anything
;   (httpasm.h). In: rdi, rsi, rdx, rcx. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
WR_MATCH    equ 0
WR_CAPACITY equ WR_MATCH + cm_size
WR_SECOND   equ WR_CAPACITY + 8
WR_TRIES    equ WR_SECOND + 8
WR_FRAME    equ WR_TRIES + 8                ; (nothing called here needs rsp aligned)
global httpasm_cookies_write:function (httpasm_cookies_write.end - httpasm_cookies_write)
align 16
httpasm_cookies_write:
    cmp     dword [rdi + ck.count], 0       ; nothing for anybody: what most requests of most programs come to
    je      .nothing
    mov     eax, [rsi + httpasm_cookie_request.host_length]
    dec     eax
    cmp     eax, CK_NAME_MOST
    jae     .nothing                        ; no host a cookie could be for
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    sub     rsp, WR_FRAME
    mov     rbx, rdi
    lea     rbp, [rsp + WR_MATCH]
    mov     [rbp + cm.request], rsi
    mov     r12, rdx                        ; out
    mov     [rsp + WR_CAPACITY], rcx
    CK_SECOND [rsi + httpasm_cookie_request.now], r8
    mov     [rsp + WR_SECOND], r8
    mov     rsi, [rsi + httpasm_cookie_request.now]
    cmp     rsi, [rbx + ck.soonest]
    jge     .sweep
.swept:
    call    ck_begin
    mov     dword [rsp + WR_TRIES], CK_TRIES
.try:
    mov     eax, [rbx + ck.version]
    test    eax, 1
    jnz     .busy
.steady:
    mov     [rbp + cm.version], eax
    xor     r13d, r13d                      ; the octets so far
    call    ck_gather
    jc      .busy
.cookie:
    call    ck_match
    jc      .busy
    test    rax, rax
    jz      .written
    ; "; " between two, then the pair (steps 4.1 and 4.2)
    mov     r14, rax
    lea     rdx, [r13 + rcx]
    test    r13, r13
    jz      .pair
    add     rdx, 2
.pair:
    cmp     rdx, [rsp + WR_CAPACITY]
    ja      .counted
    test    r13, r13
    jz      .first
    mov     word [r12 + r13], '; '
    add     r13, 2
.first:
    lea     rdi, [r12 + r13]
    lea     rsi, [r14 + co.text]
    mov     r13, rdx
    call    ha_copy_short                   ; (plain loads: what rep movsb reads may be read out of order, after .version)
    jmp     .accessed
.counted:
    mov     r13, rdx
.accessed:
    ; Step 3: its last access is now. To the second, so that threads that send it all the time do not hand its cache line round; and of a
    ; cookie that has just left the store, or whose block is another one by now, a last access is all this can touch.
    mov     rax, [rsp + WR_SECOND]
    cmp     rax, [r14 + co.accessed]
    je      .cookie
    mov     [r14 + co.accessed], rax
    jmp     .cookie
.written:
    cmp     dword [rsp + WR_TRIES], 0
    jge     .out
    CK_UNLOCK rbx
.out:
    mov     rax, r13
    add     rsp, WR_FRAME
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.nothing:
    xor     eax, eax
    ret
.busy:
    ; A change is being made, or was made meanwhile: again, and after so many times as one of the writers, whom nothing changes under.
    pause
    dec     dword [rsp + WR_TRIES]
    jns     .try
    call    ck_lock
    mov     eax, [rbx + ck.version]
    jmp     .steady
.sweep:
    call    ck_lock                         ; (rsi: now)
    call    ck_sweep
    CK_UNLOCK rbx
    jmp     .swept
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_cookies_list(httpasm_cookies *cookies, const httpasm_cookie_request *of, void *room, size_t size, uint32_t *count)
;   The cookies a request would be sent with, in that order, or all of them, the oldest first, copied into room: an array of httpasm_cookie,
;   then what they point to (httpasm.h). Returns the octets that takes, whatever the size, and their number. A reader that takes the lock:
;   nobody asks this for every request, and the answer is one state of the store however long it is.
;   In: rdi, rsi, rdx, rcx, r8. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
LS_MATCH    equ 0
LS_ROOM     equ LS_MATCH + cm_size
LS_SIZE     equ LS_ROOM + 8
LS_COUNT    equ LS_SIZE + 8
LS_FRAME    equ LS_COUNT + 8                ; (nothing called here needs rsp aligned)
global httpasm_cookies_list:function (httpasm_cookies_list.end - httpasm_cookies_list)
align 16
httpasm_cookies_list:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, LS_FRAME
    mov     rbx, rdi
    lea     rbp, [rsp + LS_MATCH]
    mov     [rbp + cm.request], rsi
    mov     [rsp + LS_ROOM], rdx
    mov     [rsp + LS_SIZE], rcx
    mov     [rsp + LS_COUNT], r8
    cmp     dword [rsi + httpasm_cookie_request.host_length], CK_NAME_MOST
    ja      .no_host
    call    ck_lock
    mov     rax, [rbp + cm.request]
    mov     rsi, [rax + httpasm_cookie_request.now]
    cmp     rsi, [rbx + ck.soonest]
    jl      .fresh
    call    ck_sweep
.fresh:
    xor     r15d, r15d                      ; r15: 0 while they are measured, then where the next one's record goes
    xor     r12d, r12d                      ; r12: the octets of all, then where the next text goes
    xor     r13d, r13d                      ; r13: how many
.pass:
    mov     rax, [rbp + cm.request]
    lea     r14, [rbx + ck.ring - co.older]
    cmp     dword [rax + httpasm_cookie_request.host_length], 0
    je      .next                           ; r14: the one before the next, for all of them
    xor     r14d, r14d
    call    ck_begin
    mov     eax, [rbx + ck.version]
    mov     [rbp + cm.version], eax
    call    ck_gather
.next:
    test    r14, r14
    jz      .match
    mov     r14, [r14 + co.newer]
    lea     rax, [rbx + ck.ring - co.older]
    cmp     r14, rax
    je      .passed
    mov     rax, r14
    jmp     .cookie
.match:
    call    ck_match                        ; (nothing changes: CF is clear)
    test    rax, rax
    jz      .passed
.cookie:
    mov     rdx, [rax + co.domain]
    test    r15, r15
    jnz     .copy
    ; its record, its pair but for the "=", its domain and its path
    inc     r13d
    mov     ecx, [rax + co.pair_length]
    lea     r12, [r12 + rcx + httpasm_cookie_size - 1]
    mov     ecx, [rdx + cd.length]
    add     r12, rcx
    mov     ecx, [rax + co.path_length]
    add     r12, rcx
    jmp     .next
.copy:
    mov     rdi, r12
    lea     rsi, [rax + co.text]
    mov     ecx, [rax + co.name_length]
    mov     [r15 + httpasm_cookie.name], rdi
    mov     [r15 + httpasm_cookie.name_length], ecx
    rep     movsb
    inc     rsi                             ; the "="
    mov     ecx, [rax + co.pair_length]
    sub     ecx, [rax + co.name_length]
    dec     ecx
    mov     [r15 + httpasm_cookie.value], rdi
    mov     [r15 + httpasm_cookie.value_length], ecx
    rep     movsb
    mov     ecx, [rax + co.path_length]
    mov     [r15 + httpasm_cookie.path], rdi
    mov     [r15 + httpasm_cookie.path_length], ecx
    rep     movsb
    lea     rsi, [rdx + cd.text]
    mov     ecx, [rdx + cd.length]
    mov     [r15 + httpasm_cookie.domain], rdi
    mov     [r15 + httpasm_cookie.domain_length], ecx
    rep     movsb
    mov     r12, rdi
    mov     rcx, [rax + co.expires]
    mov     [r15 + httpasm_cookie.expires], rcx
    mov     rcx, [rax + co.created]
    mov     [r15 + httpasm_cookie.created], rcx
    mov     rcx, [rax + co.accessed]
    mov     [r15 + httpasm_cookie.accessed], rcx
    mov     ecx, [rax + co.flags]
    mov     [r15 + httpasm_cookie.flags], rcx   ; (and .reserved: 0)
    add     r15, httpasm_cookie_size
    jmp     .next
.passed:
    test    r15, r15
    jnz     .listed
    mov     rax, [rsp + LS_COUNT]
    mov     [rax], r13d
    mov     [rsp + LS_COUNT], r12           ; (what it answers, from here on)
    cmp     r12, [rsp + LS_SIZE]
    ja      .listed
    test    r13d, r13d
    jz      .listed
    mov     r15, [rsp + LS_ROOM]
    imul    r12, r13, httpasm_cookie_size
    add     r12, r15                        ; the texts, behind the last record
    jmp     .pass
.listed:
    CK_UNLOCK rbx
    mov     rax, [rsp + LS_COUNT]
    jmp     .out
.no_host:
    mov     dword [r8], 0                   ; longer than any host: no cookie is for it
    xor     eax, eax
.out:
    add     rsp, LS_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; =============================================================================
; The store itself
; =============================================================================

; -----------------------------------------------------------------------------
; httpasm_cookies *httpasm_cookies_create(const httpasm_cookies_options *options, int *error)
;   An empty store (httpasm.h). NULL with *error (when error is not NULL): -EINVAL - a flag, or max_octets past 65,536 -, -ENOMEM, or
;   httpasm_random's -errno. In: rdi, rsi. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_cookies_create:function (httpasm_cookies_create.end - httpasm_cookies_create)
align 16
httpasm_cookies_create:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, 8                          ; four pushes and 8: aligned for the calls; [rsp] the store
    mov     r12, rdi
    mov     r13, rsi
    test    r12, r12
    jz      .allocate
    mov     r14d, -EINVAL
    cmp     dword [r12 + httpasm_cookies_options.flags], 0
    jne     .failed
    cmp     dword [r12 + httpasm_cookies_options.max_octets], CK_OCTETS_MOST
    ja      .failed
.allocate:
    mov     r14d, -ENOMEM
    mov     rdi, rsp
    mov     esi, 64
    mov     edx, ck_size
    call    posix_memalign wrt ..plt
    test    eax, eax
    jnz     .failed
    mov     rbx, [rsp]
    mov     rdi, rbx
    xor     eax, eax
    mov     ecx, ck_size
    rep     stosb
    ; ---- its limits, their defaults where the caller names none
    mov     eax, HTTPASM_COOKIES_MOST
    mov     ecx, HTTPASM_COOKIES_PER_DOMAIN
    mov     edx, HTTPASM_COOKIE_OCTETS
    test    r12, r12
    jz      .limits
    mov     rsi, [r12 + httpasm_cookies_options.public_suffix]
    mov     [rbx + ck.public_suffix], rsi
    mov     rsi, [r12 + httpasm_cookies_options.context]
    mov     [rbx + ck.context], rsi
    mov     esi, [r12 + httpasm_cookies_options.max_cookies]
    test    esi, esi
    cmovnz  eax, esi
    mov     esi, [r12 + httpasm_cookies_options.max_per_domain]
    test    esi, esi
    cmovnz  ecx, esi
    mov     esi, [r12 + httpasm_cookies_options.max_octets]
    test    esi, esi
    cmovnz  edx, esi
.limits:
    mov     [rbx + ck.max_cookies], eax
    mov     [rbx + ck.max_per_domain], ecx
    mov     [rbx + ck.max_octets], edx
    ; ---- a bucket for four cookies, a power of two of them: a store that is full has some three domains a bucket at worst
    shr     eax, 2
    mov     ecx, CK_BUCKETS_MOST
    cmp     eax, ecx
    cmova   eax, ecx
    mov     ecx, CK_BUCKETS_LEAST
    cmp     eax, ecx
    cmovb   eax, ecx
    dec     eax
    bsr     ecx, eax
    mov     edi, 2
    shl     edi, cl
    lea     eax, [rdi - 1]
    mov     [rbx + ck.mask], eax
    mov     esi, 8
    call    calloc wrt ..plt
    mov     [rbx + ck.buckets], rax
    test    rax, rax
    jz      .undo
    mov     rax, -1
    shr     rax, 1
    mov     [rbx + ck.soonest], rax
    lea     rax, [rbx + ck.ring - co.older]
    mov     [rbx + ck.ring], rax
    mov     [rbx + ck.ring + 8], rax
    mov     qword [rbx + ck.chunk_size], CK_CHUNK_FIRST
    lea     rdi, [rbx + ck.seed]
    mov     esi, 16
    call    httpasm_random
    mov     r14d, eax
    test    eax, eax
    jnz     .undo
    or      qword [rbx + ck.seed + 8], 1    ; (a multiplier of 0 would hash every name to one value)
    mov     rax, rbx
    jmp     .out
.undo:
    mov     rdi, [rbx + ck.buckets]
    call    free wrt ..plt
    mov     rdi, rbx
    call    free wrt ..plt
.failed:
    xor     eax, eax
    test    r13, r13
    jz      .out
    mov     [r13], r14d
.out:
    add     rsp, 8
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_cookies_destroy(httpasm_cookies *cookies)
;   The store and every cookie in it go; NULL does nothing. No call on it may be running (httpasm.h). In: rdi. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
global httpasm_cookies_destroy:function (httpasm_cookies_destroy.end - httpasm_cookies_destroy)
align 16
httpasm_cookies_destroy:
    test    rdi, rdi
    jz      .none
    push    rbx
    push    r12
    sub     rsp, 8                          ; two pushes and 8: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + ck.chunks]
.chunk:
    test    r12, r12
    jz      .chunks_done
    mov     rdi, r12
    mov     r12, [r12]
    call    free wrt ..plt
    jmp     .chunk
.chunks_done:
    mov     rdi, [rbx + ck.buckets]
    call    free wrt ..plt
    mov     rdi, rbx
    call    free wrt ..plt
    add     rsp, 8
    pop     r12
    pop     rbx
.none:
    ret
.end:
