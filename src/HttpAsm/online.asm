; =============================================================================
; online.asm - online verification (M3 step 7d): path building that fetches what its verdict
; lacks, behind a cache every verification on one online object shares (httpasm.h's "Online
; verification" section has the contract).
;
; The object: its settings, a reader-writer lock (pthread_rwlock_t) and the cache - an array of
; entries (a CRL, an OCSP response, a caIssuers body), each keyed by a SHA-256 (of the OCSP request,
; or of the kind's octet and the URI), with its expiry and its fetch order. The CRLs live in one
; httpasm_crl_store the object owns, which every verification consults as its revocation block's
; more_crls (7d2a's second store: searched as one store with the caller's crls, its CRLs counted as
; added after); a CRL joins it in place while its room holds it, and the store is rebuilt into a
; new room (the live CRLs added again in their order) when one leaves or the room is full.
;
; A verification (httpasm_chain_verify_online): passes, each one httpasm_chain_verify under the read
; lock over the caller's certificates and the issuers taken so far, with the caller's revocation
; block - its stapled responses, then the responses this verification took from the cache - and the
; cache's store beside it. Between passes, with no lock held:
;   - REVOCATION_UNKNOWN at a certificate: its OCSP request is built for the issuer the kept path
;     names (7d2a: the next certificate up, or the anchor), and the cache's response taken, or its
;     responder asked (the certificate's AIA id-ad-ocsp http URIs); else its distribution points'
;     CRLs fetched (each fullName's http URIs, then freshestCRL's) - a CRL the cache holds fresh was
;     consulted already;
;   - UNTRUSTED at a certificate (the top of the deepest dead branch: chain.asm's): its caIssuers'
;     certificates copied into the work room and added to the list.
; Each key is tried once a verification; a verification fetches max_fetches times at most; the
; cache's fresh entry is taken in place of a fetch; nothing is left to try, and the verdict stands.
;
; Why the trial: the fetches are plain http (RFC 5280's), and anyone on the path can answer them.
; An answer never makes a verdict wrong - path validation verifies every signature - but a forged
; one kept as fresh would shut the genuine answer out of the cache for as long as it claimed: a
; denial of service for every verification on the object. So the entry a verification took for a
; certificate is dropped when the pass after it is still the same verdict at the same certificate:
; it decided nothing (forged, unauthorized, out of scope, stale, or "unknown").
;
; Why issuers are copied: a valid path's policy set points into its certificates, and the result
; must outlive the read lock and any eviction; the CRLs and responses are read under the lock only
; (the result keeps an index into the responses, path.ocsp, never a pointer). (7d3b) So a server's
; staple (httpasm_online_staple) is copied inside the search that decided, under its lock: by the
; time the verification returns, another thread's add may have evicted the entry.
;
; (7d3a) httpasm_online_verify is the verification in a TLS configuration's search shape
; (httpasm_chain_verify_fn: the object first), so the engines fetch what their verdict lacks.
;
; Fresh means fresh at the verification's own time (options->time), so a verification about another
; moment than now judges the cache as of that moment - and tests are deterministic.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

extern pthread_rwlock_init
extern pthread_rwlock_destroy
extern pthread_rwlock_rdlock
extern pthread_rwlock_wrlock
extern pthread_rwlock_unlock

; (EINVAL and ENOMEM come from internal/driver.inc)

OK_CRL              equ 1               ; an entry's kind: a CRL (the store holds its DER)
OK_OCSP             equ 2               ; an OCSP response (keyed by its request's SHA-256)
OK_ISSUERS          equ 3               ; a caIssuers body (one certificate, or a certs-only message)

ONLINE_FLAGS        equ HTTPASM_ONLINE_NO_OCSP | HTTPASM_ONLINE_NO_CRLS | HTTPASM_ONLINE_NO_ISSUERS | HTTPASM_ONLINE_CACHED
ONLINE_FETCH_FLAGS  equ HTTPASM_FETCH_ALLOW_LOOPBACK | HTTPASM_FETCH_ALLOW_PRIVATE | HTTPASM_FETCH_ALLOW_LINK_LOCAL | HTTPASM_FETCH_NO_CACHE
ONLINE_TRIED        equ 64              ; keys one verification tries, at most
ONLINE_DAY          equ 86400           ; a caIssuers entry's life when the response gave no max-age
ONLINE_ROOM_MIN     equ 1 << 20         ; the CRL store's room, at least (adds in place, no rebuild)
; EMSGSIZE (90): (7d3b) a staple longer than the caller's room - driver.inc's since M4 step 6b (the UDP
; datapath's: a datagram past the interface's MTU), which client.asm's responses read too
ONLINE_REQUEST_MAX  equ 512             ; an OCSP request's octets, at most (RFC 9919's: about 100;
                                        ; a longer one - a serial far past 20 octets - asks no responder)

; The online object (malloc'd, zeroed).
struc ol
    .lock:          resb 64             ; pthread_rwlock_t (56 octets on glibc x86-64)
    .fetch:         resb httpasm_fetch_options_size ; every fetch's options (NO_CACHE added per fetch)
    .max_octets:    resq 1              ; the bodies' octets, at most
    .max_body:      resd 1              ; a fetched CRL's octets, at most
    .max_fetches:   resd 1              ; one verification's fetches, at most
    .flags:         resd 1              ; HTTPASM_ONLINE_*
    .reserved:      resd 1
    .entries:       resq 1              ; oe[capacity] (malloc'd), or 0
    .count:         resq 1              ; the entries held
    .capacity:      resq 1              ; the entries the array holds
    .octets:        resq 1              ; their bodies' octets (a CRL's: its DER in the store)
    .sequence:      resq 1              ; the next fetch order
    .room:          resq 1              ; the store's room (malloc'd), or 0: no CRL held
    .room_size:     resq 1
    .fetches:       resq 1              ; stats: fetches made (lock xadd: no lock held while fetching)
    .dropped:       resq 1              ; stats: entries dropped (under the write lock)
    .searches:      resq 1              ; stats: searches made (lock inc: under the read lock, many at once)
    .store:         resb httpasm_crl_store_size ; the cache's CRLs: every verification's more_crls
endstruc

; A cache entry (96 octets).
struc oe
    .kind:          resd 1              ; OK_*
    .reserved:      resd 1
    .key:           resb 32             ; SHA-256 (the module header says of what)
    .body:          resq 1              ; OCSP and issuers: the body (malloc'd); a CRL: 0
    .length:        resq 1              ; the body's octets (a CRL's DER)
    .expires:       resq 1              ; the last second it is fresh at
    .order:         resq 1              ; when it was added (eviction: the lowest first)
    .record:        resq 1              ; a CRL: its index in the store (the order added)
    .entries:       resq 1              ; a CRL: its revoked entries (the room's size)
    .pad:           resq 1
endstruc

; A verification's state, in the caller's work room after the searches' room (rbx while it runs).
struc ov
    .result:        resq 1              ; the caller's httpasm_chain_result
    .online:        resq 1
    .store:         resq 1              ; the trust store
    .count:         resq 1              ; the caller's certificates
    .n:             resq 1              ; the list's certificates now (the fetched issuers after)
    .limit:         resq 1              ; the list's most: count + HTTPASM_ONLINE_ISSUERS, CHAIN_MAX at most
    .chain:         resq 1              ; the searches' room: the work room's start
    .chain_size:    resq 1              ; its octets: httpasm_chain_work(limit)
    .time:          resq 1              ; the verification's time (options->time)
    .request_length: resq 1             ; the OCSP request built, its octets
    .body:          resq 1              ; a fetched body (malloc'd) while it is the verification's
    .fetches:       resd 1              ; fetches made
    .tried:         resd 1              ; keys tried
    .ocsp_keys:     resd 1              ; responses taken from the cache (their keys)
    .stapled:       resd 1              ; the caller's responses (first in the list)
    .pending:       resd 1              ; the kind of the entry on trial (0: none)
    .pending_error: resd 1              ; the verdict it was taken for: the error ...
    .pending_index: resd 1              ; ... at that certificate
    .flags:         resd 1              ; the caller's revocation flags
    .pending_key:   resb 32
    .key:           resb 32             ; the key being tried
    .path:          resb httpasm_path_options_size  ; the caller's options, revocation pointing below
    .revocation:    resb httpasm_revocation_size    ; the caller's block, the cache's beside it
    .fetch:         resb httpasm_fetch_options_size ; this fetch's options (the object's, NO_CACHE maybe)
    .fetched:       resb httpasm_fetch_result_size
    .sha:           resb httpasm_sha256_ctx_size
    .url:           resb httpasm_url_size
    .cert:          resb httpasm_certificate_size   ; the certificate acted for
    .issuer:        resb httpasm_certificate_size   ; its issuer, when a received one
    .ext:           resb httpasm_x509_extensions_size
    .ad:            resb httpasm_access_description_size
    .dp:            resb httpasm_distribution_point_size
    .gn:            resb httpasm_general_name_size
    .response:      resb httpasm_ocsp_response_size
    .cursor:        resb httpasm_ocsp_cursor_size
    .single:        resb httpasm_ocsp_single_size
    .crl:           resb httpasm_crl_size
    .request:       resb ONLINE_REQUEST_MAX
    .found:         resq HTTPASM_ONLINE_ISSUERS     ; a body's certificates, while copied in
    .found_lengths: resq HTTPASM_ONLINE_ISSUERS
    .certs:         resq HTTPASM_CHAIN_MAX          ; the list searched
    .lengths:       resq HTTPASM_CHAIN_MAX
    .ocsp:          resq HTTPASM_REVOCATION_OCSP_MAX ; the responses judged
    .ocsp_lengths:  resq HTTPASM_REVOCATION_OCSP_MAX
    .ocsp_key:      resb 32 * HTTPASM_REVOCATION_OCSP_MAX ; the cache's responses taken, by key
    .tried_key:     resb 32 * ONLINE_TRIED          ; every key tried
    .staple:        resq 1              ; (7d3b) httpasm_online_staple's request (os), or 0 - last, so
                                        ; no field before it moved
endstruc
OV_SIZE             equ (ov_size + 63) & -64

; (7d3b) httpasm_online_staple's request, in its frame: where the staple goes, and what came of it.
struc os
    .out:           resq 1              ; the caller's room (NULL only with a capacity of 0)
    .capacity:      resq 1              ; its octets
    .length:        resq 1              ; out: the response's octets copied; 0 while none of the
                                        ; cache's decided the end entity's status; -EMSGSIZE when it
                                        ; is longer than the capacity (nothing copied)
    .expires:       resq 1              ; out: with a response, its entry's last fresh second
endstruc
; the work room past the searches' (aligned up to 64 inside it) and the state: the issuers' copies
ONLINE_COPIES       equ HTTPASM_ONLINE_ISSUERS * HTTPASM_ONLINE_CERTIFICATE_MAX
ONLINE_EXTRA        equ 63 + OV_SIZE + ONLINE_COPIES

; OL_LOCK / OL_UNLOCK online-register, which: the object's lock taken (rdlock, wrlock) or left.
; Clobbers the caller-saved registers. (Locking cannot fail here: no recursion, no error-checking
; kind; glibc's EAGAIN - too many readers - needs 2^30 of them at once.)
%macro OL_LOCK 2
    lea     rdi, [%1 + ol.lock]
    call    pthread_rwlock_%2 wrt ..plt
%endmacro
%macro OL_UNLOCK 1
    lea     rdi, [%1 + ol.lock]
    call    pthread_rwlock_unlock wrt ..plt
%endmacro

section .rodata
align 8
ol_oid_ocsp:        db 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01   ; id-ad-ocsp (1.3.6.1.5.5.7.48.1)
ol_oid_ca_issuers:  db 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02   ; id-ad-caIssuers (...48.2)

section .text

; -----------------------------------------------------------------------------
; httpasm_online *httpasm_online_create(const httpasm_online_options *options, int *error)
;   A new object, its cache empty: its settings checked and their defaults taken, its lock made.
;   NULL with *error (when error is not NULL) -EINVAL - a reserved field or an unknown flag of the
;   options or of their fetch options, a max_body past max_octets - or -ENOMEM.
; -----------------------------------------------------------------------------
global httpasm_online_create:function (httpasm_online_create.end - httpasm_online_create)
align 16
httpasm_online_create:
    push    rbx
    push    r12
    push    r13                             ; (3 pushes: rsp 16-aligned at the calls)
    mov     r12, rdi
    mov     r13, rsi
    test    r12, r12
    jz      .allocate
    ; what the caller owes: every reserved field 0, every flag a known one
    mov     eax, [r12 + httpasm_online_options.reserved]
    or      eax, [r12 + httpasm_online_options.reserved + 4]
    or      eax, [r12 + httpasm_online_options.reserved + 8]
    or      eax, [r12 + httpasm_online_options.fetch + httpasm_fetch_options.reserved]
    jnz     .invalid
    test    dword [r12 + httpasm_online_options.flags], ~ONLINE_FLAGS
    jnz     .invalid
    test    dword [r12 + httpasm_online_options.fetch + httpasm_fetch_options.flags], ~ONLINE_FETCH_FLAGS
    jnz     .invalid
.allocate:
    mov     edi, 1
    mov     esi, ol_size
    call    calloc wrt ..plt
    test    rax, rax
    jz      .memory
    mov     rbx, rax
    ; the settings, defaults where zero (or with no options at all)
    mov     qword [rbx + ol.max_octets], HTTPASM_ONLINE_MAX_OCTETS
    mov     dword [rbx + ol.max_body], HTTPASM_ONLINE_MAX_BODY
    mov     dword [rbx + ol.max_fetches], HTTPASM_ONLINE_MAX_FETCHES
    test    r12, r12
    jz      .lock
    movdqu  xmm0, [r12 + httpasm_online_options.fetch]
    movdqu  xmm1, [r12 + httpasm_online_options.fetch + 16]
    movdqu  [rbx + ol.fetch], xmm0
    movdqu  [rbx + ol.fetch + 16], xmm1
    mov     rax, [r12 + httpasm_online_options.max_octets]
    test    rax, rax
    jz      .body
    mov     [rbx + ol.max_octets], rax
.body:
    mov     eax, [r12 + httpasm_online_options.max_body]
    test    eax, eax
    jz      .fetches
    mov     [rbx + ol.max_body], eax
.fetches:
    mov     eax, [r12 + httpasm_online_options.max_fetches]
    test    eax, eax
    jz      .flags
    mov     [rbx + ol.max_fetches], eax
.flags:
    mov     eax, [r12 + httpasm_online_options.flags]
    mov     [rbx + ol.flags], eax
    ; a fetched CRL must fit the cache whole, or none could ever be kept
    mov     eax, [rbx + ol.max_body]
    cmp     rax, [rbx + ol.max_octets]
    ja      .invalid_free
.lock:
    lea     rdi, [rbx + ol.lock]
    xor     esi, esi
    call    pthread_rwlock_init wrt ..plt
    test    eax, eax
    jnz     .memory_free                    ; (glibc's init cannot fail; another libc's ENOMEM)
    mov     rax, rbx
    jmp     .out
.invalid_free:
    mov     rdi, rbx
    call    free wrt ..plt
.invalid:
    mov     eax, -EINVAL
    jmp     .error
.memory_free:
    mov     rdi, rbx
    call    free wrt ..plt
.memory:
    mov     eax, -ENOMEM
.error:
    test    r13, r13
    jz      .null
    mov     [r13], eax
.null:
    xor     eax, eax
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_online_destroy(httpasm_online *online)
;   Frees every body, the entries, the store's room, the lock and the object. NULL: nothing. No
;   verification may be running on it (it would read freed memory).
; -----------------------------------------------------------------------------
global httpasm_online_destroy:function (httpasm_online_destroy.end - httpasm_online_destroy)
align 16
httpasm_online_destroy:
    test    rdi, rdi
    jz      .none
    push    rbx
    push    r12
    push    r13                             ; (3 pushes: aligned at the calls)
    mov     rbx, rdi
    mov     r12, [rbx + ol.entries]
    mov     r13, [rbx + ol.count]
.entry:
    test    r13, r13
    jz      .entries
    mov     rdi, [r12 + oe.body]
    call    free wrt ..plt                  ; (a CRL's is 0: nothing)
    add     r12, oe_size
    dec     r13
    jmp     .entry
.entries:
    mov     rdi, [rbx + ol.entries]
    call    free wrt ..plt
    mov     rdi, [rbx + ol.room]
    call    free wrt ..plt
    lea     rdi, [rbx + ol.lock]
    call    pthread_rwlock_destroy wrt ..plt
    mov     rdi, rbx
    call    free wrt ..plt
    pop     r13
    pop     r12
    pop     rbx
.none:
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_online_stats_get(httpasm_online *online, httpasm_online_stats *stats)
;   The object's numbers, read under the read lock (entries, octets, dropped and the store change
;   under the write lock; fetches and searches are counted atomically, by threads that hold no
;   lock or the read lock).
; -----------------------------------------------------------------------------
global httpasm_online_stats_get:function (httpasm_online_stats_get.end - httpasm_online_stats_get)
align 16
httpasm_online_stats_get:
    push    rbx
    push    r12
    push    r13                             ; (3 pushes: aligned at the calls)
    mov     rbx, rdi
    mov     r12, rsi
    OL_LOCK rbx, rdlock
    mov     rax, [rbx + ol.count]
    mov     [r12 + httpasm_online_stats.entries], rax
    mov     rax, [rbx + ol.octets]
    mov     [r12 + httpasm_online_stats.octets], rax
    mov     rax, [rbx + ol.fetches]
    mov     [r12 + httpasm_online_stats.fetches], rax
    mov     rax, [rbx + ol.dropped]
    mov     [r12 + httpasm_online_stats.dropped], rax
    mov     rax, [rbx + ol.searches]
    mov     [r12 + httpasm_online_stats.searches], rax
    mov     eax, [rbx + ol.store + httpasm_crl_store.count]     ; (a dword: zero-extended)
    mov     [r12 + httpasm_online_stats.crls], rax
    mov     rax, [rbx + ol.room_size]
    mov     [r12 + httpasm_online_stats.room], rax
    OL_UNLOCK rbx
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; size_t httpasm_online_work(size_t count)
;   httpasm_chain_work for the longest list a verification makes (count and the issuers it may
;   add, HTTPASM_CHAIN_MAX at most), then 63 octets of alignment, the state and the issuers'
;   copies; SIZE_MAX for a count of 0 or past HTTPASM_CHAIN_MAX.
; -----------------------------------------------------------------------------
global httpasm_online_work:function (httpasm_online_work.end - httpasm_online_work)
align 16
httpasm_online_work:
    mov     rax, -1
    test    rdi, rdi
    jz      .out
    cmp     rdi, HTTPASM_CHAIN_MAX
    ja      .out
    push    rbx                             ; (one push: aligned at the call)
    lea     rdi, [rdi + HTTPASM_ONLINE_ISSUERS]
    mov     eax, HTTPASM_CHAIN_MAX
    cmp     rdi, rax
    cmova   rdi, rax
    call    httpasm_chain_work
    add     rax, ONLINE_EXTRA
    pop     rbx
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_chain_verify_online(httpasm_chain_result *result, httpasm_online *online,
;     const httpasm_trust_store *store, const uint8_t *const *certificates, const size_t *lengths,
;     size_t count, const httpasm_path_options *options, void *work, size_t work_size)
;   The passes and the fetches between them (this file's header). Returns as httpasm_chain_verify;
;   the result is the last pass's. A refusal is httpasm_chain_verify's own (asked with no room, so
;   that the result has its shape exactly). (7d3b) .verify is httpasm_online_staple's way in, rax
;   its staple request (os): the search that answers 0 copies the response that decided the end
;   entity's status while it holds the cache's lock (ov_pass, ov_staple_copy); the function's own
;   entry asks none (rax 0). Exits before the state is made (a refusal, a list's LENGTH) leave the
;   request as its caller made it.
; Frame: a slot (the list's limit while the room is measured) and (7d3b) the staple request, then
;   the six pushes, the return address and the three stack arguments.
; -----------------------------------------------------------------------------
CO_LIMIT            equ 0                   ; the list's most, across httpasm_chain_work
CO_STAPLE           equ 8                   ; (7d3b) the staple request (os), or 0
CO_FRAME            equ 24                  ; (6 pushes and 24: rsp 16-aligned at the calls)
CO_OPTIONS          equ CO_FRAME + 48 + 8   ; options (past the frame, 6 pushes, the return address)
CO_WORK             equ CO_OPTIONS + 8
CO_SIZE             equ CO_OPTIONS + 16

global httpasm_chain_verify_online:function (httpasm_chain_verify_online.end - httpasm_chain_verify_online)
align 16
httpasm_chain_verify_online:
    xor     eax, eax                        ; (7d3b) no staple asked
.verify:                                    ; (httpasm_online_staple's way in: rax its request)
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, CO_FRAME
    mov     [rsp + CO_STAPLE], rax
    mov     eax, -2
    test    rdi, rdi
    jz      .return                         ; no result: -2, nothing written (as httpasm_chain_verify)
    ; the arguments, kept across the calls
    mov     r15, rdi                        ; result
    mov     r14, rsi                        ; online
    mov     r13, rdx                        ; store
    mov     r12, rcx                        ; certificates
    mov     rbp, r8                         ; lengths
    mov     rbx, r9                         ; count
    ; a count of 0 or past the bound is the list's own failure, judged before the arguments:
    ; httpasm_chain_verify's LENGTH, nothing fetched
    test    rbx, rbx
    jz      .direct
    cmp     rbx, HTTPASM_CHAIN_MAX
    ja      .direct
    ; what the caller owes: no NULL, a room this large, no more_crls of its own (the cache's goes
    ; there) - each refused as httpasm_chain_verify refuses it
    test    r14, r14
    jz      .refuse
    test    r13, r13
    jz      .refuse
    test    r12, r12
    jz      .refuse
    test    rbp, rbp
    jz      .refuse
    mov     rax, [rsp + CO_OPTIONS]
    test    rax, rax
    jz      .refuse
    cmp     qword [rsp + CO_WORK], 0
    je      .refuse
    mov     rdx, [rax + httpasm_path_options.revocation]
    test    rdx, rdx
    jz      .room
    cmp     qword [rdx + httpasm_revocation.more_crls], 0
    jne     .refuse
    ; the caller's responses must be a block httpasm_chain_verify takes - at most the bound, and
    ; arrays with a count - before they are copied beside the cache's: it refuses the others itself
    mov     rax, [rdx + httpasm_revocation.ocsp_count]
    cmp     rax, HTTPASM_REVOCATION_OCSP_MAX
    ja      .direct
    test    rax, rax
    jz      .room
    cmp     qword [rdx + httpasm_revocation.ocsp], 0
    je      .direct
    cmp     qword [rdx + httpasm_revocation.ocsp_lengths], 0
    je      .direct
.room:
    mov     rdi, rbx
    call    httpasm_online_work
    cmp     [rsp + CO_SIZE], rax
    jb      .refuse
    ; ---- the state: after the searches' room, 64-aligned
    lea     rdi, [rbx + HTTPASM_ONLINE_ISSUERS]
    mov     eax, HTTPASM_CHAIN_MAX
    cmp     rdi, rax
    cmova   rdi, rax
    mov     [rsp + CO_LIMIT], rdi
    call    httpasm_chain_work
    mov     rdi, [rsp + CO_LIMIT]
    mov     rcx, [rsp + CO_WORK]
    lea     rdx, [rcx + rax + 63]
    and     rdx, -64                        ; the state
    mov     [rdx + ov.chain], rcx
    mov     [rdx + ov.chain_size], rax
    mov     [rdx + ov.limit], rdi
    mov     [rdx + ov.result], r15
    mov     [rdx + ov.online], r14
    mov     [rdx + ov.store], r13
    mov     [rdx + ov.count], rbx
    mov     [rdx + ov.n], rbx
    mov     rax, [rsp + CO_STAPLE]
    mov     [rdx + ov.staple], rax          ; (7d3b: 0 unless httpasm_online_staple asked)
    mov     r14, rdx                        ; the state, until rbx holds it
    ; the list: the caller's certificates first
    xor     ecx, ecx
.copy:
    mov     rax, [r12 + rcx * 8]
    mov     [r14 + ov.certs + rcx * 8], rax
    mov     rax, [rbp + rcx * 8]
    mov     [r14 + ov.lengths + rcx * 8], rax
    inc     rcx
    cmp     rcx, rbx
    jb      .copy
    mov     rbx, r14                        ; rbx: the state from here on
    ; the options, copied: revocation pointing at the state's block, when there is one
    mov     rsi, [rsp + CO_OPTIONS]
    movdqu  xmm0, [rsi]
    movdqu  xmm1, [rsi + 16]
    movdqu  xmm2, [rsi + 32]
    movdqu  xmm3, [rsi + 48]
    movdqu  [rbx + ov.path], xmm0
    movdqu  [rbx + ov.path + 16], xmm1
    movdqu  [rbx + ov.path + 32], xmm2
    movdqu  [rbx + ov.path + 48], xmm3
    mov     rax, [rsi + httpasm_path_options.time]
    mov     [rbx + ov.time], rax
    xor     eax, eax
    mov     [rbx + ov.fetches], rax         ; (fetches and tried)
    mov     [rbx + ov.ocsp_keys], rax       ; (ocsp_keys and stapled)
    mov     [rbx + ov.pending], eax
    mov     [rbx + ov.flags], eax
    mov     [rbx + ov.body], rax
    mov     rdx, [rsi + httpasm_path_options.revocation]
    test    rdx, rdx
    jz      .passes
    lea     rax, [rbx + ov.revocation]
    mov     [rbx + ov.path + httpasm_path_options.revocation], rax
    movdqu  xmm0, [rdx]
    movdqu  xmm1, [rdx + 16]
    movdqu  xmm2, [rdx + 32]
    movdqu  xmm3, [rdx + 48]
    movdqu  [rax], xmm0
    movdqu  [rax + 16], xmm1
    movdqu  [rax + 32], xmm2
    movdqu  [rax + 48], xmm3
    mov     eax, [rdx + httpasm_revocation.flags]
    mov     [rbx + ov.flags], eax
    and     dword [rbx + ov.revocation + httpasm_revocation.flags], ~HTTPASM_REVOCATION_SOFT
                                            ; (the searches judge hard: an undetermined status is
                                            ; what a fetch is for; the last pass judges soft)
    ; the caller's responses first in the state's lists (checked above: a count, its arrays)
    mov     rcx, [rdx + httpasm_revocation.ocsp_count]
    mov     rsi, [rdx + httpasm_revocation.ocsp]
    mov     rdi, [rdx + httpasm_revocation.ocsp_lengths]
    test    rcx, rcx
    jz      .lists
    mov     [rbx + ov.stapled], ecx
    xor     eax, eax
.stapled:
    mov     rdx, [rsi + rax * 8]
    mov     [rbx + ov.ocsp + rax * 8], rdx
    mov     rdx, [rdi + rax * 8]
    mov     [rbx + ov.ocsp_lengths + rax * 8], rdx
    inc     rax
    cmp     rax, rcx
    jb      .stapled
.lists:
    lea     rax, [rbx + ov.ocsp]
    mov     [rbx + ov.revocation + httpasm_revocation.ocsp], rax
    lea     rax, [rbx + ov.ocsp_lengths]
    mov     [rbx + ov.revocation + httpasm_revocation.ocsp_lengths], rax
    ; the cache's responses for the certificates as they most likely chain, before the first
    ; search: one search, when the cache holds every answer
    call    ov_speculate

    ; ---- the passes
.passes:
    call    ov_pass
    mov     r12d, eax                       ; the status
    ; the entry on trial: dropped when the verdict is still the one it was taken for
    cmp     dword [rbx + ov.pending], 0
    je      .judged
    cmp     r12d, -1
    jne     .proven
    mov     rcx, [rbx + ov.result]
    mov     eax, [rcx + httpasm_chain_result.path + httpasm_path_result.error]
    cmp     eax, [rbx + ov.pending_error]
    jne     .proven
    mov     eax, [rcx + httpasm_chain_result.path + httpasm_path_result.index]
    cmp     eax, [rbx + ov.pending_index]
    jne     .proven
    call    ov_drop_pending
.proven:
    mov     dword [rbx + ov.pending], 0
.judged:
    cmp     r12d, -1
    jne     .done                           ; valid, or refused
    mov     rcx, [rbx + ov.result]
    mov     eax, [rcx + httpasm_chain_result.path + httpasm_path_result.error]
    movsxd  rsi, dword [rcx + httpasm_chain_result.path + httpasm_path_result.index]
    cmp     eax, HTTPASM_PATH_ERROR_REVOCATION_UNKNOWN
    je      .revocation
    cmp     eax, HTTPASM_PATH_ERROR_UNTRUSTED
    jne     .done
    mov     rdi, [rbx + ov.online]
    test    dword [rdi + ol.flags], HTTPASM_ONLINE_NO_ISSUERS
    jnz     .done
    mov     rdi, rsi
    call    ov_issuers
    test    eax, eax
    jnz     .passes
    jmp     .done
.revocation:
    mov     rdi, rsi
    call    ov_revocation
    test    eax, eax
    jnz     .passes
.done:
    ; the caller's soft failure, judged on the last pass only, and only when its verdict is an
    ; undetermined status: a verdict determined otherwise stands, though httpasm_chain_verify under
    ; SOFT might take another path whose status is undetermined (httpasm.h's footgun: stricter)
    cmp     r12d, -1
    jne     .answer
    test    dword [rbx + ov.flags], HTTPASM_REVOCATION_SOFT
    jz      .answer
    mov     rcx, [rbx + ov.result]
    cmp     dword [rcx + httpasm_chain_result.path + httpasm_path_result.error], HTTPASM_PATH_ERROR_REVOCATION_UNKNOWN
    jne     .answer
    or      dword [rbx + ov.revocation + httpasm_revocation.flags], HTTPASM_REVOCATION_SOFT
    call    ov_pass
    mov     r12d, eax
.answer:
    mov     eax, r12d
    jmp     .return
.direct:
    ; httpasm_chain_verify itself, with the caller's own arguments: a count's LENGTH, a revocation
    ; block it refuses
    mov     rax, [rsp + CO_SIZE]
    jmp     .call
.refuse:
    ; httpasm_chain_verify asked with no room: its -2, and its result's shape for it
    xor     eax, eax
.call:
    ; (result, store, certificates, lengths, count, options, work, work_size): the last two on
    ; the stack, two pushes keeping rsp 16-aligned at the call
    push    rax                             ; work_size
    push    qword [rsp + CO_WORK + 8]       ; work
    mov     rdi, r15
    mov     rsi, r13
    mov     rdx, r12
    mov     rcx, rbp
    mov     r8, rbx
    mov     r9, [rsp + CO_OPTIONS + 16]
    call    httpasm_chain_verify
    add     rsp, 16
.return:
    add     rsp, CO_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_online_verify(void *online, httpasm_chain_result *result, const httpasm_trust_store
;     *store, const uint8_t *const *certificates, const size_t *lengths, size_t count,
;     const httpasm_path_options *options, void *work, size_t work_size)
;   httpasm_chain_verify_online in httpasm_chain_verify_fn's shape (7d3: a TLS configuration's
;   verify, its context the online object): the first two arguments swapped; the last three sit on
;   the stack where both shapes put them (the seventh to the ninth), so a tail jump passes them as
;   they are - no frame of its own, the answer httpasm_chain_verify_online's.
; -----------------------------------------------------------------------------
global httpasm_online_verify:function (httpasm_online_verify.end - httpasm_online_verify)
align 16
httpasm_online_verify:
    xchg    rdi, rsi
    jmp     httpasm_chain_verify_online
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_online_staple(httpasm_online *online, httpasm_chain_result *result,
;     const httpasm_trust_store *store, const uint8_t *const *certificates, const size_t *lengths,
;     size_t count, int64_t time, uint8_t *out, size_t capacity, int64_t *expires, void *work,
;     size_t work_size)
;   (7d3b) A server's staple: its chain judged as httpasm_chain_verify_online judges it, at time,
;   the end entity's status alone and hard (HTTPASM_REVOCATION_END_ENTITY; no purpose, flags,
;   policies or responses of a caller's), and the response that decided that status copied into
;   out by the search that decided (ov_staple_copy, under the cache's lock) -> rax = its octets;
;   -1 when there is nothing to staple (the chain not valid - result says why - or valid with no
;   response of the cache's deciding: path.error 0 then); -2 refused (result NULL, out NULL with a
;   capacity, or the verification's own refusals); -EMSGSIZE when the response is longer than
;   capacity (nothing copied). With a response, *expires (expires not NULL) is its entry's expiry;
;   untouched otherwise.
; Frame: the request (os), the options and the revocation block they point at, 8 octets of
;   padding; the verification's three stack arguments pushed below it at the call.
; -----------------------------------------------------------------------------
ST_REQUEST          equ 0                                       ; the request (os, 32)
ST_OPTIONS          equ ST_REQUEST + os_size                    ; httpasm_path_options (48)
ST_BLOCK            equ ST_OPTIONS + httpasm_path_options_size  ; httpasm_revocation (64)
ST_FRAME            equ ST_BLOCK + httpasm_revocation_size + 8  ; (no push: 8 mod 16 aligns the calls)
ST_ARGS             equ ST_FRAME + 8                            ; the stack arguments: time, out,
                                                                ; capacity, expires, work, work_size
    times -(ST_FRAME % 16 != 8) db 0
    times -(httpasm_path_options_size + httpasm_revocation_size != 7 * 16) db 0 ; (zeroed by seven 16s:
                                            ; a literal %rep - the coverage build preprocesses alone)

global httpasm_online_staple:function (httpasm_online_staple.end - httpasm_online_staple)
align 16
httpasm_online_staple:
    sub     rsp, ST_FRAME
    mov     rax, -2                         ; (a NULL result is the verification's own -2: nothing written)
    mov     r10, [rsp + ST_ARGS + 8]        ; out
    mov     r11, [rsp + ST_ARGS + 16]       ; capacity
    test    r10, r10
    jnz     .request
    test    r11, r11
    jnz     .out                            ; a NULL room with a capacity: refused before anything is asked
.request:
    mov     [rsp + ST_REQUEST + os.out], r10
    mov     [rsp + ST_REQUEST + os.capacity], r11
    xor     eax, eax
    mov     [rsp + ST_REQUEST + os.length], rax
    mov     [rsp + ST_REQUEST + os.expires], rax
    ; the options and their block, zeroed - no flags, purpose, policies or depth; no CRLs, no
    ; responses, no more_crls (the cache's goes there) - then the time, and the end entity's status
    ; alone, judged hard (a staple is a response that decided it, or nothing)
    pxor    xmm0, xmm0
%assign k 0
%rep 7                                      ; (the options' 48 and the block's 64: asserted above)
    movdqu  [rsp + ST_OPTIONS + k], xmm0
%assign k k + 16
%endrep
    mov     rax, [rsp + ST_ARGS]            ; time
    mov     [rsp + ST_OPTIONS + httpasm_path_options.time], rax
    lea     rax, [rsp + ST_BLOCK]
    mov     [rsp + ST_OPTIONS + httpasm_path_options.revocation], rax
    mov     dword [rsp + ST_BLOCK + httpasm_revocation.flags], HTTPASM_REVOCATION_END_ENTITY
    ; the verification, by its staple's way in (rax the request): (result, online, store,
    ; certificates, lengths, count), and options, work, work_size on the stack - pushed over 8
    ; octets of padding (rsp 16-aligned at the call), each memory operand read before its push
    ; moves rsp
    sub     rsp, 8
    push    qword [rsp + 8 + ST_ARGS + 40]  ; work_size
    push    qword [rsp + 16 + ST_ARGS + 32] ; work
    lea     rax, [rsp + 24 + ST_OPTIONS]
    push    rax                             ; options
    xchg    rdi, rsi                        ; (the result first, then the object)
    lea     rax, [rsp + 32 + ST_REQUEST]
    call    httpasm_chain_verify_online.verify
    add     rsp, 32
    test    eax, eax
    jnz     .verdict                        ; -1 and -2 as they are
    mov     rax, [rsp + ST_REQUEST + os.length]
    test    rax, rax
    jz      .nothing                        ; valid, and no response of the cache's decided
    js      .out                            ; -EMSGSIZE
    mov     rcx, [rsp + ST_ARGS + 24]       ; expires
    test    rcx, rcx
    jz      .out
    mov     rdx, [rsp + ST_REQUEST + os.expires]
    mov     [rcx], rdx
    jmp     .out
.nothing:
    mov     rax, -1
    jmp     .out
.verdict:
    movsxd  rax, eax
.out:
    add     rsp, ST_FRAME
    ret
.end:

; =============================================================================
; The verification's steps (rbx = the state, ov, in each)
; =============================================================================

; -----------------------------------------------------------------------------
; ov_pass: one search under the read lock -> eax = httpasm_chain_verify's answer. The cache's store
;   is the revocation block's more_crls when it holds a CRL; the responses judged are the caller's,
;   then each key's fresh entry (an entry dropped or expired since it was taken is simply not
;   there). Every pointer into the cache is used under this one lock only. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ov_pass:
    push    r12
    push    r13
    push    r14                             ; (3 pushes: rsp 16-aligned at the calls)
    mov     r12, [rbx + ov.online]
    OL_LOCK r12, rdlock
    cmp     qword [rbx + ov.path + httpasm_path_options.revocation], 0
    je      .search                         ; revocation not asked: nothing of the cache judged
    xor     eax, eax
    cmp     dword [r12 + ol.store + httpasm_crl_store.count], 0
    je      .crls
    lea     rax, [r12 + ol.store]
.crls:
    mov     [rbx + ov.revocation + httpasm_revocation.more_crls], rax
    mov     r13d, [rbx + ov.stapled]
    xor     r14d, r14d
.key:
    cmp     r14d, [rbx + ov.ocsp_keys]
    jae     .keyed
    mov     rdi, r12
    mov     esi, OK_OCSP
    mov     edx, r14d
    shl     edx, 5
    lea     rdx, [rbx + ov.ocsp_key + rdx]
    mov     rcx, [rbx + ov.time]
    call    ol_find
    test    rax, rax
    jz      .next_key
    mov     rcx, [rax + oe.body]
    mov     [rbx + ov.ocsp + r13 * 8], rcx
    mov     rcx, [rax + oe.length]
    mov     [rbx + ov.ocsp_lengths + r13 * 8], rcx
    inc     r13d
.next_key:
    inc     r14d
    jmp     .key
.keyed:
    mov     [rbx + ov.revocation + httpasm_revocation.ocsp_count], r13
.search:
    lock inc qword [r12 + ol.searches]      ; (readers search at once: counted atomically)
    push    qword [rbx + ov.chain_size]
    push    qword [rbx + ov.chain]          ; (2 pushes: still aligned)
    mov     rdi, [rbx + ov.result]
    mov     rsi, [rbx + ov.store]
    lea     rdx, [rbx + ov.certs]
    lea     rcx, [rbx + ov.lengths]
    mov     r8, [rbx + ov.n]
    lea     r9, [rbx + ov.path]
    call    httpasm_chain_verify
    add     rsp, 16
    mov     r13d, eax
    ; (7d3b) a staple asked, and a search that answered 0 (a valid chain: always the last pass) -
    ; the response that decided the end entity's status is copied now, while this lock keeps its
    ; body: no add or drop (the write lock's) can come between the list built above and the copy
    test    eax, eax
    jnz     .unlock                         ; (a -1's path.ocsp is -2 today - chain.asm reports a
                                            ; kept verdict's error, index and reason alone - so
                                            ; ov_staple_copy would copy nothing; this keeps it so)
    cmp     qword [rbx + ov.staple], 0
    je      .unlock
    call    ov_staple_copy
.unlock:
    OL_UNLOCK r12
    mov     eax, r13d
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ov_staple_copy: (7d3b; under ov_pass's read lock, after a search that answered 0) the response
;   whose word the end entity's status took - result.path.ocsp, past the caller's responses: one
;   the cache holds, its body valid while the lock is - copied into the staple request's room when
;   it fits (os.length its octets; -EMSGSIZE, nothing copied, when it does not), and its entry's
;   expiry: the keys walked again in ov_pass's order (nothing changes under the lock, so the same
;   entries are found in the same order), the (index - stapled)-th found one's. A status no
;   response decided (path.ocsp -1 or -2), or one of the caller's responses (httpasm_online_staple
;   gives none), leaves os.length 0. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ov_staple_copy:
    push    r12
    push    r13
    push    r14                             ; (3 pushes: rsp 16-aligned at the calls)
    mov     r13, [rbx + ov.staple]
    mov     rcx, [rbx + ov.result]
    movsxd  r12, dword [rcx + httpasm_chain_result.path + httpasm_path_result.ocsp]
    mov     eax, [rbx + ov.stapled]
    sub     r12, rax                        ; its place among the cache's responses found
    jl      .out                            ; (-1, -2, or a caller's: nothing of the cache's)
    lea     rdx, [r12 + rax]                ; (its index in the list judged, again)
    mov     rcx, [rbx + ov.ocsp_lengths + rdx * 8]
    cmp     rcx, [r13 + os.capacity]
    ja      .long
    mov     [r13 + os.length], rcx
    mov     rsi, [rbx + ov.ocsp + rdx * 8]
    mov     rdi, [r13 + os.out]
    rep     movsb                           ; (a NULL room has no capacity: .long took it)
    xor     r14d, r14d                      ; the key at hand
.key:
    cmp     r14d, [rbx + ov.ocsp_keys]
    jae     .out                            ; (never: the response is one of the keys' entries)
    mov     rdi, [rbx + ov.online]
    mov     esi, OK_OCSP
    mov     edx, r14d
    shl     edx, 5
    lea     rdx, [rbx + ov.ocsp_key + rdx]
    mov     rcx, [rbx + ov.time]
    call    ol_find
    inc     r14d
    test    rax, rax
    jz      .key                            ; (not found: not in the list judged either)
    sub     r12, 1
    jnc     .key                            ; (a response found before it)
    mov     rcx, [rax + oe.expires]
    mov     [r13 + os.expires], rcx
    jmp     .out
.long:
    mov     qword [r13 + os.length], -EMSGSIZE
.out:
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ov_drop_pending: the entry on trial decided nothing - it leaves the cache (if still there: the
;   entry of its kind and key, whatever its freshness), and an OCSP key the state's list (the last
;   one taken). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ov_drop_pending:
    push    r12
    push    r13
    push    r14                             ; (3 pushes: aligned at the calls)
    mov     r12, [rbx + ov.online]
    OL_LOCK r12, wrlock
    mov     rdi, r12
    mov     esi, [rbx + ov.pending]
    lea     rdx, [rbx + ov.pending_key]
    mov     rcx, 0x8000000000000000         ; (any expiry: the entry itself)
    call    ol_find
    test    rax, rax
    jz      .unlock
    mov     rdi, r12
    mov     rsi, rax
    call    ol_remove
    cmp     eax, OK_CRL
    jne     .unlock
    mov     rdi, r12                        ; a CRL: the store without it
    xor     esi, esi
    xor     edx, edx
    xor     ecx, ecx
    call    ol_rebuild                      ; (no memory: its DER stays, unlisted, until the next)
.unlock:
    OL_UNLOCK r12
    cmp     dword [rbx + ov.pending], OK_OCSP
    jne     .out
    dec     dword [rbx + ov.ocsp_keys]      ; (an OCSP trial's key is the last one taken)
.out:
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ov_tried: is ov.key tried already? -> eax 1 or 0; else (eax 0) it is now, unless the list is
;   full: eax 2 (nothing more may be tried). Leaf.
; -----------------------------------------------------------------------------
align 16
ov_tried:
    movdqu  xmm0, [rbx + ov.key]
    movdqu  xmm1, [rbx + ov.key + 16]
    mov     ecx, [rbx + ov.tried]
    lea     rdx, [rbx + ov.tried_key]
.loop:
    test    ecx, ecx
    jz      .new
    movdqu  xmm2, [rdx]
    movdqu  xmm3, [rdx + 16]
    pcmpeqb xmm2, xmm0
    pcmpeqb xmm3, xmm1
    pand    xmm2, xmm3
    pmovmskb eax, xmm2
    cmp     eax, 0xFFFF
    je      .seen
    add     rdx, 32
    dec     ecx
    jmp     .loop
.new:
    mov     eax, 2
    cmp     dword [rbx + ov.tried], ONLINE_TRIED
    jae     .out                            ; the list full
    movdqu  [rdx], xmm0
    movdqu  [rdx + 16], xmm1
    inc     dword [rbx + ov.tried]
    xor     eax, eax
    ret
.seen:
    mov     eax, 1
.out:
    ret

; -----------------------------------------------------------------------------
; ov_key_uri: rdi = a URI, rsi = its octets, edx = the kind -> ov.key = SHA-256 of the kind's
;   octet, then the URI (a CRL's and a caIssuers' keys of one URI differ). Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ov_key_uri:
    push    r12
    push    r13
    push    rdx                             ; (the kind's octet, on the stack; 3 pushes: aligned)
    mov     r12, rdi
    mov     r13, rsi
    lea     rdi, [rbx + ov.sha]
    call    httpasm_sha256_init
    lea     rdi, [rbx + ov.sha]
    mov     rsi, rsp                        ; (the low octet: x86 is little-endian)
    mov     edx, 1
    call    httpasm_sha256_update
    lea     rdi, [rbx + ov.sha]
    mov     rsi, r12
    mov     rdx, r13
    call    httpasm_sha256_update
    lea     rdi, [rbx + ov.sha]
    lea     rsi, [rbx + ov.key]
    call    httpasm_sha256_final
    pop     rdx
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ov_may_fetch: -> eax 1 when the verification may fetch once more (the object not CACHED, the
;   verification's fetches below max_fetches), else 0. Leaf.
; -----------------------------------------------------------------------------
align 16
ov_may_fetch:
    mov     rcx, [rbx + ov.online]
    xor     eax, eax
    test    dword [rcx + ol.flags], HTTPASM_ONLINE_CACHED
    jnz     .out
    mov     edx, [rbx + ov.fetches]
    cmp     edx, [rcx + ol.max_fetches]
    setb    al
.out:
    ret

; -----------------------------------------------------------------------------
; ov_stale: -> eax 1 when the cache holds an entry of kind esi and key ov.key that is no longer
;   fresh (a fetch again sends no-cache: RFC 9919 7.2 - a proxy must not answer it with what
;   expired), else 0. Takes and leaves the read lock. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ov_stale:
    push    r12
    push    r13
    push    r14                             ; (3 pushes: aligned at the calls)
    mov     r12, [rbx + ov.online]
    mov     r13d, esi
    OL_LOCK r12, rdlock
    mov     rdi, r12
    mov     esi, r13d
    lea     rdx, [rbx + ov.key]
    mov     rcx, 0x8000000000000000
    call    ol_find
    xor     r14d, r14d
    test    rax, rax
    jz      .unlock
    mov     rcx, [rax + oe.expires]
    cmp     rcx, [rbx + ov.time]
    setl    r14b                            ; held, and expired at the verification's time
.unlock:
    OL_UNLOCK r12
    mov     eax, r14d
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ov_fetch: rdi = an http URI, rsi = its octets, edx = the body's room, ecx = 1 for an OCSP request
;   (ov.request, ov.request_length) else 0, r8d = 1 to ask with no-cache -> rax = the body's
;   octets in ov.body (malloc'd: the caller's to keep in the cache or free), or 0 / a negative
;   fetch failure (no body then: ov.body 0). The fetch counts against max_fetches whatever it
;   answers. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ov_fetch:
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    sub     rsp, 16                         ; (5 pushes and 16: aligned at the calls - the OCSP
                                            ; fetch's two stack arguments go in the 16)
    mov     r12, rdi
    mov     r13, rsi
    mov     r14d, edx
    mov     r15d, ecx
    inc     dword [rbx + ov.fetches]
    mov     rax, [rbx + ov.online]
    lock inc qword [rax + ol.fetches]       ; (no lock is held while fetching: counted atomically)
    ; this fetch's options: the object's, no-cache when asked
    movdqu  xmm0, [rax + ol.fetch]
    movdqu  xmm1, [rax + ol.fetch + 16]
    movdqu  [rbx + ov.fetch], xmm0
    movdqu  [rbx + ov.fetch + 16], xmm1
    test    r8d, r8d
    jz      .body
    or      dword [rbx + ov.fetch + httpasm_fetch_options.flags], HTTPASM_FETCH_NO_CACHE
.body:
    mov     edi, r14d
    call    malloc wrt ..plt
    mov     [rbx + ov.body], rax
    test    rax, rax
    jz      .none
    mov     rbp, rax
    test    r15d, r15d
    jnz     .ocsp
    lea     rdi, [rbx + ov.fetch]
    mov     rsi, r12
    mov     rdx, r13
    mov     rcx, rbp
    mov     r8d, r14d
    lea     r9, [rbx + ov.fetched]
    call    httpasm_fetch
    jmp     .fetched
.ocsp:
    mov     [rsp], r14                      ; capacity
    lea     rax, [rbx + ov.fetched]
    mov     [rsp + 8], rax                  ; result
    lea     rdi, [rbx + ov.fetch]
    mov     rsi, r12
    mov     rdx, r13
    lea     rcx, [rbx + ov.request]
    mov     r8, [rbx + ov.request_length]
    mov     r9, rbp
    call    httpasm_ocsp_fetch
.fetched:
    test    rax, rax
    jg      .out
    mov     r12, rax                        ; (the failure: the body freed)
    mov     rdi, rbp
    call    free wrt ..plt
    mov     qword [rbx + ov.body], 0
    mov     rax, r12
    jmp     .out
.none:
    mov     rax, -ENOMEM
.out:
    add     rsp, 16
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ov_cap: rdi = an expiry -> rax = it, or the fetch's max-age from the verification's time when
;   that is earlier (RFC 9919 7.1: fetch again on or after the max-age; the signed nextUpdate
;   decides otherwise - 8.5). Leaf.
; -----------------------------------------------------------------------------
align 16
ov_cap:
    mov     rax, rdi
    mov     rcx, [rbx + ov.fetched + httpasm_fetch_result.max_age]
    test    rcx, rcx
    js      .out                            ; no max-age (-1)
    add     rcx, [rbx + ov.time]
    cmp     rcx, rax
    cmovl   rax, rcx
.out:
    ret

; -----------------------------------------------------------------------------
; ov_ocsp_expires: rdi = an OCSPResponse's DER, rsi = its octets -> rax = when it stops being fresh
;   (its single responses' earliest nextUpdate), or -1 when it is no response to keep: it does not
;   read, its status is not successful, it holds no single response, or one has no nextUpdate (RFC
;   9919 5: the client MUST reject it). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ov_ocsp_expires:
    push    r12
    push    r13
    push    r14                             ; (3 pushes: aligned at the calls)
    mov     rdx, rsi
    mov     rsi, rdi
    lea     rdi, [rbx + ov.response]
    call    httpasm_ocsp_response_read
    test    eax, eax
    jnz     .bad
    cmp     dword [rbx + ov.response + httpasm_ocsp_response.status], HTTPASM_OCSP_SUCCESSFUL
    jne     .bad
    cmp     qword [rbx + ov.response + httpasm_ocsp_response.single_responses], 0
    je      .bad
    lea     rdi, [rbx + ov.cursor]
    lea     rsi, [rbx + ov.response]
    call    httpasm_ocsp_cursor_init
    mov     r12, 0x7FFFFFFFFFFFFFFF
.single:
    lea     rdi, [rbx + ov.cursor]
    lea     rsi, [rbx + ov.single]
    call    httpasm_ocsp_next
    test    eax, eax
    jz      .done
    js      .bad                            ; (never after the read: it checked every one)
    test    dword [rbx + ov.single + httpasm_ocsp_single.flags], HTTPASM_OCSP_NEXT_UPDATE
    jz      .bad
    mov     rax, [rbx + ov.single + httpasm_ocsp_single.next_update]
    cmp     rax, r12
    cmovl   r12, rax
    jmp     .single
.done:
    mov     rax, r12
    jmp     .out
.bad:
    mov     rax, -1
.out:
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ov_certificate: edi = an index of the list -> eax 0 with ov.cert and ov.ext read (the
;   certificate and its extensions), else -1 (an index past the list, or what does not read).
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ov_certificate:
    push    r12                             ; (one push: aligned at the calls)
    mov     eax, -1
    test    edi, edi
    js      .out
    movsxd  rdi, edi
    cmp     rdi, [rbx + ov.n]
    jae     .out
    mov     r12, rdi
    lea     rdi, [rbx + ov.cert]
    mov     rsi, [rbx + ov.certs + r12 * 8]
    mov     rdx, [rbx + ov.lengths + r12 * 8]
    call    httpasm_certificate_read
    test    eax, eax
    jnz     .bad
    lea     rdi, [rbx + ov.ext]
    lea     rsi, [rbx + ov.cert]
    call    httpasm_certificate_extensions
    test    eax, eax
    jz      .out
.bad:
    mov     eax, -1
.out:
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ov_issuer_of: edi = the index of a certificate on the result's kept path -> rax = its issuer's
;   httpasm_certificate (ov.issuer, read from the list: the path's next certificate up; or the
;   anchor's own, past the path's end), or 0 when the index is not on the path or the issuer does
;   not read. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ov_issuer_of:
    push    r12                             ; (one push: aligned at the call)
    mov     r8, [rbx + ov.result]
    mov     r9, [r8 + httpasm_chain_result.order]
    mov     ecx, [r8 + httpasm_chain_result.length]
    xor     eax, eax
    test    r9, r9
    jz      .out                            ; no kept path (never with REVOCATION_UNKNOWN)
    xor     edx, edx
.find:
    cmp     edx, ecx
    jae     .none
    cmp     [r9 + rdx * 4], edi
    je      .found
    inc     edx
    jmp     .find
.found:
    inc     edx
    cmp     edx, ecx
    jae     .anchor
    mov     r12d, [r9 + rdx * 4]            ; the next certificate up, in the list
    lea     rdi, [rbx + ov.issuer]
    mov     rsi, [rbx + ov.certs + r12 * 8]
    mov     rdx, [rbx + ov.lengths + r12 * 8]
    call    httpasm_certificate_read
    test    eax, eax
    jnz     .none
    lea     rax, [rbx + ov.issuer]
    jmp     .out
.anchor:
    mov     rax, [r8 + httpasm_chain_result.anchor]
    add     rax, httpasm_trust_anchor.certificate
    jmp     .out
.none:
    xor     eax, eax
.out:
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ov_take: esi = the kind (OK_OCSP, OK_CRL, OK_ISSUERS), edx = the certificate's index -> the entry
;   of key ov.key on trial (ov_drop_pending's if the next pass is still this verdict); for OCSP its
;   key also in the list each pass looks up (the caller checked there is room: stapled and taken
;   under HTTPASM_REVOCATION_OCSP_MAX). Leaf.
; -----------------------------------------------------------------------------
align 16
ov_take:
    mov     [rbx + ov.pending], esi
    mov     [rbx + ov.pending_index], edx
    mov     rax, [rbx + ov.result]
    mov     eax, [rax + httpasm_chain_result.path + httpasm_path_result.error]
    mov     [rbx + ov.pending_error], eax
    movdqu  xmm0, [rbx + ov.key]
    movdqu  xmm1, [rbx + ov.key + 16]
    movdqu  [rbx + ov.pending_key], xmm0
    movdqu  [rbx + ov.pending_key + 16], xmm1
    cmp     esi, OK_OCSP
    jne     .out
    mov     eax, [rbx + ov.ocsp_keys]
    shl     eax, 5
    movdqu  [rbx + ov.ocsp_key + rax], xmm0
    movdqu  [rbx + ov.ocsp_key + rax + 16], xmm1
    inc     dword [rbx + ov.ocsp_keys]
.out:
    ret

; -----------------------------------------------------------------------------
; ov_cached: rdi = a certificate (httpasm_certificate, read) that may have issued ov.cert -> eax 1
;   when the cache's fresh response for that pair joined the list each search looks up (its
;   request's SHA-256, the key ov_revocation would build for it, now tried), 0 when it did not
;   (no request can name the pair, the cache holds none, or the key was tried already), -1 when
;   nothing more may join (the list of responses or the tried list full). Only the cache is
;   consulted, and nothing taken here is on trial: each entry was, in the verification that
;   fetched it. Clobbers ov.request, ov.key and the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ov_cached:
    push    r12
    push    r13
    push    r14                             ; (3 pushes: aligned at the calls)
    mov     eax, [rbx + ov.stapled]
    add     eax, [rbx + ov.ocsp_keys]
    cmp     eax, HTTPASM_REVOCATION_OCSP_MAX
    jae     .full
    ; the request ov_revocation would build for (ov.cert, this issuer), and its key
    mov     rcx, rdi
    lea     rdi, [rbx + ov.request]
    mov     esi, ONLINE_REQUEST_MAX
    lea     rdx, [rbx + ov.cert]
    mov     r8d, HTTPASM_HASH_SHA256
    xor     r9d, r9d
    push    0                               ; nonce_length
    push    0                               ; (alignment: 2 pushes)
    call    httpasm_ocsp_request_write
    add     rsp, 16
    test    rax, rax
    jle     .none                           ; (a request past its room: no responder for it)
    lea     rdi, [rbx + ov.request]
    mov     rsi, rax
    lea     rdx, [rbx + ov.key]
    call    httpasm_sha256
    mov     r12, [rbx + ov.online]
    OL_LOCK r12, rdlock
    mov     rdi, r12
    mov     esi, OK_OCSP
    lea     rdx, [rbx + ov.key]
    mov     rcx, [rbx + ov.time]
    call    ol_find
    mov     r13, rax                        ; (the fresh entry, or 0: past the unlock)
    OL_UNLOCK r12
    test    r13, r13
    jz      .none                           ; a miss tries nothing: its own verdict may fetch it
    call    ov_tried
    cmp     eax, 2
    je      .full
    test    eax, eax
    jnz     .none                           ; taken already
    mov     eax, [rbx + ov.ocsp_keys]
    shl     eax, 5
    movdqu  xmm0, [rbx + ov.key]
    movdqu  xmm1, [rbx + ov.key + 16]
    movdqu  [rbx + ov.ocsp_key + rax], xmm0
    movdqu  [rbx + ov.ocsp_key + rax + 16], xmm1
    inc     dword [rbx + ov.ocsp_keys]
    mov     eax, 1
    jmp     .out
.none:
    xor     eax, eax
    jmp     .out
.full:
    mov     eax, -1
.out:
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ov_speculate: before the first search, the cache's fresh responses for the caller's certificates
;   under the issuers they most likely have join the list - each certificate's next one in the list
;   when its subject is the certificate's issuer name, octet for octet (RFC 9846 4.4.2: each
;   certificate should certify the one before it), and the trust store's anchors of that name - so
;   a verification whose answers the cache holds searches once instead of once a certificate and a
;   last time (a response otherwise joins only when its certificate's status is the verdict). A
;   guess that is wrong costs a request and a lookup: its key is no response's. Nothing is
;   fetched; skipped without an OCSP response to take (NO_OCSP, an empty cache). (7d3) The end
;   entity is left to the caller's responses when it gave any (a peer's staple must keep the
;   word a newer cached response would take: see .certificate). O(count): the next certificate
;   only, never a search of the list. Clobbers ov.cert, ov.issuer, ov.request, ov.key and the
;   caller-saved registers.
; Frame: the trust store's query (32 octets).
; -----------------------------------------------------------------------------
SP_QUERY        equ 0                       ; httpasm_trust_query
SP_FRAME        equ 32                      ; (5 pushes leave rsp 16-aligned: a frame of 0 mod 16 keeps it)

align 16
ov_speculate:
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    sub     rsp, SP_FRAME
    mov     rbp, [rbx + ov.online]
    test    dword [rbp + ol.flags], HTTPASM_ONLINE_NO_OCSP
    jnz     .out
    cmp     qword [rbp + ol.count], 0
    je      .out                            ; (read unlocked, a hint: an entry added the next
                                            ; moment is found by a later verification, or as the
                                            ; verdict's)
    ; the certificate at hand: the end entity first - unless the caller gave responses (a TLS
    ; peer's staples, the end entity's first): those speak for it, and the cache's would compete
    ; with them, the newest authentic word winning - a satisfactory staple outranked by a newer
    ; cached response would leave the end entity's status another's (path.ocsp past the caller's
    ; responses: tls/verify.asm's RFC 6066 check ends the handshake
    ; bad_certificate_status_response). Its cached response then joins only as the verdict's
    ; (ov_cached: the responses given left its status undetermined); the certificates above it are
    ; still speculated
    xor     r12d, r12d
    cmp     dword [rbx + ov.stapled], 0
    setne   r12b
.certificate:
    cmp     r12, [rbx + ov.count]
    jae     .out
    lea     rdi, [rbx + ov.cert]
    mov     rsi, [rbx + ov.certs + r12 * 8]
    mov     rdx, [rbx + ov.lengths + r12 * 8]
    call    httpasm_certificate_read
    test    eax, eax
    jnz     .next                           ; (the search judges it: MALFORMED, or passed over)
    ; the next certificate, when its subject is this one's issuer name
    lea     rax, [r12 + 1]
    cmp     rax, [rbx + ov.count]
    jae     .anchors
    lea     rdi, [rbx + ov.issuer]
    mov     rsi, [rbx + ov.certs + rax * 8]
    mov     rdx, [rbx + ov.lengths + rax * 8]
    call    httpasm_certificate_read
    test    eax, eax
    jnz     .anchors
    mov     rcx, [rbx + ov.cert + httpasm_certificate.issuer_length]
    cmp     rcx, [rbx + ov.issuer + httpasm_certificate.subject_length]
    jne     .anchors
    mov     rsi, [rbx + ov.cert + httpasm_certificate.issuer]
    mov     rdi, [rbx + ov.issuer + httpasm_certificate.subject]
    repe    cmpsb
    jne     .anchors
    lea     rdi, [rbx + ov.issuer]
    call    ov_cached
    test    eax, eax
    js      .out                            ; nothing more may join
.anchors:
    ; the trust store's anchors of the issuer's name (its own certificate, read when added)
    mov     rdi, [rbx + ov.store]
    lea     rsi, [rsp + SP_QUERY]
    mov     rdx, [rbx + ov.cert + httpasm_certificate.issuer]
    mov     rcx, [rbx + ov.cert + httpasm_certificate.issuer_length]
    call    httpasm_trust_store_query
    test    eax, eax
    jnz     .next
.anchor:
    mov     rdi, [rbx + ov.store]
    lea     rsi, [rsp + SP_QUERY]
    call    httpasm_trust_store_next
    test    rax, rax
    jz      .next
    lea     rdi, [rax + httpasm_trust_anchor.certificate]
    call    ov_cached
    test    eax, eax
    js      .out
    jmp     .anchor
.next:
    inc     r12
    jmp     .certificate
.out:
    add     rsp, SP_FRAME
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ov_revocation: edi = the index of a certificate whose status nothing determined -> eax 1 when
;   something new was taken for it (the next pass judges with it), 0 when nothing is left to try.
;   Its OCSP responder first: the request for its issuer on the kept path (SHA-256 CertID, no
;   nonce: RFC 9919 3.1's request, deterministic - its SHA-256 the cache's key), the cache's fresh
;   response taken, or each id-ad-ocsp http URI asked in turn until one answers a successful
;   response with every nextUpdate; then its CRL distribution points (cRLDistributionPoints, then
;   freshestCRL): each fullName's http URIs in turn - a CRL the cache holds fresh was consulted
;   already, another fetched and added to the cache's store. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ov_revocation:
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    sub     rsp, 16                         ; (5 pushes and a 16-octet scratch: aligned at the calls)
    mov     r12d, edi                       ; the certificate's index
    call    ov_certificate
    test    eax, eax
    jnz     .nothing
    mov     rbp, [rbx + ov.online]
    test    dword [rbp + ol.flags], HTTPASM_ONLINE_NO_OCSP
    jnz     .crls
    ; ---- OCSP: the request for (the certificate, its issuer), its key
    mov     edi, r12d
    call    ov_issuer_of
    test    rax, rax
    jz      .crls
    lea     rdi, [rbx + ov.request]
    mov     esi, ONLINE_REQUEST_MAX
    lea     rdx, [rbx + ov.cert]
    mov     rcx, rax
    mov     r8d, HTTPASM_HASH_SHA256
    xor     r9d, r9d
    push    0                               ; nonce_length
    push    0                               ; (alignment: 2 pushes over the 8 slot)
    call    httpasm_ocsp_request_write
    add     rsp, 16
    test    rax, rax
    jle     .crls                           ; (-2: past ONLINE_REQUEST_MAX - a serial number hundreds of
                                            ; octets long, far past RFC 5280 4.1.2.2's 20 - so no OCSP;
                                            ; never -1: the path's validation read the issuer's key)
    mov     [rbx + ov.request_length], rax
    lea     rdi, [rbx + ov.request]
    mov     rsi, rax
    lea     rdx, [rbx + ov.key]
    call    httpasm_sha256
    call    ov_tried
    cmp     eax, 2
    je      .nothing                        ; nothing more may be tried
    test    eax, eax
    jnz     .crls                           ; asked before in this verification
    ; room in the list of responses judged (the caller's and those taken)
    mov     eax, [rbx + ov.stapled]
    add     eax, [rbx + ov.ocsp_keys]
    cmp     eax, HTTPASM_REVOCATION_OCSP_MAX
    jae     .crls
    ; the cache's fresh response
    OL_LOCK rbp, rdlock
    mov     rdi, rbp
    mov     esi, OK_OCSP
    lea     rdx, [rbx + ov.key]
    mov     rcx, [rbx + ov.time]
    call    ol_find
    mov     r13, rax
    OL_UNLOCK rbp
    test    r13, r13
    jnz     .take_ocsp
    ; the responder, each id-ad-ocsp http URI in turn
    mov     esi, OK_OCSP
    call    ov_stale
    mov     r15d, eax                       ; no-cache, for a response the cache holds expired
    mov     r13, [rbx + ov.ext + httpasm_x509_extensions.authority_info_access]
    mov     r14, [rbx + ov.ext + httpasm_x509_extensions.authority_info_access_length]
.responder:
    call    ov_may_fetch
    test    eax, eax
    jz      .crls
    lea     rdi, [ol_oid_ocsp]
    mov     rsi, r13
    mov     rdx, r14
    call    ov_next_access                  ; rax = a URI, rdx = its octets; r13/r14 advanced
    test    rax, rax
    jz      .crls
    mov     r13, rcx
    mov     r14, r8
    mov     [rsp], rax                      ; (the URI and its octets, across the read)
    mov     [rsp + 8], rdx
    ; an http URI the fetch takes (https, ldap: passed over, counting no fetch)
    lea     rdi, [rbx + ov.url]
    mov     rsi, rax
    mov     rdx, [rsp + 8]
    call    httpasm_url_read
    test    eax, eax
    jnz     .responder
    mov     rdi, [rsp]
    mov     rsi, [rsp + 8]
    mov     edx, HTTPASM_ONLINE_SMALL_MAX
    mov     ecx, 1
    mov     r8d, r15d
    call    ov_fetch
    test    rax, rax
    jle     .responder
    mov     rdi, [rbx + ov.body]
    mov     rsi, rax
    mov     [rsp], rax                      ; (the body's octets, across the read)
    call    ov_ocsp_expires
    test    rax, rax
    js      .refused_ocsp
    mov     rdi, rax
    call    ov_cap
    cmp     rax, [rbx + ov.time]
    jl      .refused_ocsp                   ; stale already: no pass would judge it (RFC 9919 5)
    ; into the cache (the body is its own then)
    mov     r15, rax
    OL_LOCK rbp, wrlock
    mov     rdi, rbp
    mov     esi, OK_OCSP
    lea     rdx, [rbx + ov.key]
    mov     rcx, [rbx + ov.body]
    mov     r8, [rsp]
    mov     r9, r15
    call    ol_add
    mov     r15d, eax
    OL_UNLOCK rbp
    test    r15d, r15d
    jz      .refused_ocsp
    mov     qword [rbx + ov.body], 0
.take_ocsp:
    mov     esi, OK_OCSP
    mov     edx, r12d
    call    ov_take
    mov     eax, 1
    jmp     .out
.refused_ocsp:
    ; no response to keep: no other responder of this certificate is asked (they answer for the
    ; same CA alike); its CRLs next
    mov     rdi, [rbx + ov.body]
    call    free wrt ..plt
    mov     qword [rbx + ov.body], 0
    ; ---- the CRLs: cRLDistributionPoints, then freshestCRL
.crls:
    test    dword [rbp + ol.flags], HTTPASM_ONLINE_NO_CRLS
    jnz     .nothing
    mov     r13, [rbx + ov.ext + httpasm_x509_extensions.crl_distribution_points]
    mov     r14, [rbx + ov.ext + httpasm_x509_extensions.crl_distribution_points_length]
    call    ov_points
    test    eax, eax
    jnz     .took_crl
    mov     r13, [rbx + ov.ext + httpasm_x509_extensions.freshest_crl]
    mov     r14, [rbx + ov.ext + httpasm_x509_extensions.freshest_crl_length]
    call    ov_points
    test    eax, eax
    jz      .nothing
.took_crl:
    js      .nothing                        ; (-1: the tried list full)
    mov     esi, OK_CRL
    mov     edx, r12d
    call    ov_take
    mov     eax, 1
    jmp     .out
.nothing:
    xor     eax, eax
.out:
    add     rsp, 16
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ov_points: r13 = DistributionPoints' contents, r14 = their octets (0: none), rbp = the object ->
;   eax 1 when a CRL was fetched and joined the cache's store (ov.key its key), 0 when none did,
;   -1 when the tried list is full. Each fullName's http URIs in turn: a URI tried before, or whose
;   CRL the cache holds fresh (consulted already), is passed over. Clobbers r13, r14 and the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ov_points:
    push    r12
    push    r15
    push    rbp                             ; (3 pushes: aligned at the calls)
.point:
    test    r14, r14
    jz      .none
    lea     rdi, [rbx + ov.dp]
    mov     rsi, r13
    mov     rdx, r14
    call    httpasm_distribution_point_read
    test    rax, rax
    jle     .none                           ; (never: the extensions' read checked each one)
    add     r13, rax
    sub     r14, rax
    cmp     dword [rbx + ov.dp + httpasm_distribution_point.name_kind], HTTPASM_DP_FULL_NAME
    jne     .point
    mov     r12, [rbx + ov.dp + httpasm_distribution_point.name]
    mov     r15, [rbx + ov.dp + httpasm_distribution_point.name_length]
.name:
    test    r15, r15
    jz      .point
    lea     rdi, [rbx + ov.gn]
    mov     rsi, r12
    mov     rdx, r15
    xor     ecx, ecx
    call    httpasm_general_name_read
    test    rax, rax
    jle     .point                          ; (never: read as the extensions were)
    add     r12, rax
    sub     r15, rax
    cmp     dword [rbx + ov.gn + httpasm_general_name.kind], HTTPASM_GN_URI
    jne     .name
    mov     rdi, [rbx + ov.gn + httpasm_general_name.value]
    mov     rsi, [rbx + ov.gn + httpasm_general_name.value_length]
    call    ov_crl_uri
    test    eax, eax
    jz      .name
    jmp     .out                            ; 1: taken; -1: the list full
.none:
    xor     eax, eax
.out:
    pop     rbp
    pop     r15
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ov_crl_uri: rdi = a distribution point's URI, rsi = its octets -> eax 1 when its CRL was fetched
;   and joined the cache's store, 0 when not (not http, tried before, held fresh - consulted
;   already -, no fetch left, the fetch failed or the store refused the body), -1 when the tried
;   list is full. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ov_crl_uri:
    push    r12
    push    r13
    push    r14
    sub     rsp, 16                         ; (3 pushes and a 16-octet scratch: aligned at the calls)
    mov     r12, rdi
    mov     r13, rsi
    ; an http URI the fetch takes (another scheme: passed over, counting no fetch)
    lea     rdi, [rbx + ov.url]
    mov     rsi, r12
    mov     rdx, r13
    call    httpasm_url_read
    test    eax, eax
    jnz     .no
    mov     rdi, r12
    mov     rsi, r13
    mov     edx, OK_CRL
    call    ov_key_uri
    call    ov_tried
    cmp     eax, 2
    je      .full
    test    eax, eax
    jnz     .no
    ; held fresh: its CRL is in the store, consulted by the pass that answered
    mov     r14, [rbx + ov.online]
    OL_LOCK r14, rdlock
    mov     rdi, r14
    mov     esi, OK_CRL
    lea     rdx, [rbx + ov.key]
    mov     rcx, [rbx + ov.time]
    call    ol_find
    mov     [rsp], rax                      ; (the fresh entry, or 0: past the unlock)
    OL_UNLOCK r14
    cmp     qword [rsp], 0
    jne     .no_restore
    call    ov_may_fetch
    test    eax, eax
    jz      .no_restore
    mov     esi, OK_CRL
    call    ov_stale
    mov     r8d, eax
    mov     rdi, r12
    mov     rsi, r13
    mov     edx, [r14 + ol.max_body]
    xor     ecx, ecx
    call    ov_fetch
    test    rax, rax
    jle     .no_restore
    mov     r13, rax                        ; the CRL's octets
    mov     rdi, 0x7FFFFFFFFFFFFFFF
    call    ov_cap                          ; the max-age's cap on its nextUpdate
    mov     r12, rax
    OL_LOCK r14, wrlock
    mov     rdi, r14
    lea     rsi, [rbx + ov.key]
    mov     rdx, [rbx + ov.body]
    mov     rcx, r13
    mov     r8, r12
    call    ol_add_crl
    mov     r12d, eax
    OL_UNLOCK r14
    mov     rdi, [rbx + ov.body]
    call    free wrt ..plt                  ; (the store holds its own copy)
    mov     qword [rbx + ov.body], 0
    mov     eax, r12d
    jmp     .out
.no_restore:
.no:
    xor     eax, eax
    jmp     .out
.full:
    mov     eax, -1
.out:
    add     rsp, 16
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ov_next_access: rdi = an access method's OBJECT IDENTIFIER contents (8 octets: id-ad-ocsp or
;   id-ad-caIssuers), rsi = AccessDescriptions' contents, rdx = their octets -> rax = the next
;   description of that method whose location is a URI (rdx = its octets), rcx/r8 = where the walk
;   goes on and its octets left; rax 0 at the end. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ov_next_access:
    push    r12
    push    r13
    push    r14                             ; (3 pushes: aligned at the call)
    mov     r12, rdi
    mov     r13, rsi
    mov     r14, rdx
.next:
    test    r14, r14
    jz      .end
    lea     rdi, [rbx + ov.ad]
    mov     rsi, r13
    mov     rdx, r14
    call    httpasm_access_description_read
    test    rax, rax
    jle     .end                            ; (never: the extensions' read checked each one)
    add     r13, rax
    sub     r14, rax
    cmp     qword [rbx + ov.ad + httpasm_access_description.method_length], 8
    jne     .next
    mov     rax, [rbx + ov.ad + httpasm_access_description.method]
    mov     rax, [rax]
    cmp     rax, [r12]
    jne     .next
    cmp     dword [rbx + ov.ad + httpasm_access_description.location + httpasm_general_name.kind], HTTPASM_GN_URI
    jne     .next
    mov     rax, [rbx + ov.ad + httpasm_access_description.location + httpasm_general_name.value]
    mov     rdx, [rbx + ov.ad + httpasm_access_description.location + httpasm_general_name.value_length]
    mov     rcx, r13
    mov     r8, r14
    jmp     .out
.end:
    xor     eax, eax
.out:
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ov_issuers: edi = the index of a certificate whose issuer is nowhere -> eax 1 when issuers
;   joined the list (the next pass searches with them), 0 when nothing is left to try. Its
;   caIssuers' http URIs in turn: the cache's fresh body, or one fetched - one DER certificate or
;   a certs-only message - its certificates copied into the work room (ov_copy_issuers); a body
;   holding a certificate joins the cache, expiring a day after (or at the fetch's max-age).
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ov_issuers:
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    sub     rsp, 16                         ; (5 pushes and a 16-octet scratch: aligned at the calls)
    mov     r12d, edi
    mov     rax, [rbx + ov.n]
    cmp     rax, [rbx + ov.limit]
    jae     .nothing                        ; the list holds no more
    call    ov_certificate
    test    eax, eax
    jnz     .nothing
    mov     rbp, [rbx + ov.online]
    mov     r13, [rbx + ov.ext + httpasm_x509_extensions.authority_info_access]
    mov     r14, [rbx + ov.ext + httpasm_x509_extensions.authority_info_access_length]
.uri:
    lea     rdi, [ol_oid_ca_issuers]
    mov     rsi, r13
    mov     rdx, r14
    call    ov_next_access
    test    rax, rax
    jz      .nothing
    mov     r13, rcx
    mov     r14, r8
    mov     r15, rax                        ; the URI
    mov     [rsp], rdx                      ; its octets
    lea     rdi, [rbx + ov.url]
    mov     rsi, r15
    mov     rdx, [rsp]
    call    httpasm_url_read
    test    eax, eax
    jnz     .uri                            ; not http: passed over
    mov     rdi, r15
    mov     rsi, [rsp]
    mov     edx, OK_ISSUERS
    call    ov_key_uri
    call    ov_tried
    cmp     eax, 2
    je      .nothing
    test    eax, eax
    jnz     .uri
    ; the cache's fresh body: its certificates copied in, under the lock that keeps it
    OL_LOCK rbp, rdlock
    mov     rdi, rbp
    mov     esi, OK_ISSUERS
    lea     rdx, [rbx + ov.key]
    mov     rcx, [rbx + ov.time]
    call    ol_find
    test    rax, rax
    jz      .miss
    mov     rdi, [rax + oe.body]
    mov     rsi, [rax + oe.length]
    call    ov_copy_issuers
    mov     [rsp], rax                      ; (the certificates copied)
    OL_UNLOCK rbp
    cmp     qword [rsp], 0
    jg      .took
    jmp     .uri
.miss:
    OL_UNLOCK rbp
    call    ov_may_fetch
    test    eax, eax
    jz      .nothing
    mov     esi, OK_ISSUERS
    call    ov_stale
    mov     r8d, eax
    mov     rdi, r15
    mov     rsi, [rsp]
    mov     edx, HTTPASM_ONLINE_SMALL_MAX
    xor     ecx, ecx
    call    ov_fetch
    test    rax, rax
    jle     .uri
    mov     r15, rax                        ; the body's octets
    mov     rdi, [rbx + ov.body]
    mov     rsi, rax
    call    ov_copy_issuers                 ; (-1: the body holds no certificate)
    mov     [rsp], rax
    test    rax, rax
    js      .discard
    ; a body of certificates joins the cache (even when each is in the list already: another
    ; verification may lack them)
    mov     rdi, [rbx + ov.time]
    add     rdi, ONLINE_DAY
    call    ov_cap
    mov     r12, rax
    OL_LOCK rbp, wrlock
    mov     rdi, rbp
    mov     esi, OK_ISSUERS
    lea     rdx, [rbx + ov.key]
    mov     rcx, [rbx + ov.body]
    mov     r8, r15
    mov     r9, r12
    call    ol_add
    mov     r12d, eax
    OL_UNLOCK rbp
    test    r12d, r12d
    jz      .discard
    mov     qword [rbx + ov.body], 0        ; (the cache's now)
    jmp     .copied
.discard:
    mov     rdi, [rbx + ov.body]
    call    free wrt ..plt
    mov     qword [rbx + ov.body], 0
.copied:
    cmp     qword [rsp], 0
    jle     .uri
.took:
    ; the entry on trial: the certificate's index is the dead branch's top
    mov     esi, OK_ISSUERS
    mov     rax, [rbx + ov.result]
    mov     edx, [rax + httpasm_chain_result.path + httpasm_path_result.index]
    call    ov_take
    mov     eax, 1
    jmp     .out
.nothing:
    xor     eax, eax
.out:
    add     rsp, 16
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ov_copy_issuers: rdi = a caIssuers body, rsi = its octets -> rax = the certificates it added to
;   the list (copied into the work room past the state), 0 when none was new or there was no room,
;   -1 when the body holds no certificate at all. The body is one DER certificate, or a certs-only
;   CMS message (httpasm_pkcs7_certificates: its first HTTPASM_ONLINE_ISSUERS); a certificate past
;   HTTPASM_ONLINE_CERTIFICATE_MAX octets, or one the list holds already (its very DER), is passed
;   over. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ov_copy_issuers:
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    sub     rsp, 16                         ; (5 pushes and 16: aligned at the calls)
    mov     r12, rdi
    mov     r13, rsi
    lea     rdi, [rbx + ov.issuer]          ; (a scratch: the body read as one certificate)
    mov     rsi, r12
    mov     rdx, r13
    call    httpasm_certificate_read
    test    eax, eax
    jnz     .message
    mov     [rbx + ov.found], r12
    mov     [rbx + ov.found_lengths], r13
    mov     r14d, 1
    jmp     .copy
.message:
    mov     rdi, r12
    mov     rsi, r13
    lea     rdx, [rbx + ov.found]
    lea     rcx, [rbx + ov.found_lengths]
    mov     r8d, HTTPASM_ONLINE_ISSUERS
    call    httpasm_pkcs7_certificates
    test    rax, rax
    jle     .no_certificate                 ; -1 (no message) or 0 (none in it)
    mov     r14, rax
    mov     eax, HTTPASM_ONLINE_ISSUERS
    cmp     r14, rax
    cmova   r14, rax
.copy:
    xor     r15d, r15d                      ; the found one at hand
    xor     ebp, ebp                        ; added
.found:
    cmp     r15, r14
    jae     .done
    mov     rax, [rbx + ov.n]
    cmp     rax, [rbx + ov.limit]
    jae     .done
    mov     r12, [rbx + ov.found + r15 * 8]
    mov     r13, [rbx + ov.found_lengths + r15 * 8]
    cmp     r13, HTTPASM_ONLINE_CERTIFICATE_MAX
    ja      .next
    ; in the list already (its very DER)?
    xor     ecx, ecx
.held:
    cmp     rcx, [rbx + ov.n]
    jae     .new
    cmp     [rbx + ov.lengths + rcx * 8], r13
    jne     .other
    mov     rsi, r12
    mov     rdi, [rbx + ov.certs + rcx * 8]
    mov     rdx, rcx
    mov     rcx, r13
    repe    cmpsb
    mov     rcx, rdx
    je      .next                           ; held: passed over
.other:
    inc     rcx
    jmp     .held
.new:
    ; its copy, at the slot past the caller's certificates' (the state's issuers' room)
    mov     rax, [rbx + ov.n]
    sub     rax, [rbx + ov.count]
    imul    rax, rax, HTTPASM_ONLINE_CERTIFICATE_MAX
    lea     rdi, [rbx + OV_SIZE + rax]
    mov     rax, [rbx + ov.n]
    mov     [rbx + ov.certs + rax * 8], rdi
    mov     [rbx + ov.lengths + rax * 8], r13
    inc     qword [rbx + ov.n]
    mov     rsi, r12
    mov     rcx, r13
    rep     movsb
    inc     ebp
.next:
    inc     r15
    jmp     .found
.done:
    mov     eax, ebp
    jmp     .out
.no_certificate:
    mov     rax, -1
.out:
    add     rsp, 16
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret

; =============================================================================
; The cache (the object's lock held by the caller: read for ol_find, write for the others)
; =============================================================================

; -----------------------------------------------------------------------------
; ol_find: rdi = the object, esi = a kind, rdx = a key (32 octets), rcx = a time -> rax = the entry
;   of that kind and key whose expiry is the time or later (INT64_MIN: any), or 0. Leaf.
; -----------------------------------------------------------------------------
align 16
ol_find:
    mov     r8, [rdi + ol.entries]
    mov     r9, [rdi + ol.count]
    movdqu  xmm0, [rdx]
    movdqu  xmm1, [rdx + 16]
.loop:
    test    r9, r9
    jz      .none
    cmp     [r8 + oe.kind], esi
    jne     .next
    movdqu  xmm2, [r8 + oe.key]
    movdqu  xmm3, [r8 + oe.key + 16]
    pcmpeqb xmm2, xmm0
    pcmpeqb xmm3, xmm1
    pand    xmm2, xmm3
    pmovmskb eax, xmm2
    cmp     eax, 0xFFFF
    jne     .next
    cmp     [r8 + oe.expires], rcx
    jl      .next                           ; expired at that time
    mov     rax, r8
    ret
.next:
    add     r8, oe_size
    dec     r9
    jmp     .loop
.none:
    xor     eax, eax
    ret

; -----------------------------------------------------------------------------
; ol_remove: rdi = the object, rsi = one of its entries -> eax = the entry's kind. The entry
;   leaves the array (the ones after it move down: the array stays in the order fetched), its
;   body freed, the octets and the count less, dropped counted. A CRL's DER stays in the store
;   until the caller rebuilds it. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ol_remove:
    push    rbx
    push    r12
    push    r13                             ; (3 pushes: aligned at the call)
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13d, [r12 + oe.kind]
    mov     rax, [r12 + oe.length]
    sub     [rbx + ol.octets], rax
    inc     qword [rbx + ol.dropped]
    mov     rdi, [r12 + oe.body]
    call    free wrt ..plt                  ; (a CRL's: 0, nothing)
    mov     rcx, [rbx + ol.count]
    imul    rcx, rcx, oe_size
    add     rcx, [rbx + ol.entries]         ; the array's end
    lea     rsi, [r12 + oe_size]
    sub     rcx, rsi
    mov     rdi, r12
    rep     movsb
    dec     qword [rbx + ol.count]
    mov     eax, r13d
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; ol_room: rdi = the object, rsi = octets about to be added -> eax 1 when a CRL left (the caller
;   rebuilds the store), else 0. The entries fetched longest ago leave until the bodies' octets
;   and these fit max_octets (the caller checked the octets alone do). Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
ol_room:
    push    rbx
    push    r12
    push    r13                             ; (3 pushes: aligned at the call)
    mov     rbx, rdi
    mov     r12, rsi
    xor     r13d, r13d
.loop:
    mov     rax, [rbx + ol.octets]
    add     rax, r12
    cmp     rax, [rbx + ol.max_octets]
    jbe     .out
    cmp     qword [rbx + ol.count], 0
    je      .out
    mov     rdi, rbx
    mov     rsi, [rbx + ol.entries]         ; the oldest
    call    ol_remove
    cmp     eax, OK_CRL
    jne     .loop
    mov     r13d, 1
    jmp     .loop
.out:
    mov     eax, r13d
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; ol_slot: rdi = the object -> rax = the array's next free entry (grown by doubling, 16 at first),
;   or 0 when realloc failed (the array as it was). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ol_slot:
    push    rbx
    push    r12
    push    r13                             ; (3 pushes: aligned at the call)
    mov     rbx, rdi
    mov     rax, [rbx + ol.count]
    cmp     rax, [rbx + ol.capacity]
    jb      .room
    mov     r12, [rbx + ol.capacity]
    add     r12, r12
    mov     eax, 16
    test    r12, r12
    cmovz   r12, rax
    mov     rdi, [rbx + ol.entries]
    imul    rsi, r12, oe_size
    call    realloc wrt ..plt
    test    rax, rax
    jz      .out
    mov     [rbx + ol.entries], rax
    mov     [rbx + ol.capacity], r12
.room:
    mov     rax, [rbx + ol.count]
    imul    rax, rax, oe_size
    add     rax, [rbx + ol.entries]
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; ol_add: rdi = the object, esi = the kind (OK_OCSP, OK_ISSUERS), rdx = the key, rcx = the body
;   (malloc'd), r8 = its octets, r9 = its expiry -> eax 1: the entry added, the body the cache's;
;   0: not, the body still the caller's (past max_octets alone, or no memory for the array). The
;   key's entry of that kind, if any, goes first (a fetch again replaces it); the oldest go until
;   the octets fit. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ol_add:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 8                          ; (6 pushes and 8: aligned at the calls)
    mov     rbx, rdi
    mov     ebp, esi
    mov     r12, rdx
    mov     r13, rcx
    mov     r14, r8
    mov     r15, r9
    cmp     r14, [rbx + ol.max_octets]
    ja      .refused
    mov     rdi, rbx
    mov     esi, ebp
    mov     rdx, r12
    mov     rcx, 0x8000000000000000
    call    ol_find
    test    rax, rax
    jz      .room
    mov     rdi, rbx
    mov     rsi, rax
    call    ol_remove
.room:
    mov     rdi, rbx
    mov     rsi, r14
    call    ol_room
    test    eax, eax
    jz      .slot
    mov     rdi, rbx                        ; a CRL left for the room: the store without it
    xor     esi, esi
    xor     edx, edx
    xor     ecx, ecx
    call    ol_rebuild
.slot:
    mov     rdi, rbx
    call    ol_slot
    test    rax, rax
    jz      .refused
    mov     [rax + oe.kind], ebp
    mov     dword [rax + oe.reserved], 0
    movdqu  xmm0, [r12]
    movdqu  xmm1, [r12 + 16]
    movdqu  [rax + oe.key], xmm0
    movdqu  [rax + oe.key + 16], xmm1
    mov     [rax + oe.body], r13
    mov     [rax + oe.length], r14
    mov     [rax + oe.expires], r15
    mov     rcx, [rbx + ol.sequence]
    mov     [rax + oe.order], rcx
    inc     qword [rbx + ol.sequence]
    xor     ecx, ecx
    mov     [rax + oe.record], rcx
    mov     [rax + oe.entries], rcx
    mov     [rax + oe.pad], rcx
    inc     qword [rbx + ol.count]
    add     [rbx + ol.octets], r14
    mov     eax, 1
    jmp     .out
.refused:
    xor     eax, eax
.out:
    add     rsp, 8
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; ol_add_crl: rdi = the object, rsi = the key, rdx = a CRL's DER, rcx = its octets, r8 = the cap on
;   its expiry (the fetch's max-age; INT64_MAX without) -> eax 1: the CRL joined the store (a copy
;   of its DER: the caller frees its own) and the cache; 0: not - it does not read, has no
;   nextUpdate, is the very CRL the key's entry holds already, passes max_octets alone, the store
;   refuses it (httpasm_crl_store_add's -1, -3; 0: another key's CRL is this one), or memory
;   failed. The key's older CRL leaves; the oldest entries leave until the octets fit; the CRL is
;   added in place when the room holds it, else the store is rebuilt with it.
; Frame: the CRL read (its entries and nextUpdate), the rebuild flag.
; Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
AC_CRL          equ 0
AC_REBUILD      equ httpasm_crl_size
AC_FRAME        equ (httpasm_crl_size + 8 + 15) / 16 * 16 + 8   ; 6 pushes: 8 mod 16

align 16
ol_add_crl:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, AC_FRAME
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, rdx
    mov     r14, rcx
    mov     r15, r8
    mov     qword [rsp + AC_REBUILD], 0
    cmp     r14, [rbx + ol.max_octets]
    ja      .refused
    lea     rdi, [rsp + AC_CRL]
    mov     rsi, r13
    mov     rdx, r14
    call    httpasm_crl_read
    test    eax, eax
    jnz     .refused
    test    dword [rsp + AC_CRL + httpasm_crl.flags], HTTPASM_CRL_NEXT_UPDATE
    jz      .refused                        ; (the store refuses it too: its freshness unknowable)
    mov     rbp, [rsp + AC_CRL + httpasm_crl.next_update]
    cmp     r15, rbp
    cmovl   rbp, r15                        ; the expiry: nextUpdate, or the max-age when earlier
    ; the key's entry: the very same CRL again is nothing new; an older one leaves
    mov     rdi, rbx
    mov     esi, OK_CRL
    mov     rdx, r12
    mov     rcx, 0x8000000000000000
    call    ol_find
    test    rax, rax
    jz      .room
    mov     r15, rax                        ; (the cap is in rbp now)
    lea     rdi, [rbx + ol.store]
    mov     rsi, [r15 + oe.record]
    call    httpasm_crl_store_record
    test    rax, rax
    jz      .older
    cmp     [rax + httpasm_crl_record.der_length], r14
    jne     .older
    mov     rsi, [rax + httpasm_crl_record.der]
    mov     rdi, r13
    mov     rcx, r14
    repe    cmpsb
    je      .refused                        ; the same CRL: its entry stands
.older:
    mov     rdi, rbx
    mov     rsi, r15
    call    ol_remove
    mov     qword [rsp + AC_REBUILD], 1
.room:
    mov     rdi, rbx
    mov     rsi, r14
    call    ol_room
    or      [rsp + AC_REBUILD], rax
    ; the array's slot first, so that the store never holds a CRL the cache does not list
    mov     rdi, rbx
    call    ol_slot
    test    rax, rax
    jz      .refused_rebuild
    mov     r15, rax
    cmp     qword [rsp + AC_REBUILD], 0
    jne     .rebuild
    cmp     qword [rbx + ol.room], 0
    je      .rebuild                        ; no store yet
    lea     rdi, [rbx + ol.store]
    mov     rsi, r13
    mov     rdx, r14
    call    httpasm_crl_store_add
    cmp     eax, 1
    je      .placed
    cmp     eax, -2
    jne     .refused                        ; 0: held under another key; -1, -3: refused
.rebuild:
    mov     rdi, rbx
    mov     rsi, r13
    mov     rdx, r14
    mov     rcx, [rsp + AC_CRL + httpasm_crl.entries]
    call    ol_rebuild
    test    rax, rax
    js      .refused
    jmp     .entry
.placed:
    mov     eax, [rbx + ol.store + httpasm_crl_store.count]
    dec     eax
.entry:
    mov     [r15 + oe.record], rax
    mov     dword [r15 + oe.kind], OK_CRL
    mov     dword [r15 + oe.reserved], 0
    movdqu  xmm0, [r12]
    movdqu  xmm1, [r12 + 16]
    movdqu  [r15 + oe.key], xmm0
    movdqu  [r15 + oe.key + 16], xmm1
    mov     qword [r15 + oe.body], 0
    mov     [r15 + oe.length], r14
    mov     [r15 + oe.expires], rbp
    mov     rax, [rbx + ol.sequence]
    mov     [r15 + oe.order], rax
    inc     qword [rbx + ol.sequence]
    mov     rax, [rsp + AC_CRL + httpasm_crl.entries]
    mov     [r15 + oe.entries], rax
    mov     qword [r15 + oe.pad], 0
    inc     qword [rbx + ol.count]
    add     [rbx + ol.octets], r14
    mov     eax, 1
    jmp     .out
.refused_rebuild:
    cmp     qword [rsp + AC_REBUILD], 0
    je      .refused
    mov     rdi, rbx                        ; CRLs left: the store without them
    xor     esi, esi
    xor     edx, edx
    xor     ecx, ecx
    call    ol_rebuild
.refused:
    xor     eax, eax
.out:
    add     rsp, AC_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; ol_rebuild: rdi = the object, rsi = a new CRL's DER (0: none), rdx = its octets, rcx = its
;   revoked entries -> rax = the new CRL's index in the rebuilt store (0 with none), or -1 when it
;   did not join: the store refused it (the rebuild done without it), or memory failed (the old
;   store stays whole). Every CRL entry's CRL is added again into a new room - httpasm_crl_store_room
;   over them all, doubled for later adds, ONLINE_ROOM_MIN at least - in the array's order (the
;   order fetched: rv_rank's "added later" keeps its meaning), each entry's record renumbered;
;   then the new one; the old room freed. No CRL at all - none held, and no new one or one the store
;   refused - keeps no room: the room freed, the store emptied (a refused first CRL would otherwise
;   leave ONLINE_ROOM_MIN held for nothing).
; Frame: the new store, the counts.
; Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
RB_STORE        equ 0                       ; httpasm_crl_store (64)
RB_CRLS         equ 64
RB_ENTRIES      equ 72
RB_DER          equ 80
RB_SIZE         equ 88
RB_INDEX        equ 96                      ; the new CRL's index
RB_FRAME        equ 104                     ; (6 pushes: a frame of 8 mod 16 aligns the calls)

align 16
ol_rebuild:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, RB_FRAME
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, rdx
    mov     r14, rcx
    ; the counts: the CRL entries' and the new one's
    xor     eax, eax
    mov     [rsp + RB_INDEX], rax           ; (the answer with no new CRL: .empty's too)
    test    r12, r12
    setnz   al
    mov     [rsp + RB_CRLS], rax
    mov     [rsp + RB_ENTRIES], r14
    mov     [rsp + RB_DER], r13
    mov     rcx, [rbx + ol.entries]
    mov     rdx, [rbx + ol.count]
.count:
    test    rdx, rdx
    jz      .counted
    cmp     dword [rcx + oe.kind], OK_CRL
    jne     .count_next
    inc     qword [rsp + RB_CRLS]
    mov     rax, [rcx + oe.entries]
    add     [rsp + RB_ENTRIES], rax
    mov     rax, [rcx + oe.length]
    add     [rsp + RB_DER], rax
.count_next:
    add     rcx, oe_size
    dec     rdx
    jmp     .count
.counted:
    cmp     qword [rsp + RB_CRLS], 0
    je      .empty
    mov     rdi, [rsp + RB_CRLS]
    mov     rsi, [rsp + RB_ENTRIES]
    mov     rdx, [rsp + RB_DER]
    call    httpasm_crl_store_room
    cmp     rax, -1
    je      .failed
    add     rax, rax                        ; doubled: later CRLs added in place
    jc      .failed
    mov     ecx, ONLINE_ROOM_MIN
    cmp     rax, rcx
    cmovb   rax, rcx
    mov     [rsp + RB_SIZE], rax
    mov     rdi, rax
    call    malloc wrt ..plt
    test    rax, rax
    jz      .failed
    mov     r15, rax                        ; the new room
    lea     rdi, [rsp + RB_STORE]
    mov     rsi, r15
    mov     rdx, [rsp + RB_SIZE]
    call    httpasm_crl_store_init
    test    eax, eax
    jnz     .failed_free
    ; the CRL entries' CRLs again, in the array's order
    mov     rbp, [rbx + ol.entries]
    mov     r14, [rbx + ol.count]
.again:
    test    r14, r14
    jz      .new
    cmp     dword [rbp + oe.kind], OK_CRL
    jne     .again_next
    lea     rdi, [rbx + ol.store]
    mov     rsi, [rbp + oe.record]
    call    httpasm_crl_store_record
    test    rax, rax
    jz      .failed_free                    ; (never: each entry's record is in the store)
    lea     rdi, [rsp + RB_STORE]
    mov     rsi, [rax + httpasm_crl_record.der]
    mov     rdx, [rax + httpasm_crl_record.der_length]
    call    httpasm_crl_store_add
    cmp     eax, 1
    jne     .failed_free                    ; (never: the room holds them all, each read before)
.again_next:
    add     rbp, oe_size
    dec     r14
    jmp     .again
.new:
    ; every one added: their records renumbered, in the order added (a failure above left the
    ; old store and its numbers whole)
    mov     rcx, [rbx + ol.entries]
    mov     rdx, [rbx + ol.count]
    xor     eax, eax
.renumber:
    test    rdx, rdx
    jz      .renumbered
    cmp     dword [rcx + oe.kind], OK_CRL
    jne     .renumber_next
    mov     [rcx + oe.record], rax
    inc     rax
.renumber_next:
    add     rcx, oe_size
    dec     rdx
    jmp     .renumber
.renumbered:
    xor     eax, eax
    mov     [rsp + RB_INDEX], rax
    test    r12, r12
    jz      .swap
    lea     rdi, [rsp + RB_STORE]
    mov     rsi, r12
    mov     rdx, r13
    call    httpasm_crl_store_add
    mov     rcx, -1
    cmp     eax, 1
    jne     .indexed                        ; refused: the store rebuilt without it
    mov     ecx, [rsp + RB_STORE + httpasm_crl_store.count]
    dec     ecx
.indexed:
    mov     [rsp + RB_INDEX], rcx
    ; a store left with no CRL at all (the new one refused, none held) keeps no room
    cmp     dword [rsp + RB_STORE + httpasm_crl_store.count], 0
    jne     .swap
    mov     rdi, r15
    call    free wrt ..plt                  ; (the new room: nothing in it)
    jmp     .empty
.swap:
    mov     rdi, [rbx + ol.room]
    call    free wrt ..plt
    mov     [rbx + ol.room], r15
    mov     rax, [rsp + RB_SIZE]
    mov     [rbx + ol.room_size], rax
    movdqu  xmm0, [rsp + RB_STORE]
    movdqu  xmm1, [rsp + RB_STORE + 16]
    movdqu  xmm2, [rsp + RB_STORE + 32]
    movdqu  xmm3, [rsp + RB_STORE + 48]
    movdqu  [rbx + ol.store], xmm0
    movdqu  [rbx + ol.store + 16], xmm1
    movdqu  [rbx + ol.store + 32], xmm2
    movdqu  [rbx + ol.store + 48], xmm3
    mov     rax, [rsp + RB_INDEX]
    jmp     .out
.empty:
    ; no CRL left: no room, an empty store (its count 0: no more_crls)
    mov     rdi, [rbx + ol.room]
    call    free wrt ..plt
    xor     eax, eax
    mov     [rbx + ol.room], rax
    mov     [rbx + ol.room_size], rax
    pxor    xmm0, xmm0
    movdqu  [rbx + ol.store], xmm0
    movdqu  [rbx + ol.store + 16], xmm0
    movdqu  [rbx + ol.store + 32], xmm0
    movdqu  [rbx + ol.store + 48], xmm0
    mov     rax, [rsp + RB_INDEX]           ; (0 with no new CRL; -1 for a new one the store refused)
    jmp     .out
.failed_free:
    mov     rdi, r15
    call    free wrt ..plt
.failed:
    mov     rax, -1
.out:
    add     rsp, RB_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
