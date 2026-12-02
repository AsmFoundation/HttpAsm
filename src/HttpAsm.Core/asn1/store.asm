; =============================================================================
; asn1/store.asm - the trust store (M3 step 6b): the certificates a caller trusts, as trust
; anchors - RFC 5280 6.1.1 (d) needs an anchor's name and public key; the whole certificate is
; kept, so its extensions are at hand for step 6c's validation - each read and prepared once at
; its add (the certificate read, its extensions read, its key prepared), and indexed by its
; subject's canonical form (httpasm_name_canonical: RFC 5280 7.1's comparison) for path
; building's question: which anchors may have issued a certificate of this issuer name?
;
; The room is the caller's (httpasm_trust_store_room says how much a set of anchors needs):
;   [the index: 4 octets a bucket] [the DER copies, growing up ->  ...  <- the anchors, growing down]
; A bucket holds its first anchor as index + 1 (0: none) and each anchor the next one of its
; bucket: an anchor is pushed at its bucket's head. An anchor takes 2,816 octets - its parts,
; its extensions, its prepared key (an RSA key's Montgomery constants are most of it) - beside
; its DER. One bucket per 4 KiB of room: about one anchor a bucket in a room that is full.
;
; httpasm_trust_store_add_pem is all or nothing: a malformed PEM block, or a room that runs out,
; leaves the store as it was before the call - the anchors it had added are unlinked again,
; last first (each its bucket's head when it goes), and the counts restored.
;
; A store is only ever added to. Adds must not overlap anything; queries alone may run on any
; threads at once (they write only their own httpasm_trust_query). Names and certificates are
; public: nothing here is constant time.
; =============================================================================
default rel
%include "httpasm_core.inc"

extern httpasm_certificate_read             ; asn1/x509.asm
extern httpasm_public_key_read
extern httpasm_certificate_extensions       ; asn1/x509ext.asm
extern httpasm_name_canonical               ; asn1/x500.asm
extern httpasm_name_equal
extern httpasm_pem_read                     ; asn1/pem.asm
extern ha_xxh64                             ; compress/xxh64.asm

TS_CANONICAL_MAX equ 8192                   ; a subject's canonical form at most (longer: no anchor)
TS_BUCKETS_MIN   equ 16
TS_BUCKETS_MAX   equ 1 << 20
TS_ANCHOR        equ httpasm_trust_anchor_size

; TS_ANCHOR_AT dest, store, index: dest = the anchor at that index (a 64-bit register holding it
; zero-extended): the anchors grow down from the top, anchor i at top - (i + 1) x TS_ANCHOR.
%macro TS_ANCHOR_AT 3
    imul    %1, %3, TS_ANCHOR
    neg     %1
    add     %1, [%2 + httpasm_trust_store.top]
    sub     %1, TS_ANCHOR
%endmacro

; TS_PROLOGUE / TS_EPILOGUE: the six callee-saved pushes, rbp the frame's base.
%macro TS_PUSH 0
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
%endmacro
%macro TS_POP 0
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
%endmacro

section .rodata
ts_certificate:         db "CERTIFICATE"                    ; the labels add_pem tells apart
ts_trusted:             db "TRUSTED CERTIFICATE"

section .text

; -----------------------------------------------------------------------------
; size_t httpasm_trust_store_room(size_t anchors, size_t der_octets)
;   The capacity a store needs to hold that many anchors whose certificates take der_octets in
;   all: base = anchors x 2,816 + der_octets + 192 (the alignments of the index, the DER and the
;   top), and base / 512 + 256 more for the index (init gives it at most capacity / 1024, and 64
;   octets). SIZE_MAX when it passes 64 bits (no allocation holds it).
; -----------------------------------------------------------------------------
global httpasm_trust_store_room:function (httpasm_trust_store_room.end - httpasm_trust_store_room)
align 16
httpasm_trust_store_room:
    mov     rax, rdi
    mov     ecx, TS_ANCHOR
    mul     rcx
    jc      .overflow                       ; (CF: the product took rdx)
    add     rax, rsi
    jc      .overflow
    add     rax, 192
    jc      .overflow
    mov     rdx, rax
    shr     rdx, 9
    add     rax, rdx
    jc      .overflow
    add     rax, 256
    jc      .overflow
    ret
.overflow:
    mov     rax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_trust_store_init(httpasm_trust_store *store, void *room, size_t capacity)
;   An empty store over room[0..capacity): its buckets one per 4 KiB of room (16 to 2^20, a power
;   of two), the index 8-aligned at the room's start, the DER copies 64-aligned after it, the
;   anchors' top 64-aligned at its end. Returns 0; -1 (store all zeros: it holds and finds
;   nothing) when room is NULL, room + capacity wraps, or the index alone does not fit.
; -----------------------------------------------------------------------------
global httpasm_trust_store_init:function (httpasm_trust_store_init.end - httpasm_trust_store_init)
align 16
httpasm_trust_store_init:
    mov     r8, rdi                         ; store
    mov     r9, rsi                         ; room
    mov     r10, rdx                        ; capacity
    xor     eax, eax
    mov     ecx, httpasm_trust_store_size / 8
    rep     stosq                           ; zeroed first: a refused store finds nothing
    test    r9, r9
    jz      .bad
    mov     r11, r9
    add     r11, r10
    jc      .bad                            ; a room past the address space's end
    ; the buckets: one per 4 KiB, clamped, rounded down to a power of two
    mov     rax, r10
    shr     rax, 12
    mov     ecx, TS_BUCKETS_MIN
    cmp     rax, rcx
    cmovb   rax, rcx
    mov     ecx, TS_BUCKETS_MAX
    cmp     rax, rcx
    cmova   rax, rcx
    bsr     rcx, rax
    mov     eax, 1
    shl     eax, cl
    lea     rdx, [r9 + 7]
    and     rdx, -8                         ; the index
    lea     rcx, [rdx + rax * 4 + 63]
    and     rcx, -64                        ; the DER copies' start
    mov     rsi, r11
    and     rsi, -64                        ; the anchors' top
    cmp     rcx, rsi
    ja      .bad                            ; the index alone does not fit (nothing written yet)
    mov     [r8 + httpasm_trust_store.room], r9
    mov     [r8 + httpasm_trust_store.capacity], r10
    mov     [r8 + httpasm_trust_store.index], rdx
    mov     [r8 + httpasm_trust_store.der], rcx
    mov     [r8 + httpasm_trust_store.top], rsi
    mov     [r8 + httpasm_trust_store.buckets], eax
    mov     rdi, rdx
    mov     ecx, eax
    xor     eax, eax
    rep     stosd                           ; every bucket empty
    ret
.bad:
    mov     eax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; const httpasm_trust_anchor *httpasm_trust_store_anchor(const httpasm_trust_store *store, size_t i)
;   The i-th anchor in the order added, or NULL past the last.
; -----------------------------------------------------------------------------
global httpasm_trust_store_anchor:function (httpasm_trust_store_anchor.end - httpasm_trust_store_anchor)
align 16
httpasm_trust_store_anchor:
    mov     eax, [rdi + httpasm_trust_store.count]
    cmp     rsi, rax
    jae     .none
    TS_ANCHOR_AT rax, rdi, rsi
    ret
.none:
    xor     eax, eax
    ret
.end:

; ts_gap: rdi = store -> rax = the free octets between the DER copies' end and the lowest anchor.
; Clobbers rdx.
align 16
ts_gap:
    mov     eax, [rdi + httpasm_trust_store.count]
    imul    rax, rax, TS_ANCHOR
    mov     rdx, [rdi + httpasm_trust_store.top]
    sub     rdx, rax                        ; the lowest anchor's start
    mov     rax, [rdi + httpasm_trust_store.der]
    add     rax, [rdi + httpasm_trust_store.der_used]
    sub     rdx, rax
    mov     rax, rdx
    ret

; -----------------------------------------------------------------------------
; ts_place: rdi = store, rsi = a certificate's DER already at the DER cursor, rdx = its octets
;   -> eax = 1 when it became the next anchor (read, its extensions read, its key prepared, its
;   subject's canonical form hashed, linked at its bucket's head, count + 1 - the caller then
;   adds its octets to der_used); 0 when an anchor of the same DER is there (nothing changed);
;   -1 when it is no anchor: it does not read as a certificate, an extension breaks its syntax,
;   its key is of no kind this library verifies with, or its subject's canonical form does not
;   fit TS_CANONICAL_MAX (64 RDNs, 64 attributes an RDN) - no query could find it. The caller has
;   checked that the next anchor's slot is free. Frame: the canonical form (8 KiB, taken a page
;   at a time).
; -----------------------------------------------------------------------------
TP_CANON    equ 0
TP_BUCKET   equ TS_CANONICAL_MAX            ; the anchor's bucket
TP_FRAME    equ TP_BUCKET + 8               ; (8 mod 16: with the six pushes, rsp 16-aligned)

align 16
ts_place:
    TS_PUSH
    HA_STACK_DOWN TP_FRAME, eax
    mov     rbp, rsp
    mov     r12, rdi                        ; store
    mov     r13, rsi                        ; der
    mov     r14, rdx                        ; length
    mov     ebx, [r12 + httpasm_trust_store.count]
    TS_ANCHOR_AT r15, r12, rbx              ; the slot
    mov     rdi, r15
    mov     ecx, TS_ANCHOR / 8
    xor     eax, eax
    rep     stosq                           ; zeroed: what a refusal leaves there is nothing
    lea     rdi, [r15 + httpasm_trust_anchor.certificate]
    mov     rsi, r13
    mov     rdx, r14
    call    httpasm_certificate_read
    test    eax, eax
    jnz     .not_anchor
    lea     rdi, [r15 + httpasm_trust_anchor.extensions]
    lea     rsi, [r15 + httpasm_trust_anchor.certificate]
    call    httpasm_certificate_extensions
    test    eax, eax
    jnz     .not_anchor                     ; validation could not read what constrains it
    lea     rdi, [r15 + httpasm_trust_anchor.key]
    mov     rsi, [r15 + httpasm_trust_anchor.certificate + httpasm_certificate.spki]
    mov     rdx, [r15 + httpasm_trust_anchor.certificate + httpasm_certificate.spki_length]
    call    httpasm_public_key_read
    test    eax, eax
    js      .not_anchor                     ; it could verify nothing
    lea     rdi, [rbp + TP_CANON]
    mov     esi, TS_CANONICAL_MAX
    mov     rdx, [r15 + httpasm_trust_anchor.certificate + httpasm_certificate.subject]
    mov     rcx, [r15 + httpasm_trust_anchor.certificate + httpasm_certificate.subject_length]
    call    httpasm_name_canonical
    test    rax, rax
    js      .not_anchor
    lea     rdi, [rbp + TP_CANON]
    mov     rsi, rax
    xor     edx, edx
    call    ha_xxh64
    mov     [r15 + httpasm_trust_anchor.name_hash], rax
    mov     ecx, [r12 + httpasm_trust_store.buckets]
    dec     ecx
    and     rcx, rax
    mov     [rbp + TP_BUCKET], rcx
    ; the same certificate already held: an anchor of the bucket with the hash, compared whole
    mov     rdx, [r12 + httpasm_trust_store.index]
    mov     ebx, [rdx + rcx * 4]
.same:
    test    ebx, ebx
    jz      .link
    dec     ebx
    TS_ANCHOR_AT rdi, r12, rbx
    mov     ebx, [rdi + httpasm_trust_anchor.next]
    mov     rax, [rdi + httpasm_trust_anchor.name_hash]
    cmp     rax, [r15 + httpasm_trust_anchor.name_hash]
    jne     .same
    cmp     [rdi + httpasm_trust_anchor.der_length], r14
    jne     .same
    mov     rsi, [rdi + httpasm_trust_anchor.der]
    mov     rdi, r13
    mov     rcx, r14
    repe    cmpsb                           ; (a certificate's DER is never empty)
    jne     .same
    xor     eax, eax                        ; held already: the slot stays free
    jmp     .out
.link:
    mov     rcx, [rbp + TP_BUCKET]
    mov     rdx, [r12 + httpasm_trust_store.index]
    mov     eax, [rdx + rcx * 4]
    mov     [r15 + httpasm_trust_anchor.next], eax
    mov     [r15 + httpasm_trust_anchor.der], r13
    mov     [r15 + httpasm_trust_anchor.der_length], r14
    mov     eax, [r12 + httpasm_trust_store.count]
    inc     eax
    mov     [rdx + rcx * 4], eax            ; the bucket's head: this anchor, its index + 1
    mov     [r12 + httpasm_trust_store.count], eax
    mov     eax, 1
    jmp     .out
.not_anchor:
    mov     eax, -1
.out:
    lea     rsp, [rbp + TP_FRAME]           ; (HA_STACK_DOWN took exactly TP_FRAME)
    TS_POP
    ret

; -----------------------------------------------------------------------------
; int httpasm_trust_store_add(httpasm_trust_store *store, const uint8_t *der, size_t length)
;   One certificate's DER as an anchor, copied into the room. Returns 1 (added), 0 (that DER
;   is held already), -1 (no anchor: ts_place's reasons; nothing kept), -2 (the room is full:
;   it needs 2,816 octets and the DER's beside what it holds).
; -----------------------------------------------------------------------------
global httpasm_trust_store_add:function (httpasm_trust_store_add.end - httpasm_trust_store_add)
align 16
httpasm_trust_store_add:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, 8                          ; (four pushes and 8: rsp 16-aligned at the calls)
    mov     r12, rdi
    mov     r13, rsi
    mov     r14, rdx
    call    ts_gap
    sub     rax, TS_ANCHOR
    jb      .full                           ; no slot for its anchor
    cmp     rax, r14
    jb      .full                           ; no room for its DER beside it
    mov     rdi, [r12 + httpasm_trust_store.der]
    add     rdi, [r12 + httpasm_trust_store.der_used]
    mov     rbx, rdi                        ; the copy's place: the DER cursor
    mov     rsi, r13
    mov     rcx, r14
    rep     movsb
    mov     rdi, r12
    mov     rsi, rbx
    mov     rdx, r14
    call    ts_place
    cmp     eax, 1
    jne     .out                            ; 0 or -1: the copy stays in the free room
    add     [r12 + httpasm_trust_store.der_used], r14
.out:
    add     rsp, 8
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.full:
    mov     eax, -2
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_trust_store_add_pem(httpasm_trust_store *store, const uint8_t *text,
;                                     size_t length)
;   Every "CERTIFICATE" block of a PEM text as an anchor (a bundle: /etc/ssl/certs/
;   ca-certificates.crt and its kin). Each block is measured first (httpasm_pem_read with no
;   room: its label and size, its syntax checked) and only a certificate's is decoded - straight
;   to the DER cursor - so a private key in the same text never lands in the room. Blocks that
;   are no anchor (ts_place's -1), and "TRUSTED CERTIFICATE" blocks (OpenSSL's trust settings
;   follow the certificate there; taking it without them could trust what they forbid), add to
;   store->skipped; certificates held already are passed over; other labels are ignored.
;   Returns the anchors added; -1 when a block is malformed, -2 when the room runs out - either
;   way the store is as it was before the call.
; -----------------------------------------------------------------------------
AP_BLOCK    equ 0                           ; httpasm_pem (32)
AP_COUNT    equ 32                          ; the store's count, der_used and skipped on entry
AP_USED     equ 40
AP_SKIPPED  equ 48
AP_ADDED    equ 56
AP_FRAME    equ 72                          ; (8 mod 16)

global httpasm_trust_store_add_pem:function (httpasm_trust_store_add_pem.end - httpasm_trust_store_add_pem)
align 16
httpasm_trust_store_add_pem:
    TS_PUSH
    sub     rsp, AP_FRAME
    mov     rbp, rsp
    mov     r12, rdi                        ; store
    mov     r13, rsi                        ; text
    mov     r14, rdx                        ; length
    xor     r15d, r15d                      ; the offset of the text left
    mov     eax, [r12 + httpasm_trust_store.count]
    mov     [rbp + AP_COUNT], rax
    mov     rax, [r12 + httpasm_trust_store.der_used]
    mov     [rbp + AP_USED], rax
    mov     eax, [r12 + httpasm_trust_store.skipped]
    mov     [rbp + AP_SKIPPED], rax
    mov     qword [rbp + AP_ADDED], 0
.block:
    ; the next block measured: its label, its size, its syntax
    lea     rdi, [rbp + AP_BLOCK]
    lea     rsi, [r13 + r15]
    mov     rdx, r14
    sub     rdx, r15
    xor     ecx, ecx
    xor     r8d, r8d
    call    httpasm_pem_read
    cmp     eax, 1
    je      .done                           ; no block left
    cmp     eax, -1
    je      .malformed
    mov     rsi, [rbp + AP_BLOCK + httpasm_pem.label]
    mov     rcx, [rbp + AP_BLOCK + httpasm_pem.label_length]
    cmp     rcx, 11
    je      .label_11
    cmp     rcx, 19
    jne     .next                           ; another label: not ours
    lea     rdi, [ts_trusted]
    repe    cmpsb
    jne     .next
    inc     dword [r12 + httpasm_trust_store.skipped]
    jmp     .next
.label_11:
    lea     rdi, [ts_certificate]
    repe    cmpsb
    jne     .next
    ; a certificate: decoded at the DER cursor when its anchor and its DER fit
    mov     rdi, r12
    call    ts_gap
    sub     rax, TS_ANCHOR
    jb      .full
    mov     rbx, [rbp + AP_BLOCK + httpasm_pem.der_length]
    cmp     rax, rbx
    jb      .full
    lea     rdi, [rbp + AP_BLOCK]
    lea     rsi, [r13 + r15]
    mov     rdx, r14
    sub     rdx, r15
    mov     rcx, [r12 + httpasm_trust_store.der]
    add     rcx, [r12 + httpasm_trust_store.der_used]
    mov     r8, rbx
    call    httpasm_pem_read
    test    eax, eax
    jnz     .malformed                      ; (the block measured just before: never taken)
    mov     rdi, r12
    mov     rsi, [r12 + httpasm_trust_store.der]
    add     rsi, [r12 + httpasm_trust_store.der_used]
    mov     rdx, rbx
    call    ts_place
    cmp     eax, 1
    je      .placed
    test    eax, eax
    jz      .next                           ; held already
    inc     dword [r12 + httpasm_trust_store.skipped]
    jmp     .next
.placed:
    add     [r12 + httpasm_trust_store.der_used], rbx
    inc     qword [rbp + AP_ADDED]
.next:
    add     r15, [rbp + AP_BLOCK + httpasm_pem.end]
    jmp     .block
.done:
    mov     rax, [rbp + AP_ADDED]
    jmp     .out
.full:
    call    .rollback
    mov     rax, -2
    jmp     .out
.malformed:
    call    .rollback
    mov     rax, -1
.out:
    add     rsp, AP_FRAME
    TS_POP
    ret

; .rollback (local; called from the body): the anchors this call added unlinked, last first -
; each its bucket's head when it goes, as each was pushed there - and the counts restored.
.rollback:
    mov     ebx, [r12 + httpasm_trust_store.count]
.unlink:
    cmp     rbx, [rbp + AP_COUNT]
    jbe     .restored
    dec     ebx
    TS_ANCHOR_AT rdi, r12, rbx
    mov     rax, [rdi + httpasm_trust_anchor.name_hash]
    mov     ecx, [r12 + httpasm_trust_store.buckets]
    dec     ecx
    and     rcx, rax
    mov     eax, [rdi + httpasm_trust_anchor.next]
    mov     rdx, [r12 + httpasm_trust_store.index]
    mov     [rdx + rcx * 4], eax
    jmp     .unlink
.restored:
    mov     rax, [rbp + AP_COUNT]
    mov     [r12 + httpasm_trust_store.count], eax
    mov     rax, [rbp + AP_USED]
    mov     [r12 + httpasm_trust_store.der_used], rax
    mov     rax, [rbp + AP_SKIPPED]
    mov     [r12 + httpasm_trust_store.skipped], eax
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_trust_store_query(const httpasm_trust_store *store, httpasm_trust_query *query,
;                               const uint8_t *name, size_t length)
;   Starts a search for the anchors whose subject matches name[0..length) (a Name's DER: a
;   certificate's issuer) by RFC 5280 7.1 - its canonical form hashed, its bucket taken;
;   httpasm_trust_store_next walks it. The name is kept by pointer (it must outlive the
;   search). A name whose canonical form does not fit TS_CANONICAL_MAX (or has more than 64 RDNs,
;   or an RDN of more than 64 attributes) matches no anchor - no anchor's form is longer, and two
;   names match only with the same form - so its search finds nothing. Returns 0; -1 when name
;   is not a Name (the search then finds nothing). Frame: the canonical form (8 KiB, a page at
;   a time).
; -----------------------------------------------------------------------------
QF_CANON    equ 0
QF_FRAME    equ TS_CANONICAL_MAX + 8        ; (8 mod 16)

global httpasm_trust_store_query:function (httpasm_trust_store_query.end - httpasm_trust_store_query)
align 16
httpasm_trust_store_query:
    TS_PUSH
    HA_STACK_DOWN QF_FRAME, eax
    mov     rbp, rsp
    mov     r12, rdi                        ; store
    mov     r13, rsi                        ; query
    mov     r14, rdx                        ; name
    mov     r15, rcx
    mov     rdi, r13
    xor     eax, eax
    mov     ecx, httpasm_trust_query_size / 8
    rep     stosq                           ; next 0: it finds nothing unless set below
    mov     [r13 + httpasm_trust_query.name], r14
    mov     [r13 + httpasm_trust_query.name_length], r15
    lea     rdi, [rbp + QF_CANON]
    mov     esi, TS_CANONICAL_MAX
    mov     rdx, r14
    mov     rcx, r15
    call    httpasm_name_canonical
    cmp     rax, -1
    je      .bad
    test    rax, rax
    js      .none                           ; (-2) no anchor's form is that long
    lea     rdi, [rbp + QF_CANON]
    mov     rsi, rax
    xor     edx, edx
    call    ha_xxh64
    mov     [r13 + httpasm_trust_query.hash], rax
    mov     ecx, [r12 + httpasm_trust_store.buckets]
    test    ecx, ecx
    jz      .none                           ; a store init refused: nothing to find
    dec     ecx
    and     rcx, rax
    mov     rdx, [r12 + httpasm_trust_store.index]
    mov     eax, [rdx + rcx * 4]
    mov     [r13 + httpasm_trust_query.next], eax
.none:
    xor     eax, eax
    jmp     .out
.bad:
    mov     eax, -1
.out:
    lea     rsp, [rbp + QF_FRAME]
    TS_POP
    ret
.end:

; -----------------------------------------------------------------------------
; void ha_trust_store_seek(const httpasm_trust_store *store, httpasm_trust_query *query,
;                          const uint8_t *name, size_t length, uint64_t hash)
;   httpasm_trust_store_query for a name whose hash the caller computed already: the XXH64
;   (seed 0) of its canonical form as httpasm_name_canonical writes it in TS_CANONICAL_MAX octets
;   at most - the hash ts_place indexes each anchor's subject by. Path building (asn1/chain.asm)
;   hashes each received certificate's issuer once and searches from it at every place the
;   certificate tops a path, so the canonical form is not made again each time. Footgun: any
;   other hash finds nothing, silently - which is why it is internal (ha_: not in httpasm.h).
;   The name must be a Name (the hash says so: a form was made of it) and outlive the search.
;   Clobbers rax, rcx, rdx and the flags.
; -----------------------------------------------------------------------------
global ha_trust_store_seek:function hidden (ha_trust_store_seek.end - ha_trust_store_seek)
align 16
ha_trust_store_seek:
    mov     [rsi + httpasm_trust_query.name], rdx
    mov     [rsi + httpasm_trust_query.name_length], rcx
    mov     [rsi + httpasm_trust_query.hash], r8
    mov     dword [rsi + httpasm_trust_query.reserved], 0
    xor     eax, eax                        ; next 0: nothing to find, unless the bucket has a head
    mov     ecx, [rdi + httpasm_trust_store.buckets]
    test    ecx, ecx
    jz      .head                           ; a store init refused: nothing to find
    dec     ecx
    and     rcx, r8
    mov     rdx, [rdi + httpasm_trust_store.index]
    mov     eax, [rdx + rcx * 4]
.head:
    mov     [rsi + httpasm_trust_query.next], eax
    ret
.end:

; -----------------------------------------------------------------------------
; const httpasm_trust_anchor *httpasm_trust_store_next(const httpasm_trust_store *store,
;                                                     httpasm_trust_query *query)
;   The search's next anchor whose subject matches its name (the hash first, then the octets -
;   identical ones are the same Name - else httpasm_name_equal, so a hash collision never
;   answers), or NULL when there is no more.
; -----------------------------------------------------------------------------
global httpasm_trust_store_next:function (httpasm_trust_store_next.end - httpasm_trust_store_next)
align 16
httpasm_trust_store_next:
    push    rbx
    push    r12
    push    r13                             ; (three pushes: rsp 16-aligned at the call)
    mov     r12, rdi
    mov     r13, rsi
.walk:
    mov     ebx, [r13 + httpasm_trust_query.next]
    test    ebx, ebx
    jz      .none
    dec     ebx
    TS_ANCHOR_AT rax, r12, rbx
    mov     rbx, rax
    mov     ecx, [rbx + httpasm_trust_anchor.next]
    mov     [r13 + httpasm_trust_query.next], ecx
    mov     rax, [rbx + httpasm_trust_anchor.name_hash]
    cmp     rax, [r13 + httpasm_trust_query.hash]
    jne     .walk
    ; the same octets: the same Name, without httpasm_name_equal's walk (the common case: a CA's
    ; subject written as its children's issuer). Both are Names already - the anchor's subject
    ; read at its add, the query's checked by its canonical form - so nothing is skipped but the
    ; work: the walk and its check of the query again, about 290 ns of a search's 1.5 us.
    mov     rcx, [r13 + httpasm_trust_query.name_length]
    cmp     rcx, [rbx + httpasm_trust_anchor.certificate + httpasm_certificate.subject_length]
    jne     .compare
    mov     rsi, [r13 + httpasm_trust_query.name]
    mov     rdi, [rbx + httpasm_trust_anchor.certificate + httpasm_certificate.subject]
    repe    cmpsb                           ; (a Name is never empty: rcx is not 0)
    je      .found
.compare:
    mov     rdi, [rbx + httpasm_trust_anchor.certificate + httpasm_certificate.subject]
    mov     rsi, [rbx + httpasm_trust_anchor.certificate + httpasm_certificate.subject_length]
    mov     rdx, [r13 + httpasm_trust_query.name]
    mov     rcx, [r13 + httpasm_trust_query.name_length]
    call    httpasm_name_equal
    cmp     eax, 1
    jne     .walk                           ; another name of the same hash
.found:
    mov     rax, rbx
    jmp     .out
.none:
    xor     eax, eax
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:
