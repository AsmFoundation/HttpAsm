; =============================================================================
; asn1/crlstore.asm - CRL stores (M3 step 7a): the certificate revocation lists a caller holds,
; for path validation's revocation (asn1/revocation.asm, RFC 5280 6.3). Each CRL is read, checked
; and indexed once, at its add:
;   - read whole (httpasm_crl_read: well-formed throughout) and its extensions read
;     (httpasm_crl_extensions);
;   - refused (-3) when RFC 5280 forbids its use for any certificate's status - a v2 CRL without
;     cRLNumber, or a critical one (5.2.3: a v1 CRL, which can carry none, is taken - 5's p10 has
;     applications process v1 complete CRLs), no nextUpdate (5.1.2.5), a critical CRL or entry
;     extension the library
;     does not process (5.2, 5.3), onlyContainsAttributeCerts (6.3.3 (b)(2)(iv)), a serial listed
;     twice for one certificate issuer, a serial listed for more than CS_RUN_MAX issuers;
;   - its entries indexed: one CI_SIZE-octet entry each (the serial's first eight octets as a
;     number, where its octets, its entry and its certificate issuer lie, its reason), sorted by
;     serial and then by certificate issuer (heapsort: in place, n log n whatever the input), so
;     a lookup is a binary search and twins are neighbours;
;   - flagged HTTPASM_CRL_RECORD_PROFILE when it breaks a MUST of section 5 a validator can
;     tolerate (HTTPASM_PATH_STRICT refuses it), HTTPASM_CRL_RECORD_DELTA for a delta CRL;
;   - indexed by its issuer's canonical form's XXH64 (httpasm_name_canonical: RFC 5280 7.1's
;     comparison), in buckets as asn1/store.asm's anchors are.
; Its signature is not verified here: validation verifies it by the key the certificate's own
; path proves for the CRL's issuer (6.3.3 (f), (g)).
;
; The room is the caller's (httpasm_crl_store_room):
;   [the buckets: 4 octets each] [CRL 0's DER, its index | CRL 1's ... ->  ...  <- the records]
; A CRL's DER copy starts 8-aligned and its index follows it 8-aligned (CI_PREFIX is a qword);
; records (384 octets) grow down from the room's 64-aligned top. A bucket holds its first record
; as index + 1 (0: none), each record the next one of its bucket: a record is pushed at its
; bucket's head, so a walk meets the newest CRL first.
;
; httpasm_crl_store_add_pem is all or nothing, as httpasm_trust_store_add_pem is: a malformed
; PEM block or a room that runs out unlinks the CRLs the call added, last first, and restores
; the counts.
;
; A store is only ever added to: adds must not overlap anything; queries and lookups alone may
; run on any threads at once (they write only their own query and entry). CRLs are public:
; nothing here is constant time.
; =============================================================================
default rel
%include "httpasm_core.inc"

extern httpasm_crl_read                     ; asn1/crl.asm
extern httpasm_crl_cursor_init
extern httpasm_crl_next
extern httpasm_crl_extensions               ; asn1/x509ext.asm
extern httpasm_general_name_read
extern httpasm_name_canonical               ; asn1/x500.asm
extern httpasm_name_equal
extern httpasm_pem_read                     ; asn1/pem.asm
extern ha_xxh64                             ; compress/xxh64.asm
extern ha_signature_digest                  ; asn1/certsig.asm: a CRL's digest, made once

CS_CANONICAL_MAX equ 8192                   ; an issuer's canonical form at most (longer: refused)
CS_BUCKETS_MIN   equ 16
CS_BUCKETS_MAX   equ 1 << 16
CS_RECORD        equ httpasm_crl_record_size
CS_RUN_MAX       equ 64                     ; the certificate issuers one serial may be listed for
CS_NUMBER_MAX    equ 20                     ; a CRL number's octets at most (5.2.3), past: PROFILE
CRL_REASON_REMOVE equ 8                     ; CRLReason removeFromCRL (5.3.1: delta CRLs only)

; ---- the sorted index's entries: offsets from the CRL's DER (a CRL past 4 GiB is refused)
CI_PREFIX       equ 0                       ; the serial's first 8 contents octets, big-endian, as
                                            ; a number (zeros after a shorter serial)
CI_SERIAL       equ 8                       ; (dword) the serial's contents
CI_LENGTH       equ 12                      ; (dword) their octets
CI_ENTRY        equ 16                      ; (dword) the entry's first octet
CI_ISSUER       equ 20                      ; (dword) its certificate issuer's GeneralNames contents
                                            ; (its own or inherited: 5.3.3), 0 when none was named
                                            ; yet - the CRL's issuer (offset 0, the CRL's own
                                            ; SEQUENCE, never holds GeneralNames)
CI_ISSUER_LEN   equ 24                      ; (dword)
CI_REASON       equ 28                      ; (dword) its CRLReason, 0 when absent (unspecified)
CI_SIZE         equ 32
CI_SHIFT        equ 5


; CS_RECORD_AT dest, store, index: dest = the record at that index (a 64-bit register holding it
; zero-extended): records grow down from the top, record i at top - (i + 1) x CS_RECORD.
%macro CS_RECORD_AT 3
    imul    %1, %3, CS_RECORD
    neg     %1
    add     %1, [%2 + httpasm_crl_store.top]
    sub     %1, CS_RECORD
%endmacro

; CS_PUSH / CS_POP: the six callee-saved registers.
%macro CS_PUSH 0
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
%endmacro
%macro CS_POP 0
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
%endmacro

section .rodata
cs_label:               db "X509 CRL"                       ; RFC 7468 6's label

section .text

; The layout's assumption, checked when the file assembles (a negative count refuses it; true
; emits nothing - a %if could not see the equ in the coverage build's preprocess-only pass): the
; index entry's swaps move two 16-octet halves.
    times -(CI_SIZE != 32) db 0

; -----------------------------------------------------------------------------
; size_t httpasm_crl_store_room(size_t crls, size_t entries, size_t der_octets)
;   The capacity a store needs for that many CRLs listing that many entries in all, whose DER
;   takes der_octets: base = crls x (456 + 8) + entries x 32 + der_octets + 192 (each DER copy
;   rounded up to 8, the buckets', the data's and the top's alignments), and base / 8,192 + 512
;   more for the buckets (init gives them at most capacity / 16,384 octets, 64 at least). SIZE_MAX
;   when it passes 64 bits (no allocation holds it).
; -----------------------------------------------------------------------------
global httpasm_crl_store_room:function (httpasm_crl_store_room.end - httpasm_crl_store_room)
align 16
httpasm_crl_store_room:
    mov     r8, rdx                         ; der_octets (mul takes rdx)
    mov     rax, rdi
    mov     ecx, CS_RECORD + 8
    mul     rcx
    jc      .overflow                       ; (CF: the product took rdx)
    mov     r9, rax
    mov     rax, rsi
    mov     ecx, CI_SIZE
    mul     rcx
    jc      .overflow
    add     rax, r9
    jc      .overflow
    add     rax, r8
    jc      .overflow
    add     rax, 192
    jc      .overflow
    mov     rdx, rax
    shr     rdx, 13
    add     rax, rdx
    jc      .overflow
    add     rax, 512
    jc      .overflow
    ret
.overflow:
    mov     rax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_crl_store_init(httpasm_crl_store *store, void *room, size_t capacity)
;   An empty store over room[0..capacity): its buckets one per 64 KiB of room (16 to 2^16, a power
;   of two), 8-aligned at the room's start, the data 64-aligned after them, the records' top
;   64-aligned at the room's end. Returns 0; -1 (store all zeros: it holds and finds nothing) when
;   room is NULL, room + capacity wraps, or the buckets alone do not fit.
; -----------------------------------------------------------------------------
global httpasm_crl_store_init:function (httpasm_crl_store_init.end - httpasm_crl_store_init)
align 16
httpasm_crl_store_init:
    mov     r8, rdi                         ; store
    mov     r9, rsi                         ; room
    mov     r10, rdx                        ; capacity
    xor     eax, eax
    mov     ecx, httpasm_crl_store_size / 8
    rep     stosq                           ; zeroed first: a refused store finds nothing
    test    r9, r9
    jz      .bad
    mov     r11, r9
    add     r11, r10
    jc      .bad                            ; a room past the address space's end
    ; the buckets: one per 64 KiB, clamped, rounded down to a power of two
    mov     rax, r10
    shr     rax, 16
    mov     ecx, CS_BUCKETS_MIN
    cmp     rax, rcx
    cmovb   rax, rcx
    mov     ecx, CS_BUCKETS_MAX
    cmp     rax, rcx
    cmova   rax, rcx
    bsr     rcx, rax
    mov     eax, 1
    shl     eax, cl
    lea     rdx, [r9 + 7]
    and     rdx, -8                         ; the buckets
    lea     rcx, [rdx + rax * 4 + 63]
    and     rcx, -64                        ; the data's start
    mov     rsi, r11
    and     rsi, -64                        ; the records' top
    cmp     rcx, rsi
    ja      .bad                            ; the buckets alone do not fit (nothing written yet)
    mov     [r8 + httpasm_crl_store.room], r9
    mov     [r8 + httpasm_crl_store.capacity], r10
    mov     [r8 + httpasm_crl_store.index], rdx
    mov     [r8 + httpasm_crl_store.data], rcx
    mov     [r8 + httpasm_crl_store.top], rsi
    mov     [r8 + httpasm_crl_store.buckets], eax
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
; const httpasm_crl_record *httpasm_crl_store_record(const httpasm_crl_store *store, size_t i)
;   The i-th CRL in the order added, or NULL past the last.
; -----------------------------------------------------------------------------
global httpasm_crl_store_record:function (httpasm_crl_store_record.end - httpasm_crl_store_record)
align 16
httpasm_crl_store_record:
    mov     eax, [rdi + httpasm_crl_store.count]
    cmp     rsi, rax
    jae     .none
    CS_RECORD_AT rax, rdi, rsi
    ret
.none:
    xor     eax, eax
    ret
.end:

; cs_gap: rdi = store -> rax = the free octets between the data's end and the lowest record (the
; data's end is 8-aligned: every CRL's DER and index were). Clobbers rdx.
align 16
cs_gap:
    mov     eax, [rdi + httpasm_crl_store.count]
    imul    rax, rax, CS_RECORD
    mov     rdx, [rdi + httpasm_crl_store.top]
    sub     rdx, rax                        ; the lowest record's start
    mov     rax, [rdi + httpasm_crl_store.data]
    add     rax, [rdi + httpasm_crl_store.data_used]
    sub     rdx, rax
    mov     rax, rdx
    ret

; -----------------------------------------------------------------------------
; cs_prefix: rdi = a serial's contents, rsi = their octets -> rax = the first eight as a
;   big-endian number, the first octet in the top byte, zeros after a shorter serial (so two
;   serials of one length order as their prefixes do, and equal prefixes of length 8 or less are
;   equal serials). Clobbers rcx, rdx, rdi, r8 and the flags.
; -----------------------------------------------------------------------------
align 16
cs_prefix:
    mov     rcx, rsi
    cmp     rcx, 8
    jb      .short
    mov     rax, [rdi]                      ; (eight octets there: the serial has them)
    bswap   rax
    ret
.short:
    xor     eax, eax
    test    rcx, rcx
    jz      .out                            ; (no octets: INTEGERs have one at least - a caller's)
    mov     r8, rcx
.octet:
    shl     rax, 8
    movzx   edx, byte [rdi]
    or      rax, rdx
    inc     rdi
    dec     rcx
    jnz     .octet
    mov     ecx, 8
    sub     ecx, r8d
    shl     ecx, 3                          ; (8 - n) x 8, 8 to 56: the first octet to the top
    shl     rax, cl
.out:
    ret

; -----------------------------------------------------------------------------
; cs_compare: rdi = an index entry, rsi = another, rdx = their CRL's DER -> eax < 0, 0, > 0 as the
;   first sorts before, with, or after the second: by serial - its length, its prefix, its other
;   octets - then by certificate issuer - none (the CRL's) first, then its length, its octets.
;   Two entries comparing 0 list one serial for one certificate issuer (as written: the same
;   issuer in two encodings compares apart). Clobbers rcx, rsi, rdi, r8, r9 and the flags.
; -----------------------------------------------------------------------------
align 16
cs_compare:
    mov     eax, [rdi + CI_LENGTH]
    mov     ecx, [rsi + CI_LENGTH]
    cmp     eax, ecx
    jne     .unsigned                       ; the shorter serial first
    mov     r8, [rdi + CI_PREFIX]
    mov     r9, [rsi + CI_PREFIX]
    cmp     r8, r9
    jne     .unsigned_q
    sub     ecx, 8
    jbe     .issuer                         ; (8 octets or fewer: the prefixes are the serials)
    push    rdi
    push    rsi
    mov     r8d, [rdi + CI_SERIAL]
    mov     r9d, [rsi + CI_SERIAL]
    lea     rdi, [rdx + r8 + 8]
    lea     rsi, [rdx + r9 + 8]
    repe    cmpsb
    movzx   eax, byte [rdi - 1]
    movzx   ecx, byte [rsi - 1]
    pop     rsi
    pop     rdi
    sub     eax, ecx                        ; (0 when every octet agreed: the last pair did)
    jnz     .out
.issuer:
    mov     eax, [rdi + CI_ISSUER_LEN]
    mov     ecx, [rsi + CI_ISSUER_LEN]
    cmp     eax, ecx
    jne     .unsigned                       ; none (length 0) first, then the shorter
    test    ecx, ecx
    jz      .equal                          ; both the CRL's issuer
    mov     r8d, [rdi + CI_ISSUER]
    mov     r9d, [rsi + CI_ISSUER]
    lea     rdi, [rdx + r8]
    lea     rsi, [rdx + r9]
    repe    cmpsb
    movzx   eax, byte [rdi - 1]
    movzx   ecx, byte [rsi - 1]
    sub     eax, ecx
    ret
.equal:
    xor     eax, eax
.out:
    ret
.unsigned:
    sbb     eax, eax                        ; -1 when below (CF), else 0 ...
    or      eax, 1                          ; ... -1 or 1
    ret
.unsigned_q:
    sbb     eax, eax
    or      eax, 1
    ret

; -----------------------------------------------------------------------------
; cs_sort: rdi = an index, rsi = its entries, rdx = the CRL's DER: the entries sorted by
;   cs_compare, in place, by heapsort - n log n comparisons whatever the order the CRL lists them
;   in (CRLs are commonly in revocation order, which a quicksort's worst case could meet; a
;   heapsort has none). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
cs_sort:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; (five pushes: rsp 16-aligned at the calls)
    mov     r12, rdi                        ; the index
    mov     r13, rsi                        ; n
    mov     r14, rdx                        ; the DER
    cmp     r13, 2
    jb      .out
    ; the heap: each parent sifted down, from the last parent up to the root
    mov     rbx, r13
    shr     rbx, 1                          ; n / 2: one past the last parent
.heapify:
    dec     rbx
    mov     rdi, rbx
    mov     rsi, r13
    call    .sift
    test    rbx, rbx
    jnz     .heapify
    ; the largest to the end, the heap one shorter, the root sifted down again
    mov     r15, r13
.extract:
    dec     r15                             ; the end
    xor     edi, edi
    mov     rsi, r15
    call    .swap
    xor     edi, edi
    mov     rsi, r15                        ; the heap: [0, end)
    call    .sift
    cmp     r15, 1
    ja      .extract
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; .sift (local; rsp 8 mod 16 inside, its callee cs_compare makes no call): rdi = a parent, rsi
; = the heap's size - the parent moved down while a child is larger. Keeps r12-r15 and rbx.
.sift:
    push    rbp
    push    r8                              ; (two pushes: the frame's own)
    mov     rbp, rdi                        ; i
    mov     r8, rsi                         ; the size
.sift_child:
    lea     rax, [rbp * 2 + 1]              ; the left child
    cmp     rax, r8
    jae     .sift_done
    lea     rcx, [rax + 1]                  ; the right one, when it is in the heap
    cmp     rcx, r8
    jae     .sift_one
    push    rax
    push    r8
    mov     rdi, rax
    shl     rdi, CI_SHIFT
    add     rdi, r12
    lea     rsi, [rdi + CI_SIZE]
    mov     rdx, r14
    call    cs_compare
    pop     r8
    pop     rcx                             ; (the left child)
    lea     rdx, [rcx + 1]
    test    eax, eax
    cmovl   rcx, rdx                        ; the larger child: the right when the left is smaller
    mov     rax, rcx
.sift_one:
    push    rax
    push    r8
    mov     rdi, rbp
    shl     rdi, CI_SHIFT
    add     rdi, r12
    mov     rsi, rax
    shl     rsi, CI_SHIFT
    add     rsi, r12
    mov     rdx, r14
    call    cs_compare
    pop     r8
    pop     rcx                             ; (the child)
    test    eax, eax
    jge     .sift_done                      ; the parent is not smaller: the heap holds
    mov     rdi, rbp
    mov     rsi, rcx
    mov     rbp, rcx
    call    .swap
    jmp     .sift_child
.sift_done:
    pop     r8
    pop     rbp
    ret

; .swap (local): rdi, rsi = two entries' indices - their 32 octets exchanged. Clobbers rax,
; rdi, rsi and xmm0-xmm3.
.swap:
    shl     rdi, CI_SHIFT
    add     rdi, r12
    shl     rsi, CI_SHIFT
    add     rsi, r12
    movdqu  xmm0, [rdi]
    movdqu  xmm1, [rdi + 16]
    movdqu  xmm2, [rsi]
    movdqu  xmm3, [rsi + 16]
    movdqu  [rdi], xmm2
    movdqu  [rdi + 16], xmm3
    movdqu  [rsi], xmm0
    movdqu  [rsi + 16], xmm1
    ret

; -----------------------------------------------------------------------------
; cs_index: rdi = a record whose CRL is read (its index pointer set, room for crl.entries
;   entries there) -> its entries indexed in the CRL's order (each entry's serial, where it
;   lies, its certificate issuer - its own certificateIssuer or the one an earlier entry named:
;   5.3.3 -, its reason); eax = HTTPASM_CRL_RECORD_PROFILE when an entry breaks a tolerable MUST
;   of 5.3 (a certificateIssuer not critical, a reasonCode or invalidityDate critical, or
;   removeFromCRL in a complete CRL), else 0. A read CRL's entries always read (httpasm_crl_read
;   checked them whole), so the walk never fails. Frame: a cursor and an entry.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
IX_CURSOR       equ 0                       ; httpasm_crl_cursor (32)
IX_ENTRY        equ 32                      ; httpasm_crl_entry (72)
IX_FRAME        equ 104                     ; (8 mod 16: with the six pushes, rsp 16-aligned)

align 16
cs_index:
    CS_PUSH
    sub     rsp, IX_FRAME
    mov     rbp, rsp
    mov     r12, rdi                        ; the record
    mov     r13, [r12 + httpasm_crl_record.der] ; the DER: the index's offsets count from it
    mov     r14, [r12 + httpasm_crl_record.index]
    xor     r15d, r15d                      ; the profile's verdict
    lea     rdi, [rbp + IX_CURSOR]
    lea     rsi, [r12 + httpasm_crl_record.crl]
    call    httpasm_crl_cursor_init
.entry:
    mov     rbx, [rbp + IX_CURSOR + httpasm_crl_cursor.next]        ; the entry's first octet
    lea     rdi, [rbp + IX_CURSOR]
    lea     rsi, [rbp + IX_ENTRY]
    call    httpasm_crl_next
    cmp     eax, 1
    jne     .done                           ; 0: the end (-1 never: the CRL read whole)
    mov     rdi, [rbp + IX_ENTRY + httpasm_crl_entry.serial]
    mov     rsi, [rbp + IX_ENTRY + httpasm_crl_entry.serial_length]
    call    cs_prefix
    mov     [r14 + CI_PREFIX], rax
    mov     rax, [rbp + IX_ENTRY + httpasm_crl_entry.serial]
    sub     rax, r13
    mov     [r14 + CI_SERIAL], eax
    mov     rax, [rbp + IX_ENTRY + httpasm_crl_entry.serial_length]
    mov     [r14 + CI_LENGTH], eax
    sub     rbx, r13
    mov     [r14 + CI_ENTRY], ebx
    xor     eax, eax
    xor     ecx, ecx
    mov     rdx, [rbp + IX_ENTRY + httpasm_crl_entry.certificate_issuer]
    test    rdx, rdx
    jz      .issuer                         ; none named yet: the CRL's issuer (0)
    mov     rax, rdx
    sub     rax, r13
    mov     rcx, [rbp + IX_ENTRY + httpasm_crl_entry.certificate_issuer_length]
.issuer:
    mov     [r14 + CI_ISSUER], eax
    mov     [r14 + CI_ISSUER_LEN], ecx
    mov     eax, [rbp + IX_ENTRY + httpasm_crl_entry.reason]
    mov     [r14 + CI_REASON], eax
    ; 5.3's tolerable MUSTs: certificateIssuer critical (5.3.3: an implementation ignoring it
    ; would attribute the entries to the wrong issuer), reasonCode and invalidityDate not
    ; critical (5.3.1, 5.3.2), removeFromCRL only in a delta CRL (5.3.1)
    mov     eax, [rbp + IX_ENTRY + httpasm_crl_entry.present]
    mov     ecx, [rbp + IX_ENTRY + httpasm_crl_entry.critical]
    test    eax, HTTPASM_CRL_ENTRY_CERTIFICATE_ISSUER
    jz      .entry_critical
    test    ecx, HTTPASM_CRL_ENTRY_CERTIFICATE_ISSUER
    jz      .profile
.entry_critical:
    test    ecx, HTTPASM_CRL_ENTRY_REASON | HTTPASM_CRL_ENTRY_INVALIDITY_DATE
    jnz     .profile
    cmp     dword [rbp + IX_ENTRY + httpasm_crl_entry.reason], CRL_REASON_REMOVE
    jne     .next
    test    dword [r12 + httpasm_crl_record.extensions + httpasm_x509_crl_extensions.present], HTTPASM_CRL_EXT_DELTA_CRL_INDICATOR
    jnz     .next
.profile:
    mov     r15d, HTTPASM_CRL_RECORD_PROFILE
.next:
    add     r14, CI_SIZE
    jmp     .entry
.done:
    mov     eax, r15d
    add     rsp, IX_FRAME
    CS_POP
    ret

; -----------------------------------------------------------------------------
; cs_twins: rdi = a record whose index is sorted -> eax 1 when its CRL lists one serial twice for
;   one certificate issuer (two neighbours comparing 0), or one serial for more than CS_RUN_MAX
;   issuers (a lookup walks a serial's run: the bound keeps it short), else 0. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
cs_twins:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; (five pushes: rsp 16-aligned at the call)
    mov     r12, [rdi + httpasm_crl_record.index]
    mov     r13, [rdi + httpasm_crl_record.index_count]
    mov     r14, [rdi + httpasm_crl_record.der]
    mov     r15d, 1                         ; the current serial's run
    mov     ebx, 1                          ; i: compared with i - 1
.pair:
    cmp     rbx, r13
    jae     .none
    lea     rdi, [rbx - 1]
    shl     rdi, CI_SHIFT
    add     rdi, r12
    lea     rsi, [rdi + CI_SIZE]
    ; the same serial? (cs_compare's serial part: the length, the prefix, the octets)
    mov     eax, [rdi + CI_LENGTH]
    cmp     eax, [rsi + CI_LENGTH]
    jne     .new_serial
    mov     rax, [rdi + CI_PREFIX]
    cmp     rax, [rsi + CI_PREFIX]
    jne     .new_serial
    mov     ecx, [rdi + CI_LENGTH]
    sub     ecx, 8
    jbe     .same_serial
    push    rdi
    push    rsi
    mov     r8d, [rdi + CI_SERIAL]
    mov     r9d, [rsi + CI_SERIAL]
    lea     rdi, [r14 + r8 + 8]
    lea     rsi, [r14 + r9 + 8]
    repe    cmpsb
    pop     rsi
    pop     rdi
    jne     .new_serial
.same_serial:
    inc     r15d
    cmp     r15d, CS_RUN_MAX
    ja      .twin                           ; listed for too many issuers
    mov     rdx, r14
    call    cs_compare
    test    eax, eax
    jz      .twin                           ; and the same issuer: a twin
    jmp     .step
.new_serial:
    mov     r15d, 1
.step:
    inc     rbx
    jmp     .pair
.twin:
    mov     eax, 1
    jmp     .out
.none:
    xor     eax, eax
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; cs_place: rdi = store, rsi = a CRL's DER already at the data's end (8-aligned), rdx = its
;   octets -> eax 1 when it became the next CRL (read, its extensions read, judged usable, its
;   entries indexed and sorted after its DER, its issuer's canonical form hashed, linked at its
;   bucket's head, count + 1), rdx = the data octets it takes (its DER rounded up to 8, its
;   index) for the caller to add to data_used; 0 when a CRL of the same DER is held (nothing
;   changed); -1 when it does not read (httpasm_crl_read, httpasm_crl_extensions, 4 GiB or more,
;   an issuer whose canonical form does not fit CS_CANONICAL_MAX - no query could find it); -3
;   when RFC 5280 forbids its use (this file's header); -2 when its index does not fit beside
;   it. The caller has checked that the record's slot and the DER fit. Frame: the canonical form
;   (8 KiB, taken a page at a time).
; -----------------------------------------------------------------------------
CP_CANON    equ 0
CP_BUCKET   equ CS_CANONICAL_MAX            ; the CRL's bucket
CP_USED     equ CP_BUCKET + 8               ; the data octets it takes
CP_FRAME    equ CP_USED + 8 + 8             ; (8 mod 16: with the six pushes, rsp 16-aligned)

align 16
cs_place:
    CS_PUSH
    HA_STACK_DOWN CP_FRAME, eax
    mov     rbp, rsp
    mov     r12, rdi                        ; store
    mov     r13, rsi                        ; der
    mov     r14, rdx                        ; length
    mov     ebx, [r12 + httpasm_crl_store.count]
    CS_RECORD_AT r15, r12, rbx              ; the slot
    mov     rdi, r15
    mov     ecx, CS_RECORD / 8
    xor     eax, eax
    rep     stosq                           ; zeroed: what a refusal leaves there is nothing
    mov     rax, r14
    shr     rax, 32
    jnz     .not_read                       ; the index's offsets are 32 bits
    lea     rdi, [r15 + httpasm_crl_record.crl]
    mov     rsi, r13
    mov     rdx, r14
    call    httpasm_crl_read
    test    eax, eax
    jnz     .not_read
    lea     rdi, [r15 + httpasm_crl_record.extensions]
    lea     rsi, [r15 + httpasm_crl_record.crl]
    call    httpasm_crl_extensions
    test    eax, eax
    jnz     .not_read
    ; ---- RFC 5280's refusals: a CRL no certificate's status may be taken from
    cmp     dword [r15 + httpasm_crl_record.extensions + httpasm_x509_crl_extensions.unknown_critical], 0
    jne     .unusable                       ; 5.2: a critical CRL extension not processed
    cmp     dword [r15 + httpasm_crl_record.crl + httpasm_crl.entry_unknown_critical], 0
    jne     .unusable                       ; 5.3: a critical entry extension not processed
    test    dword [r15 + httpasm_crl_record.extensions + httpasm_x509_crl_extensions.present], HTTPASM_CRL_EXT_CRL_NUMBER
    jz      .no_number
    test    dword [r15 + httpasm_crl_record.extensions + httpasm_x509_crl_extensions.critical], HTTPASM_CRL_EXT_CRL_NUMBER
    jnz     .unusable                       ; 5.2.3: the cRLNumber is non-critical
    jmp     .numbered
.no_number:
    ; 5.2.3: every conforming v2 CRL carries a cRLNumber; a v1 CRL has no extensions to carry one,
    ; and an application that supports CRLs is REQUIRED to process v1 complete CRLs (5's p10) -
    ; taken, flagged PROFILE below (5's p10: CRLs issued are v2)
    cmp     dword [r15 + httpasm_crl_record.crl + httpasm_crl.version], 1
    jne     .unusable
.numbered:
    test    dword [r15 + httpasm_crl_record.crl + httpasm_crl.flags], HTTPASM_CRL_NEXT_UPDATE
    jz      .unusable                       ; 5.1.2.5: its freshness could not be judged
    test    dword [r15 + httpasm_crl_record.extensions + httpasm_x509_crl_extensions.idp_flags], HTTPASM_IDP_ATTRIBUTE_CERTS
    jnz     .unusable                       ; 6.3.3 (b)(2)(iv): it covers no public-key certificate
    ; ---- the index's room beside the DER: entries x 32 after the DER rounded up to 8
    mov     rax, [r15 + httpasm_crl_record.crl + httpasm_crl.entries]
    shl     rax, CI_SHIFT                   ; (entries <= 2^32 / 20: no overflow)
    lea     rcx, [r14 + 7]
    and     rcx, -8
    add     rax, rcx
    mov     [rbp + CP_USED], rax
    mov     rdx, r15                        ; the room between the DER's start and the slot
    sub     rdx, r13
    cmp     rdx, rax
    jb      .full
    lea     rax, [r13 + rcx]
    mov     [r15 + httpasm_crl_record.index], rax
    mov     rax, [r15 + httpasm_crl_record.crl + httpasm_crl.entries]
    mov     [r15 + httpasm_crl_record.index_count], rax
    mov     [r15 + httpasm_crl_record.der], r13
    mov     [r15 + httpasm_crl_record.der_length], r14
    mov     rdi, r15
    call    cs_index
    or      [r15 + httpasm_crl_record.flags], eax
    mov     rdi, [r15 + httpasm_crl_record.index]
    mov     rsi, [r15 + httpasm_crl_record.index_count]
    mov     rdx, r13
    call    cs_sort
    mov     rdi, r15
    call    cs_twins
    test    eax, eax
    jnz     .unusable                       ; a serial twice for one issuer: not what it claims
    ; ---- the CRL's own tolerable MUSTs (HTTPASM_CRL_RECORD_PROFILE): a v2 CRL (5's p10); an
    ; authorityKeyIdentifier's keyIdentifier, not critical (5.2.1, 4.2.1.1); a CRL number of 20
    ; octets at most (5.2.3); deltaCRLIndicator and issuingDistributionPoint critical (5.2.4,
    ; 5.2.5); freshestCRL and authorityInfoAccess not (5.2.6, 5.2.7)
    lea     rdx, [r15 + httpasm_crl_record.extensions]
    mov     eax, [rdx + httpasm_x509_crl_extensions.present]
    mov     ecx, [rdx + httpasm_x509_crl_extensions.critical]
    cmp     dword [r15 + httpasm_crl_record.crl + httpasm_crl.version], 1
    je      .profile                        ; (a v1 CRL: none of its extensions to judge either)
    cmp     qword [rdx + httpasm_x509_crl_extensions.authority_key_id], 0
    je      .profile
    test    ecx, HTTPASM_CRL_EXT_AUTHORITY_KEY_ID | HTTPASM_CRL_EXT_FRESHEST_CRL | HTTPASM_CRL_EXT_AUTHORITY_INFO_ACCESS
    jnz     .profile
    cmp     qword [rdx + httpasm_x509_crl_extensions.crl_number_length], CS_NUMBER_MAX
    ja      .profile
    mov     r8d, eax
    and     r8d, HTTPASM_CRL_EXT_DELTA_CRL_INDICATOR | HTTPASM_CRL_EXT_ISSUING_DISTRIBUTION_POINT
    mov     r9d, ecx
    and     r9d, r8d
    cmp     r9d, r8d
    je      .delta                          ; each present one critical
.profile:
    or      dword [r15 + httpasm_crl_record.flags], HTTPASM_CRL_RECORD_PROFILE
.delta:
    test    eax, HTTPASM_CRL_EXT_DELTA_CRL_INDICATOR
    jz      .hash
    or      dword [r15 + httpasm_crl_record.flags], HTTPASM_CRL_RECORD_DELTA
.hash:
    lea     rdi, [rbp + CP_CANON]
    mov     esi, CS_CANONICAL_MAX
    mov     rdx, [r15 + httpasm_crl_record.crl + httpasm_crl.issuer]
    mov     rcx, [r15 + httpasm_crl_record.crl + httpasm_crl.issuer_length]
    call    httpasm_name_canonical
    test    rax, rax
    js      .not_read                       ; (-2: no query could find it)
    lea     rdi, [rbp + CP_CANON]
    mov     rsi, rax
    xor     edx, edx
    call    ha_xxh64
    mov     [r15 + httpasm_crl_record.name_hash], rax
    mov     ecx, [r12 + httpasm_crl_store.buckets]
    dec     ecx
    and     rcx, rax
    mov     [rbp + CP_BUCKET], rcx
    ; the same CRL already held: a record of the bucket with the hash, compared whole
    mov     rdx, [r12 + httpasm_crl_store.index]
    mov     ebx, [rdx + rcx * 4]
.same:
    test    ebx, ebx
    jz      .link
    dec     ebx
    CS_RECORD_AT rdi, r12, rbx
    mov     ebx, [rdi + httpasm_crl_record.next]
    mov     rax, [rdi + httpasm_crl_record.name_hash]
    cmp     rax, [r15 + httpasm_crl_record.name_hash]
    jne     .same
    cmp     [rdi + httpasm_crl_record.der_length], r14
    jne     .same
    mov     rsi, [rdi + httpasm_crl_record.der]
    mov     rdi, r13
    mov     rcx, r14
    repe    cmpsb                           ; (a CRL's DER is never empty)
    jne     .same
    xor     eax, eax                        ; held already: the slot stays free
    jmp     .out
.link:
    ; ---- its signature's digest, made once (7a's lever): each validation verifies the signature
    ; over it (asn1/revocation.asm's rv_verify) and never hashes the list again - a CRL of 10,000
    ; entries is 400 KB, 290 us of SHA-256 a validation. No digest for pure EdDSA (it signs the
    ; list itself) nor for an algorithm the library does not verify: the block stays zeros
    mov     rdi, [r15 + httpasm_crl_record.crl + httpasm_crl.signature_algorithm]
    mov     rsi, [r15 + httpasm_crl_record.crl + httpasm_crl.signature_algorithm_length]
    mov     rdx, [r15 + httpasm_crl_record.crl + httpasm_crl.tbs]
    mov     rcx, [r15 + httpasm_crl_record.crl + httpasm_crl.tbs_length]
    lea     r8, [r15 + httpasm_crl_record.digest_hash]
    call    ha_signature_digest
    mov     rcx, [rbp + CP_BUCKET]
    mov     rdx, [r12 + httpasm_crl_store.index]
    mov     eax, [rdx + rcx * 4]
    mov     [r15 + httpasm_crl_record.next], eax
    mov     eax, [r12 + httpasm_crl_store.count]
    inc     eax
    mov     [rdx + rcx * 4], eax            ; the bucket's head: this record, its index + 1
    mov     [r12 + httpasm_crl_store.count], eax
    mov     eax, 1
    mov     rdx, [rbp + CP_USED]
    jmp     .out
.not_read:
    mov     eax, -1
    jmp     .out
.unusable:
    mov     eax, -3
    jmp     .out
.full:
    mov     eax, -2
.out:
    lea     rsp, [rbp + CP_FRAME]           ; (HA_STACK_DOWN took exactly CP_FRAME)
    CS_POP
    ret

; -----------------------------------------------------------------------------
; int httpasm_crl_store_add(httpasm_crl_store *store, const uint8_t *der, size_t length)
;   One CRL's DER, copied into the room. Returns 1 (added), 0 (that DER is held already), -1
;   (it does not read), -3 (RFC 5280 forbids its use), -2 (the room is full: its record, its DER
;   and its index beyond what it holds) - cs_place's reasons; nothing kept but on 1.
; -----------------------------------------------------------------------------
global httpasm_crl_store_add:function (httpasm_crl_store_add.end - httpasm_crl_store_add)
align 16
httpasm_crl_store_add:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, 8                          ; (four pushes and 8: rsp 16-aligned at the calls)
    mov     r12, rdi
    mov     r13, rsi
    mov     r14, rdx
    call    cs_gap
    sub     rax, CS_RECORD
    jb      .full                           ; no slot for its record
    cmp     rax, r14
    jb      .full                           ; no room for its DER beside it
    mov     rdi, [r12 + httpasm_crl_store.data]
    add     rdi, [r12 + httpasm_crl_store.data_used]
    mov     rbx, rdi                        ; the copy's place: the data's end (8-aligned)
    mov     rsi, r13
    mov     rcx, r14
    rep     movsb
    mov     rdi, r12
    mov     rsi, rbx
    mov     rdx, r14
    call    cs_place
    cmp     eax, 1
    jne     .out                            ; 0, -1, -2, -3: the copy stays in the free room
    add     [r12 + httpasm_crl_store.data_used], rdx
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
; int64_t httpasm_crl_store_add_pem(httpasm_crl_store *store, const uint8_t *text, size_t length)
;   Every "X509 CRL" block of a PEM text. Each block is measured first (httpasm_pem_read with no
;   room: its label and size, its syntax checked) and only a CRL's is decoded - straight to the
;   data's end. CRLs cs_place refuses (-1, -3) add to store->skipped; CRLs held are passed over;
;   other labels are ignored. Returns the CRLs added; -1 when a block is malformed, -2 when the
;   room runs out (a record and DER that do not fit, or an index that does not fit beside it) -
;   either way the store is as it was before the call.
; -----------------------------------------------------------------------------
AP_BLOCK    equ 0                           ; httpasm_pem (32)
AP_COUNT    equ 32                          ; the store's count, data_used and skipped on entry
AP_USED     equ 40
AP_SKIPPED  equ 48
AP_ADDED    equ 56
AP_FRAME    equ 72                          ; (8 mod 16)

global httpasm_crl_store_add_pem:function (httpasm_crl_store_add_pem.end - httpasm_crl_store_add_pem)
align 16
httpasm_crl_store_add_pem:
    CS_PUSH
    sub     rsp, AP_FRAME
    mov     rbp, rsp
    mov     r12, rdi                        ; store
    mov     r13, rsi                        ; text
    mov     r14, rdx                        ; length
    xor     r15d, r15d                      ; the offset of the text left
    mov     eax, [r12 + httpasm_crl_store.count]
    mov     [rbp + AP_COUNT], rax
    mov     rax, [r12 + httpasm_crl_store.data_used]
    mov     [rbp + AP_USED], rax
    mov     eax, [r12 + httpasm_crl_store.skipped]
    mov     [rbp + AP_SKIPPED], rax
    mov     qword [rbp + AP_ADDED], 0
.block:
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
    cmp     qword [rbp + AP_BLOCK + httpasm_pem.label_length], 8
    jne     .next                           ; another label: not ours
    mov     rsi, [rbp + AP_BLOCK + httpasm_pem.label]
    lea     rdi, [cs_label]
    mov     ecx, 8
    repe    cmpsb
    jne     .next
    ; a CRL: decoded at the data's end when its record and its DER fit
    mov     rdi, r12
    call    cs_gap
    sub     rax, CS_RECORD
    jb      .full
    mov     rbx, [rbp + AP_BLOCK + httpasm_pem.der_length]
    cmp     rax, rbx
    jb      .full
    lea     rdi, [rbp + AP_BLOCK]
    lea     rsi, [r13 + r15]
    mov     rdx, r14
    sub     rdx, r15
    mov     rcx, [r12 + httpasm_crl_store.data]
    add     rcx, [r12 + httpasm_crl_store.data_used]
    mov     r8, rbx
    call    httpasm_pem_read
    test    eax, eax
    jnz     .malformed                      ; (the block measured just before: never taken)
    mov     rdi, r12
    mov     rsi, [r12 + httpasm_crl_store.data]
    add     rsi, [r12 + httpasm_crl_store.data_used]
    mov     rdx, rbx
    call    cs_place
    cmp     eax, 1
    je      .placed
    test    eax, eax
    jz      .next                           ; held already
    cmp     eax, -2
    je      .full                           ; its index does not fit
    inc     dword [r12 + httpasm_crl_store.skipped]     ; -1, -3: not a CRL to use
    jmp     .next
.placed:
    add     [r12 + httpasm_crl_store.data_used], rdx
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
    CS_POP
    ret

; .rollback (local; called from the body): the CRLs this call added unlinked, last first - each
; its bucket's head when it goes, as each was pushed there - and the counts restored.
.rollback:
    mov     ebx, [r12 + httpasm_crl_store.count]
.unlink:
    cmp     rbx, [rbp + AP_COUNT]
    jbe     .restored
    dec     ebx
    CS_RECORD_AT rdi, r12, rbx
    mov     rax, [rdi + httpasm_crl_record.name_hash]
    mov     ecx, [r12 + httpasm_crl_store.buckets]
    dec     ecx
    and     rcx, rax
    mov     eax, [rdi + httpasm_crl_record.next]
    mov     rdx, [r12 + httpasm_crl_store.index]
    mov     [rdx + rcx * 4], eax
    jmp     .unlink
.restored:
    mov     rax, [rbp + AP_COUNT]
    mov     [r12 + httpasm_crl_store.count], eax
    mov     rax, [rbp + AP_USED]
    mov     [r12 + httpasm_crl_store.data_used], rax
    mov     rax, [rbp + AP_SKIPPED]
    mov     [r12 + httpasm_crl_store.skipped], eax
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_crl_store_query(const httpasm_crl_store *store, httpasm_crl_query *query,
;                             const uint8_t *name, size_t length)
;   Starts a search for the CRLs whose issuer matches name[0..length) by RFC 5280 7.1 - its
;   canonical form hashed, its bucket taken; httpasm_crl_store_next walks it. The name is kept by
;   pointer. A name whose canonical form does not fit CS_CANONICAL_MAX matches no CRL (none held
;   has such a form) and finds nothing. Returns 0; -1 when name is not a Name (nothing found).
;   Frame: the canonical form (8 KiB, a page at a time).
; -----------------------------------------------------------------------------
QF_CANON    equ 0
QF_FRAME    equ CS_CANONICAL_MAX + 8        ; (8 mod 16)

global httpasm_crl_store_query:function (httpasm_crl_store_query.end - httpasm_crl_store_query)
align 16
httpasm_crl_store_query:
    CS_PUSH
    HA_STACK_DOWN QF_FRAME, eax
    mov     rbp, rsp
    mov     r12, rdi                        ; store
    mov     r13, rsi                        ; query
    mov     r14, rdx                        ; name
    mov     r15, rcx
    mov     rdi, r13
    xor     eax, eax
    mov     ecx, httpasm_crl_query_size / 8
    rep     stosq                           ; next 0: it finds nothing unless set below
    mov     [r13 + httpasm_crl_query.name], r14
    mov     [r13 + httpasm_crl_query.name_length], r15
    lea     rdi, [rbp + QF_CANON]
    mov     esi, CS_CANONICAL_MAX
    mov     rdx, r14
    mov     rcx, r15
    call    httpasm_name_canonical
    cmp     rax, -1
    je      .bad
    test    rax, rax
    js      .none                           ; (-2) no CRL's form is that long
    lea     rdi, [rbp + QF_CANON]
    mov     rsi, rax
    xor     edx, edx
    call    ha_xxh64
    mov     r8, rax
    mov     rdi, r12
    mov     rsi, r13
    mov     rdx, r14
    mov     rcx, r15
    call    ha_crl_store_seek
.none:
    xor     eax, eax
    jmp     .out
.bad:
    mov     eax, -1
.out:
    lea     rsp, [rbp + QF_FRAME]
    CS_POP
    ret
.end:

; -----------------------------------------------------------------------------
; void ha_crl_store_seek(const httpasm_crl_store *store, httpasm_crl_query *query,
;                        const uint8_t *name, size_t length, uint64_t hash)
;   httpasm_crl_store_query for a name whose hash the caller made already: the XXH64 (seed 0) of
;   its canonical form as httpasm_name_canonical writes it in CS_CANONICAL_MAX octets at most -
;   the hash cs_place indexes each CRL's issuer by. Revocation (asn1/revocation.asm) hashes a
;   certificate's issuer once and searches its CRLs, and their delta CRLs, from it. Footgun: any
;   other hash finds nothing, silently - which is why it is internal (ha_: not in httpasm.h). The
;   name must be a Name and outlive the search. Clobbers rax, rcx, rdx and the flags.
; -----------------------------------------------------------------------------
global ha_crl_store_seek:function hidden (ha_crl_store_seek.end - ha_crl_store_seek)
align 16
ha_crl_store_seek:
    mov     [rsi + httpasm_crl_query.name], rdx
    mov     [rsi + httpasm_crl_query.name_length], rcx
    mov     [rsi + httpasm_crl_query.hash], r8
    mov     dword [rsi + httpasm_crl_query.reserved], 0
    xor     eax, eax                        ; next 0: nothing to find, unless the bucket has a head
    mov     ecx, [rdi + httpasm_crl_store.buckets]
    test    ecx, ecx
    jz      .head                           ; a store init refused: nothing to find
    dec     ecx
    and     rcx, r8
    mov     rdx, [rdi + httpasm_crl_store.index]
    mov     eax, [rdx + rcx * 4]
.head:
    mov     [rsi + httpasm_crl_query.next], eax
    ret
.end:

; -----------------------------------------------------------------------------
; const httpasm_crl_record *httpasm_crl_store_next(const httpasm_crl_store *store,
;                                                 httpasm_crl_query *query)
;   The search's next CRL whose issuer matches its name (the hash first, then httpasm_name_equal,
;   whose identical octets match at once - so a hash collision never answers), or NULL when there
;   is no more.
; -----------------------------------------------------------------------------
global httpasm_crl_store_next:function (httpasm_crl_store_next.end - httpasm_crl_store_next)
align 16
httpasm_crl_store_next:
    push    rbx
    push    r12
    push    r13                             ; (three pushes: rsp 16-aligned at the call)
    mov     r12, rdi
    mov     r13, rsi
.walk:
    mov     ebx, [r13 + httpasm_crl_query.next]
    test    ebx, ebx
    jz      .none
    dec     ebx
    CS_RECORD_AT rax, r12, rbx
    mov     rbx, rax
    mov     ecx, [rbx + httpasm_crl_record.next]
    mov     [r13 + httpasm_crl_query.next], ecx
    mov     rax, [rbx + httpasm_crl_record.name_hash]
    cmp     rax, [r13 + httpasm_crl_query.hash]
    jne     .walk
    mov     rdi, [rbx + httpasm_crl_record.crl + httpasm_crl.issuer]
    mov     rsi, [rbx + httpasm_crl_record.crl + httpasm_crl.issuer_length]
    mov     rdx, [r13 + httpasm_crl_query.name]
    mov     rcx, [r13 + httpasm_crl_query.name_length]
    call    httpasm_name_equal
    cmp     eax, 1
    jne     .walk                           ; another name of the same hash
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

; -----------------------------------------------------------------------------
; cs_names_hold: rdi = GeneralNames' contents, rsi = their octets, rdx = a Name's DER, rcx = its
;   octets -> eax 1 when a directoryName among them is that name (RFC 5280 7.1), else 0 (names
;   that do not read end the walk: a read CRL's certificateIssuer always reads). Frame: a
;   GeneralName. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
NH_NAME     equ 0                           ; httpasm_general_name (40)
NH_FRAME    equ 40                          ; (8 mod 16: with the six pushes, rsp 16-aligned)

align 16
cs_names_hold:
    CS_PUSH
    sub     rsp, NH_FRAME
    mov     rbp, rsp
    mov     r12, rdi                        ; the names left
    lea     r13, [rdi + rsi]                ; their end
    mov     r14, rdx                        ; the Name sought
    mov     r15, rcx
.name:
    cmp     r12, r13
    jae     .no
    lea     rdi, [rbp + NH_NAME]
    mov     rsi, r12
    mov     rdx, r13
    sub     rdx, r12
    xor     ecx, ecx
    call    httpasm_general_name_read
    test    rax, rax
    js      .no
    add     r12, rax
    cmp     dword [rbp + NH_NAME + httpasm_general_name.kind], HTTPASM_GN_DIRECTORY
    jne     .name
    mov     rdi, [rbp + NH_NAME + httpasm_general_name.value]
    mov     rsi, [rbp + NH_NAME + httpasm_general_name.value_length]
    mov     rdx, r14
    mov     rcx, r15
    call    httpasm_name_equal
    cmp     eax, 1
    jne     .name
    jmp     .out                            ; (eax 1)
.no:
    xor     eax, eax
.out:
    add     rsp, NH_FRAME
    CS_POP
    ret

; -----------------------------------------------------------------------------
; const void *ha_crl_find(const httpasm_crl_record *record, const uint8_t *serial,
;                         size_t serial_length, const uint8_t *issuer, size_t issuer_length,
;                         int relation)
;   The index entry listing the certificate of that serial (an INTEGER's contents) and issuer (a
;   Name's DER) on record's CRL, or NULL: a binary search for the serial's run, then its entries
;   in turn - one whose certificate issuer was named (its own certificateIssuer or an earlier
;   entry's: 5.3.3) when a directoryName among them is the issuer; one before any was named (the
;   CRL's own issuer) by relation: 1 the caller knows the issuer is the CRL's (a direct CRL found
;   by the certificate's issuer: no name compared), 0 it knows it is not, -1 compare the names.
;   The entry's CI_REASON is its CRLReason. A run holds CS_RUN_MAX entries at most (cs_twins).
;   Internal (ha_): asn1/revocation.asm's lookup; httpasm_crl_record_find is the C ABI's.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
FD_RELATION equ 0                           ; the relation (sign-extended)
FD_FRAME    equ 8                           ; (8 mod 16)

global ha_crl_find:function hidden (ha_crl_find.end - ha_crl_find)
align 16
ha_crl_find:
    CS_PUSH
    sub     rsp, FD_FRAME
    mov     rbp, rdi                        ; the record
    mov     r12, rsi                        ; the serial
    mov     r13, rdx
    mov     r14, rcx                        ; the issuer
    mov     r15, r8
    movsxd  rax, r9d
    mov     [rsp + FD_RELATION], rax
    mov     rdi, r12
    mov     rsi, r13
    call    cs_prefix
    mov     rbx, rax                        ; the serial's prefix (.key_compare's)
    ; the run's start: the first entry not below the serial - a lower bound with no branch on the
    ; comparisons (Khuong and Morin's branch-free search: the base moves by a conditional move, so
    ; the path through the index costs no misprediction): each probe's (length, prefix) compared as
    ; one 96-bit number (cmp, then sbb: the borrow out says "below"), its tail only when the two are
    ; equal - rare among random serials, constant where serials share their first eight octets, so
    ; that branch is predicted either way
    mov     r8, [rbp + httpasm_crl_record.index]           ; the base: an entry's address
    mov     r9, [rbp + httpasm_crl_record.index_count]     ; the entries from it still in play
    test    r9, r9
    jz      .none                                          ; an empty list lists nothing
.halve:
    cmp     r9, 1
    jbe     .bound
    mov     r11, r9
    shr     r11, 1                                         ; half
    mov     r10, r11
    shl     r10, CI_SHIFT
    add     r10, r8                                        ; the probe: base + half
    mov     rax, [r10 + CI_PREFIX]
    mov     ecx, [r10 + CI_LENGTH]
    cmp     rax, rbx
    jne     .unequal
    cmp     rcx, r13
    jne     .unequal
    mov     rdi, r10
    call    .key_compare                                   ; (keeps r8-r11)
    bt      eax, 31                                        ; CF: the probe below the serial
    jmp     .decide
.unequal:
    cmp     rax, rbx                                       ; the prefixes' borrow ...
    sbb     rcx, r13                                       ; ... through the lengths': CF when below
.decide:
    cmovc   r8, r10                                        ; below: the bound lies past the probe
    sub     r9, r11
    jmp     .halve
.bound:
    ; r8: the last entry below the serial, or the first entry - the run starts there, or just
    ; after it when it is below
    mov     rdi, r8
    call    .key_compare
    shr     eax, 31                                        ; 1 when below
    shl     eax, CI_SHIFT
    add     r8, rax
    sub     r8, [rbp + httpasm_crl_record.index]
    shr     r8, CI_SHIFT                                   ; as an index (.run's)
.run:
    ; r8: the next candidate; the run is the entries equal to the serial from the lower bound
    cmp     r8, [rbp + httpasm_crl_record.index_count]
    jae     .none
    mov     r10, r8
    shl     r10, CI_SHIFT
    add     r10, [rbp + httpasm_crl_record.index]
    mov     rdi, r10
    call    .key_compare
    test    eax, eax
    jnz     .none                           ; past the run (or no run): not listed
    ; the entry's certificate issuer: named (5.3.3), or the CRL's own
    mov     eax, [r10 + CI_ISSUER_LEN]
    test    eax, eax
    jnz     .named
    mov     rax, [rsp + FD_RELATION]
    test    rax, rax
    jg      .found                          ; 1: the CRL's issuer is the certificate's
    jz      .other                          ; 0: it is not
    push    r8
    push    r10                             ; (two pushes: rsp stays 16-aligned at the call)
    mov     rdi, [rbp + httpasm_crl_record.crl + httpasm_crl.issuer]
    mov     rsi, [rbp + httpasm_crl_record.crl + httpasm_crl.issuer_length]
    mov     rdx, r14
    mov     rcx, r15
    call    httpasm_name_equal
    pop     r10
    pop     r8
    cmp     eax, 1
    je      .found
    jmp     .other
.named:
    push    r8
    push    r10
    mov     esi, eax
    mov     eax, [r10 + CI_ISSUER]
    mov     rdi, [rbp + httpasm_crl_record.der]
    add     rdi, rax
    mov     rdx, r14
    mov     rcx, r15
    call    cs_names_hold
    pop     r10
    pop     r8
    test    eax, eax
    jnz     .found
.other:
    inc     r8
    jmp     .run
.found:
    mov     rax, r10
    jmp     .out
.none:
    xor     eax, eax
.out:
    add     rsp, FD_FRAME
    CS_POP
    ret

; .key_compare (local; it calls nothing): rdi = an index entry -> eax < 0, 0, > 0 as its serial
; sorts before, with or after the one sought (r12, r13; its prefix in rbx; the DER through rbp's
; record). Keeps r8-r11. Clobbers rax, rcx, rdx, rsi, rdi and the flags.
.key_compare:
    mov     eax, [rdi + CI_LENGTH]
    cmp     rax, r13
    jne     .key_unsigned                   ; the shorter serial first
    mov     rax, [rdi + CI_PREFIX]
    cmp     rax, rbx
    jne     .key_unsigned
    mov     rcx, r13
    sub     rcx, 8
    jbe     .key_equal                      ; (8 octets or fewer: the prefixes are the serials)
    mov     eax, [rdi + CI_SERIAL]
    mov     rdx, [rbp + httpasm_crl_record.der]
    lea     rdi, [rdx + rax + 8]
    lea     rsi, [r12 + 8]
    repe    cmpsb
    movzx   eax, byte [rdi - 1]
    movzx   ecx, byte [rsi - 1]
    sub     eax, ecx                        ; (0 when every octet agreed)
    ret
.key_equal:
    xor     eax, eax
    ret
.key_unsigned:
    sbb     eax, eax                        ; -1 when below (CF), else 0 ...
    or      eax, 1                          ; ... -1 or 1
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_crl_record_find(const httpasm_crl_record *record, httpasm_crl_entry *entry,
;                             const uint8_t *serial, size_t serial_length,
;                             const uint8_t *issuer, size_t issuer_length)
;   ha_crl_find, then a listing's entry read again from the CRL (a cursor at it, carrying its
;   certificate issuer: httpasm_crl_next's form). The relation: an issuer of the very octets of the
;   CRL's own issuer is the CRL's (a CA writes its subject as its children's issuer and as its
;   CRLs' issuer), so its entries that name no certificate issuer are that certificate's at once
;   (1: no Name checked nor compared - httpasm_name_equal's checks of both names cost more than the
;   search); any other issuer is compared by name at each entry of the serial (-1). Returns 1 with
;   entry filled, 0 when not listed (entry untouched). Frame: a cursor.
; -----------------------------------------------------------------------------
RF_CURSOR   equ 0                           ; httpasm_crl_cursor (32)
RF_FRAME    equ 40                          ; (8 mod 16: with the two pushes, rsp 16-aligned)

global httpasm_crl_record_find:function (httpasm_crl_record_find.end - httpasm_crl_record_find)
align 16
httpasm_crl_record_find:
    push    rbx
    push    r12
    sub     rsp, RF_FRAME
    mov     rbx, rdi                        ; the record
    mov     r12, rsi                        ; the entry
    ; the relation: the CRL issuer's very octets (8 at a time, then one by one: a Name is tens of
    ; octets), else the names compared
    mov     r10d, -1
    cmp     r9, [rbx + httpasm_crl_record.crl + httpasm_crl.issuer_length]
    jne     .related
    mov     r11, [rbx + httpasm_crl_record.crl + httpasm_crl.issuer]
    xor     esi, esi                        ; the offset
.eight:
    lea     rax, [rsi + 8]
    cmp     rax, r9
    ja      .ones
    mov     rax, [r8 + rsi]
    cmp     rax, [r11 + rsi]
    jne     .related
    add     rsi, 8
    jmp     .eight
.ones:
    cmp     rsi, r9
    jae     .identical
    movzx   eax, byte [r8 + rsi]
    cmp     al, [r11 + rsi]
    jne     .related
    inc     rsi
    jmp     .ones
.identical:
    mov     r10d, 1
.related:
    mov     rsi, rdx
    mov     rdx, rcx
    mov     rcx, r8
    mov     r8, r9
    mov     r9d, r10d
    call    ha_crl_find
    test    rax, rax
    jz      .out                            ; (eax 0: not listed)
    ; the cursor at the entry, carrying its certificate issuer (its own, which httpasm_crl_next
    ; reads again, or the one inherited - or none)
    mov     rdx, [rbx + httpasm_crl_record.der]
    mov     ecx, [rax + CI_ENTRY]
    add     rcx, rdx
    mov     [rsp + RF_CURSOR + httpasm_crl_cursor.next], rcx
    mov     rcx, [rbx + httpasm_crl_record.crl + httpasm_crl.revoked]
    add     rcx, [rbx + httpasm_crl_record.crl + httpasm_crl.revoked_length]
    mov     [rsp + RF_CURSOR + httpasm_crl_cursor.end], rcx
    xor     ecx, ecx
    mov     r8d, [rax + CI_ISSUER_LEN]
    test    r8d, r8d
    jz      .carry
    mov     ecx, [rax + CI_ISSUER]
    add     rcx, rdx
.carry:
    mov     [rsp + RF_CURSOR + httpasm_crl_cursor.issuer], rcx
    mov     [rsp + RF_CURSOR + httpasm_crl_cursor.issuer_length], r8
    lea     rdi, [rsp + RF_CURSOR]
    mov     rsi, r12
    call    httpasm_crl_next                ; (1: the entry read; a read CRL's always reads)
.out:
    add     rsp, RF_FRAME
    pop     r12
    pop     rbx
    ret
.end:
