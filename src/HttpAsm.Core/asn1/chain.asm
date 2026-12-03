; =============================================================================
; asn1/chain.asm - path building (M3 step 6d): from the certificates a peer sent - TLS's
; certificate_list: the end entity first, the rest in any order, extraneous ones among them - to
; a trust anchor of a store (asn1/store.asm), each prospective path validated by
; httpasm_path_validate (asn1/path.asm, step 6c). httpasm.h documents the contract.
;
; The search is RFC 4158's forward direction, depth-first. The path [certificates[0]] grows at
; its top by the top's issuer: at each top, the store's anchors of the top's issuer name are
; tried first - each a validation of the path so far under it - then the received certificates
; whose subject is that name are taken into the path in turn, each searched above in full before
; the next (backtracking). The first valid path ends the search: anchors coming first, it is the
; shortest along its branch.
;
; Candidates are sorted (RFC 4158 3.5), anchors among anchors and received among received, by a
; score - lower first, ties in the store's bucket order or certificate_list's:
;   + 0, 1, 2 (3.5.12): the top's authorityKeyIdentifier keyIdentifier equal to the candidate's
;     subjectKeyIdentifier, either absent, both present and different (key identifiers only
;     sort: 3.5.12's NOTE forbids ruling a candidate out by them);
;   + 3 (3.5.4): the time outside the candidate's validity;
;   + 6 (3.5.1, 3.5.3, and the rest of what a validation asks of an issuer): a candidate that
;     cannot issue - not a v3 certificate with basicConstraints' cA, keyUsage without
;     keyCertSign, a critical extension the library does not process, an extKeyUsage without the
;     purpose asked; for an anchor, its own checks as path.asm makes them (none under
;     HTTPASM_PATH_ANCHOR_AS_GIVEN).
; A candidate that cannot make a valid path is tried last rather than ruled out, so when no path
; is valid, a validation says why (3.5.4's NOTE: a meaningful error).
;
; Loops (RFC 4158 2.4.2, 5.2): a subject name (7.1), subjectAltName and public key appear once in
; a path, the anchor's included. A candidate whose three repeat a certificate of the path is passed
; over at that top (cv_loops) - which also refuses a certificate taken twice. A received
; certificate whose DER repeats an earlier one's is passed over everywhere (its searches would be
; the earlier one's); one after the first that does not read, or is RFC 9925 unsigned, is
; extraneous (RFC 9846 4.4.2): never taken into a path. The end entity's own failure is the
; answer (MALFORMED, UNSIGNED): no path can hold it.
;
; The end entity trusted as itself: at depth 0, an anchor whose DER is certificates[0]'s (a
; self-issued certificate the store holds) is exempt from the loop rule and validates the path
; [certificates[0]] with HTTPASM_PATH_ANCHOR_AS_GIVEN - the certificate checked as an end entity,
; never as a CA (OpenSSL and Go take a trusted self-signed certificate as a chain of one).
;
; Names: each received certificate's subject and issuer are canonicalized once
; (httpasm_name_canonical, 8 KiB at most: the store's own bound) and hashed with XXH64 as the
; store hashes its anchors' subjects (ts_place), so a top's received issuers are found by a 64-bit
; comparison a certificate, and its anchors by ha_trust_store_seek without canonicalizing again.
; Equal names always have equal hashes; equal hashes of different names (a collision) only cost a
; validation, which refuses the path at the name (ISSUER). A name whose form passes 8 KiB chains
; to nothing (no anchor's subject is that long).
;
; Bounds: a peer's cross-signed certificates can make its paths exponential in number. The paths
; validated hold HTTPASM_CHAIN_SIGNATURES certificates in all (a validation verifies a signature a
; certificate at most: the dominant cost), and HTTPASM_CHAIN_STEPS received certificates are taken
; into paths (each a pass over the received certificates). Past either: WORK. A list holds
; HTTPASM_CHAIN_MAX certificates (64: x509-limbo's bettertls path building sends 36), a path
; HTTPASM_PATH_MAX (32: what 6c validates) - so a list of more than 32 can make a path too long:
; that candidate is passed over (CW_CUT), and when nothing else is found the answer is LENGTH.
;
; The work room (W: the caller's room aligned up to 64): the header, a slot a received
; certificate (its parts and extensions read in place, its names' hashes, its flags and static
; score), a depth's state for each depth a path can reach - m = min(count, HTTPASM_PATH_MAX) - (its
; candidates, sorted; the anchors' walk), and httpasm_path_work(m) for the validations - which
; also serves as the canonical forms' scratch while the certificates are prepared, before any
; validation.
;
; Certificates are public: nothing here is constant time.
; =============================================================================
default rel
%include "httpasm_core.inc"

extern httpasm_certificate_read             ; asn1/x509.asm
extern httpasm_certificate_extensions       ; asn1/x509ext.asm
extern httpasm_name_canonical               ; asn1/x500.asm
extern httpasm_name_equal
extern httpasm_asn1_read                    ; asn1/asn1.asm
extern httpasm_trust_store_next             ; asn1/store.asm
extern ha_trust_store_seek
extern httpasm_path_work                    ; asn1/path.asm
extern httpasm_path_validate
extern ha_revocation_args                   ; asn1/revocation.asm (7b: the OCSP block, an argument)
extern ha_xxh64                             ; compress/xxh64.asm

CV_CANON_MAX        equ 8192                ; a name's canonical form at most: the store's bound
CV_KEY_CERT_SIGN    equ 1 << 5              ; keyUsage's keyCertSign (bit 5: RFC 5280 4.2.1.3)
CV_SCORE_KID        equ 1                   ; the key identifiers: + 0 equal, 1 unknown, 2 different
CV_SCORE_STALE      equ 3                   ; the time outside the candidate's validity
CV_SCORE_UNABLE     equ 6                   ; the candidate cannot issue

; ---- the work header (W)
CW_RESULT           equ 0                   ; httpasm_chain_result *
CW_STORE            equ 8                   ; const httpasm_trust_store *
CW_CERTS            equ 16                  ; the received certificates' pointers
CW_LENGTHS          equ 24                  ; their lengths
CW_COUNT            equ 32                  ; count
CW_OPTIONS          equ 40                  ; const httpasm_path_options * (the caller's)
CW_TIME             equ 48                  ; options->time
CW_FLAGS            equ 56                  ; (dword) options->flags
CW_PURPOSE          equ 60                  ; (dword) options->purpose
CW_DEPTH            equ 64                  ; d: the depth of the path's top (its length - 1)
CW_STEPS            equ 72                  ; received certificates taken into paths so far
CW_SIGNATURES       equ 80                  ; the certificates of the paths validated so far
CW_VALIDATIONS      equ 88                  ; validations so far
CW_KEPT             equ 96                  ; 1 once a path reached an anchor (its verdict kept)
CW_DEAD_DEPTH       equ 104                 ; the deepest dead end's depth + 1 (0: none yet)
CW_DEAD_INDEX       equ 112                 ; its top: a received index
CW_SLOTS            equ 120                 ; the received certificates' slots
CW_DEPTHS           equ 128                 ; the depths' states
CW_PW               equ 136                 ; the validations' room
CW_PW_SIZE          equ 144                 ; httpasm_path_work(count)
CW_CAND_SUBJECT     equ 152                 ; the candidate cv_loops compares: its subject,
CW_CAND_SUBJECT_LEN equ 160
CW_CAND_SPKI        equ 168                 ; its subjectPublicKeyInfo,
CW_CAND_SPKI_LEN    equ 176
CW_CAND_SAN         equ 184                 ; its subjectAltName's names,
CW_CAND_SAN_LEN     equ 192
CW_CAND_HASH        equ 200                 ; its subject's hash
CW_VERDICT_ERROR    equ 208                 ; (dword) the first anchor-reaching path's error
CW_VERDICT_INDEX    equ 212                 ; (dword) its index, in certificate_list's terms
CW_TRY              equ 216                 ; httpasm_path_result (32): a validation's answer
CW_LEAF_OPTIONS     equ 248                 ; httpasm_path_options (48): the caller's, the anchor as given
CW_ORDER            equ 296                 ; uint32_t [32]: the path, as received indices (the answer's order)
CW_PATH_CERTS       equ 424                 ; [32] the path's certificates, for the validations
CW_PATH_LENGTHS     equ 680                 ; [32] their lengths
CW_DEPTH_MAX        equ 936                 ; m = min(count, HTTPASM_PATH_MAX): the depths' states, a path's length at most
CW_CUT              equ 944                 ; 1 once a candidate was passed over for making a path too long
CW_VERDICT_REASON   equ 952                 ; (dword, 7a) the first anchor-reaching path's reason
CW_KEPT_ANCHOR      equ 960                 ; (7d) that path: its anchor,
CW_KEPT_LENGTH      equ 968                 ;   (dword) its certificates' count,
CW_KEPT_ORDER       equ 976                 ;   its order as received indices (uint32_t [32])
CW_SIZE             equ 1152                ; (1,104 used)

; ---- a received certificate's slot (slot i for certificates[i])
CC_CERT             equ 0                   ; httpasm_certificate
CC_EXT              equ httpasm_certificate_size                    ; httpasm_x509_extensions
CC_SUBJECT_HASH     equ CC_EXT + httpasm_x509_extensions_size       ; its subject's canonical form's XXH64
CC_ISSUER_HASH      equ CC_SUBJECT_HASH + 8                         ; its issuer's
CC_FLAGS            equ CC_ISSUER_HASH + 8                          ; (dword) CCF_*
CC_STATIC           equ CC_FLAGS + 4                                ; (dword) its score's static part as an issuer
CC_SIZE             equ 512
CC_SHIFT            equ 9                   ; log2(CC_SIZE)
CCF_UNUSABLE        equ 1                   ; never in a path: unreadable, unsigned, or an earlier DER again
CCF_NO_SUBJECT      equ 2                   ; its subject's form passes 8 KiB (or is no Name): no one's issuer
CCF_NO_ISSUER       equ 4                   ; its issuer's: no issuer found for it

; ---- a depth's state (depth d: the search above the path's certificate at d)
CD_LIST_MAX         equ HTTPASM_CHAIN_MAX   ; a list's entries: every received certificate, or a chunk of anchors
CD_LIST             equ 0                   ; [64] qwords: an anchor's address, or a received index
CD_SCORE            equ CD_LIST + 8 * CD_LIST_MAX   ; [64] octets: each entry's score (the list is in its order)
CD_QUERY            equ CD_SCORE + CD_LIST_MAX      ; httpasm_trust_query (32): the walk of the anchors
CD_COUNT            equ CD_QUERY + 32       ; (dword) entries listed
CD_CURSOR           equ CD_COUNT + 4        ; (dword) the next entry to try
CD_PHASE            equ CD_COUNT + 8        ; (dword) CDP_*
CD_MORE             equ CD_COUNT + 12       ; (dword) 1 when the walk stopped at a full list
CD_FOUND            equ CD_COUNT + 16       ; (dword) issuers listed here in all (0: a dead end)
CD_INDEX            equ CD_COUNT + 20       ; (dword) the received certificate at depth d
CD_SIZE             equ 640                 ; (632 used)
CDP_ANCHORS         equ 0                   ; the store's anchors of the top's issuer name
CDP_RECEIVED        equ 1                   ; the received certificates of that subject

; CV_CANDIDATE certificate, extensions, hash: the candidate cv_loops compares - its subject, its
; subjectPublicKeyInfo, its subjectAltName's names and its subject's hash - into the header.
; certificate and extensions are address expressions (base + offset) of an httpasm_certificate and
; an httpasm_x509_extensions; hash a memory operand. Clobbers rax.
%macro CV_CANDIDATE 3
    mov     rax, [%1 + httpasm_certificate.subject]
    mov     [rbx + CW_CAND_SUBJECT], rax
    mov     rax, [%1 + httpasm_certificate.subject_length]
    mov     [rbx + CW_CAND_SUBJECT_LEN], rax
    mov     rax, [%1 + httpasm_certificate.spki]
    mov     [rbx + CW_CAND_SPKI], rax
    mov     rax, [%1 + httpasm_certificate.spki_length]
    mov     [rbx + CW_CAND_SPKI_LEN], rax
    mov     rax, [%2 + httpasm_x509_extensions.subject_alt_names]
    mov     [rbx + CW_CAND_SAN], rax
    mov     rax, [%2 + httpasm_x509_extensions.subject_alt_names_length]
    mov     [rbx + CW_CAND_SAN_LEN], rax
    mov     rax, %3
    mov     [rbx + CW_CAND_HASH], rax
%endmacro

section .text

; The layout's assumptions, checked when the file assembles (a negative count refuses it; true
; emits nothing): the header's path arrays hold a path of HTTPASM_PATH_MAX (the longest 6c
; validates, and the cut's bound); a slot holds a certificate's parts; the header holds its
; fields; the regions keep the validations' room 64-aligned (so httpasm_path_work(m) octets hold
; every path's); a depth's list holds every received certificate.
    times -(HTTPASM_CHAIN_MAX < HTTPASM_PATH_MAX) db 0
    times -(CC_STATIC + 4 > CC_SIZE) db 0
    times -(CW_ORDER + 4 * HTTPASM_PATH_MAX > CW_PATH_CERTS) db 0
    times -(CW_PATH_CERTS + 8 * HTTPASM_PATH_MAX > CW_PATH_LENGTHS) db 0
    times -(CW_PATH_LENGTHS + 8 * HTTPASM_PATH_MAX > CW_DEPTH_MAX) db 0
    times -(CW_CUT + 8 > CW_VERDICT_REASON) db 0
    times -(CW_VERDICT_REASON + 4 > CW_KEPT_ANCHOR) db 0
    times -(CW_KEPT_ORDER + 4 * HTTPASM_PATH_MAX > CW_SIZE) db 0
    times -(CW_LEAF_OPTIONS + httpasm_path_options_size > CW_ORDER) db 0
    times -(CW_TRY + httpasm_path_result_size > CW_LEAF_OPTIONS) db 0
    times -((CC_SIZE % 64) + (CD_SIZE % 64) + (CW_SIZE % 64) != 0) db 0
    times -(CD_LIST_MAX < HTTPASM_CHAIN_MAX) db 0
    times -(CD_INDEX + 4 > CD_SIZE) db 0

; -----------------------------------------------------------------------------
; size_t httpasm_chain_work(size_t count)
;   The work room httpasm_chain_verify needs for count received certificates: 64 octets to align
;   the start, the header, a slot a certificate, and for m = min(count, HTTPASM_PATH_MAX) - the
;   longest path the list can make - a depth's state a certificate and httpasm_path_work(m) for
;   the validations: 74,240 octets and 1,664 a certificate up to 32, then 512 a certificate
;   (111,104 + 512 count). SIZE_MAX past HTTPASM_CHAIN_MAX.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_chain_work:function (httpasm_chain_work.end - httpasm_chain_work)
align 16
httpasm_chain_work:
    mov     rax, -1
    cmp     rdi, HTTPASM_CHAIN_MAX
    ja      .out
    push    rbx
    push    rbp
    sub     rsp, 8                          ; (two pushes + 8: rsp 16-aligned at the call)
    mov     rbx, rdi                        ; count
    mov     ebp, HTTPASM_PATH_MAX
    cmp     rbx, rbp
    cmovb   rbp, rbx                        ; m
    mov     rdi, rbp
    call    httpasm_path_work               ; (m <= HTTPASM_PATH_MAX: a size, never SIZE_MAX)
    imul    rcx, rbx, CC_SIZE
    add     rax, rcx
    imul    rcx, rbp, CD_SIZE
    add     rax, rcx
    add     rax, 64 + CW_SIZE
    add     rsp, 8
    pop     rbp
    pop     rbx
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_chain_verify(httpasm_chain_result *result, const httpasm_trust_store *store,
;                          const uint8_t *const *certificates, const size_t *lengths,
;                          size_t count, const httpasm_path_options *options, void *work,
;                          size_t work_size)
;   Path building (see this file's header and httpasm.h). Returns 0 (a path valid: result has
;   it), -1 (none: result->path says why), -2 (the room or an argument: nothing read).
;   Registers through the search: rbx = W, r15 = result, r12 = d (the top's depth), r13 = depth
;   d's state, r14 = the candidate being tried.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
CV_FRAME        equ 8                       ; 6 pushes + 8: rsp 16-aligned at the calls
CV_ARG_WORK     equ CV_FRAME + 56           ; the stack's arguments: 6 pushes, the return address
CV_ARG_SIZE     equ CV_FRAME + 64

global httpasm_chain_verify:function (httpasm_chain_verify.end - httpasm_chain_verify)
align 16
httpasm_chain_verify:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, CV_FRAME
    mov     eax, -2
    test    rdi, rdi
    jz      .return                         ; no result to answer in
    mov     r15, rdi
    xor     eax, eax                        ; the result whole: no verdict, no path ...
    mov     [r15], rax
    mov     [r15 + 8], rax
    mov     [r15 + 16], rax
    mov     [r15 + 24], rax
    mov     [r15 + 32], rax
    mov     [r15 + 40], rax
    mov     [r15 + 48], rax
    mov     [r15 + 56], rax
    mov     dword [r15 + httpasm_chain_result.path + httpasm_path_result.index], -1
    mov     dword [r15 + httpasm_chain_result.path + httpasm_path_result.ocsp], -2  ; (7c) a valid
                                            ; path's validation sets it (copied whole with it)
    ; the list's length first: none (whose arrays may well be NULL), or past the bound, is the
    ; list's own failure
    test    r8, r8
    jz      .length
    cmp     r8, HTTPASM_CHAIN_MAX
    ja      .length
    ; what the caller owes: a NULL argument, a room too small or a user set of anything but OIDs
    ; is -2, nothing read
    test    rsi, rsi
    jz      .no_work
    test    rdx, rdx
    jz      .no_work
    test    rcx, rcx
    jz      .no_work
    test    r9, r9
    jz      .no_work
    cmp     qword [rsp + CV_ARG_WORK], 0
    je      .no_work
    mov     rbx, rsi                        ; (the arguments kept across the calls)
    mov     rbp, rdx
    mov     r12, rcx
    mov     r13, r8
    mov     r14, r9
    mov     rdi, r8
    call    httpasm_chain_work
    cmp     [rsp + CV_ARG_SIZE], rax
    jb      .no_work
    mov     rdi, r14
    call    cv_user_policies                ; (each validation would refuse them alike: -2)
    test    eax, eax
    jnz     .no_work
    mov     rdi, r14
    call    ha_revocation_args              ; (7b) the OCSP block: each validation's -2 alike
    test    eax, eax
    jnz     .no_work

    ; ---- W and its header
    mov     rax, [rsp + CV_ARG_WORK]
    add     rax, 63
    and     rax, -64
    mov     [rax + CW_STORE], rbx
    mov     rbx, rax                        ; W from here on
    mov     [rbx + CW_RESULT], r15
    mov     [rbx + CW_CERTS], rbp
    mov     [rbx + CW_LENGTHS], r12
    mov     [rbx + CW_COUNT], r13
    mov     [rbx + CW_OPTIONS], r14
    mov     rax, [r14 + httpasm_path_options.time]
    mov     [rbx + CW_TIME], rax
    mov     eax, [r14 + httpasm_path_options.flags]
    mov     [rbx + CW_FLAGS], eax
    mov     eax, [r14 + httpasm_path_options.purpose]
    mov     [rbx + CW_PURPOSE], eax
    xor     eax, eax
    mov     [rbx + CW_DEPTH], rax
    mov     [rbx + CW_STEPS], rax
    mov     [rbx + CW_SIGNATURES], rax
    mov     [rbx + CW_VALIDATIONS], rax
    mov     [rbx + CW_KEPT], rax
    mov     [rbx + CW_DEAD_DEPTH], rax
    mov     [rbx + CW_DEAD_INDEX], rax
    mov     [rbx + CW_CUT], rax
    ; m: the longest path the list can make, the depths' states and the validations' room sized
    ; by it (a list of more than HTTPASM_PATH_MAX certificates cuts its paths there)
    mov     eax, HTTPASM_PATH_MAX
    cmp     r13, rax
    cmovb   rax, r13
    mov     [rbx + CW_DEPTH_MAX], rax
    ; the regions after the header (each a multiple of 64: the validations' room stays aligned,
    ; so httpasm_path_work(m) octets hold every validation's path)
    lea     rax, [rbx + CW_SIZE]
    mov     [rbx + CW_SLOTS], rax
    mov     rcx, r13
    shl     rcx, CC_SHIFT
    add     rax, rcx
    mov     [rbx + CW_DEPTHS], rax
    imul    rcx, [rbx + CW_DEPTH_MAX], CD_SIZE
    add     rax, rcx
    mov     [rbx + CW_PW], rax
    mov     rdi, [rbx + CW_DEPTH_MAX]
    call    httpasm_path_work
    mov     [rbx + CW_PW_SIZE], rax
    ; the options the end entity trusted as itself is validated under: the caller's, with the
    ; anchor as given (the anchor is the end entity: its CA checks are not its own)
    mov     rsi, r14
    lea     rdi, [rbx + CW_LEAF_OPTIONS]
    mov     ecx, httpasm_path_options_size / 8
    rep     movsq
    or      dword [rbx + CW_LEAF_OPTIONS + httpasm_path_options.flags], HTTPASM_PATH_ANCHOR_AS_GIVEN

    ; ---- every received certificate prepared once
    xor     r12d, r12d
.prepare:
    mov     rdi, r12
    call    cv_prepare
    test    eax, eax
    jnz     .end_entity                     ; (only certificates[0]'s answer is not 0)
    inc     r12
    cmp     r12, [rbx + CW_COUNT]
    jb      .prepare

    ; ---- the search, from the path [certificates[0]]
    xor     r12d, r12d
    xor     eax, eax
.push:
    ; received certificate rax tops the path at depth r12: its place in the order and in the
    ; validations' arrays, a fresh state, and the store's anchors of its issuer's name listed
    mov     [rbx + CW_DEPTH], r12
    mov     [rbx + CW_ORDER + r12 * 4], eax
    mov     rcx, [rbx + CW_CERTS]
    mov     rdx, [rcx + rax * 8]
    mov     [rbx + CW_PATH_CERTS + r12 * 8], rdx
    mov     rcx, [rbx + CW_LENGTHS]
    mov     rdx, [rcx + rax * 8]
    mov     [rbx + CW_PATH_LENGTHS + r12 * 8], rdx
    imul    r13, r12, CD_SIZE
    add     r13, [rbx + CW_DEPTHS]
    mov     [r13 + CD_INDEX], eax
    xor     ecx, ecx
    mov     [r13 + CD_COUNT], ecx
    mov     [r13 + CD_CURSOR], ecx
    mov     [r13 + CD_MORE], ecx
    mov     [r13 + CD_FOUND], ecx
    mov     dword [r13 + CD_PHASE], CDP_ANCHORS
    shl     rax, CC_SHIFT
    add     rax, [rbx + CW_SLOTS]
    test    dword [rax + CC_FLAGS], CCF_NO_ISSUER
    jnz     .search                         ; no name to find: an empty list, and no received either
    mov     rdi, [rbx + CW_STORE]
    lea     rsi, [r13 + CD_QUERY]
    mov     rdx, [rax + CC_CERT + httpasm_certificate.issuer]
    mov     rcx, [rax + CC_CERT + httpasm_certificate.issuer_length]
    mov     r8, [rax + CC_ISSUER_HASH]
    call    ha_trust_store_seek
    call    cv_anchors
.search:
    mov     eax, [r13 + CD_CURSOR]
    cmp     eax, [r13 + CD_COUNT]
    jae     .listed
    inc     dword [r13 + CD_CURSOR]
    mov     r14, [r13 + CD_LIST + rax * 8]
    cmp     dword [r13 + CD_PHASE], CDP_ANCHORS
    jne     .issuer
    ; an anchor: the path so far validated under it
    mov     rsi, r14
    call    cv_try
    test    eax, eax
    jz      .valid
    cmp     eax, 1
    je      .search                         ; not valid: the next candidate
    cmp     eax, 2
    je      .bound
    jmp     .no_work                        ; (-2: not reached - cv_try says why)
.issuer:
    ; a received issuer: taken into the path, the search going on above it
    cmp     qword [rbx + CW_STEPS], HTTPASM_CHAIN_STEPS
    jae     .bound
    ; the path it would make: d + 2 certificates, m at most - past HTTPASM_PATH_MAX no path is
    ; validated, so the candidate is passed over (cut). Under 32 certificates m is the count and
    ; the loop rule keeps every path's certificates apart, so only a list of more ever cuts: the
    ; check also keeps the depths' states, m of them, from being passed. (6g's
    ; HTTPASM_PATH_DEPTH is the validation's: a path past it is refused LENGTH and the search
    ; goes on - a self-issued certificate counts no depth, which no cut here could know.)
    lea     rax, [r12 + 2]
    cmp     rax, [rbx + CW_DEPTH_MAX]
    ja      .cut
    inc     qword [rbx + CW_STEPS]
    inc     r12
    mov     rax, r14
    jmp     .push
.cut:
    mov     qword [rbx + CW_CUT], 1         ; (when nothing else is found: LENGTH)
    jmp     .search
.listed:
    ; the list tried through: the anchors' next chunk, or the received issuers, or back down
    cmp     dword [r13 + CD_PHASE], CDP_ANCHORS
    jne     .exhausted
    cmp     dword [r13 + CD_MORE], 0
    je      .received
    call    cv_anchors
    jmp     .search
.received:
    call    cv_received
    jmp     .search
.exhausted:
    ; every issuer of this top tried; none at all is a dead end - the deepest one (the first at
    ; its depth) names UNTRUSTED's certificate
    cmp     dword [r13 + CD_FOUND], 0
    jne     .pop
    lea     rax, [r12 + 1]
    cmp     rax, [rbx + CW_DEAD_DEPTH]
    jbe     .pop
    mov     [rbx + CW_DEAD_DEPTH], rax
    mov     eax, [r13 + CD_INDEX]
    mov     [rbx + CW_DEAD_INDEX], rax
.pop:
    test    r12, r12
    jz      .none
    dec     r12
    mov     [rbx + CW_DEPTH], r12
    imul    r13, r12, CD_SIZE
    add     r13, [rbx + CW_DEPTHS]
    jmp     .search

    ; ---- the answers
.valid:
    ; the path found: its validation's verdict (the policy set in the room), anchor and order
    mov     rax, [rbx + CW_TRY]
    mov     [r15 + httpasm_chain_result.path], rax
    mov     rax, [rbx + CW_TRY + 8]
    mov     [r15 + httpasm_chain_result.path + 8], rax
    mov     rax, [rbx + CW_TRY + 16]
    mov     [r15 + httpasm_chain_result.path + 16], rax
    mov     rax, [rbx + CW_TRY + 24]
    mov     [r15 + httpasm_chain_result.path + 24], rax
    mov     [r15 + httpasm_chain_result.anchor], r14
    lea     rax, [rbx + CW_ORDER]
    mov     [r15 + httpasm_chain_result.order], rax
    lea     eax, [r12 + 1]
    mov     [r15 + httpasm_chain_result.length], eax
    mov     rax, [rbx + CW_VALIDATIONS]
    mov     [r15 + httpasm_chain_result.validations], eax
    xor     eax, eax
    jmp     .return
.none:
    ; the search ended with no path valid: the first anchor-reaching path's error (its candidates
    ; came first: the most plausible path); else, when a path was cut, LENGTH (the list's paths
    ; run past HTTPASM_PATH_MAX); else no path reached an anchor at all
    mov     rax, [rbx + CW_VALIDATIONS]
    mov     [r15 + httpasm_chain_result.validations], eax
    cmp     qword [rbx + CW_KEPT], 0
    je      .unkept
    mov     eax, [rbx + CW_VERDICT_ERROR]
    mov     [r15 + httpasm_chain_result.path + httpasm_path_result.error], eax
    mov     eax, [rbx + CW_VERDICT_INDEX]
    mov     [r15 + httpasm_chain_result.path + httpasm_path_result.index], eax
    mov     eax, [rbx + CW_VERDICT_REASON]  ; (7a) a revocation error's reason; 0 otherwise
    mov     [r15 + httpasm_chain_result.path + httpasm_path_result.reason], eax
    ; (7d) and the path the verdict concerns - its anchor, order and length, as a valid path's are
    ; answered: whoever acts on the verdict (the online verification: an OCSP request needs the
    ; issuer, the next one up or the anchor) reads it without searching again
    mov     rax, [rbx + CW_KEPT_ANCHOR]
    mov     [r15 + httpasm_chain_result.anchor], rax
    lea     rax, [rbx + CW_KEPT_ORDER]
    mov     [r15 + httpasm_chain_result.order], rax
    mov     eax, [rbx + CW_KEPT_LENGTH]
    mov     [r15 + httpasm_chain_result.length], eax
    mov     eax, -1
    jmp     .return
.unkept:
    cmp     qword [rbx + CW_CUT], 0
    je      .untrusted
    mov     dword [r15 + httpasm_chain_result.path + httpasm_path_result.error], HTTPASM_PATH_ERROR_LENGTH
    mov     eax, -1                         ; (the index stays -1: the path as a whole)
    jmp     .return
.untrusted:
    mov     dword [r15 + httpasm_chain_result.path + httpasm_path_result.error], HTTPASM_PATH_ERROR_UNTRUSTED
    mov     rax, [rbx + CW_DEAD_INDEX]
    mov     [r15 + httpasm_chain_result.path + httpasm_path_result.index], eax
    mov     eax, -1
    jmp     .return
.bound:
    ; a bound reached before any path was valid: the search stops unfinished
    mov     rax, [rbx + CW_VALIDATIONS]
    mov     [r15 + httpasm_chain_result.validations], eax
    mov     dword [r15 + httpasm_chain_result.path + httpasm_path_result.error], HTTPASM_PATH_ERROR_WORK
    mov     eax, -1
    jmp     .return
.end_entity:
    ; certificates[0] cannot be in any path: why is the answer (index 0)
    mov     [r15 + httpasm_chain_result.path + httpasm_path_result.error], eax
    mov     dword [r15 + httpasm_chain_result.path + httpasm_path_result.index], 0
    mov     eax, -1
    jmp     .return
.length:
    mov     dword [r15 + httpasm_chain_result.path + httpasm_path_result.error], HTTPASM_PATH_ERROR_LENGTH
    mov     eax, -1
    jmp     .return
.no_work:
    ; nothing read: the verdict WORK as httpasm_path_validate's -2 has it, the rest zeros
    mov     dword [r15 + httpasm_chain_result.path + httpasm_path_result.error], HTTPASM_PATH_ERROR_WORK
    mov     eax, -2
.return:
    add     rsp, CV_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; cv_user_policies: rdi = the caller's options -> eax 0 when its user-initial-policy-set is
;   OBJECT IDENTIFIERs alone (or none: any-policy), -1 otherwise - the set path.asm's
;   pv_user_policies refuses (each validation's -2), judged before the search so that a search
;   that validates nothing answers the same.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
CU_ELEMENT      equ 0                       ; httpasm_asn1 (32)
CU_FRAME        equ 40                      ; (2 pushes + 40: rsp 16-aligned at the call)

align 16
cv_user_policies:
    push    r12
    push    r13
    sub     rsp, CU_FRAME
    mov     r12, [rdi + httpasm_path_options.policies]
    mov     r13, [rdi + httpasm_path_options.policies_length]
    test    r13, r13
    jz      .ok                             ; no octets: any-policy
    test    r12, r12
    jz      .bad                            ; octets promised at NULL
.next:
    lea     rdi, [rsp + CU_ELEMENT]
    mov     rsi, r12
    mov     rdx, r13
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    test    eax, eax
    jnz     .bad
    cmp     dword [rsp + CU_ELEMENT + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    mov     rax, [rsp + CU_ELEMENT + httpasm_asn1.length]
    add     r12, rax
    sub     r13, rax
    jnz     .next                           ; (the read keeps the element inside what is left)
.ok:
    xor     eax, eax
    jmp     .out
.bad:
    mov     eax, -1
.out:
    add     rsp, CU_FRAME
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; cv_prepare: received certificate i (rdi) read into its slot once for the whole search - its
;   parts and extensions (in place: pointers into its DER), its subject's and issuer's hashes,
;   the static part of its score as an issuer - or marked CCF_UNUSABLE: a DER an earlier
;   certificate has (its searches would be that one's), one that does not read, one RFC 9925
;   unsigned. rbx = W -> eax 0; for certificates[0], which every path holds, the reason none can
;   be valid instead: HTTPASM_PATH_ERROR_MALFORMED or _UNSIGNED.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
cv_prepare:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15                             ; (5 pushes: rsp 16-aligned at the calls)
    mov     r12, rdi                        ; i
    mov     r13, rdi
    shl     r13, CC_SHIFT
    add     r13, [rbx + CW_SLOTS]           ; its slot
    mov     qword [r13 + CC_FLAGS], 0       ; (its flags and its static score)
    mov     rax, [rbx + CW_CERTS]
    mov     r14, [rax + r12 * 8]            ; its DER
    mov     rax, [rbx + CW_LENGTHS]
    mov     r15, [rax + r12 * 8]            ; its length
    ; a DER an earlier certificate has: i compared with each j < i whose length agrees (at most
    ; 496 pairs over the list)
    xor     ebp, ebp
.copy:
    cmp     rbp, r12
    jae     .read
    mov     rax, [rbx + CW_LENGTHS]
    cmp     r15, [rax + rbp * 8]
    jne     .copy_next
    test    r15, r15
    jz      .copy_next                      ; (no octets: no certificate - its read refuses it)
    mov     rax, [rbx + CW_CERTS]
    mov     rsi, [rax + rbp * 8]
    mov     rdi, r14
    mov     rcx, r15
    repe    cmpsb
    je      .unusable
.copy_next:
    inc     rbp
    jmp     .copy
.read:
    lea     rdi, [r13 + CC_CERT]
    mov     rsi, r14
    mov     rdx, r15
    call    httpasm_certificate_read
    test    eax, eax
    jnz     .malformed
    lea     rdi, [r13 + CC_EXT]
    lea     rsi, [r13 + CC_CERT]
    call    httpasm_certificate_extensions
    test    eax, eax
    jnz     .malformed                      ; (a validation would refuse it: MALFORMED)
    test    dword [r13 + CC_CERT + httpasm_certificate.flags], HTTPASM_CERTIFICATE_UNSIGNED
    jnz     .unsigned                       ; (RFC 9925 4: never in a path)
    ; its names' canonical forms hashed as the store hashes its anchors' subjects - in the
    ; validations' room, which no validation uses before every certificate is prepared
    mov     rdi, [rbx + CW_PW]
    mov     esi, CV_CANON_MAX
    mov     rdx, [r13 + CC_CERT + httpasm_certificate.subject]
    mov     rcx, [r13 + CC_CERT + httpasm_certificate.subject_length]
    call    httpasm_name_canonical
    test    rax, rax
    js      .no_subject                     ; (-2 past 8 KiB, -1 no Name: no issuer is that name)
    mov     rdi, [rbx + CW_PW]
    mov     rsi, rax
    xor     edx, edx
    call    ha_xxh64
    mov     [r13 + CC_SUBJECT_HASH], rax
    jmp     .issuer
.no_subject:
    or      dword [r13 + CC_FLAGS], CCF_NO_SUBJECT
.issuer:
    mov     rdi, [rbx + CW_PW]
    mov     esi, CV_CANON_MAX
    mov     rdx, [r13 + CC_CERT + httpasm_certificate.issuer]
    mov     rcx, [r13 + CC_CERT + httpasm_certificate.issuer_length]
    call    httpasm_name_canonical
    test    rax, rax
    js      .no_issuer                      ; (no anchor's subject and no received one is that name)
    mov     rdi, [rbx + CW_PW]
    mov     rsi, rax
    xor     edx, edx
    call    ha_xxh64
    mov     [r13 + CC_ISSUER_HASH], rax
    jmp     .static
.no_issuer:
    or      dword [r13 + CC_FLAGS], CCF_NO_ISSUER
.static:
    ; its score's static part as an issuer: the time outside its validity (RFC 4158 3.5.4), and
    ; unable to issue (3.5.1, 3.5.3: a v3 certificate with basicConstraints' cA - 6.1.4 (k) -
    ; and what else pv_ca asks)
    xor     ebp, ebp
    mov     rax, [rbx + CW_TIME]
    cmp     rax, [r13 + CC_CERT + httpasm_certificate.not_before]
    jl      .stale
    cmp     rax, [r13 + CC_CERT + httpasm_certificate.not_after]
    jle     .timely
.stale:
    mov     ebp, CV_SCORE_STALE
.timely:
    mov     eax, CV_SCORE_UNABLE
    cmp     dword [r13 + CC_CERT + httpasm_certificate.version], 3
    jne     .unable                         ; (a v1 or v2 certificate is no CA here)
    lea     rdi, [r13 + CC_EXT]
    mov     esi, 1                          ; basicConstraints' cA required
    call    cv_unable
.unable:
    add     eax, ebp
    mov     [r13 + CC_STATIC], eax
    xor     eax, eax
    jmp     .out
.malformed:
    mov     eax, HTTPASM_PATH_ERROR_MALFORMED
    jmp     .refuse
.unsigned:
    mov     eax, HTTPASM_PATH_ERROR_UNSIGNED
.refuse:
    test    r12, r12
    jz      .out                            ; the end entity: no path can hold it - the answer
.unusable:
    or      dword [r13 + CC_FLAGS], CCF_UNUSABLE
    xor     eax, eax                        ; an extraneous certificate: the search goes on without it
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret

; -----------------------------------------------------------------------------
; cv_unable: rdi = a candidate's extensions, esi = 1 when basicConstraints' cA is required (a
;   received certificate: RFC 5280 6.1.4 (k)), 0 when an absent basicConstraints passes too (an
;   anchor: path.asm's rule) -> eax 0 when the candidate passes what a validation asks of an
;   issuer that it can tell alone - cA, keyCertSign when it has keyUsage (6.1.4 (n)), no critical
;   extension the library does not process (6.1.4 (o)), the purpose asked in its extKeyUsage
;   (pv_purpose's chaining) - else CV_SCORE_UNABLE. rbx = W.
;   Clobbers rcx and the flags.
; -----------------------------------------------------------------------------
align 16
cv_unable:
    mov     eax, CV_SCORE_UNABLE
    cmp     dword [rdi + httpasm_x509_extensions.unknown_critical], 0
    jne     .out
    test    dword [rdi + httpasm_x509_extensions.present], HTTPASM_EXT_BASIC_CONSTRAINTS
    jnz     .ca
    test    esi, esi
    jnz     .out                            ; a received issuer must say cA
    jmp     .usage
.ca:
    cmp     dword [rdi + httpasm_x509_extensions.ca], 1
    jne     .out
.usage:
    test    dword [rdi + httpasm_x509_extensions.present], HTTPASM_EXT_KEY_USAGE
    jz      .purpose
    test    dword [rdi + httpasm_x509_extensions.key_usage], CV_KEY_CERT_SIGN
    jz      .out
.purpose:
    mov     ecx, [rbx + CW_PURPOSE]
    test    ecx, ecx
    jz      .able                           ; no purpose asked
    test    dword [rdi + httpasm_x509_extensions.present], HTTPASM_EXT_EXT_KEY_USAGE
    jz      .able                           ; no extKeyUsage: no restriction
    or      ecx, HTTPASM_EKU_ANY
    test    [rdi + httpasm_x509_extensions.ext_key_usage], ecx
    jz      .out
.able:
    xor     eax, eax
.out:
    ret

; -----------------------------------------------------------------------------
; cv_kid: rdi = a candidate's extensions -> eax 0 when the top's authorityKeyIdentifier
;   keyIdentifier equals the candidate's subjectKeyIdentifier, 1 when either is absent (or of no
;   octets), 2 when they differ - RFC 4158 3.5.12's three priorities. rbx = W, r13 = the top's
;   depth state.
;   Clobbers rcx, rdx, rsi, rdi and the flags.
; -----------------------------------------------------------------------------
align 16
cv_kid:
    mov     eax, [r13 + CD_INDEX]
    shl     rax, CC_SHIFT
    add     rax, [rbx + CW_SLOTS]           ; the top's slot
    mov     rcx, [rax + CC_EXT + httpasm_x509_extensions.authority_key_id_length]
    mov     rsi, [rax + CC_EXT + httpasm_x509_extensions.authority_key_id]
    mov     eax, 1
    test    rcx, rcx
    jz      .out                            ; no keyIdentifier above: nothing to sort by
    mov     rdx, [rdi + httpasm_x509_extensions.subject_key_id_length]
    test    rdx, rdx
    jz      .out                            ; the candidate has none
    mov     eax, 2
    cmp     rcx, rdx
    jne     .out
    mov     rdi, [rdi + httpasm_x509_extensions.subject_key_id]
    repe    cmpsb
    jne     .out
    xor     eax, eax
.out:
    ret

; -----------------------------------------------------------------------------
; cv_insert: rsi = an entry (an anchor's address, or a received index), eax = its score ->
;   listed in the top's list after every entry of a score not above it (a stable insertion: ties
;   keep the order they came in). r13 = the depth's state; its list holds fewer than
;   CD_LIST_MAX (the callers' bound).
;   Clobbers rcx, rdx and the flags.
; -----------------------------------------------------------------------------
align 16
cv_insert:
    mov     ecx, [r13 + CD_COUNT]
.shift:
    test    ecx, ecx
    jz      .place
    movzx   edx, byte [r13 + CD_SCORE + rcx - 1]
    cmp     edx, eax
    jbe     .place                          ; a score not above it stays before it
    mov     [r13 + CD_SCORE + rcx], dl
    mov     rdx, [r13 + CD_LIST + rcx * 8 - 8]
    mov     [r13 + CD_LIST + rcx * 8], rdx
    dec     ecx
    jmp     .shift
.place:
    mov     [r13 + CD_LIST + rcx * 8], rsi
    mov     [r13 + CD_SCORE + rcx], al
    inc     dword [r13 + CD_COUNT]
    ret

; -----------------------------------------------------------------------------
; cv_loops: whether the candidate in the header's CW_CAND_* repeats a certificate of the path
;   [0..d] - the same public key (subjectPublicKeyInfo's octets), subjectAltName's names (their
;   octets: none and none alike) and subject (its hash, then its octets or RFC 5280 7.1's
;   comparison): RFC 4158 5.2's loop, of which a certificate taken twice is one -> eax 1 a loop,
;   0 none. The key is compared first: two certificates of one key are rare but in a loop or a
;   cross-certificate. rbx = W, r12 = d.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
cv_loops:
    push    rbp
    push    r14
    push    r15                             ; (3 pushes: rsp 16-aligned at the call)
    xor     ebp, ebp                        ; k
.next:
    cmp     rbp, r12
    ja      .none
    mov     r14d, [rbx + CW_ORDER + rbp * 4]
    shl     r14, CC_SHIFT
    add     r14, [rbx + CW_SLOTS]           ; the path's certificate at k
    inc     rbp                             ; (the next k, whatever the comparisons below find)
    mov     rcx, [rbx + CW_CAND_SPKI_LEN]
    cmp     rcx, [r14 + CC_CERT + httpasm_certificate.spki_length]
    jne     .next
    mov     rsi, [rbx + CW_CAND_SPKI]
    mov     rdi, [r14 + CC_CERT + httpasm_certificate.spki]
    repe    cmpsb                           ; (a subjectPublicKeyInfo read is never empty)
    jne     .next
    mov     rcx, [rbx + CW_CAND_SAN_LEN]
    cmp     rcx, [r14 + CC_EXT + httpasm_x509_extensions.subject_alt_names_length]
    jne     .next
    test    rcx, rcx
    jz      .subject                        ; neither has names there
    mov     rsi, [rbx + CW_CAND_SAN]
    mov     rdi, [r14 + CC_EXT + httpasm_x509_extensions.subject_alt_names]
    repe    cmpsb
    jne     .next
.subject:
    test    dword [r14 + CC_FLAGS], CCF_NO_SUBJECT
    jnz     .next                           ; a subject past 8 KiB: no candidate's (they all fit)
    mov     rax, [rbx + CW_CAND_HASH]
    cmp     rax, [r14 + CC_SUBJECT_HASH]
    jne     .next
    mov     rcx, [rbx + CW_CAND_SUBJECT_LEN]
    cmp     rcx, [r14 + CC_CERT + httpasm_certificate.subject_length]
    jne     .names
    mov     rsi, [rbx + CW_CAND_SUBJECT]
    mov     rdi, [r14 + CC_CERT + httpasm_certificate.subject]
    repe    cmpsb                           ; (a Name is never empty)
    je      .loop
.names:
    mov     rdi, [r14 + CC_CERT + httpasm_certificate.subject]
    mov     rsi, [r14 + CC_CERT + httpasm_certificate.subject_length]
    mov     rdx, [rbx + CW_CAND_SUBJECT]
    mov     rcx, [rbx + CW_CAND_SUBJECT_LEN]
    call    httpasm_name_equal
    cmp     eax, 1
    jne     .next                           ; another name of the same hash
.loop:
    mov     eax, 1
    jmp     .out
.none:
    xor     eax, eax
.out:
    pop     r15
    pop     r14
    pop     rbp
    ret

; -----------------------------------------------------------------------------
; cv_anchors: the next chunk of the store's anchors of the top's issuer name - CD_QUERY's walk
;   on from where it stopped - listed by score, up to CD_LIST_MAX (CD_MORE when one more waits:
;   the walk is set back to it, so a store of many anchors of one name loses none). An anchor
;   whose subject, names and key repeat a certificate of the path is passed over (a loop through
;   the anchor), but the end entity's own DER at depth 0 (trusted as itself: validated as given,
;   so it scores on its key identifier alone). rbx = W, r12 = d, r13 = depth d's state.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
cv_anchors:
    push    rbp
    push    r14
    push    r15                             ; (3 pushes: rsp 16-aligned at the calls)
    xor     eax, eax
    mov     [r13 + CD_COUNT], eax
    mov     [r13 + CD_CURSOR], eax
    mov     [r13 + CD_MORE], eax
.walk:
    mov     ebp, [r13 + CD_QUERY + httpasm_trust_query.next]   ; the walk's place before this anchor
    mov     rdi, [rbx + CW_STORE]
    lea     rsi, [r13 + CD_QUERY]
    call    httpasm_trust_store_next
    test    rax, rax
    jz      .out
    cmp     dword [r13 + CD_COUNT], CD_LIST_MAX
    jae     .full
    mov     r14, rax
    ; at depth 0, an anchor of certificates[0]'s own DER: the end entity trusted as itself
    xor     r15d, r15d
    test    r12, r12
    jnz     .pair
    mov     rax, [rbx + CW_LENGTHS]
    mov     rcx, [rax]
    cmp     rcx, [r14 + httpasm_trust_anchor.der_length]
    jne     .pair
    mov     rax, [rbx + CW_CERTS]
    mov     rsi, [rax]
    mov     rdi, [r14 + httpasm_trust_anchor.der]
    repe    cmpsb                           ; (an anchor's DER is never empty)
    jne     .pair
    mov     r15d, 1
    jmp     .score
.pair:
    CV_CANDIDATE r14 + httpasm_trust_anchor.certificate, r14 + httpasm_trust_anchor.extensions, [r14 + httpasm_trust_anchor.name_hash]
    call    cv_loops
    test    eax, eax
    jnz     .walk                           ; a loop through the anchor: passed over
.score:
    lea     rdi, [r14 + httpasm_trust_anchor.extensions]
    call    cv_kid
    mov     ebp, eax                        ; (the walk's place no longer needed: the score's)
    test    r15d, r15d
    jnz     .insert                         ; the end entity as given: its checks are the path's
    test    dword [rbx + CW_FLAGS], HTTPASM_PATH_ANCHOR_AS_GIVEN
    jnz     .insert                         ; an anchor as given: a name and a key, nothing to fail
    mov     rax, [rbx + CW_TIME]
    cmp     rax, [r14 + httpasm_trust_anchor.certificate + httpasm_certificate.not_before]
    jl      .stale
    cmp     rax, [r14 + httpasm_trust_anchor.certificate + httpasm_certificate.not_after]
    jle     .timely
.stale:
    add     ebp, CV_SCORE_STALE
.timely:
    lea     rdi, [r14 + httpasm_trust_anchor.extensions]
    xor     esi, esi                        ; an anchor needs no basicConstraints (path.asm's rule)
    call    cv_unable
    add     ebp, eax
.insert:
    mov     rsi, r14
    mov     eax, ebp
    call    cv_insert
    inc     dword [r13 + CD_FOUND]
    jmp     .walk
.full:
    mov     [r13 + CD_QUERY + httpasm_trust_query.next], ebp   ; this anchor heads the next chunk
    mov     dword [r13 + CD_MORE], 1
.out:
    pop     r15
    pop     r14
    pop     rbp
    ret

; -----------------------------------------------------------------------------
; cv_received: the received certificates that may have issued the top - usable, their subject's
;   hash the top's issuer's, no loop with the path - listed by score (a list holds them all: no
;   path holds certificates[0] twice, so fewer than HTTPASM_CHAIN_MAX qualify), and the depth on
;   to its received phase. rbx = W, r12 = d, r13 = depth d's state.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
cv_received:
    push    rbp
    push    r14
    push    r15                             ; (3 pushes: rsp 16-aligned at the calls)
    mov     dword [r13 + CD_PHASE], CDP_RECEIVED
    xor     eax, eax
    mov     [r13 + CD_COUNT], eax
    mov     [r13 + CD_CURSOR], eax
    mov     eax, [r13 + CD_INDEX]
    shl     rax, CC_SHIFT
    add     rax, [rbx + CW_SLOTS]           ; the top's slot
    test    dword [rax + CC_FLAGS], CCF_NO_ISSUER
    jnz     .out                            ; its issuer's name did not fit: no subject is that name
    mov     rbp, [rax + CC_ISSUER_HASH]
    xor     r14d, r14d                      ; j
.next:
    cmp     r14, [rbx + CW_COUNT]
    jae     .out
    mov     r15, r14
    shl     r15, CC_SHIFT
    add     r15, [rbx + CW_SLOTS]
    test    dword [r15 + CC_FLAGS], CCF_UNUSABLE | CCF_NO_SUBJECT
    jnz     .skip
    cmp     rbp, [r15 + CC_SUBJECT_HASH]
    jne     .skip                           ; another name (or, by collision, the validation says so)
    CV_CANDIDATE r15 + CC_CERT, r15 + CC_EXT, [r15 + CC_SUBJECT_HASH]
    call    cv_loops
    test    eax, eax
    jnz     .skip                           ; in the path already, or its name, names and key are
    lea     rdi, [r15 + CC_EXT]
    call    cv_kid
    add     eax, [r15 + CC_STATIC]
    mov     rsi, r14
    call    cv_insert
    inc     dword [r13 + CD_FOUND]
.skip:
    inc     r14
    jmp     .next
.out:
    pop     r15
    pop     r14
    pop     rbp
    ret

; -----------------------------------------------------------------------------
; cv_try: rsi = an anchor -> the path [0..d] validated under it (httpasm_path_validate, the
;   caller's options - or, for the end entity's own DER at depth 0, the anchor as given). eax 0
;   valid (CW_TRY the verdict); 1 not valid (the first such path's error and index kept, the
;   index in certificate_list's terms: count for the anchor); 2 the signatures' bound would be
;   passed (nothing validated); -2 the validation refused its arguments - not reached: they were
;   judged before the search, the user set too, and the room holds httpasm_path_work(count).
;   rbx = W, r12 = d.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
cv_try:
    push    rbp
    push    r14
    push    r15                             ; (3 pushes; the 2 arguments pushed below keep the call aligned)
    mov     r14, rsi
    lea     rax, [r12 + 1]                  ; this path's certificates: a signature each at most
    add     rax, [rbx + CW_SIGNATURES]
    cmp     rax, HTTPASM_CHAIN_SIGNATURES
    ja      .bound
    mov     [rbx + CW_SIGNATURES], rax
    inc     qword [rbx + CW_VALIDATIONS]
    mov     r9, [rbx + CW_OPTIONS]
    test    r12, r12
    jnz     .validate
    mov     rax, [rbx + CW_LENGTHS]
    mov     rcx, [rax]
    cmp     rcx, [r14 + httpasm_trust_anchor.der_length]
    jne     .validate
    mov     rax, [rbx + CW_CERTS]
    mov     rsi, [rax]
    mov     rdi, [r14 + httpasm_trust_anchor.der]
    repe    cmpsb                           ; (an anchor's DER is never empty)
    jne     .validate
    lea     r9, [rbx + CW_LEAF_OPTIONS]     ; the end entity trusted as itself
.validate:
    lea     rdi, [rbx + CW_TRY]
    mov     rsi, r14
    lea     rdx, [rbx + CW_PATH_CERTS]
    lea     rcx, [rbx + CW_PATH_LENGTHS]
    lea     r8, [r12 + 1]
    push    qword [rbx + CW_PW_SIZE]
    push    qword [rbx + CW_PW]
    call    httpasm_path_validate
    add     rsp, 16
    test    eax, eax
    jz      .out                            ; valid
    cmp     eax, -1
    jne     .out                            ; (-2: not reached)
    mov     eax, 1
    cmp     qword [rbx + CW_KEPT], 0
    jne     .out                            ; a path reached an anchor before: its verdict stands
    mov     qword [rbx + CW_KEPT], 1
    ; (7d) the path itself, kept with its verdict: its anchor, its length and its order (the
    ; received indices CW_ORDER holds while the search stands here; it moves on after)
    mov     [rbx + CW_KEPT_ANCHOR], r14
    lea     ecx, [r12 + 1]
    mov     [rbx + CW_KEPT_LENGTH], ecx
    lea     rsi, [rbx + CW_ORDER]
    lea     rdi, [rbx + CW_KEPT_ORDER]
    rep     movsd
    mov     ecx, [rbx + CW_TRY + httpasm_path_result.error]
    mov     [rbx + CW_VERDICT_ERROR], ecx
    mov     ecx, [rbx + CW_TRY + httpasm_path_result.reason]
    mov     [rbx + CW_VERDICT_REASON], ecx  ; (7a) REVOKED's CRLReason, REVOCATION_UNKNOWN's why
    ; its index as certificate_list's: a place in the path is the received certificate there,
    ; the anchor (d + 1) is count, the path (-1) stays
    movsxd  rcx, dword [rbx + CW_TRY + httpasm_path_result.index]
    test    rcx, rcx
    js      .kept
    cmp     rcx, r12
    ja      .anchor
    mov     ecx, [rbx + CW_ORDER + rcx * 4]
    jmp     .kept
.anchor:
    mov     rcx, [rbx + CW_COUNT]
.kept:
    mov     [rbx + CW_VERDICT_INDEX], ecx
    jmp     .out
.bound:
    mov     eax, 2
.out:
    pop     r15
    pop     r14
    pop     rbp
    ret

; -----------------------------------------------------------------------------
; ha_chain_leaf: rdi = the work room httpasm_chain_verify was given -> rax = the end entity's
;   httpasm_x509_extensions in it (received certificate 0's slot: its extensions, read in place,
;   pointers into its DER). For the engines' validation (tls/verify.asm, M3 step 6f): the service
;   identity is checked against the very extensions the path's validation read, without a second
;   reading of the leaf. Valid only after httpasm_chain_verify answered 0 with this room (the slot
;   is read at the search's start: every received certificate is), and while the room and the
;   certificates stay as they were. A leaf: clobbers rax and the flags.
; -----------------------------------------------------------------------------
global ha_chain_leaf:function hidden (ha_chain_leaf.end - ha_chain_leaf)
align 16
ha_chain_leaf:
    lea     rax, [rdi + 63]
    and     rax, -64                        ; W, as httpasm_chain_verify aligned it
    mov     rax, [rax + CW_SLOTS]           ; slot 0: the end entity's
    add     rax, CC_EXT
    ret
.end:

; -----------------------------------------------------------------------------
; ha_chain_policies: rdi = a user-initial-policy-set (OBJECT IDENTIFIERs' DER one after another, or
;   NULL), rsi = its octets -> eax 0 when httpasm_chain_verify would take it (none: any-policy;
;   OBJECT IDENTIFIERs alone), -1 when it would refuse it (-2: octets at NULL, another element, a
;   broken one). For a TLS configuration's init (tls/verify.asm: its policies are checked once,
;   where a refusal is the caller's to fix, not at every handshake). Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
HP_OPTIONS      equ 0                       ; httpasm_path_options (48): the set's two fields
HP_FRAME        equ httpasm_path_options_size + 8   ; (no push + 56: rsp 16-aligned at the call)
    times -(HP_FRAME % 16 != 8) db 0

global ha_chain_policies:function hidden (ha_chain_policies.end - ha_chain_policies)
align 16
ha_chain_policies:
    sub     rsp, HP_FRAME
    mov     [rsp + HP_OPTIONS + httpasm_path_options.policies], rdi
    mov     [rsp + HP_OPTIONS + httpasm_path_options.policies_length], rsi
    lea     rdi, [rsp + HP_OPTIONS]         ; (cv_user_policies reads those two fields alone)
    call    cv_user_policies
    add     rsp, HP_FRAME
    ret
.end:
