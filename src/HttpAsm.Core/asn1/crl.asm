; =============================================================================
; asn1/crl.asm - certificate revocation lists (RFC 5280 5; M3 step 4c): a CRL read and checked as
; httpasm_certificate_read reads a certificate, and a cursor over its entries for revocation
; (step 7).
;
; httpasm_crl_read(crl, der, length) checks the whole CRL in one pass, so that a CRL that reads is
; well-formed throughout - a revocation lookup stops at its match, and must not take its answer
; from a list whose later entries are not what they claim:
;   - CertificateList: tbsCertList, signatureAlgorithm, signatureValue (whole octets), nothing
;     after; the input one element exactly.
;   - TBSCertList, in order: version (an untagged INTEGER, present only as v2: DER leaves v1, the
;     default, out), signature (the outer signatureAlgorithm octet for octet: 5.1.1.2), issuer (a
;     Name by asn1/x500.asm's rules, not empty: 5.1.2.3), thisUpdate, nextUpdate OPTIONAL (Times
;     as a certificate's validity: 5.1.2.4, 5.1.2.5), revokedCertificates OPTIONAL (absent, not
;     empty, when nothing is revoked: 5.1.2.6), crlExtensions [0] OPTIONAL (one Extensions
;     SEQUENCE of one extension at least, each { extnID, critical TRUE or absent, extnValue }),
;     nothing after. Entry and CRL extensions only in a v2 CRL (5.1 and 5.1.2.1).
;   - Each entry: SEQUENCE { userCertificate INTEGER (any sign: 4.1.2.2 has users handle
;     non-positive serials gracefully), revocationDate Time, crlEntryExtensions OPTIONAL }; the
;     entry extensions the profile defines read (5.3): reasonCode an ENUMERATED CRLReason of 0 to 10
;     but 7 (not used), invalidityDate a GeneralizedTime (5.3.2: never UTCTime), certificateIssuer
;     GeneralNames (5.3.3); each once in an entry; others counted, their critical ones apart (5.3:
;     a CRL holding a critical entry extension the application cannot process MUST NOT be used -
;     the caller's decision, as the counts say).
; It records where everything lies (pointers into the DER), the two times, the version, the
; entries counted, and how many entries carry a certificateIssuer (httpasm_crl_extensions refuses
; them unless the CRL is indirect: 5.2.5, 5.3.3).
;
; httpasm_crl_cursor_init and httpasm_crl_next walk the entries again (cheap: nothing is copied),
; each into an httpasm_crl_entry - its serial, dates, reason, and its certificate issuer: the
; entry's own certificateIssuer, else the one an earlier entry named, else none (the CRL's
; issuer): 5.3.3's rule for indirect CRLs.
;
; Bounds: 16 entry extensions of other identifiers in one entry (twins found by holding each
; identifier: work linear in the CRL's size); none on the entries' count. Not constant time: CRLs
; are public. Every function keeps rbp as its frame's base (six pushes and a frame of 8 mod 16).
; =============================================================================
default rel
%include "httpasm_core.inc"

extern httpasm_asn1_read                    ; asn1/asn1.asm
extern ha_name_check                        ; asn1/x500.asm: a Name's DER
extern ha_x509_time                         ; asn1/x509.asm: a Time's seconds
extern ha_general_names                     ; asn1/x509ext.asm: GeneralNames' contents

; CR_READ slot, cursor, end: the DER element at cursor (before end) read into slot; on no element
; there, a jump to the enclosing function's .bad. Clobbers the caller-saved registers.
%macro CR_READ 3
    lea     rdi, %1
    mov     rsi, %2
    mov     rdx, %3
    sub     rdx, rsi
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    test    eax, eax
    jnz     .bad
%endmacro

; CR_PROLOGUE frame / CR_EPILOGUE frame: the six pushes, the frame (8 mod 16), rbp its base.
%macro CR_PROLOGUE 1
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, %1
    mov     rbp, rsp
%endmacro
%macro CR_EPILOGUE 1
    add     rsp, %1
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
%endmacro

; CR_WHOLE slot: rax = the element's whole encoding's start, rdx = its length (DER: definite).
%macro CR_WHOLE 1
    mov     rdx, [%1 + httpasm_asn1.length]
    mov     rax, [%1 + httpasm_asn1.content]
    sub     rax, rdx
    add     rax, [%1 + httpasm_asn1.content_length]
%endmacro

section .text

; -----------------------------------------------------------------------------
; cr_entry: rdi = an httpasm_crl_entry to fill, rsi = an entry's first octet, rdx = the entries'
; end -> rax = the entry's length (and the entry filled: written whole first), edx = 1 when it
; carries crlEntryExtensions, else 0; rax = -1 when it is not an entry by 5.1's and 5.3's rules.
; The entry's certificate_issuer is its own certificateIssuer's contents, or NULL (the caller
; carries an earlier one). Frame: four elements, the entry's end, the unknown identifiers seen
; (16 pairs), the extensions flag.
; -----------------------------------------------------------------------------
CE_E1       equ 0                           ; the entry
CE_E2       equ 32                          ; a field; an Extension
CE_E3       equ 64                          ; its extnID
CE_E4       equ 96                          ; critical, extnValue; a value's element
CE_END      equ 128                         ; the entry's end
CE_EXT_END  equ 136                         ; the extensions' end
CE_NEXT     equ 144                         ; the next Extension
CE_CRIT     equ 152                         ; this extension critical (0, 1)
CE_HAS      equ 160                         ; crlEntryExtensions present
CE_SEEN     equ 168                         ; (contents, length) of each unknown extnID: 16 pairs
CE_FRAME    equ CE_SEEN + 16 * HTTPASM_CRL_ENTRY_UNKNOWN_MAX    ; (8 mod 16: rsp 16-aligned)

align 16
cr_entry:
    CR_PROLOGUE CE_FRAME
    mov     rbx, rdi                        ; the entry
    mov     r12, rsi
    mov     r13, rdx
    ; written whole first, so a refused entry leaves no field of an earlier one behind: five
    ; stores, not rep stosq (whose microcoded start costs ~30 cycles, paid twice an entry when a
    ; CRL is read and then walked); the assertion keeps the stores covering the struct exactly
    times -(httpasm_crl_entry_size != 72) db 0
    pxor    xmm0, xmm0
    movdqu  [rbx], xmm0
    movdqu  [rbx + 16], xmm0
    movdqu  [rbx + 32], xmm0
    movdqu  [rbx + 48], xmm0
    mov     qword [rbx + 64], 0
    mov     qword [rbp + CE_HAS], 0
    CR_READ [rbp + CE_E1], r12, r13
    cmp     dword [rbp + CE_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    mov     r12, [rbp + CE_E1 + httpasm_asn1.content]
    mov     r13, [rbp + CE_E1 + httpasm_asn1.content_length]
    add     r13, r12
    mov     [rbp + CE_END], r13
    ; userCertificate CertificateSerialNumber: an INTEGER (the reader checked its DER)
    CR_READ [rbp + CE_E2], r12, r13
    cmp     dword [rbp + CE_E2 + httpasm_asn1.tag], HTTPASM_ASN1_INTEGER
    jne     .bad
    mov     rax, [rbp + CE_E2 + httpasm_asn1.content]
    mov     [rbx + httpasm_crl_entry.serial], rax
    mov     rax, [rbp + CE_E2 + httpasm_asn1.content_length]
    mov     [rbx + httpasm_crl_entry.serial_length], rax
    add     r12, [rbp + CE_E2 + httpasm_asn1.length]
    ; revocationDate Time (5.1.2.6: as thisUpdate)
    CR_READ [rbp + CE_E2], r12, r13
    lea     rdi, [rbp + CE_E2]
    call    ha_x509_time
    jc      .bad
    mov     [rbx + httpasm_crl_entry.revocation_date], rax
    add     r12, [rbp + CE_E2 + httpasm_asn1.length]
    cmp     r12, r13
    je      .done                           ; no extensions
    ; crlEntryExtensions Extensions: SEQUENCE SIZE (1..MAX) OF Extension, nothing after it
    CR_READ [rbp + CE_E2], r12, r13
    cmp     dword [rbp + CE_E2 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    add     r12, [rbp + CE_E2 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad
    cmp     qword [rbp + CE_E2 + httpasm_asn1.content_length], 0
    je      .bad
    mov     qword [rbp + CE_HAS], 1
    mov     rax, [rbp + CE_E2 + httpasm_asn1.content]
    mov     [rbp + CE_NEXT], rax
    add     rax, [rbp + CE_E2 + httpasm_asn1.content_length]
    mov     [rbp + CE_EXT_END], rax
.extension:
    mov     r12, [rbp + CE_NEXT]
    cmp     r12, [rbp + CE_EXT_END]
    jae     .done
    ; Extension ::= SEQUENCE { extnID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }
    CR_READ [rbp + CE_E2], r12, [rbp + CE_EXT_END]
    cmp     dword [rbp + CE_E2 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    add     r12, [rbp + CE_E2 + httpasm_asn1.length]
    mov     [rbp + CE_NEXT], r12
    mov     r12, [rbp + CE_E2 + httpasm_asn1.content]
    mov     r13, [rbp + CE_E2 + httpasm_asn1.content_length]
    add     r13, r12
    CR_READ [rbp + CE_E3], r12, r13
    cmp     dword [rbp + CE_E3 + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    add     r12, [rbp + CE_E3 + httpasm_asn1.length]
    mov     qword [rbp + CE_CRIT], 0
    CR_READ [rbp + CE_E4], r12, r13
    cmp     dword [rbp + CE_E4 + httpasm_asn1.tag], HTTPASM_ASN1_BOOLEAN
    jne     .value
    mov     rax, [rbp + CE_E4 + httpasm_asn1.content]
    cmp     byte [rax], 0
    je      .bad                            ; FALSE written out: DER leaves the DEFAULT out
    mov     qword [rbp + CE_CRIT], 1
    add     r12, [rbp + CE_E4 + httpasm_asn1.length]
    CR_READ [rbp + CE_E4], r12, r13
.value:
    cmp     dword [rbp + CE_E4 + httpasm_asn1.tag], HTTPASM_ASN1_OCTET_STRING
    jne     .bad
    add     r12, [rbp + CE_E4 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad
    ; which: id-ce 21 reasonCode, 24 invalidityDate, 29 certificateIssuer (55 1D n)
    mov     rsi, [rbp + CE_E3 + httpasm_asn1.content]
    cmp     qword [rbp + CE_E3 + httpasm_asn1.content_length], 3
    jne     .unknown
    cmp     word [rsi], 0x1D55
    jne     .unknown
    movzx   eax, byte [rsi + 2]
    mov     r14d, HTTPASM_CRL_ENTRY_REASON
    cmp     eax, 21
    je      .known
    mov     r14d, HTTPASM_CRL_ENTRY_INVALIDITY_DATE
    cmp     eax, 24
    je      .known
    mov     r14d, HTTPASM_CRL_ENTRY_CERTIFICATE_ISSUER
    cmp     eax, 29
    je      .known
.unknown:
    ; another identifier: no twin among the entry's others (5.2's rule holds for entries too),
    ; counted, its criticality apart
    mov     r14d, [rbx + httpasm_crl_entry.unknown]
    cmp     r14d, HTTPASM_CRL_ENTRY_UNKNOWN_MAX
    jae     .bad                            ; past the bound: refused (a resource limit)
    mov     r8, [rbp + CE_E3 + httpasm_asn1.content]
    mov     r9, [rbp + CE_E3 + httpasm_asn1.content_length]
    lea     rdi, [rbp + CE_SEEN]
    mov     edx, r14d
.seen:
    test    edx, edx
    jz      .unseen
    cmp     [rdi + 8], r9
    jne     .seen_next
    push    rdi
    mov     rsi, [rdi]
    mov     rdi, r8
    mov     rcx, r9
    repe    cmpsb                           ; (a zero length leaves ZF set by the cmp: equal)
    pop     rdi
    je      .bad                            ; the same extension twice
.seen_next:
    add     rdi, 16
    dec     edx
    jmp     .seen
.unseen:
    mov     [rdi], r8
    mov     [rdi + 8], r9
    inc     dword [rbx + httpasm_crl_entry.unknown]
    mov     rax, [rbp + CE_CRIT]
    add     [rbx + httpasm_crl_entry.unknown_critical], eax
    jmp     .extension
.known:
    test    [rbx + httpasm_crl_entry.present], r14d
    jnz     .bad                            ; the same extension twice
    or      [rbx + httpasm_crl_entry.present], r14d
    cmp     qword [rbp + CE_CRIT], 0
    je      .parse
    or      [rbx + httpasm_crl_entry.critical], r14d
.parse:
    ; the value: one element exactly, the whole of extnValue's contents
    mov     r12, [rbp + CE_E4 + httpasm_asn1.content]
    mov     r13, [rbp + CE_E4 + httpasm_asn1.content_length]
    add     r13, r12
    CR_READ [rbp + CE_E4], r12, r13
    add     r12, [rbp + CE_E4 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad
    cmp     r14d, HTTPASM_CRL_ENTRY_REASON
    je      .reason
    cmp     r14d, HTTPASM_CRL_ENTRY_INVALIDITY_DATE
    je      .invalidity
    ; certificateIssuer (5.3.3): GeneralNames, one name at least
    cmp     dword [rbp + CE_E4 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    mov     rdi, [rbp + CE_E4 + httpasm_asn1.content]
    mov     rsi, [rbp + CE_E4 + httpasm_asn1.content_length]
    mov     [rbx + httpasm_crl_entry.certificate_issuer], rdi
    mov     [rbx + httpasm_crl_entry.certificate_issuer_length], rsi
    call    ha_general_names
    test    eax, eax
    js      .bad
    jmp     .extension
.reason:
    ; CRLReason ::= ENUMERATED: 0-6, 8-10 (7 is not used); the reader checked DER's fewest octets
    cmp     dword [rbp + CE_E4 + httpasm_asn1.tag], HTTPASM_ASN1_ENUMERATED
    jne     .bad
    cmp     qword [rbp + CE_E4 + httpasm_asn1.content_length], 1
    jne     .bad
    mov     rax, [rbp + CE_E4 + httpasm_asn1.content]
    movzx   eax, byte [rax]
    cmp     eax, 10
    ja      .bad                            ; (and the negative ones: 0x80 and up)
    cmp     eax, 7
    je      .bad
    mov     [rbx + httpasm_crl_entry.reason], eax
    jmp     .extension
.invalidity:
    ; InvalidityDate ::= GeneralizedTime (5.3.2: in Zulu, by 4.1.2.5.2's rules - no fraction)
    cmp     dword [rbp + CE_E4 + httpasm_asn1.tag], HTTPASM_ASN1_GENERALIZED_TIME
    jne     .bad
    lea     rdi, [rbp + CE_E4]
    call    ha_x509_time
    jc      .bad
    mov     [rbx + httpasm_crl_entry.invalidity_date], rax
    jmp     .extension
.done:
    mov     rax, [rbp + CE_E1 + httpasm_asn1.length]
    mov     rdx, [rbp + CE_HAS]
.out:
    CR_EPILOGUE CE_FRAME
.bad:
    mov     rax, -1
    xor     edx, edx
    jmp     .out

; -----------------------------------------------------------------------------
; int httpasm_crl_read(httpasm_crl *crl, const uint8_t *der, size_t length)
;   A CRL's DER (der[0..length), one element exactly): see this file's header. crl is written whole
;   (zeros) first; on 0 it holds pointers into der. Returns 0, or -1 (crl's fields then
;   unspecified). Frame: five elements, the TBS's cursor and end, an entry.
; -----------------------------------------------------------------------------
CR_E1       equ 0
CR_E2       equ 32
CR_E3       equ 64
CR_E4       equ 96
CR_E5       equ 128
CR_CURSOR   equ 160                         ; the entries' walk
CR_END      equ 168
CR_ENTRY    equ 176                         ; an httpasm_crl_entry (72 octets)
CR_FRAME    equ CR_ENTRY + httpasm_crl_entry_size   ; (248: 8 mod 16 - rsp 16-aligned at calls)

global httpasm_crl_read:function (httpasm_crl_read.end - httpasm_crl_read)
align 16
httpasm_crl_read:
    CR_PROLOGUE CR_FRAME
    mov     rbx, rdi                        ; crl
    mov     r12, rsi
    lea     r13, [rsi + rdx]
    mov     r14, rdx
    mov     rdi, rbx
    mov     ecx, httpasm_crl_size / 8
    xor     eax, eax
    rep     stosq
    ; CertificateList ::= SEQUENCE { tbsCertList, signatureAlgorithm, signatureValue }
    CR_READ [rbp + CR_E1], r12, r13
    cmp     [rbp + CR_E1 + httpasm_asn1.length], r14
    jne     .bad                            ; one element, the whole input
    cmp     dword [rbp + CR_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    mov     r12, [rbp + CR_E1 + httpasm_asn1.content]
    mov     r13, [rbp + CR_E1 + httpasm_asn1.content_length]
    add     r13, r12
    CR_READ [rbp + CR_E2], r12, r13         ; tbsCertList
    cmp     dword [rbp + CR_E2 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    CR_WHOLE rbp + CR_E2
    mov     [rbx + httpasm_crl.tbs], rax
    mov     [rbx + httpasm_crl.tbs_length], rdx
    add     r12, [rbp + CR_E2 + httpasm_asn1.length]
    CR_READ [rbp + CR_E3], r12, r13         ; signatureAlgorithm
    cmp     dword [rbp + CR_E3 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    CR_WHOLE rbp + CR_E3
    mov     [rbx + httpasm_crl.signature_algorithm], rax
    mov     [rbx + httpasm_crl.signature_algorithm_length], rdx
    add     r12, [rbp + CR_E3 + httpasm_asn1.length]
    CR_READ [rbp + CR_E4], r12, r13         ; signatureValue
    cmp     dword [rbp + CR_E4 + httpasm_asn1.tag], HTTPASM_ASN1_BIT_STRING
    jne     .bad
    mov     rsi, [rbp + CR_E4 + httpasm_asn1.content]
    cmp     byte [rsi], 0
    jne     .bad                            ; a signature is whole octets
    inc     rsi
    mov     [rbx + httpasm_crl.signature], rsi
    mov     rax, [rbp + CR_E4 + httpasm_asn1.content_length]
    dec     rax
    mov     [rbx + httpasm_crl.signature_length], rax
    add     r12, [rbp + CR_E4 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad                            ; nothing after the signature

    ; ---- TBSCertList (5.1)
    mov     r12, [rbp + CR_E2 + httpasm_asn1.content]
    mov     r13, [rbp + CR_E2 + httpasm_asn1.content_length]
    add     r13, r12
    mov     dword [rbx + httpasm_crl.version], 1
    CR_READ [rbp + CR_E4], r12, r13
    cmp     dword [rbp + CR_E4 + httpasm_asn1.tag], HTTPASM_ASN1_INTEGER
    jne     .signature
    ; version Version OPTIONAL: present only as v2 (1); v1 (0) is the DEFAULT, absent in DER
    cmp     qword [rbp + CR_E4 + httpasm_asn1.content_length], 1
    jne     .bad
    mov     rax, [rbp + CR_E4 + httpasm_asn1.content]
    cmp     byte [rax], 1
    jne     .bad
    mov     dword [rbx + httpasm_crl.version], 2
    add     r12, [rbp + CR_E4 + httpasm_asn1.length]
    CR_READ [rbp + CR_E4], r12, r13
.signature:
    ; signature: the outer signatureAlgorithm, octet for octet (5.1.2.2)
    CR_WHOLE rbp + CR_E4
    cmp     rdx, [rbx + httpasm_crl.signature_algorithm_length]
    jne     .bad
    mov     rsi, rax
    mov     rdi, [rbx + httpasm_crl.signature_algorithm]
    mov     rcx, rdx
    repe    cmpsb
    jne     .bad
    add     r12, [rbp + CR_E4 + httpasm_asn1.length]
    ; issuer: a Name (asn1/x500.asm's rules), not empty (5.1.2.3)
    CR_READ [rbp + CR_E4], r12, r13
    cmp     dword [rbp + CR_E4 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    cmp     qword [rbp + CR_E4 + httpasm_asn1.content_length], 0
    je      .bad
    CR_WHOLE rbp + CR_E4
    mov     [rbx + httpasm_crl.issuer], rax
    mov     [rbx + httpasm_crl.issuer_length], rdx
    mov     rdi, rax
    mov     rsi, rdx
    call    ha_name_check
    test    eax, eax
    jnz     .bad
    add     r12, [rbp + CR_E4 + httpasm_asn1.length]
    ; thisUpdate Time
    CR_READ [rbp + CR_E4], r12, r13
    lea     rdi, [rbp + CR_E4]
    call    ha_x509_time
    jc      .bad
    mov     [rbx + httpasm_crl.this_update], rax
    add     r12, [rbp + CR_E4 + httpasm_asn1.length]
    cmp     r12, r13
    je      .read
    ; nextUpdate Time OPTIONAL
    CR_READ [rbp + CR_E4], r12, r13
    mov     eax, [rbp + CR_E4 + httpasm_asn1.tag]
    cmp     eax, HTTPASM_ASN1_UTC_TIME
    je      .next_update
    cmp     eax, HTTPASM_ASN1_GENERALIZED_TIME
    jne     .revoked
.next_update:
    lea     rdi, [rbp + CR_E4]
    call    ha_x509_time
    jc      .bad
    mov     [rbx + httpasm_crl.next_update], rax
    or      dword [rbx + httpasm_crl.flags], HTTPASM_CRL_NEXT_UPDATE
    add     r12, [rbp + CR_E4 + httpasm_asn1.length]
    cmp     r12, r13
    je      .read
    CR_READ [rbp + CR_E4], r12, r13
.revoked:
    cmp     dword [rbp + CR_E4 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .extensions
    ; revokedCertificates: absent when nothing is revoked (5.1.2.6), so not empty; every entry read
    mov     rax, [rbp + CR_E4 + httpasm_asn1.content]
    mov     rcx, [rbp + CR_E4 + httpasm_asn1.content_length]
    test    rcx, rcx
    jz      .bad
    mov     [rbx + httpasm_crl.revoked], rax
    mov     [rbx + httpasm_crl.revoked_length], rcx
    mov     [rbp + CR_CURSOR], rax
    add     rax, rcx
    mov     [rbp + CR_END], rax
    add     r12, [rbp + CR_E4 + httpasm_asn1.length]
.entry:
    mov     rsi, [rbp + CR_CURSOR]
    cmp     rsi, [rbp + CR_END]
    jae     .entries
    lea     rdi, [rbp + CR_ENTRY]
    mov     rdx, [rbp + CR_END]
    call    cr_entry
    test    rax, rax
    js      .bad
    add     [rbp + CR_CURSOR], rax
    inc     qword [rbx + httpasm_crl.entries]
    test    edx, edx
    jz      .entry
    cmp     dword [rbx + httpasm_crl.version], 2
    jne     .bad                            ; entry extensions: a v2 CRL only (5.1)
    mov     eax, [rbp + CR_ENTRY + httpasm_crl_entry.unknown]
    add     [rbx + httpasm_crl.entry_unknown], eax
    mov     eax, [rbp + CR_ENTRY + httpasm_crl_entry.unknown_critical]
    add     [rbx + httpasm_crl.entry_unknown_critical], eax
    test    dword [rbp + CR_ENTRY + httpasm_crl_entry.present], HTTPASM_CRL_ENTRY_CERTIFICATE_ISSUER
    jz      .entry
    inc     dword [rbx + httpasm_crl.entry_issuers]
    jmp     .entry
.entries:
    cmp     r12, r13
    je      .read
    CR_READ [rbp + CR_E4], r12, r13
.extensions:
    ; crlExtensions [0] EXPLICIT Extensions: a v2 CRL only; one SEQUENCE of one extension at least,
    ; each of the certificate's shape; nothing after
    cmp     dword [rbp + CR_E4 + httpasm_asn1.tag], HTTPASM_ASN1_CONTEXT | HTTPASM_ASN1_CONSTRUCTED | 0
    jne     .bad
    cmp     dword [rbx + httpasm_crl.version], 2
    jne     .bad
    add     r12, [rbp + CR_E4 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad
    mov     r12, [rbp + CR_E4 + httpasm_asn1.content]
    mov     r13, [rbp + CR_E4 + httpasm_asn1.content_length]
    add     r13, r12
    CR_READ [rbp + CR_E4], r12, r13
    cmp     dword [rbp + CR_E4 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    add     r12, [rbp + CR_E4 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad                            ; [0] holds the one SEQUENCE
    cmp     qword [rbp + CR_E4 + httpasm_asn1.content_length], 0
    je      .bad                            ; SIZE (1..MAX)
    CR_WHOLE rbp + CR_E4
    mov     [rbx + httpasm_crl.extensions], rax
    mov     [rbx + httpasm_crl.extensions_length], rdx
    mov     r12, [rbp + CR_E4 + httpasm_asn1.content]
    mov     r13, [rbp + CR_E4 + httpasm_asn1.content_length]
    add     r13, r12
.extension:
    cmp     r12, r13
    jae     .read
    CR_READ [rbp + CR_E5], r12, r13
    cmp     dword [rbp + CR_E5 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    add     r12, [rbp + CR_E5 + httpasm_asn1.length]
    mov     r14, [rbp + CR_E5 + httpasm_asn1.content]
    mov     r15, [rbp + CR_E5 + httpasm_asn1.content_length]
    add     r15, r14
    CR_READ [rbp + CR_E1], r14, r15         ; extnID (the CertificateList's slot: no longer needed)
    cmp     dword [rbp + CR_E1 + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    add     r14, [rbp + CR_E1 + httpasm_asn1.length]
    CR_READ [rbp + CR_E1], r14, r15
    cmp     dword [rbp + CR_E1 + httpasm_asn1.tag], HTTPASM_ASN1_BOOLEAN
    jne     .ext_value
    mov     rax, [rbp + CR_E1 + httpasm_asn1.content]
    cmp     byte [rax], 0
    je      .bad                            ; FALSE written out: not DER
    add     r14, [rbp + CR_E1 + httpasm_asn1.length]
    CR_READ [rbp + CR_E1], r14, r15
.ext_value:
    cmp     dword [rbp + CR_E1 + httpasm_asn1.tag], HTTPASM_ASN1_OCTET_STRING
    jne     .bad
    add     r14, [rbp + CR_E1 + httpasm_asn1.length]
    cmp     r14, r15
    jne     .bad
    jmp     .extension
.read:
    xor     eax, eax
.out:
    CR_EPILOGUE CR_FRAME
.bad:
    mov     eax, -1
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; void httpasm_crl_cursor_init(httpasm_crl_cursor *cursor, const httpasm_crl *crl)
;   A cursor at the CRL's first entry (none when nothing is revoked), its certificate issuer
;   none yet (the CRL's issuer).
; -----------------------------------------------------------------------------
global httpasm_crl_cursor_init:function (httpasm_crl_cursor_init.end - httpasm_crl_cursor_init)
align 16
httpasm_crl_cursor_init:
    mov     rax, [rsi + httpasm_crl.revoked]
    mov     [rdi + httpasm_crl_cursor.next], rax
    add     rax, [rsi + httpasm_crl.revoked_length]
    mov     [rdi + httpasm_crl_cursor.end], rax
    xor     eax, eax
    mov     [rdi + httpasm_crl_cursor.issuer], rax
    mov     [rdi + httpasm_crl_cursor.issuer_length], rax
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_crl_next(httpasm_crl_cursor *cursor, httpasm_crl_entry *entry)
;   The cursor's next entry into entry, the cursor past it: its certificate issuer the entry's
;   own certificateIssuer, else the one an earlier entry named (carried in the cursor), else NULL
;   (the CRL's issuer) - 5.3.3. Returns 1 for an entry, 0 at the end (entry untouched), -1 when the
;   octets are no entry (a cursor no read CRL started: httpasm_crl_read refuses such a CRL).
;   Frame: alignment only.
; -----------------------------------------------------------------------------
global httpasm_crl_next:function (httpasm_crl_next.end - httpasm_crl_next)
align 16
httpasm_crl_next:
    push    rbx
    push    r12
    sub     rsp, 8                          ; (two pushes and 8: rsp 16-aligned at the call)
    mov     rbx, rdi                        ; the cursor
    mov     r12, rsi                        ; the entry
    mov     rsi, [rbx + httpasm_crl_cursor.next]
    xor     eax, eax
    cmp     rsi, [rbx + httpasm_crl_cursor.end]
    jae     .out                            ; the end: 0
    mov     rdi, r12
    mov     rdx, [rbx + httpasm_crl_cursor.end]
    call    cr_entry
    test    rax, rax
    js      .bad
    add     [rbx + httpasm_crl_cursor.next], rax
    mov     rax, [r12 + httpasm_crl_entry.certificate_issuer]
    test    rax, rax
    jz      .carried
    mov     [rbx + httpasm_crl_cursor.issuer], rax          ; this entry names one: it stays
    mov     rax, [r12 + httpasm_crl_entry.certificate_issuer_length]
    mov     [rbx + httpasm_crl_cursor.issuer_length], rax
    jmp     .one
.carried:
    mov     rax, [rbx + httpasm_crl_cursor.issuer]           ; else the last one named, or none
    mov     [r12 + httpasm_crl_entry.certificate_issuer], rax
    mov     rax, [rbx + httpasm_crl_cursor.issuer_length]
    mov     [r12 + httpasm_crl_entry.certificate_issuer_length], rax
.one:
    mov     eax, 1
.out:
    add     rsp, 8
    pop     r12
    pop     rbx
    ret
.bad:
    mov     eax, -1
    jmp     .out
.end:
