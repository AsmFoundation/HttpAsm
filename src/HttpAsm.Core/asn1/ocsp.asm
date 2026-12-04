; =============================================================================
; asn1/ocsp.asm - the Online Certificate Status Protocol's messages (RFC 6960, with RFC 9654's
; nonce and RFC 9919's lightweight profile; M3 step 7b): a response read and checked whole as
; asn1/crl.asm checks a CRL, a cursor over its single responses, a request written, and the two
; pieces of a CertID path validation compares (asn1/revocation.asm's rv_ocsp judges a
; certificate by the responses a caller holds: ha_ocsp_digest, ha_key_bits).
;
; httpasm_ocsp_response_read(response, der, length) checks the whole response in one pass, so that
; a response that reads is well-formed throughout - path validation stops at the single response
; of its certificate, and must not take its answer from a message whose other parts are not what
; they claim:
;   - OCSPResponse: responseStatus (ENUMERATED in one octet: 0-3, 5, 6 - 4 is not used), then
;     responseBytes [0] EXPLICIT for a successful status alone (6960 4.2.1: "If the value of
;     responseStatus is one of the error conditions, the responseBytes field is not set" - one
;     with it, or a success without, is refused); nothing after; the input one element exactly.
;   - ResponseBytes: responseType id-pkix-ocsp-basic (1.3.6.1.5.5.7.48.1.1, the one type 6960
;     4.2.1 has every client process: another is refused, as the library reads no other), and a
;     response OCTET STRING holding one BasicOCSPResponse exactly.
;   - BasicOCSPResponse: tbsResponseData (kept whole: what the signature covers), signatureAlgorithm
;     (kept whole: judged when a signature is verified), signature (a BIT STRING of whole octets),
;     certs [0] EXPLICIT SEQUENCE OF Certificate OPTIONAL (each read whole by
;     httpasm_certificate_read, counted), nothing after.
;   - ResponseData, in order: version [0] absent (v1 is its DEFAULT, which DER leaves out, and the
;     only version there is: 4.2.2.3 - written out, it is refused), responderID - byName [1] a Name
;     by asn1/x500.asm's rules, or byKey [2] an OCTET STRING of 20 octets (KeyHash: SHA-1's) -,
;     producedAt, responses (each SingleResponse read as httpasm_ocsp_next reads it, counted; none
;     at all is possible), responseExtensions [1] OPTIONAL, nothing after.
;   - Extensions (responseExtensions, a SingleResponse's singleExtensions): [n] EXPLICIT holding one
;     SEQUENCE of one extension at least, each { extnID, critical TRUE or absent (FALSE written out
;     is not DER), extnValue }, no identifier twice (RFC 5280 4.2's rule; 6960 4.4 takes 5280's
;     Extensions). In responseExtensions the nonce is read (id-pkix-ocsp-nonce,
;     1.3.6.1.5.5.7.48.1.2: RFC 9654 2.1, an OCTET STRING of 1 to 128 octets filling extnValue);
;     every other identifier is counted, its critical ones apart - 6960 4.1.2: an extension not
;     understood but critical makes the message unusable, the caller's decision (path validation
;     does not use such a response).
;   - Times are GeneralizedTimes in RFC 9919 3.2.4's form, YYYYMMDDHHMMSSZ: Zulu, with seconds, no
;     fraction (ha_x509_time's rule for a GeneralizedTime) - producedAt, thisUpdate, nextUpdate,
;     revocationTime.
; It records where everything lies (pointers into the DER), the times, the responder, the nonce,
; and the counts. It does not judge the response: its signature, its signer's authority and its
; freshness are path validation's (the footgun httpasm.h states: a read response is not authentic).
;
; httpasm_ocsp_cursor_init and httpasm_ocsp_next walk the single responses again (cheap: nothing is
; copied), each into an httpasm_ocsp_single: CertID { hashAlgorithm - SHA-1, SHA-256, SHA-384,
; SHA-512 named, parameters NULL or absent (asn1/certsig.asm's recognizer); another, SHA-224 among
; them, named 0: a CertID of a hash the library does not make names no certificate it judges -,
; issuerNameHash, issuerKeyHash, serialNumber }, certStatus good [0] IMPLICIT NULL | revoked [1]
; IMPLICIT RevokedInfo { revocationTime, revocationReason [0] EXPLICIT CRLReason OPTIONAL (0-10 but
; 7, as a CRL entry's) } | unknown [2] IMPLICIT NULL, thisUpdate, nextUpdate [0] EXPLICIT OPTIONAL,
; singleExtensions [1] EXPLICIT OPTIONAL (every identifier counted: the archive cutoff, CRL
; references and CRL entry extensions 6960 4.4 lets a responder add change no status a validation
; takes - but for RFC 6962 3.3's SCT list, 1.3.6.1.4.1.11129.2.4.5, kept for Certificate
; Transparency: M3 step 8a).
;
; httpasm_ocsp_request_write(out, capacity, certificate, issuer, hash, nonce, nonce_length) writes
; the request RFC 9919 3.1 profiles - one Request, unsigned, no requestorName, no
; singleRequestExtensions, requestExtensions holding the nonce alone when one is given - with DER's
; writer (asn1/der.asm: built back to front, every element read back under DER), then moves it to
; out's start.
;
; ha_ocsp_digest and ha_key_bits are what a CertID is made of (6960 4.1.1): a hash over the
; certificate's issuer field as the certificate holds it, and over the issuer key's
; subjectPublicKey bits - the BIT STRING's contents past its unused-bits octet, as OpenSSL's
; X509_pubkey_digest and Go's ocsp package hash them ("excluding tag and length").
;
; Bounds: 16 extensions of other identifiers in one Extensions (twins found by holding each
; identifier: work linear in the message's size); none on the single responses' or certificates'
; counts (each read once). Not constant time: OCSP messages are public. Every function keeps rbp as
; its frame's base (six pushes and a frame of 8 mod 16, or as its comment says).
; =============================================================================
default rel
%include "httpasm_core.inc"

extern httpasm_asn1_read                    ; asn1/asn1.asm
extern ha_name_check                        ; asn1/x500.asm: a Name's DER
extern ha_x509_time                         ; asn1/x509.asm: a Time's seconds
extern ha_hash_algorithm                    ; asn1/certsig.asm: a hash's AlgorithmIdentifier
extern httpasm_certificate_read             ; asn1/x509.asm
extern httpasm_sha512                       ; crypto/sha512.asm (SHA-1, -256, -384: httpasm_core.inc)
extern httpasm_der_init                     ; asn1/der.asm: the request's writer
extern httpasm_der_mark
extern httpasm_der_wrap
extern httpasm_der_raw
extern httpasm_der_octet_string
extern httpasm_der_result

; The first eight octets of id-pkix-ocsp's contents (1.3.6.1.5.5.7.48.1: 2B 06 01 05 05 07 30 01),
; as one little-endian load reads them; the ninth names the arc - 1 id-pkix-ocsp-basic, 2
; id-pkix-ocsp-nonce.
OS_OCSP_ARC     equ 0x013007050501062B
OS_ARC_BASIC    equ 1
OS_ARC_NONCE    equ 2
OS_UNKNOWN_MAX  equ 16                      ; extensions of other identifiers one Extensions holds
OS_NONCE_MAX    equ 128                     ; RFC 9654 2.1: a nonce of 1 to 128 octets
OS_KEY_HASH     equ 20                      ; byKey's KeyHash: SHA-1's octets (6960 4.2.1)

; OS_READ slot, cursor, end: the DER element at cursor (before end) read into slot; on no element
; there, a jump to the enclosing function's .bad. Clobbers the caller-saved registers.
%macro OS_READ 3
    lea     rdi, %1
    mov     rsi, %2
    mov     rdx, %3
    sub     rdx, rsi
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    test    eax, eax
    jnz     .bad
%endmacro

; OS_PROLOGUE frame / OS_EPILOGUE frame: the six pushes, the frame (8 mod 16), rbp its base.
%macro OS_PROLOGUE 1
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, %1
    mov     rbp, rsp
%endmacro
%macro OS_EPILOGUE 1
    add     rsp, %1
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
%endmacro

; OS_ARC slot, arc: ZF set when the OBJECT IDENTIFIER read into slot is id-pkix-ocsp's arc (its
; nine contents octets: OS_OCSP_ARC, then arc). Clobbers rax, rdx, rsi and the flags.
%macro OS_ARC 2
    cmp     qword [%1 + httpasm_asn1.content_length], 9
    jne     %%out
    mov     rsi, [%1 + httpasm_asn1.content]
    mov     rax, [rsi]
    mov     rdx, OS_OCSP_ARC
    cmp     rax, rdx
    jne     %%out
    cmp     byte [rsi + 8], %2
%%out:
%endmacro

section .rodata

; The CertID's hashAlgorithm a request writes, parameters NULL: what OpenSSL's OCSP_cert_id_new and
; Go's ocsp.CreateRequest write, so a responder that keys its pre-produced responses on the CertID's
; octets finds them (RFC 4055 2.1 has a reader accept NULL or absent; responders are readers).
os_sha1_id:     db 0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0x05, 0x00
OS_SHA1_ID_LEN  equ $ - os_sha1_id
os_sha256_id:   db 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01
                db 0x05, 0x00
OS_SHA256_ID_LEN equ $ - os_sha256_id
; extnID id-pkix-ocsp-nonce, whole
os_nonce_oid:   db 0x06, 0x09, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, OS_ARC_NONCE
OS_NONCE_OID_LEN equ $ - os_nonce_oid
; (M3 step 8a) RFC 6962 3.3's SCT list in a single response, 1.3.6.1.4.1.11129.2.4.5: its extnID's contents
os_sct_oid:     db 0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x04, 0x05
OS_SCT_OID_LEN  equ $ - os_sct_oid

section .text

; -----------------------------------------------------------------------------
; os_extensions: rdi = an [n] EXPLICIT Extensions element's contents, rsi = their end, rdx = a block
;   to fill (OX_*: written whole first), ecx = 1 when the nonce is recognized (responseExtensions),
;   0 when no identifier is (singleExtensions) -> eax 0, or -1 when the contents are not one
;   Extensions SEQUENCE of one extension at least, each { extnID, critical TRUE or absent,
;   extnValue } - or an identifier comes twice, a recognized nonce is not an OCTET STRING of 1 to
;   128 octets filling extnValue (RFC 9654 2.1's MUST), or more than OS_UNKNOWN_MAX identifiers are
;   unknown (a resource limit). r14 holds the recognition, r15 the count while twins are sought.
;   Frame: four elements, the Extensions' end, the next Extension, the criticality, the unknown
;   identifiers seen (16 pairs). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
OX_UNKNOWN      equ 0                       ; (dword) extensions of other identifiers
OX_CRITICAL     equ 4                       ; (dword) of them, critical
OX_NONCE        equ 8                       ; the nonce's octets, or 0
OX_NONCE_LENGTH equ 16
OX_SCT          equ 24                      ; (8a) the SCT list's TLS encoding, or 0
OX_SCT_LENGTH   equ 32
OX_SIZE         equ 40

XF_E1           equ 0                       ; the Extensions SEQUENCE; an Extension
XF_E2           equ 32                      ; its extnID
XF_E3           equ 64                      ; critical, extnValue
XF_E4           equ 96                      ; the nonce's OCTET STRING
XF_END          equ 128                     ; the Extensions' end
XF_NEXT         equ 136                     ; the next Extension
XF_CRIT         equ 144                     ; this extension critical (0, 1)
XF_SEEN         equ 152                     ; (contents, length) of each unknown extnID: 16 pairs
XF_FRAME        equ XF_SEEN + 16 * OS_UNKNOWN_MAX       ; (408: 8 mod 16 - rsp 16-aligned)
    times -(XF_FRAME % 16 != 8) db 0

align 16
os_extensions:
    OS_PROLOGUE XF_FRAME
    mov     rbx, rdx                        ; the block
    mov     r14d, ecx                       ; what is recognized: 1 the nonce, 2 the SCT list
    mov     r12, rdi
    mov     r13, rsi
    xor     eax, eax
    mov     [rbx + OX_UNKNOWN], rax         ; (both counts)
    mov     [rbx + OX_NONCE], rax
    mov     [rbx + OX_NONCE_LENGTH], rax
    mov     [rbx + OX_SCT], rax
    mov     [rbx + OX_SCT_LENGTH], rax
    ; one SEQUENCE, the [n]'s whole contents, SIZE (1..MAX)
    OS_READ [rbp + XF_E1], r12, r13
    cmp     dword [rbp + XF_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    add     r12, [rbp + XF_E1 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad                            ; [n] EXPLICIT holds the one SEQUENCE
    mov     r12, [rbp + XF_E1 + httpasm_asn1.content]
    mov     rax, [rbp + XF_E1 + httpasm_asn1.content_length]
    test    rax, rax
    jz      .bad                            ; SIZE (1..MAX)
    add     rax, r12
    mov     [rbp + XF_END], rax
.extension:
    cmp     r12, [rbp + XF_END]
    jae     .done
    ; Extension ::= SEQUENCE { extnID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }
    OS_READ [rbp + XF_E1], r12, [rbp + XF_END]
    cmp     dword [rbp + XF_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    add     r12, [rbp + XF_E1 + httpasm_asn1.length]
    mov     [rbp + XF_NEXT], r12
    mov     r12, [rbp + XF_E1 + httpasm_asn1.content]
    mov     r13, [rbp + XF_E1 + httpasm_asn1.content_length]
    add     r13, r12
    OS_READ [rbp + XF_E2], r12, r13
    cmp     dword [rbp + XF_E2 + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    add     r12, [rbp + XF_E2 + httpasm_asn1.length]
    mov     qword [rbp + XF_CRIT], 0
    OS_READ [rbp + XF_E3], r12, r13
    cmp     dword [rbp + XF_E3 + httpasm_asn1.tag], HTTPASM_ASN1_BOOLEAN
    jne     .value
    mov     rax, [rbp + XF_E3 + httpasm_asn1.content]
    cmp     byte [rax], 0
    je      .bad                            ; FALSE written out: DER leaves the DEFAULT out
    mov     qword [rbp + XF_CRIT], 1
    add     r12, [rbp + XF_E3 + httpasm_asn1.length]
    OS_READ [rbp + XF_E3], r12, r13
.value:
    cmp     dword [rbp + XF_E3 + httpasm_asn1.tag], HTTPASM_ASN1_OCTET_STRING
    jne     .bad
    add     r12, [rbp + XF_E3 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad                            ; nothing after extnValue
    ; the nonce, where it is recognized: id-pkix-ocsp-nonce (or, 8a, the SCT list)
    cmp     r14d, 1
    jb      .unknown                        ; (0: nothing is recognized)
    ja      .sct                            ; (2: a single response's)
    OS_ARC  rbp + XF_E2, OS_ARC_NONCE
    jne     .unknown
    cmp     qword [rbx + OX_NONCE], 0
    jne     .bad                            ; the nonce twice (its pointer is never 0 once read)
    ; Nonce ::= OCTET STRING (SIZE(1..128)), extnValue's whole contents (RFC 9654 2.1)
    mov     r12, [rbp + XF_E3 + httpasm_asn1.content]
    mov     r13, [rbp + XF_E3 + httpasm_asn1.content_length]
    add     r13, r12
    OS_READ [rbp + XF_E4], r12, r13
    cmp     dword [rbp + XF_E4 + httpasm_asn1.tag], HTTPASM_ASN1_OCTET_STRING
    jne     .bad
    add     r12, [rbp + XF_E4 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad
    mov     rax, [rbp + XF_E4 + httpasm_asn1.content_length]
    test    rax, rax
    jz      .bad                            ; 0 octets: RFC 9654 2.1's MUST
    cmp     rax, OS_NONCE_MAX
    ja      .bad
    mov     [rbx + OX_NONCE_LENGTH], rax
    mov     rax, [rbp + XF_E4 + httpasm_asn1.content]
    mov     [rbx + OX_NONCE], rax
    mov     r12, [rbp + XF_NEXT]
    jmp     .extension
.sct:
    ; (8a) 1.3.6.1.4.1.11129.2.4.5, its contents compared whole: the SCT list - a
    ; SignedCertificateTimestampList ::= OCTET STRING (6962 3.3), extnValue's whole contents - kept,
    ; its TLS encoding read where it is judged (httpasm_sct_list_init); once only
    cmp     qword [rbp + XF_E2 + httpasm_asn1.content_length], OS_SCT_OID_LEN
    jne     .unknown
    mov     rsi, [rbp + XF_E2 + httpasm_asn1.content]
    lea     rdi, [os_sct_oid]
    mov     ecx, OS_SCT_OID_LEN
    repe    cmpsb
    jne     .unknown
    cmp     qword [rbx + OX_SCT], 0
    jne     .bad                            ; the list twice (its pointer is never 0 once read)
    mov     r12, [rbp + XF_E3 + httpasm_asn1.content]
    mov     r13, [rbp + XF_E3 + httpasm_asn1.content_length]
    add     r13, r12
    OS_READ [rbp + XF_E4], r12, r13
    cmp     dword [rbp + XF_E4 + httpasm_asn1.tag], HTTPASM_ASN1_OCTET_STRING
    jne     .bad
    add     r12, [rbp + XF_E4 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad                            ; nothing after the OCTET STRING
    mov     rax, [rbp + XF_E4 + httpasm_asn1.content]
    mov     [rbx + OX_SCT], rax
    mov     rax, [rbp + XF_E4 + httpasm_asn1.content_length]
    mov     [rbx + OX_SCT_LENGTH], rax
    mov     r12, [rbp + XF_NEXT]
    jmp     .extension
.unknown:
    ; another identifier: no twin among the others, counted, its criticality apart
    mov     r15d, [rbx + OX_UNKNOWN]
    cmp     r15d, OS_UNKNOWN_MAX
    jae     .bad                            ; past the bound: refused (a resource limit)
    mov     r8, [rbp + XF_E2 + httpasm_asn1.content]
    mov     r9, [rbp + XF_E2 + httpasm_asn1.content_length]
    lea     rdi, [rbp + XF_SEEN]
    mov     edx, r15d
.seen:
    test    edx, edx
    jz      .unseen
    cmp     [rdi + 8], r9
    jne     .seen_next
    push    rdi
    mov     rsi, [rdi]
    mov     rdi, r8
    mov     rcx, r9
    repe    cmpsb                           ; (an identifier has one octet at least: rcx > 0)
    pop     rdi
    je      .bad                            ; the same extension twice
.seen_next:
    add     rdi, 16
    dec     edx
    jmp     .seen
.unseen:
    mov     [rdi], r8
    mov     [rdi + 8], r9
    inc     dword [rbx + OX_UNKNOWN]
    mov     rax, [rbp + XF_CRIT]
    add     [rbx + OX_CRITICAL], eax
    mov     r12, [rbp + XF_NEXT]
    jmp     .extension
.done:
    xor     eax, eax
.out:
    OS_EPILOGUE XF_FRAME
.bad:
    mov     eax, -1
    jmp     .out

; -----------------------------------------------------------------------------
; os_single: rdi = an httpasm_ocsp_single to fill, rsi = a SingleResponse's first octet, rdx = the
;   responses' end -> rax = its length (single filled: written whole first), or -1 when it is not a
;   SingleResponse by 6960 4.2.1's syntax and this file's rules (header). r14 holds the end of the
;   CertID, then of RevokedInfo; r15 the CertID's contents' end, then RevokedInfo's. Frame: four
;   elements, the SingleResponse's contents' end, os_extensions' block.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
SG_E1       equ 0                           ; the SingleResponse
SG_E2       equ 32                          ; a field of it
SG_E3       equ 64                          ; a field of CertID or RevokedInfo
SG_E4       equ 96                          ; an [0] EXPLICIT's one element
SG_END      equ 128                         ; the SingleResponse's contents' end
SG_X        equ 136                         ; os_extensions' block (OX_SIZE)
SG_FRAME    equ SG_X + OX_SIZE              ; (160: 0 mod 16 - eight more below)
SG_SIZE     equ SG_FRAME + 8                ; (168: 8 mod 16 - rsp 16-aligned)
    times -(SG_SIZE % 16 != 8) db 0

align 16
os_single:
    OS_PROLOGUE SG_SIZE
    mov     rbx, rdi                        ; the single response
    mov     r12, rsi
    mov     r13, rdx
    ; written whole first, so a refused one leaves no field of an earlier one behind: seven stores
    ; (the CRL entry's reason: rep stosq's microcoded start, paid once a single response a walk);
    ; the assertion keeps the stores covering the struct exactly
    times -(httpasm_ocsp_single_size != 112) db 0
    pxor    xmm0, xmm0
    movdqu  [rbx], xmm0
    movdqu  [rbx + 16], xmm0
    movdqu  [rbx + 32], xmm0
    movdqu  [rbx + 48], xmm0
    movdqu  [rbx + 64], xmm0
    movdqu  [rbx + 80], xmm0
    movdqu  [rbx + 96], xmm0
    OS_READ [rbp + SG_E1], r12, r13
    cmp     dword [rbp + SG_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    mov     r12, [rbp + SG_E1 + httpasm_asn1.content]
    mov     r13, [rbp + SG_E1 + httpasm_asn1.content_length]
    add     r13, r12
    mov     [rbp + SG_END], r13
    ; ---- certID CertID ::= SEQUENCE { hashAlgorithm, issuerNameHash, issuerKeyHash, serialNumber }
    OS_READ [rbp + SG_E2], r12, r13
    cmp     dword [rbp + SG_E2 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    lea     r14, [r12]
    add     r14, [rbp + SG_E2 + httpasm_asn1.length]        ; past the CertID
    mov     r12, [rbp + SG_E2 + httpasm_asn1.content]
    mov     r15, [rbp + SG_E2 + httpasm_asn1.content_length]
    add     r15, r12
    ; hashAlgorithm: the hash it names (its whole DER: SEQUENCE { OID, NULL OPTIONAL } exactly)
    OS_READ [rbp + SG_E3], r12, r15
    mov     rdi, r12                        ; (read at r12: its whole encoding starts there)
    mov     rsi, [rbp + SG_E3 + httpasm_asn1.length]
    call    ha_hash_algorithm
    test    eax, eax
    js      .bad                            ; not an AlgorithmIdentifier of a hash's shape
    xor     ecx, ecx
    cmp     eax, HTTPASM_HASH_SHA224
    cmove   eax, ecx                        ; SHA-224: a CertID no certificate the library hashes
    mov     [rbx + httpasm_ocsp_single.hash], eax
    add     r12, [rbp + SG_E3 + httpasm_asn1.length]
    ; issuerNameHash, issuerKeyHash: OCTET STRINGs (their lengths are the matcher's to compare)
    OS_READ [rbp + SG_E3], r12, r15
    cmp     dword [rbp + SG_E3 + httpasm_asn1.tag], HTTPASM_ASN1_OCTET_STRING
    jne     .bad
    mov     rax, [rbp + SG_E3 + httpasm_asn1.content]
    mov     [rbx + httpasm_ocsp_single.name_hash], rax
    mov     rax, [rbp + SG_E3 + httpasm_asn1.content_length]
    mov     [rbx + httpasm_ocsp_single.name_hash_length], rax
    add     r12, [rbp + SG_E3 + httpasm_asn1.length]
    OS_READ [rbp + SG_E3], r12, r15
    cmp     dword [rbp + SG_E3 + httpasm_asn1.tag], HTTPASM_ASN1_OCTET_STRING
    jne     .bad
    mov     rax, [rbp + SG_E3 + httpasm_asn1.content]
    mov     [rbx + httpasm_ocsp_single.key_hash], rax
    mov     rax, [rbp + SG_E3 + httpasm_asn1.content_length]
    mov     [rbx + httpasm_ocsp_single.key_hash_length], rax
    add     r12, [rbp + SG_E3 + httpasm_asn1.length]
    ; serialNumber CertificateSerialNumber: an INTEGER of any sign (5280 4.1.2.2: handled gracefully)
    OS_READ [rbp + SG_E3], r12, r15
    cmp     dword [rbp + SG_E3 + httpasm_asn1.tag], HTTPASM_ASN1_INTEGER
    jne     .bad
    mov     rax, [rbp + SG_E3 + httpasm_asn1.content]
    mov     [rbx + httpasm_ocsp_single.serial], rax
    mov     rax, [rbp + SG_E3 + httpasm_asn1.content_length]
    mov     [rbx + httpasm_ocsp_single.serial_length], rax
    add     r12, [rbp + SG_E3 + httpasm_asn1.length]
    cmp     r12, r15
    jne     .bad                            ; nothing after the serial
    ; ---- certStatus: good [0] IMPLICIT NULL | revoked [1] IMPLICIT RevokedInfo | unknown [2]
    ; IMPLICIT NULL (6960 4.2.1 tags these three IMPLICIT in its EXPLICIT module)
    mov     r12, r14
    mov     r13, [rbp + SG_END]
    OS_READ [rbp + SG_E2], r12, r13
    mov     eax, [rbp + SG_E2 + httpasm_asn1.tag]
    mov     ecx, HTTPASM_OCSP_GOOD
    cmp     eax, HTTPASM_ASN1_CONTEXT | 0
    je      .null
    mov     ecx, HTTPASM_OCSP_UNKNOWN
    cmp     eax, HTTPASM_ASN1_CONTEXT | 2
    je      .null
    cmp     eax, HTTPASM_ASN1_CONTEXT | HTTPASM_ASN1_CONSTRUCTED | 1
    jne     .bad
    ; RevokedInfo ::= SEQUENCE { revocationTime GeneralizedTime, revocationReason [0] EXPLICIT
    ; CRLReason OPTIONAL }: the [1]'s contents are its fields
    mov     dword [rbx + httpasm_ocsp_single.status], HTTPASM_OCSP_REVOKED
    mov     r14, [rbp + SG_E2 + httpasm_asn1.content]
    mov     r15, [rbp + SG_E2 + httpasm_asn1.content_length]
    add     r15, r14
    OS_READ [rbp + SG_E3], r14, r15
    cmp     dword [rbp + SG_E3 + httpasm_asn1.tag], HTTPASM_ASN1_GENERALIZED_TIME
    jne     .bad
    lea     rdi, [rbp + SG_E3]
    call    ha_x509_time
    jc      .bad
    mov     [rbx + httpasm_ocsp_single.revocation_time], rax
    add     r14, [rbp + SG_E3 + httpasm_asn1.length]
    cmp     r14, r15
    je      .status
    OS_READ [rbp + SG_E3], r14, r15
    cmp     dword [rbp + SG_E3 + httpasm_asn1.tag], HTTPASM_ASN1_CONTEXT | HTTPASM_ASN1_CONSTRUCTED | 0
    jne     .bad
    add     r14, [rbp + SG_E3 + httpasm_asn1.length]
    cmp     r14, r15
    jne     .bad                            ; nothing after the reason
    ; the [0]'s one element: CRLReason ::= ENUMERATED, 0-6, 8-10 (7 is not used)
    mov     r14, [rbp + SG_E3 + httpasm_asn1.content]
    mov     r15, [rbp + SG_E3 + httpasm_asn1.content_length]
    add     r15, r14
    OS_READ [rbp + SG_E4], r14, r15
    cmp     dword [rbp + SG_E4 + httpasm_asn1.tag], HTTPASM_ASN1_ENUMERATED
    jne     .bad
    add     r14, [rbp + SG_E4 + httpasm_asn1.length]
    cmp     r14, r15
    jne     .bad
    cmp     qword [rbp + SG_E4 + httpasm_asn1.content_length], 1
    jne     .bad                            ; (the reader checked DER's fewest octets)
    mov     rax, [rbp + SG_E4 + httpasm_asn1.content]
    movzx   eax, byte [rax]
    cmp     eax, 10
    ja      .bad                            ; (and the negative ones: 0x80 and up)
    cmp     eax, 7
    je      .bad
    mov     [rbx + httpasm_ocsp_single.reason], eax
    or      dword [rbx + httpasm_ocsp_single.flags], HTTPASM_OCSP_REASON
    jmp     .status
.null:
    ; good and unknown: a NULL's contents - none
    cmp     qword [rbp + SG_E2 + httpasm_asn1.content_length], 0
    jne     .bad
    mov     [rbx + httpasm_ocsp_single.status], ecx
.status:
    add     r12, [rbp + SG_E2 + httpasm_asn1.length]
    ; ---- thisUpdate GeneralizedTime
    OS_READ [rbp + SG_E2], r12, r13
    cmp     dword [rbp + SG_E2 + httpasm_asn1.tag], HTTPASM_ASN1_GENERALIZED_TIME
    jne     .bad
    lea     rdi, [rbp + SG_E2]
    call    ha_x509_time
    jc      .bad
    mov     [rbx + httpasm_ocsp_single.this_update], rax
    add     r12, [rbp + SG_E2 + httpasm_asn1.length]
    cmp     r12, r13
    je      .done
    ; ---- nextUpdate [0] EXPLICIT GeneralizedTime OPTIONAL
    OS_READ [rbp + SG_E2], r12, r13
    cmp     dword [rbp + SG_E2 + httpasm_asn1.tag], HTTPASM_ASN1_CONTEXT | HTTPASM_ASN1_CONSTRUCTED | 0
    jne     .extensions
    mov     r14, [rbp + SG_E2 + httpasm_asn1.content]
    mov     r15, [rbp + SG_E2 + httpasm_asn1.content_length]
    add     r15, r14
    OS_READ [rbp + SG_E3], r14, r15
    cmp     dword [rbp + SG_E3 + httpasm_asn1.tag], HTTPASM_ASN1_GENERALIZED_TIME
    jne     .bad
    add     r14, [rbp + SG_E3 + httpasm_asn1.length]
    cmp     r14, r15
    jne     .bad                            ; [0] holds the one time
    lea     rdi, [rbp + SG_E3]
    call    ha_x509_time
    jc      .bad
    mov     [rbx + httpasm_ocsp_single.next_update], rax
    or      dword [rbx + httpasm_ocsp_single.flags], HTTPASM_OCSP_NEXT_UPDATE
    add     r12, [rbp + SG_E2 + httpasm_asn1.length]
    cmp     r12, r13
    je      .done
    OS_READ [rbp + SG_E2], r12, r13
.extensions:
    ; ---- singleExtensions [1] EXPLICIT Extensions OPTIONAL, the last field: every identifier
    ; counted (none changes a status a validation takes)
    cmp     dword [rbp + SG_E2 + httpasm_asn1.tag], HTTPASM_ASN1_CONTEXT | HTTPASM_ASN1_CONSTRUCTED | 1
    jne     .bad
    add     r12, [rbp + SG_E2 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad                            ; nothing after the extensions
    mov     rdi, [rbp + SG_E2 + httpasm_asn1.content]
    mov     rsi, [rbp + SG_E2 + httpasm_asn1.content_length]
    add     rsi, rdi
    lea     rdx, [rbp + SG_X]
    mov     ecx, 2                          ; (8a) the SCT list recognized, no other identifier
    call    os_extensions
    test    eax, eax
    jnz     .bad
    mov     rax, [rbp + SG_X + OX_SCT]
    mov     [rbx + httpasm_ocsp_single.sct_list], rax
    mov     rax, [rbp + SG_X + OX_SCT_LENGTH]
    mov     [rbx + httpasm_ocsp_single.sct_list_length], rax
    mov     eax, [rbp + SG_X + OX_UNKNOWN]
    mov     [rbx + httpasm_ocsp_single.unknown], eax
    mov     eax, [rbp + SG_X + OX_CRITICAL]
    mov     [rbx + httpasm_ocsp_single.unknown_critical], eax
.done:
    mov     rax, [rbp + SG_E1 + httpasm_asn1.length]
.out:
    OS_EPILOGUE SG_SIZE
.bad:
    mov     rax, -1
    jmp     .out

; -----------------------------------------------------------------------------
; int httpasm_ocsp_response_read(httpasm_ocsp_response *response, const uint8_t *der, size_t length)
;   An OCSPResponse's DER (der[0..length), one element exactly): see this file's header. response is
;   written whole (zeros) first; on 0 it holds pointers into der. Returns 0, or -1 (response's
;   fields then unspecified). r14 and r15 walk an element's contents (the certs' SEQUENCE, the
;   responder's [n]). Frame: four elements, a walk's cursor and end, os_extensions' block, a
;   single response and a certificate read along the way.
; -----------------------------------------------------------------------------
RR_E1       equ 0                           ; OCSPResponse, then BasicOCSPResponse
RR_E2       equ 32                          ; a field; tbsResponseData (kept: its contents read last)
RR_E3       equ 64                          ; a field
RR_E4       equ 96                          ; an element inside a field
RR_CURSOR   equ 128                         ; a walk: the certificates, the single responses
RR_END      equ 136
RR_X        equ 144                         ; os_extensions' block (OX_SIZE)
RR_SINGLE   equ RR_X + OX_SIZE              ; an httpasm_ocsp_single (96)
RR_CERT     equ RR_SINGLE + httpasm_ocsp_single_size        ; an httpasm_certificate (152)
RR_FRAME    equ RR_CERT + httpasm_certificate_size + 8      ; (424: 8 mod 16 - rsp 16-aligned)
    times -(RR_FRAME % 16 != 8) db 0

global httpasm_ocsp_response_read:function (httpasm_ocsp_response_read.end - httpasm_ocsp_response_read)
align 16
httpasm_ocsp_response_read:
    OS_PROLOGUE RR_FRAME
    mov     rbx, rdi                        ; the response
    mov     r12, rsi
    lea     r13, [rsi + rdx]
    mov     r14, rdx
    mov     rdi, rbx
    mov     ecx, httpasm_ocsp_response_size / 8
    xor     eax, eax
    rep     stosq
    ; OCSPResponse ::= SEQUENCE { responseStatus, responseBytes [0] EXPLICIT ResponseBytes OPTIONAL }
    OS_READ [rbp + RR_E1], r12, r13
    cmp     [rbp + RR_E1 + httpasm_asn1.length], r14
    jne     .bad                            ; one element, the whole input
    cmp     dword [rbp + RR_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    mov     r12, [rbp + RR_E1 + httpasm_asn1.content]
    mov     r13, [rbp + RR_E1 + httpasm_asn1.content_length]
    add     r13, r12
    ; responseStatus OCSPResponseStatus ::= ENUMERATED: 0-3, 5, 6 (4 is not used)
    OS_READ [rbp + RR_E2], r12, r13
    cmp     dword [rbp + RR_E2 + httpasm_asn1.tag], HTTPASM_ASN1_ENUMERATED
    jne     .bad
    cmp     qword [rbp + RR_E2 + httpasm_asn1.content_length], 1
    jne     .bad                            ; (the reader checked DER's fewest octets)
    mov     rax, [rbp + RR_E2 + httpasm_asn1.content]
    movzx   eax, byte [rax]
    cmp     eax, HTTPASM_OCSP_UNAUTHORIZED
    ja      .bad                            ; (and the negative ones: 0x80 and up)
    cmp     eax, 4
    je      .bad
    mov     [rbx + httpasm_ocsp_response.status], eax
    add     r12, [rbp + RR_E2 + httpasm_asn1.length]
    test    eax, eax
    jnz     .unsuccessful
    ; ---- successful: responseBytes [0] EXPLICIT ResponseBytes, the rest of it
    OS_READ [rbp + RR_E2], r12, r13
    cmp     dword [rbp + RR_E2 + httpasm_asn1.tag], HTTPASM_ASN1_CONTEXT | HTTPASM_ASN1_CONSTRUCTED | 0
    jne     .bad
    add     r12, [rbp + RR_E2 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad
    ; ResponseBytes ::= SEQUENCE { responseType OBJECT IDENTIFIER, response OCTET STRING }, [0]'s one
    mov     r12, [rbp + RR_E2 + httpasm_asn1.content]
    mov     r13, [rbp + RR_E2 + httpasm_asn1.content_length]
    add     r13, r12
    OS_READ [rbp + RR_E3], r12, r13
    cmp     dword [rbp + RR_E3 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    add     r12, [rbp + RR_E3 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad
    mov     r12, [rbp + RR_E3 + httpasm_asn1.content]
    mov     r13, [rbp + RR_E3 + httpasm_asn1.content_length]
    add     r13, r12
    OS_READ [rbp + RR_E4], r12, r13
    cmp     dword [rbp + RR_E4 + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    OS_ARC  rbp + RR_E4, OS_ARC_BASIC
    jne     .bad                            ; another responseType: the library reads id-pkix-ocsp-basic alone
    add     r12, [rbp + RR_E4 + httpasm_asn1.length]
    OS_READ [rbp + RR_E4], r12, r13
    cmp     dword [rbp + RR_E4 + httpasm_asn1.tag], HTTPASM_ASN1_OCTET_STRING
    jne     .bad
    add     r12, [rbp + RR_E4 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad
    ; ---- BasicOCSPResponse: the OCTET STRING's contents exactly (6960 4.2.1: its DER encoding)
    mov     r12, [rbp + RR_E4 + httpasm_asn1.content]
    mov     r13, [rbp + RR_E4 + httpasm_asn1.content_length]
    add     r13, r12
    OS_READ [rbp + RR_E1], r12, r13
    cmp     dword [rbp + RR_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    add     r12, [rbp + RR_E1 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad
    mov     r12, [rbp + RR_E1 + httpasm_asn1.content]
    mov     r13, [rbp + RR_E1 + httpasm_asn1.content_length]
    add     r13, r12
    ; tbsResponseData: kept whole (what the signature covers), its contents read after the rest
    OS_READ [rbp + RR_E2], r12, r13
    cmp     dword [rbp + RR_E2 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    mov     [rbx + httpasm_ocsp_response.tbs], r12          ; (read at r12: whole from there)
    mov     rax, [rbp + RR_E2 + httpasm_asn1.length]
    mov     [rbx + httpasm_ocsp_response.tbs_length], rax
    add     r12, rax
    ; signatureAlgorithm: kept whole (judged when the signature is verified)
    OS_READ [rbp + RR_E3], r12, r13
    cmp     dword [rbp + RR_E3 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    mov     [rbx + httpasm_ocsp_response.signature_algorithm], r12
    mov     rax, [rbp + RR_E3 + httpasm_asn1.length]
    mov     [rbx + httpasm_ocsp_response.signature_algorithm_length], rax
    add     r12, rax
    ; signature BIT STRING: whole octets
    OS_READ [rbp + RR_E3], r12, r13
    cmp     dword [rbp + RR_E3 + httpasm_asn1.tag], HTTPASM_ASN1_BIT_STRING
    jne     .bad
    mov     rsi, [rbp + RR_E3 + httpasm_asn1.content]
    cmp     byte [rsi], 0
    jne     .bad                            ; a signature is whole octets
    inc     rsi
    mov     [rbx + httpasm_ocsp_response.signature], rsi
    mov     rax, [rbp + RR_E3 + httpasm_asn1.content_length]
    dec     rax
    mov     [rbx + httpasm_ocsp_response.signature_length], rax
    add     r12, [rbp + RR_E3 + httpasm_asn1.length]
    cmp     r12, r13
    je      .data
    ; certs [0] EXPLICIT SEQUENCE OF Certificate OPTIONAL, the last field
    OS_READ [rbp + RR_E3], r12, r13
    cmp     dword [rbp + RR_E3 + httpasm_asn1.tag], HTTPASM_ASN1_CONTEXT | HTTPASM_ASN1_CONSTRUCTED | 0
    jne     .bad
    add     r12, [rbp + RR_E3 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad                            ; nothing after the certificates
    mov     r14, [rbp + RR_E3 + httpasm_asn1.content]
    mov     r15, [rbp + RR_E3 + httpasm_asn1.content_length]
    add     r15, r14
    OS_READ [rbp + RR_E4], r14, r15
    cmp     dword [rbp + RR_E4 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    add     r14, [rbp + RR_E4 + httpasm_asn1.length]
    cmp     r14, r15
    jne     .bad                            ; [0] holds the one SEQUENCE OF
    mov     rax, [rbp + RR_E4 + httpasm_asn1.content]
    mov     [rbx + httpasm_ocsp_response.certs], rax
    mov     [rbp + RR_CURSOR], rax
    mov     rcx, [rbp + RR_E4 + httpasm_asn1.content_length]
    mov     [rbx + httpasm_ocsp_response.certs_length], rcx
    add     rax, rcx
    mov     [rbp + RR_END], rax
.certificate:
    ; each Certificate one element, read whole (a responder's certificate is judged by path
    ; validation; one that does not even read refuses the message, as a CRL's bad entry does)
    mov     r14, [rbp + RR_CURSOR]
    cmp     r14, [rbp + RR_END]
    jae     .data
    OS_READ [rbp + RR_E4], r14, [rbp + RR_END]
    lea     rdi, [rbp + RR_CERT]
    mov     rsi, r14
    mov     rdx, [rbp + RR_E4 + httpasm_asn1.length]
    call    httpasm_certificate_read
    test    eax, eax
    jnz     .bad
    mov     rax, [rbp + RR_E4 + httpasm_asn1.length]
    add     [rbp + RR_CURSOR], rax
    inc     dword [rbx + httpasm_ocsp_response.certificates]
    jmp     .certificate
.data:
    ; ---- ResponseData (4.2.1)
    mov     r12, [rbp + RR_E2 + httpasm_asn1.content]
    mov     r13, [rbp + RR_E2 + httpasm_asn1.content_length]
    add     r13, r12
    OS_READ [rbp + RR_E3], r12, r13
    ; version [0] EXPLICIT Version DEFAULT v1: absent - DER leaves the default out, and v1 is the
    ; only version (4.2.2.3)
    mov     eax, [rbp + RR_E3 + httpasm_asn1.tag]
    cmp     eax, HTTPASM_ASN1_CONTEXT | HTTPASM_ASN1_CONSTRUCTED | 0
    je      .bad
    ; responderID ResponderID ::= CHOICE { byName [1] Name, byKey [2] KeyHash } (EXPLICIT tags)
    mov     r14, [rbp + RR_E3 + httpasm_asn1.content]
    mov     r15, [rbp + RR_E3 + httpasm_asn1.content_length]
    add     r15, r14
    cmp     eax, HTTPASM_ASN1_CONTEXT | HTTPASM_ASN1_CONSTRUCTED | 1
    je      .by_name
    cmp     eax, HTTPASM_ASN1_CONTEXT | HTTPASM_ASN1_CONSTRUCTED | 2
    jne     .bad
    ; byKey: KeyHash ::= OCTET STRING, SHA-1's 20 octets, the [2]'s one element
    OS_READ [rbp + RR_E4], r14, r15
    cmp     dword [rbp + RR_E4 + httpasm_asn1.tag], HTTPASM_ASN1_OCTET_STRING
    jne     .bad
    add     r14, [rbp + RR_E4 + httpasm_asn1.length]
    cmp     r14, r15
    jne     .bad
    cmp     qword [rbp + RR_E4 + httpasm_asn1.content_length], OS_KEY_HASH
    jne     .bad
    mov     rax, [rbp + RR_E4 + httpasm_asn1.content]
    mov     [rbx + httpasm_ocsp_response.responder], rax
    mov     qword [rbx + httpasm_ocsp_response.responder_length], OS_KEY_HASH
    mov     dword [rbx + httpasm_ocsp_response.responder_kind], HTTPASM_OCSP_BY_KEY
    jmp     .responder
.by_name:
    ; byName: a Name (asn1/x500.asm's rules), the [1]'s one element, kept whole
    OS_READ [rbp + RR_E4], r14, r15
    cmp     dword [rbp + RR_E4 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    mov     rax, [rbp + RR_E4 + httpasm_asn1.length]
    mov     [rbx + httpasm_ocsp_response.responder], r14
    mov     [rbx + httpasm_ocsp_response.responder_length], rax
    add     rax, r14
    cmp     rax, r15
    jne     .bad
    mov     rdi, r14
    mov     rsi, [rbp + RR_E4 + httpasm_asn1.length]
    call    ha_name_check
    test    eax, eax
    jnz     .bad
    mov     dword [rbx + httpasm_ocsp_response.responder_kind], HTTPASM_OCSP_BY_NAME
.responder:
    add     r12, [rbp + RR_E3 + httpasm_asn1.length]
    ; producedAt GeneralizedTime
    OS_READ [rbp + RR_E3], r12, r13
    cmp     dword [rbp + RR_E3 + httpasm_asn1.tag], HTTPASM_ASN1_GENERALIZED_TIME
    jne     .bad
    lea     rdi, [rbp + RR_E3]
    call    ha_x509_time
    jc      .bad
    mov     [rbx + httpasm_ocsp_response.produced_at], rax
    add     r12, [rbp + RR_E3 + httpasm_asn1.length]
    ; responses SEQUENCE OF SingleResponse: each read, counted (none is possible: it serves none)
    OS_READ [rbp + RR_E3], r12, r13
    cmp     dword [rbp + RR_E3 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    add     r12, [rbp + RR_E3 + httpasm_asn1.length]
    mov     rax, [rbp + RR_E3 + httpasm_asn1.content]
    mov     [rbx + httpasm_ocsp_response.responses], rax
    mov     [rbp + RR_CURSOR], rax
    mov     rcx, [rbp + RR_E3 + httpasm_asn1.content_length]
    mov     [rbx + httpasm_ocsp_response.responses_length], rcx
    add     rax, rcx
    mov     [rbp + RR_END], rax
.single:
    mov     rsi, [rbp + RR_CURSOR]
    cmp     rsi, [rbp + RR_END]
    jae     .singles
    lea     rdi, [rbp + RR_SINGLE]
    mov     rdx, [rbp + RR_END]
    call    os_single
    test    rax, rax
    js      .bad
    add     [rbp + RR_CURSOR], rax
    inc     qword [rbx + httpasm_ocsp_response.single_responses]
    mov     eax, [rbp + RR_SINGLE + httpasm_ocsp_single.unknown_critical]
    add     [rbx + httpasm_ocsp_response.single_unknown_critical], eax
    jmp     .single
.singles:
    cmp     r12, r13
    je      .read
    ; responseExtensions [1] EXPLICIT Extensions OPTIONAL, the last field: the nonce read
    OS_READ [rbp + RR_E3], r12, r13
    cmp     dword [rbp + RR_E3 + httpasm_asn1.tag], HTTPASM_ASN1_CONTEXT | HTTPASM_ASN1_CONSTRUCTED | 1
    jne     .bad
    add     r12, [rbp + RR_E3 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad                            ; nothing after the extensions
    mov     rdi, [rbp + RR_E3 + httpasm_asn1.content]
    mov     rsi, [rbp + RR_E3 + httpasm_asn1.content_length]
    add     rsi, rdi
    lea     rdx, [rbp + RR_X]
    mov     ecx, 1                          ; the nonce recognized
    call    os_extensions
    test    eax, eax
    jnz     .bad
    mov     eax, [rbp + RR_X + OX_UNKNOWN]
    mov     [rbx + httpasm_ocsp_response.unknown], eax
    mov     eax, [rbp + RR_X + OX_CRITICAL]
    mov     [rbx + httpasm_ocsp_response.unknown_critical], eax
    mov     rax, [rbp + RR_X + OX_NONCE]
    test    rax, rax
    jz      .read
    mov     [rbx + httpasm_ocsp_response.nonce], rax
    mov     rax, [rbp + RR_X + OX_NONCE_LENGTH]
    mov     [rbx + httpasm_ocsp_response.nonce_length], rax
    or      dword [rbx + httpasm_ocsp_response.flags], HTTPASM_OCSP_NONCE
.read:
    xor     eax, eax
.out:
    OS_EPILOGUE RR_FRAME
.unsuccessful:
    ; an error status carries no responseBytes: nothing after it
    cmp     r12, r13
    je      .read
.bad:
    mov     eax, -1
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; void httpasm_ocsp_cursor_init(httpasm_ocsp_cursor *cursor, const httpasm_ocsp_response *response)
;   A cursor at the response's first single response (none for a response of none, or one whose
;   status is not successful: its responses' fields are zeros).
; -----------------------------------------------------------------------------
global httpasm_ocsp_cursor_init:function (httpasm_ocsp_cursor_init.end - httpasm_ocsp_cursor_init)
align 16
httpasm_ocsp_cursor_init:
    mov     rax, [rsi + httpasm_ocsp_response.responses]
    mov     [rdi + httpasm_ocsp_cursor.next], rax
    add     rax, [rsi + httpasm_ocsp_response.responses_length]
    mov     [rdi + httpasm_ocsp_cursor.end], rax
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_ocsp_next(httpasm_ocsp_cursor *cursor, httpasm_ocsp_single *single)
;   The cursor's next single response into single, the cursor past it. Returns 1 for a single
;   response, 0 at the end (single untouched), -1 when the octets are no single response (a cursor
;   no read response started: httpasm_ocsp_response_read refuses such a response). Frame: alignment
;   only.
; -----------------------------------------------------------------------------
global httpasm_ocsp_next:function (httpasm_ocsp_next.end - httpasm_ocsp_next)
align 16
httpasm_ocsp_next:
    push    rbx
    push    r12
    sub     rsp, 8                          ; (two pushes and 8: rsp 16-aligned at the call)
    mov     rbx, rdi                        ; the cursor
    mov     r12, rsi                        ; the single response
    mov     rsi, [rbx + httpasm_ocsp_cursor.next]
    xor     eax, eax
    cmp     rsi, [rbx + httpasm_ocsp_cursor.end]
    jae     .out                            ; the end: 0
    mov     rdi, r12
    mov     rdx, [rbx + httpasm_ocsp_cursor.end]
    call    os_single
    test    rax, rax
    js      .bad
    add     [rbx + httpasm_ocsp_cursor.next], rax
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

; -----------------------------------------------------------------------------
; ha_ocsp_digest: edi = HTTPASM_HASH_SHA1, _SHA256, _SHA384 or _SHA512, rsi = the data, rdx = its
;   octets, rcx = room for the digest (64 octets) -> eax = the digest's octets (20, 32, 48, 64),
;   or 0 for another hash code (nothing written). A CertID's hashes (6960 4.1.1) and byKey's
;   SHA-1 (4.2.1) - asn1/revocation.asm's matcher and this file's request writer. Hidden: the
;   library's alone. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_ocsp_digest:function hidden (ha_ocsp_digest.end - ha_ocsp_digest)
align 16
ha_ocsp_digest:
    push    rbx                             ; (one push: rsp 16-aligned at the calls)
    mov     ebx, edi
    mov     rdi, rsi                        ; (data, n, digest)
    mov     rsi, rdx
    mov     rdx, rcx
    cmp     ebx, HTTPASM_HASH_SHA1
    je      .sha1
    cmp     ebx, HTTPASM_HASH_SHA256
    je      .sha256
    cmp     ebx, HTTPASM_HASH_SHA384
    je      .sha384
    cmp     ebx, HTTPASM_HASH_SHA512
    je      .sha512
    xor     eax, eax                        ; another: no digest
    pop     rbx
    ret
.sha1:
    call    httpasm_sha1
    mov     eax, 20
    pop     rbx
    ret
.sha256:
    call    httpasm_sha256
    mov     eax, 32
    pop     rbx
    ret
.sha384:
    call    httpasm_sha384
    mov     eax, 48
    pop     rbx
    ret
.sha512:
    call    httpasm_sha512
    mov     eax, 64
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_key_bits: rdi = a SubjectPublicKeyInfo's whole DER (exactly), rsi = its octets -> rax = its
;   subjectPublicKey's bits (the BIT STRING's contents past the unused-bits octet), rdx = their
;   octets; rax = rdx = 0 when it is not SEQUENCE { AlgorithmIdentifier SEQUENCE, BIT STRING }
;   exactly. What a CertID's issuerKeyHash and byKey's KeyHash hash (6960 4.1.1, 4.2.1). Hidden:
;   the library's alone. Frame: two elements. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
KB_E1       equ 0
KB_E2       equ 32
KB_FRAME    equ 72                          ; (8 mod 16 - rsp 16-aligned)

global ha_key_bits:function hidden (ha_key_bits.end - ha_key_bits)
align 16
ha_key_bits:
    OS_PROLOGUE KB_FRAME
    mov     r12, rdi
    lea     r13, [rdi + rsi]
    OS_READ [rbp + KB_E1], r12, r13
    mov     rax, [rbp + KB_E1 + httpasm_asn1.length]
    add     rax, r12
    cmp     rax, r13
    jne     .bad                            ; one element, the whole input
    cmp     dword [rbp + KB_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    mov     r12, [rbp + KB_E1 + httpasm_asn1.content]
    mov     r13, [rbp + KB_E1 + httpasm_asn1.content_length]
    add     r13, r12
    OS_READ [rbp + KB_E2], r12, r13         ; algorithm
    cmp     dword [rbp + KB_E2 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    add     r12, [rbp + KB_E2 + httpasm_asn1.length]
    OS_READ [rbp + KB_E2], r12, r13         ; subjectPublicKey
    cmp     dword [rbp + KB_E2 + httpasm_asn1.tag], HTTPASM_ASN1_BIT_STRING
    jne     .bad
    add     r12, [rbp + KB_E2 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad                            ; nothing after the key
    mov     rax, [rbp + KB_E2 + httpasm_asn1.content]
    mov     rdx, [rbp + KB_E2 + httpasm_asn1.content_length]
    inc     rax                             ; past the unused-bits octet (a BIT STRING's first,
    dec     rdx                             ; there under DER: the reader takes none without it)
.out:
    OS_EPILOGUE KB_FRAME
.bad:
    xor     eax, eax
    xor     edx, edx
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_ocsp_request_write(uint8_t *out, size_t capacity,
;                                    const httpasm_certificate *certificate,
;                                    const httpasm_certificate *issuer, uint32_t hash,
;                                    const uint8_t *nonce, size_t nonce_length)
;   The OCSPRequest RFC 9919 3.1 profiles (httpasm.h): OCSPRequest { TBSRequest { requestList {
;   Request { CertID } }, requestExtensions [2] { Extension { id-pkix-ocsp-nonce, OCTET STRING {
;   Nonce } } } OPTIONAL } }, written back to front by asn1/der.asm's writer at the end of out, then
;   moved to its start. Returns its octets; -1 for a hash other than SHA-256 or SHA-1, a nonce past
;   128 octets or NULL with a length, or an issuer whose spki is no SubjectPublicKeyInfo; -2 when
;   the writer refused - capacity too small (the inputs are read certificates: nothing else breaks
;   a wrap's DER). Frame: the writer, the two digests, the two marks, the arguments kept.
;   Registers: rbx = certificate, r12 = issuer, r13d = hash, r14 = nonce, r15 = nonce_length.
; -----------------------------------------------------------------------------
RW_DER      equ 0                           ; httpasm_der (32)
RW_NAME     equ 32                          ; issuerNameHash (32 at most: SHA-256)
RW_KEY      equ 64                          ; issuerKeyHash
RW_DIGEST   equ 96                          ; the digests' octets
RW_ALG      equ 104                         ; the hashAlgorithm's DER, whole
RW_ALG_LEN  equ 112
RW_MARK0    equ 120                         ; the end: OCSPRequest's, TBSRequest's, the extensions'
RW_MARK1    equ 128                         ; past requestExtensions: requestList's and CertID's
RW_OUT      equ 136
RW_CAP      equ 144
RW_FRAME    equ 152                         ; (8 mod 16 - rsp 16-aligned)
    times -(RW_FRAME % 16 != 8) db 0
RW_ARG_NONCE_LENGTH equ RW_FRAME + 56       ; the 7th argument: six pushes, the return address

global httpasm_ocsp_request_write:function (httpasm_ocsp_request_write.end - httpasm_ocsp_request_write)
align 16
httpasm_ocsp_request_write:
    OS_PROLOGUE RW_FRAME
    mov     [rbp + RW_OUT], rdi
    mov     [rbp + RW_CAP], rsi
    mov     rbx, rdx                        ; certificate
    mov     r12, rcx                        ; issuer
    mov     r13d, r8d                       ; hash
    mov     r14, r9                         ; nonce
    mov     r15, [rbp + RW_ARG_NONCE_LENGTH]
    ; ---- the arguments: a hash 9919 3.1.1 names, a nonce RFC 9654 2.1 allows
    lea     rax, [rel os_sha256_id]
    mov     ecx, OS_SHA256_ID_LEN
    cmp     r13d, HTTPASM_HASH_SHA256
    je      .hash
    lea     rax, [rel os_sha1_id]
    mov     ecx, OS_SHA1_ID_LEN
    cmp     r13d, HTTPASM_HASH_SHA1
    jne     .refused
.hash:
    mov     [rbp + RW_ALG], rax
    mov     [rbp + RW_ALG_LEN], rcx
    cmp     r15, OS_NONCE_MAX
    ja      .refused
    test    r15, r15
    jz      .digests
    test    r14, r14
    jz      .refused                        ; a length with no octets
.digests:
    ; ---- issuerNameHash: the hash of the certificate's issuer field, its DER as the certificate
    ; holds it; issuerKeyHash: of the issuer key's subjectPublicKey bits (6960 4.1.1)
    mov     rdi, [r12 + httpasm_certificate.spki]
    mov     rsi, [r12 + httpasm_certificate.spki_length]
    call    ha_key_bits
    test    rax, rax
    jz      .refused                        ; no SubjectPublicKeyInfo
    mov     edi, r13d
    mov     rsi, rax
    ; (rdx: the bits' octets)
    lea     rcx, [rbp + RW_KEY]
    call    ha_ocsp_digest
    mov     edi, r13d
    mov     rsi, [rbx + httpasm_certificate.issuer]
    mov     rdx, [rbx + httpasm_certificate.issuer_length]
    lea     rcx, [rbp + RW_NAME]
    call    ha_ocsp_digest
    mov     [rbp + RW_DIGEST], rax
    ; ---- the writer, at out's end; every element written last to first
    lea     rdi, [rbp + RW_DER]
    mov     rsi, [rbp + RW_OUT]
    mov     rdx, [rbp + RW_CAP]
    call    httpasm_der_init
    lea     rdi, [rbp + RW_DER]
    call    httpasm_der_mark
    mov     [rbp + RW_MARK0], rax           ; every structure that ends where the request ends
    test    r15, r15
    jz      .request
    ; requestExtensions [2] EXPLICIT Extensions { Extension { extnID, extnValue OCTET STRING {
    ; Nonce } } }: one wrap a level, each over everything since the end
    lea     rdi, [rbp + RW_DER]
    mov     rsi, r14
    mov     rdx, r15
    call    httpasm_der_octet_string        ; Nonce ::= OCTET STRING
    lea     rdi, [rbp + RW_DER]
    mov     esi, HTTPASM_ASN1_OCTET_STRING
    mov     rdx, [rbp + RW_MARK0]
    call    httpasm_der_wrap                ; extnValue
    lea     rdi, [rbp + RW_DER]
    lea     rsi, [rel os_nonce_oid]
    mov     edx, OS_NONCE_OID_LEN
    call    httpasm_der_raw                 ; extnID (critical left out: FALSE, its DEFAULT)
    lea     rdi, [rbp + RW_DER]
    mov     esi, HTTPASM_ASN1_SEQUENCE
    mov     rdx, [rbp + RW_MARK0]
    call    httpasm_der_wrap                ; Extension
    lea     rdi, [rbp + RW_DER]
    mov     esi, HTTPASM_ASN1_SEQUENCE
    mov     rdx, [rbp + RW_MARK0]
    call    httpasm_der_wrap                ; Extensions
    lea     rdi, [rbp + RW_DER]
    mov     esi, HTTPASM_ASN1_CONTEXT | HTTPASM_ASN1_CONSTRUCTED | 2
    mov     rdx, [rbp + RW_MARK0]
    call    httpasm_der_wrap                ; requestExtensions [2] EXPLICIT
.request:
    lea     rdi, [rbp + RW_DER]
    call    httpasm_der_mark
    mov     [rbp + RW_MARK1], rax           ; requestList's end, and its Request's and CertID's
    ; CertID { hashAlgorithm, issuerNameHash, issuerKeyHash, serialNumber }: the serial's contents
    ; as the certificate holds them (any sign: an INTEGER around them)
    lea     rdi, [rbp + RW_DER]
    mov     rsi, [rbx + httpasm_certificate.serial]
    mov     rdx, [rbx + httpasm_certificate.serial_length]
    call    httpasm_der_raw
    lea     rdi, [rbp + RW_DER]
    mov     esi, HTTPASM_ASN1_INTEGER
    mov     rdx, [rbp + RW_MARK1]
    call    httpasm_der_wrap                ; serialNumber
    lea     rdi, [rbp + RW_DER]
    lea     rsi, [rbp + RW_KEY]
    mov     rdx, [rbp + RW_DIGEST]
    call    httpasm_der_octet_string        ; issuerKeyHash
    lea     rdi, [rbp + RW_DER]
    lea     rsi, [rbp + RW_NAME]
    mov     rdx, [rbp + RW_DIGEST]
    call    httpasm_der_octet_string        ; issuerNameHash
    lea     rdi, [rbp + RW_DER]
    mov     rsi, [rbp + RW_ALG]
    mov     rdx, [rbp + RW_ALG_LEN]
    call    httpasm_der_raw                 ; hashAlgorithm
    lea     rdi, [rbp + RW_DER]
    mov     esi, HTTPASM_ASN1_SEQUENCE
    mov     rdx, [rbp + RW_MARK1]
    call    httpasm_der_wrap                ; CertID
    lea     rdi, [rbp + RW_DER]
    mov     esi, HTTPASM_ASN1_SEQUENCE
    mov     rdx, [rbp + RW_MARK1]
    call    httpasm_der_wrap                ; Request (no singleRequestExtensions: 9919 3.1.1)
    lea     rdi, [rbp + RW_DER]
    mov     esi, HTTPASM_ASN1_SEQUENCE
    mov     rdx, [rbp + RW_MARK1]
    call    httpasm_der_wrap                ; requestList: one Request (9919 3.1.1)
    lea     rdi, [rbp + RW_DER]
    mov     esi, HTTPASM_ASN1_SEQUENCE
    mov     rdx, [rbp + RW_MARK0]
    call    httpasm_der_wrap                ; TBSRequest (version DEFAULT v1 left out, no requestorName)
    lea     rdi, [rbp + RW_DER]
    mov     esi, HTTPASM_ASN1_SEQUENCE
    mov     rdx, [rbp + RW_MARK0]
    call    httpasm_der_wrap                ; OCSPRequest (unsigned: 9919 3.1.2)
    lea     rdi, [rbp + RW_DER]
    lea     rsi, [rbp + RW_ALG]             ; (the encoding's first octet, into a slot done with)
    call    httpasm_der_result
    test    rax, rax
    js      .room                           ; a write refused: no room (the sticky failure)
    ; to out's start: a move down within out, forward (the source lies above the destination, so
    ; no octet is overwritten before it is read)
    mov     rdi, [rbp + RW_OUT]
    mov     rsi, [rbp + RW_ALG]
    mov     rcx, rax
    rep     movsb
.out:
    OS_EPILOGUE RW_FRAME
.refused:
    mov     rax, -1
    jmp     .out
.room:
    mov     rax, -2
    jmp     .out
.end:
