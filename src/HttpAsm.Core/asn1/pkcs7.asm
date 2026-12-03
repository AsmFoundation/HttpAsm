; =============================================================================
; asn1/pkcs7.asm - a certs-only CMS message's certificates (M3 step 7d): what an authority
; information access' caIssuers may hold besides one DER certificate (RFC 5280 4.2.2.1: "a
; collection of certificates in a BER or DER encoded 'certs-only' CMS message as specified in
; [RFC2797]") - RFC 5652's SignedData without a signer (the ".p7c" CAs publish), in its ContentInfo:
;   ContentInfo ::= SEQUENCE { contentType id-signedData, content [0] EXPLICIT SignedData }
;   SignedData ::= SEQUENCE { version CMSVersion, digestAlgorithms SET OF ..., encapContentInfo
;     SEQUENCE { eContentType OBJECT IDENTIFIER, eContent [0] EXPLICIT OCTET STRING OPTIONAL },
;     certificates [0] IMPLICIT CertificateSet OPTIONAL, crls [1] IMPLICIT ... OPTIONAL,
;     signerInfos SET OF SignerInfo }
;   CertificateSet ::= SET OF CertificateChoices; CertificateChoices ::= CHOICE { certificate
;     Certificate, extendedCertificate [0], v1AttrCert [1], v2AttrCert [2], other [3] }
; Read under BER (the sender's choice: indefinite lengths too, every element's own rules) as far
; as it carries certificates: the content type signedData, its version an INTEGER of 0 to 5 (5.1),
; digestAlgorithms and signerInfos SETs, encapContentInfo a SEQUENCE whose first element is an
; OBJECT IDENTIFIER, the optional fields in their order and of their tags, nothing after
; signerInfos, nothing after the ContentInfo, every member of the CertificateSet an element. The
; SETs' members are not read: nothing in them is acted on - no signature is verified here, a
; certs-only message has none, and the certificates are judged where they are used (path building
; validates every one it takes). Each CertificateChoices that is a Certificate (a universal
; SEQUENCE) and reads whole as DER (httpasm_certificate_read: a signature covers DER octets, so a
; certificate encoded otherwise could never be validated) is one of the answer's certificates, in
; the set's order; the others - attribute certificates, a certificate that does not read - are
; passed over. Certificates are public: nothing is constant time. No allocation.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "asn1/pbe.inc"

extern ha_asn1_read                         ; asn1/asn1.asm
extern ha_pkcs_oid                          ; asn1/pbe.asm
extern httpasm_certificate_read             ; asn1/x509.asm

P7_CONTEXT_0    equ HTTPASM_ASN1_CONTEXT | HTTPASM_ASN1_CONSTRUCTED      ; [0], constructed
P7_CONTEXT_1    equ HTTPASM_ASN1_CONTEXT | HTTPASM_ASN1_CONSTRUCTED | 1  ; [1], constructed

; P7_READ slot, cursor, end: the BER element at cursor (before end) read into slot; a jump to the
; enclosing function's .bad when none is there. Clobbers the caller-saved registers.
%macro P7_READ 3
    lea     rdi, %1
    mov     rsi, %2
    mov     rdx, %3
    sub     rdx, rsi
    mov     ecx, HTTPASM_ASN1_BER
    mov     r8d, PB_DEPTH
    call    ha_asn1_read
    test    eax, eax
    jnz     .bad
%endmacro

; P7_END slot: rax = the end of the element's contents.
%macro P7_END 1
    mov     rax, [%1 + httpasm_asn1.content]
    add     rax, [%1 + httpasm_asn1.content_length]
%endmacro

section .text

; -----------------------------------------------------------------------------
; int64_t httpasm_pkcs7_certificates(const uint8_t *in, size_t length,
;                                    const uint8_t **certificates, size_t *lengths, size_t capacity)
;   The certificates of the certs-only CMS message in[0..length) (this file's header), the input
;   one ContentInfo exactly: the first capacity of them written to certificates[] and lengths[]
;   (each one's whole DER, pointers into in; the arrays may be NULL with capacity 0, to count).
;   Returns how many it holds, whatever capacity is; -1 when the message is malformed, nothing
;   written then (the structure and every member of the set are read before the first certificate
;   is). A message without a certificates field, or whose Certificates none read, holds 0.
; Frame: two httpasm_asn1 slots, the set's bounds, the room, a member's bounds, and an
;   httpasm_certificate (each Certificate read into it).
; -----------------------------------------------------------------------------
P7_A        equ 0                           ; httpasm_asn1 (32)
P7_B        equ 32                          ; httpasm_asn1 (32)
P7_SET      equ 64                          ; the CertificateSet's contents (0 without one)
P7_SET_END  equ 72                          ; their end
P7_ROOM     equ 80                          ; capacity
P7_START    equ 88                          ; a member's start, across httpasm_certificate_read
P7_LENGTH   equ 96                          ; its length
P7_CERT     equ 104                         ; httpasm_certificate
P7_FRAME    equ (P7_CERT + httpasm_certificate_size + 15) / 16 * 16 + 8   ; 6 pushes: 8 mod 16

global httpasm_pkcs7_certificates:function (httpasm_pkcs7_certificates.end - httpasm_pkcs7_certificates)
align 16
httpasm_pkcs7_certificates:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, P7_FRAME
    mov     rbp, rsp
    mov     r12, rdx                        ; certificates[]
    mov     r13, rcx                        ; lengths[]
    mov     [rbp + P7_ROOM], r8
    mov     r14, rdi                        ; the cursor
    lea     r15, [rdi + rsi]                ; the input's end
    mov     rbx, rsi                        ; (its length, until the ContentInfo is read)
    ; ---- ContentInfo ::= SEQUENCE { contentType, content [0] EXPLICIT }, the input exactly
    P7_READ [rbp + P7_A], r14, r15
    cmp     [rbp + P7_A + httpasm_asn1.length], rbx
    jne     .bad
    cmp     dword [rbp + P7_A + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    P7_END  rbp + P7_A
    mov     r15, rax
    mov     r14, [rbp + P7_A + httpasm_asn1.content]
    P7_READ [rbp + P7_B], r14, r15
    add     r14, [rbp + P7_B + httpasm_asn1.length]
    cmp     dword [rbp + P7_B + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    lea     rdi, [rbp + P7_B]
    call    ha_pkcs_oid
    cmp     eax, PKCS_SIGNED_DATA
    jne     .bad                            ; another content type: no certificates here
    P7_READ [rbp + P7_A], r14, r15
    add     r14, [rbp + P7_A + httpasm_asn1.length]
    cmp     r14, r15
    jne     .bad                            ; nothing after content
    cmp     dword [rbp + P7_A + httpasm_asn1.tag], P7_CONTEXT_0
    jne     .bad
    ; ---- SignedData ::= SEQUENCE, content's one element
    P7_END  rbp + P7_A
    mov     r15, rax
    mov     r14, [rbp + P7_A + httpasm_asn1.content]
    P7_READ [rbp + P7_B], r14, r15
    add     r14, [rbp + P7_B + httpasm_asn1.length]
    cmp     r14, r15
    jne     .bad
    cmp     dword [rbp + P7_B + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    P7_END  rbp + P7_B
    mov     r15, rax
    mov     r14, [rbp + P7_B + httpasm_asn1.content]
    ; version CMSVersion: an INTEGER of 0 to 5 (RFC 5652 5.1; INTEGER's own rules: the fewest octets)
    P7_READ [rbp + P7_A], r14, r15
    add     r14, [rbp + P7_A + httpasm_asn1.length]
    cmp     dword [rbp + P7_A + httpasm_asn1.tag], HTTPASM_ASN1_INTEGER
    jne     .bad
    cmp     qword [rbp + P7_A + httpasm_asn1.content_length], 1
    jne     .bad
    mov     rax, [rbp + P7_A + httpasm_asn1.content]
    cmp     byte [rax], 5
    ja      .bad                            ; (a negative one, 0x80 and up, too)
    ; digestAlgorithms SET OF (its members not read)
    P7_READ [rbp + P7_A], r14, r15
    add     r14, [rbp + P7_A + httpasm_asn1.length]
    cmp     dword [rbp + P7_A + httpasm_asn1.tag], HTTPASM_ASN1_SET
    jne     .bad
    ; encapContentInfo SEQUENCE { eContentType OBJECT IDENTIFIER, eContent [0] OPTIONAL }
    P7_READ [rbp + P7_A], r14, r15
    add     r14, [rbp + P7_A + httpasm_asn1.length]
    cmp     dword [rbp + P7_A + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    P7_END  rbp + P7_A
    mov     rbx, rax
    mov     rax, [rbp + P7_A + httpasm_asn1.content]
    P7_READ [rbp + P7_B], rax, rbx
    cmp     dword [rbp + P7_B + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    ; certificates [0] IMPLICIT CertificateSet OPTIONAL
    xor     eax, eax
    mov     [rbp + P7_SET], rax
    mov     [rbp + P7_SET_END], rax
    P7_READ [rbp + P7_A], r14, r15
    cmp     dword [rbp + P7_A + httpasm_asn1.tag], P7_CONTEXT_0
    jne     .crls
    add     r14, [rbp + P7_A + httpasm_asn1.length]
    mov     rax, [rbp + P7_A + httpasm_asn1.content]
    mov     [rbp + P7_SET], rax
    P7_END  rbp + P7_A
    mov     [rbp + P7_SET_END], rax
    P7_READ [rbp + P7_A], r14, r15
.crls:
    ; crls [1] IMPLICIT RevocationInfoChoices OPTIONAL (not read: a CRL is no certificate)
    cmp     dword [rbp + P7_A + httpasm_asn1.tag], P7_CONTEXT_1
    jne     .signers
    add     r14, [rbp + P7_A + httpasm_asn1.length]
    P7_READ [rbp + P7_A], r14, r15
.signers:
    ; signerInfos SET OF SignerInfo, last
    cmp     dword [rbp + P7_A + httpasm_asn1.tag], HTTPASM_ASN1_SET
    jne     .bad
    add     r14, [rbp + P7_A + httpasm_asn1.length]
    cmp     r14, r15
    jne     .bad
    ; ---- the CertificateSet, first each member read as an element (a malformed one ends the
    ; message before anything is written), then each Certificate that reads as DER kept
    mov     r14, [rbp + P7_SET]
    mov     r15, [rbp + P7_SET_END]
.check:
    cmp     r14, r15
    jae     .checked
    P7_READ [rbp + P7_A], r14, r15
    add     r14, [rbp + P7_A + httpasm_asn1.length]
    jmp     .check
.checked:
    mov     r14, [rbp + P7_SET]
    xor     ebx, ebx                        ; the certificates kept
.member:
    cmp     r14, r15
    jae     .done
    P7_READ [rbp + P7_A], r14, r15          ; (read above: never .bad here)
    mov     [rbp + P7_START], r14
    mov     rax, [rbp + P7_A + httpasm_asn1.length]
    mov     [rbp + P7_LENGTH], rax
    add     r14, rax
    cmp     dword [rbp + P7_A + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .member                         ; another CertificateChoices: passed over
    lea     rdi, [rbp + P7_CERT]
    mov     rsi, [rbp + P7_START]
    mov     rdx, [rbp + P7_LENGTH]
    call    httpasm_certificate_read
    test    eax, eax
    jnz     .member                         ; no certificate a path could use: passed over
    cmp     rbx, [rbp + P7_ROOM]
    jae     .counted                        ; past the room: counted only
    mov     rax, [rbp + P7_START]
    mov     [r12 + rbx * 8], rax
    mov     rax, [rbp + P7_LENGTH]
    mov     [r13 + rbx * 8], rax
.counted:
    inc     rbx
    jmp     .member
.done:
    mov     rax, rbx
    jmp     .out
.bad:
    mov     rax, -1
.out:
    add     rsp, P7_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:
