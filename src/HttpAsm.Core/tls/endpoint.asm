; =============================================================================
; tls/endpoint.asm - (M5's client, C5) "tls-server-end-point" (RFC 5929 4): what binds an authentication to the TLS connection it goes over, by the
; certificate that the server showed there. NTLM and Negotiate put it into their tokens, so a token that somebody in between passes on to
; the real server, over a connection of their own, does not fit the certificate that server has.
; =============================================================================
default rel
%include "httpasm_core.inc"

extern httpasm_certificate_read             ; asn1/x509.asm
extern ha_signature_digest                  ; asn1/certsig.asm: (algorithm, its octets, data, theirs, block) -> eax the hash, 0 none, < 0

section .rodata
; The signature algorithms whose hash RFC 5929 replaces by SHA-256: MD5's and SHA-1's. ha_signature_digest knows them for ones it does not
; verify, no more. Each as its AlgorithmIdentifier begins, behind the SEQUENCE's two octets: how many octets, then the OBJECT IDENTIFIER whole.
retired:
    db 11, 0x06, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x04    ; md5WithRSAEncryption, 1.2.840.113549.1.1.4
    db 11, 0x06, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05    ; sha1WithRSAEncryption, 1.2.840.113549.1.1.5
    db 9, 0x06, 7, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01                 ; ecdsa-with-SHA1, 1.2.840.10045.4.1
    db 9, 0x06, 7, 0x2A, 0x86, 0x48, 0xCE, 0x38, 0x04, 0x03                 ; id-dsa-with-sha1, 1.2.840.10040.4.3
    db 0

section .text

; -----------------------------------------------------------------------------
; int httpasm_tls_server_end_point(const uint8_t *certificate, size_t length, uint8_t out[64])
;   The hash of a certificate's whole DER that RFC 5929 4.1 chooses by the certificate's own signatureAlgorithm: that algorithm's hash, and SHA-256
;   where it is MD5 or SHA-1. (The binding's data as RFC 5929 has it; the prefix "tls-server-end-point:" is the caller's to put before it.)
;   RSASSA-PSS counts where its hash and its mask's are one, for only then does it use a single hash.
;   In: rdi = certificate, rsi = length, rdx = out. Out: eax = the octets written: 32 (SHA-256), 48 (SHA-384), 64 (SHA-512); 0, nothing
;   written: no certificate, or one for which there is no choice - signed without a hash (Ed25519, Ed448), with two, or with one that is not
;   known here (SHA-224, the SHA-512 truncations, SHA-3's; SHA-1 inside RSASSA-PSS).
;   Not constant time: a certificate is public. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
EP_CERTIFICATE      equ 0                                       ; httpasm_certificate
EP_BLOCK            equ EP_CERTIFICATE + httpasm_certificate_size   ; ha_signature_digest's: the hash's code (dword), its octets (dword), the digest (64)
EP_FRAME            equ (EP_BLOCK + 72 + 15) & ~15              ; three pushes + this: aligned for the calls
global httpasm_tls_server_end_point:function (httpasm_tls_server_end_point.end - httpasm_tls_server_end_point)
align 16
httpasm_tls_server_end_point:
    push    rbx
    push    r12
    push    r13
    sub     rsp, EP_FRAME
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, rdx
    lea     rdi, [rsp + EP_CERTIFICATE]
    mov     rsi, rbx
    mov     rdx, r12
    call    httpasm_certificate_read
    test    eax, eax
    jnz     .none
    mov     rdi, [rsp + EP_CERTIFICATE + httpasm_certificate.signature_algorithm]
    mov     rsi, [rsp + EP_CERTIFICATE + httpasm_certificate.signature_algorithm_length]
    mov     rdx, rbx
    mov     rcx, r12
    lea     r8, [rsp + EP_BLOCK]
    call    ha_signature_digest             ; the certificate hashed as its signature's own data were
    cmp     eax, -4
    je      .unverified
    test    eax, eax
    jle     .none
    mov     ecx, [rsp + EP_BLOCK + 4]
    mov     eax, ecx
    lea     rsi, [rsp + EP_BLOCK + 8]
    mov     rdi, r13
    rep     movsb
    jmp     .out

.unverified:
    ; An algorithm that this library verifies nothing with: MD5's and SHA-1's among them. (Each AlgorithmIdentifier of these is shorter than
    ; 128 octets, its SEQUENCE's head two: one that is longer matches no row, for its second octet is no part of a compare.)
    mov     r8, [rsp + EP_CERTIFICATE + httpasm_certificate.signature_algorithm]
    mov     rdx, [rsp + EP_CERTIFICATE + httpasm_certificate.signature_algorithm_length]
    sub     rdx, 2                          ; (a SEQUENCE has two octets at least)
    add     r8, 2
    lea     rsi, [rel retired]
.row:
    movzx   ecx, byte [rsi]
    inc     rsi
    test    ecx, ecx
    jz      .none
    lea     r9, [rsi + rcx]                 ; the next row
    cmp     rdx, rcx
    jb      .other
    mov     rdi, r8
    repe cmpsb
    je      .sha256
.other:
    mov     rsi, r9
    jmp     .row
.sha256:
    mov     rdi, rbx
    mov     rsi, r12
    mov     rdx, r13
    call    httpasm_sha256
    mov     eax, 32
    jmp     .out
.none:
    xor     eax, eax
.out:
    add     rsp, EP_FRAME
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:
