; =============================================================================
; tls/delegated.asm - delegated credentials (RFC 9345, M2 step 4f3): a short-lived key that a
; certificate's owner delegates TLS authentication to. A front end (a CDN's edge, a TLS
; terminator) serves with a credential's key that expires within days, while the certificate's
; own key stays with the owner, who signs the credential: whoever steals the front end's key
; holds it until its expiry, never longer, and can make no new one.
;
; The credential (9345 4):
;     struct { uint32 valid_time; SignatureScheme dc_cert_verify_algorithm;
;              opaque ASN1_subjectPublicKeyInfo<1..2^24-1>; } Credential;
;     struct { Credential cred; SignatureScheme algorithm; opaque signature<1..2^16-1>; }
;         DelegatedCredential;
;   valid_time: seconds after the delegating certificate's notBefore when it expires;
;   dc_cert_verify_algorithm: the scheme its key signs the CertificateVerify with (never an rsae
;   one: the key may not be rsaEncryption, 4); algorithm: the scheme of the delegation's signature,
;   made by the certificate's key over 64 octets of 0x20, "TLS, server delegated credentials" (a
;   server's) or "TLS, client delegated credentials" (a client's), one 0 octet, the certificate's
;   DER, then cred and algorithm as encoded. That content is never built: it is signed and verified
;   in three parts (tls/sign.asm's jobs), since a certificate may be tens of kilobytes.
;
; Here:
;   ha_tls_dc_offer      the delegated_credential extension we send in a ClientHello or a
;                        CertificateRequest: the SignatureSchemeList of every scheme we verify
;                        that a credential may use (ha_tls_request's 11 without the three rsae);
;   ha_tls_dc_read       a DelegatedCredential's fields, its syntax checked whole;
;   ha_tls_dc_check      9345 4.1.3's validation: the schemes ours, the key not rsaEncryption,
;                        the expiry within the certificate's validity and - against a clock -
;                        not passed and at most seven days off, the certificate's
;                        DelegationUsage and digitalSignature, the delegation's signature;
;   httpasm_tls_delegated_credential_make   the maker (the C ABI): a credential for a given
;                        SubjectPublicKeyInfo, signed by the certificate's key, checked by
;                        ha_tls_dc_check before it is handed out;
;   httpasm_tls13_peer_delegated            the credential a connection's peer authenticated with.
;
; Nothing here is secret but the certificate's key in the maker (signed through
; ha_tls_sign_parts, constant time in it): a credential, a certificate and a signature are public.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "tls/engine.inc"

extern httpasm_certificate_read
extern httpasm_certificate_extension
extern httpasm_public_key_read
extern httpasm_private_key_matches
extern httpasm_tls13_certificate_entry
extern ha_tls_sign_parts
extern ha_tls_verify_parts
extern ha_tls_key_schemes
extern ha_tls_key_signature_length
extern ha_tls_scheme_bit
extern ha_tls_request

section .rodata
; the delegation's context strings (9345 4), 33 octets each
dc_server_context:  db "TLS, server delegated credentials"
dc_client_context:  db "TLS, client delegated credentials"
DC_CONTEXT          equ 33
    times -((dc_client_context - dc_server_context) != DC_CONTEXT) db 0
; id-pe-delegationUsage (9345 4.2: 1.3.6.1.4.1.44363.44) and id-ce-keyUsage (RFC 5280 4.2.1.3:
; 2.5.29.15), their OBJECT IDENTIFIERs' contents octets
dc_delegation_usage: db 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0xDA, 0x4B, 0x2C
DC_DELEGATION_USAGE equ $ - dc_delegation_usage
dc_key_usage:       db 0x55, 0x1D, 0x0F
DC_KEY_USAGE        equ $ - dc_key_usage

; ha_tls_dc_offer: the delegated_credential extension (type 34) a client's ClientHello (9345
; 4.1.1) and a server's CertificateRequest (4.1.2) carry: a SignatureSchemeList of the schemes we
; take a credential's CertificateVerify under - every scheme ha_tls_verify_parts verifies but
; rsa_pss_rsae_* (a credential's key may not be rsaEncryption, 4), in ha_tls_request's order.
global ha_tls_dc_offer:data hidden (ha_tls_dc_offer.end - ha_tls_dc_offer)
ha_tls_dc_offer:
    db 0, 34, 0, 18                         ; delegated_credential, 18 octets
    db 0, 16                                ; supported_signature_algorithms: 8 schemes
.schemes:
    db 0x04, 0x03, 0x08, 0x07, 0x05, 0x03, 0x08, 0x08, 0x06, 0x03
    db 0x08, 0x09, 0x08, 0x0A, 0x08, 0x0B
.end:
    times -((ha_tls_dc_offer.end - ha_tls_dc_offer) != TE_DC_OFFER_LENGTH) db 0

section .text

; -----------------------------------------------------------------------------
; ha_tls_dc_read: rdi = a DR_* block (engine.inc) to fill, rsi = a DelegatedCredential's octets,
;   rdx = their count -> eax = 0 with the block filled, or -HTTPASM_TLS_ALERT_DECODE_ERROR when
;   the octets are not exactly one DelegatedCredential (valid_time, dc_cert_verify_algorithm,
;   ASN1_subjectPublicKeyInfo<1..2^24-1>, algorithm, signature<1..2^16-1>, nothing after; the
;   block then unspecified). The fields' meanings are ha_tls_dc_check's. A leaf: clobbers rax,
;   rcx, rdx, r8, r9.
; -----------------------------------------------------------------------------
global ha_tls_dc_read:function hidden (ha_tls_dc_read.end - ha_tls_dc_read)
align 16
ha_tls_dc_read:
    cmp     rdx, 4 + 2 + 3 + 1 + 2 + 2 + 1
    jb      .decode                         ; (the smallest: one octet of key, one of signature)
    mov     eax, [rsi]
    bswap   eax
    mov     [rdi + DR_VALID], eax
    movzx   eax, word [rsi + 4]
    xchg    al, ah
    mov     [rdi + DR_SCHEME], eax
    movzx   eax, byte [rsi + 6]             ; the key's uint24 length
    shl     eax, 16
    movzx   ecx, word [rsi + 7]
    xchg    cl, ch
    or      eax, ecx
    test    eax, eax
    jz      .decode                         ; <1..2^24-1>
    lea     r8, [rsi + 9]
    mov     [rdi + DR_SPKI], r8
    mov     [rdi + DR_SPKI_LENGTH], rax
    lea     r8, [rax + 9]                   ; the cred's octets: the algorithm's offset
    lea     r9, [r8 + 4]
    cmp     r9, rdx
    ja      .decode                         ; no room for algorithm and the signature's length
    movzx   eax, word [rsi + r8]
    xchg    al, ah
    mov     [rdi + DR_ALGORITHM], eax
    movzx   ecx, word [rsi + r8 + 2]
    xchg    cl, ch
    test    ecx, ecx
    jz      .decode                         ; <1..2^16-1>
    lea     rax, [r9 + rcx]
    cmp     rax, rdx
    jne     .decode                         ; the signature, then nothing
    mov     [rdi + DR_SIGNED], rsi          ; cred || algorithm: what the delegation signed after
    lea     rax, [r8 + 2]                   ; the certificate
    mov     [rdi + DR_SIGNED_LENGTH], rax
    lea     rax, [rsi + r9]
    mov     [rdi + DR_SIGNATURE], rax
    mov     [rdi + DR_SIGNATURE_LENGTH], rcx
    xor     eax, eax
    ret
.decode:
    mov     eax, -HTTPASM_TLS_ALERT_DECODE_ERROR
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_dc_check: rdi = a DK_* block (engine.inc: the credential's octets, the delegating leaf's
;   DER, its httpasm_certificate and httpasm_public_key as read, the time or DK_NO_TIME, the
;   credential's role) -> eax = 0 with DK_EXPIRY = the credential's expiry (seconds since 1970),
;   or minus an alert:
;     decode_error       not one DelegatedCredential (ha_tls_dc_read);
;     illegal_parameter  RFC 9345 4.1.3's "not valid" (4.1.1-6#3, 4.1.2-4#3, 4.1.3-3), any of:
;       - dc_cert_verify_algorithm not one of ha_tls_dc_offer's (the schemes we asked for:
;         4.1.1-6#1, 4.1.2-4#1; no rsa_pss_rsae_* there, 4-3.4.1), algorithm not one of
;         ha_tls_request's 11 (the signature_algorithms we send: the same rules);
;       - a key that does not read (httpasm_public_key_read) or an rsaEncryption one (4: "MUST NOT
;         use the rsaEncryption OID");
;       - an expiry (the leaf's notBefore + valid_time) at or past the leaf's notAfter (4.1.3:
;         "less than the certificate's expiry_time"); and with a time: an expiry already passed
;         ("the current time does not exceed the expiry time"), or more than seven days ahead
;         (the maximum validity period, HTTPASM_TLS_DC_VALIDITY_MAX);
;       - a leaf without DelegationUsage (1.3.6.1.4.1.44363.44, NULL, not critical: 4.2-3#1,
;         4.2-3#2) or without keyUsage's digitalSignature (4.2-3#2), or with either twice (RFC
;         5280 4.2's MUST NOT);
;       - the delegation's signature not verifying under algorithm with the leaf's key (its
;         context the role's), whatever ha_tls_verify_parts answers (a scheme the key does not
;         make included: 4.1.3 makes every failure "not valid").
;   Whether the credential was asked for, and the CertificateVerify's scheme and key, are the
;   callers' (tls/sign.asm). Everything is public. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
DC_READ         equ 0                       ; the credential's fields (DR_SIZE)
DC_KEY          equ DR_SIZE                 ; its key (httpasm_public_key)
DC_PREFIX       equ DC_KEY + httpasm_public_key_size   ; 64 spaces, the context, 0 (98 octets)
DC_PARTS        equ DC_PREFIX + 112         ; the delegation's content: 3 HA_PARTs
DC_JOB          equ DC_PARTS + 3 * HA_PART  ; its verification (VJ_SIZE)
DC_VALUE        equ DC_JOB + VJ_SIZE        ; an extension's value, its octets
DC_VALUE_LENGTH equ DC_VALUE + 8
DC_FRAME        equ (DC_VALUE_LENGTH + 8 + 15) / 16 * 16       ; (five pushes + this: rsp 16-aligned)
    times -(DC_FRAME > 4032) db 0           ; (one subtraction: within a page's probe distance)

global ha_tls_dc_check:function hidden (ha_tls_dc_check.end - ha_tls_dc_check)
align 16
ha_tls_dc_check:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, DC_FRAME
    mov     rbx, rdi                        ; the block
    lea     rdi, [rsp + DC_READ]
    mov     rsi, [rbx + DK_DC]
    mov     rdx, [rbx + DK_DC_LENGTH]
    call    ha_tls_dc_read
    test    eax, eax
    jnz     .done                           ; decode_error
    ; the schemes: dc_cert_verify_algorithm one we asked for, algorithm one we verify
    mov     eax, [rsp + DC_READ + DR_SCHEME]
    xchg    al, ah                          ; big-endian, as the lists store them
    lea     rsi, [rel ha_tls_dc_offer.schemes]
    mov     ecx, (ha_tls_dc_offer.end - ha_tls_dc_offer.schemes) / 2
    call    .listed
    jne     .illegal
    mov     eax, [rsp + DC_READ + DR_ALGORITHM]
    xchg    al, ah
    lea     rsi, [rel ha_tls_request + TE_REQUEST_SCHEMES]   ; (its schemes: the 11 we verify)
    mov     ecx, (TE_REQUEST_LENGTH - TE_REQUEST_SCHEMES) / 2
    call    .listed
    jne     .illegal
    ; the credential's key: one that reads, and not rsaEncryption
    lea     rdi, [rsp + DC_KEY]
    mov     rsi, [rsp + DC_READ + DR_SPKI]
    mov     rdx, [rsp + DC_READ + DR_SPKI_LENGTH]
    call    httpasm_public_key_read
    test    eax, eax
    js      .illegal
    cmp     eax, HTTPASM_KEY_RSA
    je      .illegal
    ; the expiry: within the leaf's validity; against a clock, not passed, seven days at most
    mov     rcx, [rbx + DK_CERT]
    mov     eax, [rsp + DC_READ + DR_VALID]   ; (uint32: zero-extended)
    add     rax, [rcx + httpasm_certificate.not_before]
    mov     [rbx + DK_EXPIRY], rax
    cmp     rax, [rcx + httpasm_certificate.not_after]
    jge     .illegal                        ; (signed: times before 1970 are negative)
    mov     rdx, [rbx + DK_NOW]
    cmp     rdx, DK_NO_TIME
    je      .usage
    cmp     rdx, rax
    jg      .illegal                        ; expired
    add     rdx, HTTPASM_TLS_DC_VALIDITY_MAX
    cmp     rax, rdx
    jg      .illegal                        ; more than the maximum validity period ahead
.usage:
    ; the leaf: DelegationUsage, present once, not critical, its value NULL
    mov     rdi, [rbx + DK_CERT]
    lea     rsi, [rel dc_delegation_usage]
    mov     edx, DC_DELEGATION_USAGE
    lea     rcx, [rsp + DC_VALUE]
    lea     r8, [rsp + DC_VALUE_LENGTH]
    call    httpasm_certificate_extension
    cmp     eax, 1
    jne     .illegal                        ; absent (0), critical (2), twice (-1)
    cmp     qword [rsp + DC_VALUE_LENGTH], 2
    jne     .illegal
    mov     rax, [rsp + DC_VALUE]
    cmp     word [rax], 0x0005              ; 05 00: NULL
    jne     .illegal
    ; keyUsage (critical or not) with digitalSignature: a BIT STRING (03, a short length of 2 at
    ; least, the unused bits' count, the bits) whose first bit is set
    mov     rdi, [rbx + DK_CERT]
    lea     rsi, [rel dc_key_usage]
    mov     edx, DC_KEY_USAGE
    lea     rcx, [rsp + DC_VALUE]
    lea     r8, [rsp + DC_VALUE_LENGTH]
    call    httpasm_certificate_extension
    test    eax, eax
    jle     .illegal                        ; absent (0) or twice (-1)
    mov     rax, [rsp + DC_VALUE]
    mov     rcx, [rsp + DC_VALUE_LENGTH]
    cmp     rcx, 4
    jb      .illegal                        ; 03, a length, the unused bits, one octet at least
    cmp     byte [rax], 0x03
    jne     .illegal
    movzx   edx, byte [rax + 1]
    cmp     edx, 0x80
    jae     .illegal                        ; (keyUsage's nine bits take two octets: short form)
    add     edx, 2
    cmp     rdx, rcx
    jne     .illegal                        ; the BIT STRING is the whole value
    cmp     byte [rax + 2], 7
    ja      .illegal                        ; an unused-bits count over 7
    test    byte [rax + 3], 0x80
    jz      .illegal                        ; digitalSignature (0) clear
    ; the delegation's signature: 64 spaces, the role's context, 0; the leaf's DER; cred and
    ; algorithm - verified under algorithm with the leaf's key
    lea     rdi, [rsp + DC_PREFIX]
    mov     al, 0x20
    mov     ecx, 64
    rep     stosb
    lea     rsi, [rel dc_server_context]
    cmp     dword [rbx + DK_ROLE], HTTPASM_TLS_DELEGATION_SERVER
    je      .context
    lea     rsi, [rel dc_client_context]
.context:
    mov     ecx, DC_CONTEXT
    rep     movsb
    mov     byte [rdi], 0
    lea     rax, [rsp + DC_PREFIX]
    mov     [rsp + DC_PARTS], rax
    mov     qword [rsp + DC_PARTS + 8], 64 + DC_CONTEXT + 1
    mov     rax, [rbx + DK_LEAF]
    mov     [rsp + DC_PARTS + HA_PART], rax
    mov     rax, [rbx + DK_LEAF_LENGTH]
    mov     [rsp + DC_PARTS + HA_PART + 8], rax
    mov     rax, [rsp + DC_READ + DR_SIGNED]
    mov     [rsp + DC_PARTS + 2 * HA_PART], rax
    mov     rax, [rsp + DC_READ + DR_SIGNED_LENGTH]
    mov     [rsp + DC_PARTS + 2 * HA_PART + 8], rax
    mov     rax, [rbx + DK_KEY]
    mov     [rsp + DC_JOB + VJ_KEY], rax
    mov     eax, [rsp + DC_READ + DR_ALGORITHM]
    mov     [rsp + DC_JOB + VJ_SCHEME], eax
    mov     dword [rsp + DC_JOB + VJ_COUNT], 3
    lea     rax, [rsp + DC_PARTS]
    mov     [rsp + DC_JOB + VJ_PARTS], rax
    mov     rax, [rsp + DC_READ + DR_SIGNATURE]
    mov     [rsp + DC_JOB + VJ_SIGNATURE], rax
    mov     rax, [rsp + DC_READ + DR_SIGNATURE_LENGTH]
    mov     [rsp + DC_JOB + VJ_SIGNATURE_LENGTH], rax
    lea     rdi, [rsp + DC_JOB]
    call    ha_tls_verify_parts
    test    eax, eax
    jnz     .illegal                        ; (illegal_parameter or decrypt_error there: not
                                            ; valid here, either way)
    xor     eax, eax
.done:
    add     rsp, DC_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.illegal:
    mov     eax, -HTTPASM_TLS_ALERT_ILLEGAL_PARAMETER
    jmp     .done

; .listed: ax = a scheme (big-endian), rsi = a list of them, ecx = its count (1 at least) -> ZF
; set when the list holds it. A leaf: moves rsi and ecx.
.listed:
    cmp     [rsi], ax
    je      .found
    add     rsi, 2
    dec     ecx
    jnz     .listed
    or      ecx, 1                          ; (ZF clear: not there)
.found:
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_tls_delegated_credential_make(uint8_t *out, size_t capacity,
;                                               const httpasm_tls_delegation *delegation)
;   Makes a DelegatedCredential (RFC 9345 4) for the SubjectPublicKeyInfo delegation->public_key,
;   signed by the delegating certificate's key: the octets to give a configuration's .dc (with
;   the credential's private key as its .dc_key). Checked before it is signed: the certificate
;   reads, its key is certificate_key's half, it has DelegationUsage (not critical) and
;   keyUsage's digitalSignature (a peer refuses a credential from any other, 4.2), algorithm is
;   one of the 11 schemes the engine verifies and certificate_key makes, dc_cert_verify_algorithm
;   one a credential may use (no rsa_pss_rsae_*: 4) that the public key makes, the key not
;   rsaEncryption, the expiry (notBefore + valid_time) before the certificate's notAfter and -
;   with now set - neither passed nor more than seven days ahead (3-6: "MUST NOT issue
;   credentials with a validity period longer than the maximum validity period or that extends
;   beyond the validity period of the delegation certificate"); role a known one; the reserved
;   fields zero. Then it is checked as a peer would check it (ha_tls_dc_check), signature
;   included. Returns the credential's octets; -1 for a delegation that fails a check above
;   (nothing written); -2 when capacity cannot hold the credential with the largest signature
;   certificate_key makes (nothing written); -3 when the random source or the signer fails (what
;   was written is not a credential). Clobbers the caller-saved registers.
;   Footgun: valid_time is relative to the certificate's notBefore, not to now - a certificate
;   issued months ago needs a valid_time of months plus the credential's days.
; -----------------------------------------------------------------------------
MK_CERT         equ 0                               ; the certificate (httpasm_certificate)
MK_LEAF_KEY     equ (MK_CERT + httpasm_certificate_size + 15) / 16 * 16   ; its key
MK_DC_KEY       equ MK_LEAF_KEY + httpasm_public_key_size                 ; the credential's
MK_PREFIX       equ MK_DC_KEY + httpasm_public_key_size                   ; 98 octets (112 kept)
MK_PARTS        equ MK_PREFIX + 112                 ; the delegation's content: 3 HA_PARTs
MK_JOB          equ MK_PARTS + 3 * HA_PART          ; its signing (SJ_SIZE)
MK_CHECK        equ MK_JOB + SJ_SIZE                ; the check as a peer's (DK_SIZE)
MK_SIGNATURE    equ MK_CHECK + DK_SIZE              ; the signature (1,024 octets at most)
MK_SIGNED       equ MK_SIGNATURE + 1024             ; cred || algorithm's octets
MK_NEEDED       equ MK_SIGNED + 8                   ; the credential's octets at most
MK_FRAME        equ (MK_NEEDED + 8 + 15) / 16 * 16 + 8   ; (six pushes + this: rsp 16-aligned)

global httpasm_tls_delegated_credential_make:function (httpasm_tls_delegated_credential_make.end - httpasm_tls_delegated_credential_make)
align 16
httpasm_tls_delegated_credential_make:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    HA_STACK_DOWN MK_FRAME, r11d            ; (past a page: touched a page at a time)
    mov     r12, rdi                        ; out
    mov     r13, rsi                        ; capacity
    mov     rbx, rdx                        ; the delegation
    ; ---- the delegation's own fields
    cmp     qword [rbx + httpasm_tls_delegation.reserved], 0
    jne     .invalid
    cmp     qword [rbx + httpasm_tls_delegation.reserved + 8], 0
    jne     .invalid
    cmp     dword [rbx + httpasm_tls_delegation.role], HTTPASM_TLS_DELEGATION_CLIENT
    ja      .invalid
    cmp     qword [rbx + httpasm_tls_delegation.certificate_key], 0
    je      .invalid
    cmp     qword [rbx + httpasm_tls_delegation.random], 0
    je      .invalid
    mov     rax, [rbx + httpasm_tls_delegation.public_key_length]
    test    rax, rax
    jz      .invalid
    cmp     rax, 0x00FFFFFF
    ja      .invalid                        ; ASN1_subjectPublicKeyInfo<1..2^24-1>
    cmp     qword [rbx + httpasm_tls_delegation.public_key], 0
    je      .invalid
    ; ---- the certificate: it reads, certificate_key is its key's half
    cmp     qword [rbx + httpasm_tls_delegation.certificate], 0
    je      .invalid
    lea     rdi, [rsp + MK_CERT]
    mov     rsi, [rbx + httpasm_tls_delegation.certificate]
    mov     rdx, [rbx + httpasm_tls_delegation.certificate_length]
    call    httpasm_certificate_read
    test    eax, eax
    jnz     .invalid
    lea     rdi, [rsp + MK_LEAF_KEY]
    mov     rsi, [rsp + MK_CERT + httpasm_certificate.spki]
    mov     rdx, [rsp + MK_CERT + httpasm_certificate.spki_length]
    call    httpasm_public_key_read
    test    eax, eax
    js      .invalid
    mov     rdi, [rbx + httpasm_tls_delegation.certificate_key]
    lea     rsi, [rsp + MK_LEAF_KEY]
    call    httpasm_private_key_matches
    test    eax, eax
    jnz     .invalid
    ; ---- algorithm: a scheme certificate_key makes (ha_tls_key_schemes: the 11's bits)
    mov     eax, [rbx + httpasm_tls_delegation.algorithm]
    call    ha_tls_scheme_bit
    test    eax, eax
    js      .invalid
    mov     ebp, eax
    mov     rsi, [rbx + httpasm_tls_delegation.certificate_key]
    call    ha_tls_key_schemes
    bt      rax, rbp
    jnc     .invalid
    ; ---- the credential's key: it reads, not rsaEncryption, and makes dc_cert_verify_algorithm
    lea     rdi, [rsp + MK_DC_KEY]
    mov     rsi, [rbx + httpasm_tls_delegation.public_key]
    mov     rdx, [rbx + httpasm_tls_delegation.public_key_length]
    call    httpasm_public_key_read
    test    eax, eax
    js      .invalid
    lea     rdi, [rsp + MK_DC_KEY]
    mov     esi, [rbx + httpasm_tls_delegation.dc_cert_verify_algorithm]
    call    ha_tls_dc_key_makes
    test    eax, eax
    jnz     .invalid
    ; ---- the room: cred, algorithm, the signature's length and its largest octets
    mov     rsi, [rbx + httpasm_tls_delegation.certificate_key]
    call    ha_tls_key_signature_length
    mov     rcx, [rbx + httpasm_tls_delegation.public_key_length]
    lea     r14, [rcx + 4 + 2 + 3]          ; cred
    lea     r15, [r14 + 2]                  ; cred || algorithm
    mov     [rsp + MK_SIGNED], r15
    lea     rax, [r15 + rax + 2]            ; the signature's length and its octets
    mov     [rsp + MK_NEEDED], rax
    ; ---- checked as a peer checks it, before anything is written: the time rules and the
    ; certificate's extensions here too (ha_tls_dc_check repeats them over the result)
    mov     rcx, [rsp + MK_CERT + httpasm_certificate.not_before]
    mov     eax, [rbx + httpasm_tls_delegation.valid_time]
    add     rax, rcx                        ; the expiry
    cmp     rax, [rsp + MK_CERT + httpasm_certificate.not_after]
    jge     .invalid                        ; at or past the certificate's notAfter
    mov     rdx, [rbx + httpasm_tls_delegation.now]
    test    rdx, rdx
    jz      .timed                          ; (now 0: not checked)
    cmp     rdx, rax
    jg      .invalid                        ; already expired
    add     rdx, HTTPASM_TLS_DC_VALIDITY_MAX
    cmp     rax, rdx
    jg      .invalid                        ; past the maximum validity period
.timed:
    mov     rax, [rsp + MK_NEEDED]
    cmp     rax, r13
    ja      .small
    ; ---- cred || algorithm, written out: valid_time, dc_cert_verify_algorithm, the key's
    ; uint24 length and octets, algorithm
    mov     eax, [rbx + httpasm_tls_delegation.valid_time]
    bswap   eax
    mov     [r12], eax
    mov     eax, [rbx + httpasm_tls_delegation.dc_cert_verify_algorithm]
    xchg    al, ah
    mov     [r12 + 4], ax
    mov     rcx, [rbx + httpasm_tls_delegation.public_key_length]
    mov     eax, ecx
    shr     eax, 16
    mov     [r12 + 6], al
    mov     eax, ecx
    xchg    al, ah
    mov     [r12 + 7], ax
    lea     rdi, [r12 + 9]
    mov     rsi, [rbx + httpasm_tls_delegation.public_key]
    rep     movsb
    mov     eax, [rbx + httpasm_tls_delegation.algorithm]
    xchg    al, ah
    mov     [r12 + r14], ax
    ; ---- the delegation's signature over 64 spaces, the role's context, 0, the certificate,
    ; cred || algorithm
    lea     rdi, [rsp + MK_PREFIX]
    mov     al, 0x20
    mov     ecx, 64
    rep     stosb
    lea     rsi, [rel dc_server_context]
    cmp     dword [rbx + httpasm_tls_delegation.role], HTTPASM_TLS_DELEGATION_SERVER
    je      .context
    lea     rsi, [rel dc_client_context]
.context:
    mov     ecx, DC_CONTEXT
    rep     movsb
    mov     byte [rdi], 0
    lea     rax, [rsp + MK_PREFIX]
    mov     [rsp + MK_PARTS], rax
    mov     qword [rsp + MK_PARTS + 8], 64 + DC_CONTEXT + 1
    mov     rax, [rbx + httpasm_tls_delegation.certificate]
    mov     [rsp + MK_PARTS + HA_PART], rax
    mov     rax, [rbx + httpasm_tls_delegation.certificate_length]
    mov     [rsp + MK_PARTS + HA_PART + 8], rax
    mov     [rsp + MK_PARTS + 2 * HA_PART], r12
    mov     [rsp + MK_PARTS + 2 * HA_PART + 8], r15
    mov     rax, [rbx + httpasm_tls_delegation.certificate_key]
    mov     [rsp + MK_JOB + SJ_KEY], rax
    mov     eax, [rbx + httpasm_tls_delegation.algorithm]
    mov     [rsp + MK_JOB + SJ_SCHEME], eax
    mov     dword [rsp + MK_JOB + SJ_COUNT], 3
    lea     rax, [rsp + MK_PARTS]
    mov     [rsp + MK_JOB + SJ_PARTS], rax
    lea     rax, [rsp + MK_SIGNATURE]
    mov     [rsp + MK_JOB + SJ_OUT], rax
    mov     rax, [rbx + httpasm_tls_delegation.random]
    mov     [rsp + MK_JOB + SJ_RANDOM], rax
    mov     rax, [rbx + httpasm_tls_delegation.random_context]
    mov     [rsp + MK_JOB + SJ_RANDOM_CONTEXT], rax
    lea     rdi, [rsp + MK_JOB]
    call    ha_tls_sign_parts
    test    rax, rax
    js      .failed
    mov     rbp, rax                        ; the signature's octets
    ; the signature, made with the certificate's secret key, is the credential's to publish (its
    ; own check below reads it: public by design, as a CertificateVerify's once sent)
    HA_DECLASSIFY_MEM rsp + MK_SIGNATURE, rbp
    lea     rdx, [r15 + rbp + 2]
    cmp     rdx, [rsp + MK_NEEDED]
    ja      .failed                         ; (never: the room counted the key's largest)
    mov     ecx, eax
    xchg    cl, ch
    mov     [r12 + r15], cx
    lea     rdi, [r12 + r15 + 2]
    lea     rsi, [rsp + MK_SIGNATURE]
    mov     rcx, rbp
    rep     movsb
    lea     r14, [r15 + rbp + 2]            ; the credential's octets
    ; ---- checked as a peer would check it (the maker's own proof of what it hands out)
    mov     [rsp + MK_CHECK + DK_DC], r12
    mov     [rsp + MK_CHECK + DK_DC_LENGTH], r14
    mov     rax, [rbx + httpasm_tls_delegation.certificate]
    mov     [rsp + MK_CHECK + DK_LEAF], rax
    mov     rax, [rbx + httpasm_tls_delegation.certificate_length]
    mov     [rsp + MK_CHECK + DK_LEAF_LENGTH], rax
    lea     rax, [rsp + MK_CERT]
    mov     [rsp + MK_CHECK + DK_CERT], rax
    lea     rax, [rsp + MK_LEAF_KEY]
    mov     [rsp + MK_CHECK + DK_KEY], rax
    mov     rax, [rbx + httpasm_tls_delegation.now]
    test    rax, rax
    jnz     .now
    mov     rax, DK_NO_TIME
.now:
    mov     [rsp + MK_CHECK + DK_NOW], rax
    mov     eax, [rbx + httpasm_tls_delegation.role]
    mov     [rsp + MK_CHECK + DK_ROLE], eax
    lea     rdi, [rsp + MK_CHECK]
    call    ha_tls_dc_check
    test    eax, eax
    jnz     .unproven                       ; (the extensions' rules among what it checks)
    mov     rax, r14
    jmp     .done
.unproven:
    ; the certificate lacks DelegationUsage or digitalSignature (or a rule above slipped): no
    ; credential leaves here that a peer would refuse - its octets are wiped
    mov     rdi, r12
    mov     rcx, r14
    xor     eax, eax
    rep     stosb
.invalid:
    mov     rax, -1
    jmp     .done
.small:
    mov     rax, -2
    jmp     .done
.failed:
    mov     rax, -3
.done:
    add     rsp, MK_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_dc_key_makes: rdi = a public key (httpasm_public_key, read), esi = a SignatureScheme ->
;   eax = 0 when a credential's key of that kind may sign a CertificateVerify under it - one of
;   ha_tls_dc_offer's schemes, by the key's kind: ecdsa_secp256r1_sha256 / secp384r1_sha384 /
;   secp521r1_sha512 for their curve's keys, ed25519 and ed448 for theirs, rsa_pss_pss_* for an
;   RSASSA-PSS key whose parameters allow that hash (or any) and a salt of at most its length -
;   else -1 (an rsae scheme, an rsaEncryption key, any other pairing). A leaf: clobbers rax,
;   rcx, rdx.
; -----------------------------------------------------------------------------
global ha_tls_dc_key_makes:function hidden (ha_tls_dc_key_makes.end - ha_tls_dc_key_makes)
align 16
ha_tls_dc_key_makes:
    mov     ecx, [rdi + httpasm_public_key.kind]
    mov     edx, HTTPASM_KEY_P256
    cmp     esi, HTTPASM_TLS_SCHEME_ECDSA_SECP256R1_SHA256
    je      .kind
    mov     edx, HTTPASM_KEY_P384
    cmp     esi, HTTPASM_TLS_SCHEME_ECDSA_SECP384R1_SHA384
    je      .kind
    mov     edx, HTTPASM_KEY_P521
    cmp     esi, HTTPASM_TLS_SCHEME_ECDSA_SECP521R1_SHA512
    je      .kind
    mov     edx, HTTPASM_KEY_ED25519
    cmp     esi, HTTPASM_TLS_SCHEME_ED25519
    je      .kind
    mov     edx, HTTPASM_KEY_ED448
    cmp     esi, HTTPASM_TLS_SCHEME_ED448
    je      .kind
    lea     edx, [rsi - HTTPASM_TLS_SCHEME_RSA_PSS_PSS_SHA256]
    cmp     edx, 2
    ja      .no                             ; (rsae and every other scheme)
    cmp     ecx, HTTPASM_KEY_RSA_PSS
    jne     .no
    lea     eax, [rdx + HTTPASM_HASH_SHA256] ; the scheme's hash (consecutive codes)
    mov     ecx, [rdi + httpasm_public_key.pss_hash]
    test    ecx, ecx
    jz      .salt                           ; any hash
    cmp     ecx, eax
    jne     .no
.salt:
    shl     edx, 4
    add     edx, 32                         ; hLen
    cmp     [rdi + httpasm_public_key.pss_salt], edx
    ja      .no
    xor     eax, eax
    ret
.kind:
    cmp     ecx, edx
    jne     .no
    xor     eax, eax
    ret
.no:
    mov     eax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; size_t httpasm_tls13_peer_delegated(const httpasm_tls13_connection *c, const uint8_t **dc)
;   The delegated credential the peer authenticated with (RFC 9345: its CertificateVerify was
;   made by the credential's key, which the leaf certificate's key had signed): *dc = its
;   octets (a DelegatedCredential, in the peer chain the connection keeps), and their count
;   returned; 0 and *dc = NULL when the peer's leaf carried none (or before its Certificate).
;   The credential was validated (ha_tls_dc_check) before it was used; the chain's trust is the
;   caller's, as without one (httpasm_tls13_peer_certificates). dc may be NULL. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
PD_EXT          equ 0                       ; the leaf entry's extensions
PD_DATA         equ httpasm_tls_extensions_size   ; its cert_data, its octets (unused)
PD_DATA_LENGTH  equ PD_DATA + 8
PD_FRAME        equ (PD_DATA_LENGTH + 8 + 15) / 16 * 16 + 8   ; (two pushes + this: aligned)

global httpasm_tls13_peer_delegated:function (httpasm_tls13_peer_delegated.end - httpasm_tls13_peer_delegated)
align 16
httpasm_tls13_peer_delegated:
    push    rbx
    push    r12
    sub     rsp, PD_FRAME
    mov     rbx, rdi
    mov     r12, rsi
    xor     eax, eax
    test    dword [rbx + httpasm_tls13_connection.flags], TF_PEER_DC
    jz      .none
    mov     rdi, [rbx + httpasm_tls13_connection.peer]
    mov     rsi, [rbx + httpasm_tls13_connection.peer_length]
    xor     edx, edx                        ; the leaf's entry
    lea     rcx, [rsp + PD_DATA]
    lea     r8, [rsp + PD_DATA_LENGTH]
    lea     r9, [rsp + PD_EXT]
    call    httpasm_tls13_certificate_entry
    test    rax, rax
    js      .zero                           ; (never: the chain kept was read before)
    bt      qword [rsp + PD_EXT + httpasm_tls_extensions.present], HTTPASM_TLS_EXT_DELEGATED_CREDENTIAL
    jnc     .zero                           ; (never: TF_PEER_DC says the leaf had one)
    mov     rax, [rsp + PD_EXT + httpasm_tls_extensions.data + HTTPASM_TLS_EXT_DELEGATED_CREDENTIAL * 8]
    movzx   ecx, word [rsp + PD_EXT + httpasm_tls_extensions.length + HTTPASM_TLS_EXT_DELEGATED_CREDENTIAL * 2]
    test    r12, r12
    jz      .length
    mov     [r12], rax
.length:
    mov     rax, rcx
    jmp     .done
.zero:
    xor     eax, eax
.none:
    test    r12, r12
    jz      .done
    mov     qword [r12], 0
.done:
    add     rsp, PD_FRAME
    pop     r12
    pop     rbx
    ret
.end:
