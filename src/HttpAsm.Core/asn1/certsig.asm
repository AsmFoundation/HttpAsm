; =============================================================================
; asn1/certsig.asm - signatures under X.509's AlgorithmIdentifiers (M3 step 6a): a certificate's by
; its issuer's key (httpasm_certificate_verify), and any structure signed the same way - a CRL, an
; OCSP response (step 7) - over its signed octets (httpasm_signature_verify). Path validation
; (asn1/path.asm) calls these for every link of a chain. Two internal entries split a signature's
; digest from its verification (M3 step 7a's lever): ha_signature_digest makes the digest a
; verification under an algorithm would make, and ha_signature_verify_given verifies over such a
; digest instead of hashing the data again - a CRL store hashes each list once, when it is added,
; where every validation would hash it again.
;
; The algorithms, by the AlgorithmIdentifier's OBJECT IDENTIFIER and parameters:
;   ecdsa-with-SHA256, -SHA384, -SHA512 (1.2.840.10045.4.3.2-4; RFC 5758 3.2: parameters absent),
;     under a P-256, P-384 or P-521 key - any curve with any of the three hashes (X.509 pairs them
;     freely, where TLS 1.3's schemes do not: a P-384 CA signing with SHA-256 is valid here); the
;     signature's DER ECDSA-Sig-Value { r INTEGER, s INTEGER } (RFC 3279 2.2.3) read strictly -
;     DER's lengths and minimal INTEGERs (the reader's rules), each positive and no wider than the
;     curve's order, nothing after - into r || s for the curve's verify (which refuses 0 and
;     values past the order, and truncates a longer digest to the order's bits: FIPS 186-5 6.4);
;   sha256WithRSAEncryption, sha384-, sha512- (1.2.840.113549.1.1.11-13; RFC 8017 A.2.4, RFC
;     4055 5): parameters NULL, or absent (4055 5: MUST accept both), under an rsaEncryption key
;     (an id-RSASSA-PSS key makes PSS signatures alone: RFC 4055 1.2); RSASSA-PKCS1-v1_5, its
;     DigestInfo compared whole (no BER variant passes);
;   id-RSASSA-PSS (1.2.840.113549.1.1.10; RFC 4055 3.1, RFC 8017 A.2.3): RSASSA-PSS-params present
;     and read whole - hashAlgorithm [0], maskGenAlgorithm [1], saltLength [2], trailerField [3],
;     in order, each at most once, each default recognized written out or left out (3.1's MUSTs);
;     the hash SHA-256, -384 or -512, MGF1 over the same hash, any salt length (the primitive
;     refuses one the modulus cannot hold), trailerField 1; under an rsaEncryption key, an
;     id-RSASSA-PSS key without parameters, or one whose parameters the signature's are
;     (RFC 9846 4.3.3: identical - the same hash and salt length; RFC 4055 3.3 would take a
;     longer salt, a signer's rule a TLS validator narrows);
;   Ed25519, Ed448 (1.3.101.112, 113; RFC 8410 6: parameters absent): pure EdDSA over the signed
;     octets themselves (Ed448's context empty).
; Answered -4, not verified: SHA-1 in any role - sha1WithRSAEncryption, ecdsa-with-SHA1, and
; RSASSA-PSS's default hash and mask (RFC 4055 3.1's SHA-1 is recognized, written out or left out,
; and refused: RFC 9155 and RFC 9846 4.2.3 retire SHA-1 signatures, and a chosen-prefix collision
; forges a certificate's) - MD2, MD5, SHA-224, the SHA-512 truncations, SHA-3's, DSA, MGF1 over a
; hash other than the signature's, and every algorithm not named above. -1 for everything else
; that does not verify: a malformed AlgorithmIdentifier or signature, parameters the algorithm
; forbids, a key of another kind, a signature that fails.
;
; Not constant time: signatures and keys here are public. Every function keeps rbp as its frame's
; base (six pushes and a frame of 8 mod 16, so the body calls with rsp 16-aligned).
; =============================================================================
default rel
%include "httpasm_core.inc"

extern httpasm_asn1_read                    ; asn1/asn1.asm
extern httpasm_sha512                       ; crypto/sha512.asm (SHA-256's and -384's: httpasm_core.inc)
extern httpasm_p256_verify                  ; crypto/p256.asm
extern httpasm_p384_verify                  ; crypto/p384.asm
extern httpasm_p521_verify                  ; crypto/p521.asm
extern httpasm_rsa_verify_pkcs1             ; crypto/rsa.asm
extern httpasm_rsa_verify_pss
extern httpasm_ed25519_verify               ; crypto/ed25519.asm
extern httpasm_ed448_verify                 ; crypto/ed448.asm

; CS_READ slot, cursor, end: the DER element at cursor (before end) read into slot; on no element
; there, a jump to the enclosing function's .bad. Clobbers the caller-saved registers.
%macro CS_READ 3
    lea     rdi, %1
    mov     rsi, %2
    mov     rdx, %3
    sub     rdx, rsi
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    test    eax, eax
    jnz     .bad
%endmacro

; CS_PROLOGUE frame / CS_EPILOGUE frame: the six pushes, the frame (8 mod 16), rbp its base.
%macro CS_PROLOGUE 1
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, %1
    mov     rbp, rsp
%endmacro
%macro CS_EPILOGUE 1
    add     rsp, %1
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
%endmacro

; The object identifiers' contents octets, as little-endian words for one compare each:
; 1.2.840.10045.4.3.n (2A 86 48 CE 3D 04 03 n) without its last octet, shifted up past it;
; 1.2.840.113549.1.1.n (2A 86 48 86 F7 0D 01 01 n): the eight before n;
; 2.16.840.1.101.3.4.2.n (60 86 48 01 65 03 04 02 n): the eight before n (the hashes);
; 1.3.14.3.2.26 (2B 0E 03 02 1A): SHA-1's first four, then 1A.
CS_ECDSA_SHA2   equ 0x03043DCE48862A00
CS_PKCS1        equ 0x01010DF78648862A
CS_NIST_HASH    equ 0x0204036501488660
CS_SHA1_HEAD    equ 0x02030E2B

section .text

; -----------------------------------------------------------------------------
; int httpasm_signature_verify(const httpasm_public_key *key, const uint8_t *algorithm,
;                              size_t algorithm_length, const uint8_t *data, size_t length,
;                              const uint8_t *signature, size_t signature_length)
;   algorithm[0..algorithm_length) is an AlgorithmIdentifier's whole DER (a certificate's
;   signatureAlgorithm), data the octets signed (its tbsCertificate's whole encoding), signature
;   the BIT STRING's octets (httpasm_certificate.signature: after the unused-bits octet). Returns
;   0 when the key made that signature over the data under that algorithm; -1 when it does not
;   (or the inputs are malformed, or the key is not of the algorithm's kind); -4 for an algorithm
;   this library does not verify (SHA-1 among them: the header above). key is
;   httpasm_public_key_read's.
; -----------------------------------------------------------------------------
SV_ALG      equ 0                           ; httpasm_asn1: the AlgorithmIdentifier
SV_OID      equ 32                          ; its algorithm
SV_PARAMS   equ 64                          ; its parameters
SV_E1       equ 96                          ; a PSS field ([n])
SV_E2       equ 128                         ; its INTEGER
SV_DIGEST   equ 160                         ; the data's digest (64)
SV_RAW      equ 224                         ; ECDSA's r || s (2 x 66, rounded to 144)
SV_KEY      equ 368                         ; the arguments
SV_DATA     equ 376
SV_LEN      equ 384
SV_SIG      equ 392
SV_SIG_LEN  equ 400
SV_SALT     equ 408                         ; PSS's salt length
SV_HASH     equ 416                         ; HTTPASM_HASH_* of the signature (dword)
SV_MGF      equ 420                         ; PSS: MGF1's hash (dword; 0: another function)
SV_DLEN     equ 424                         ; the digest's octets (dword)
SV_MODE     equ 428                         ; 1: ha_signature_digest's run - the digest alone, no key (dword)
SV_GIVEN    equ 432                         ; ha_signature_verify_given's digest block, or 0: the data hashed
SV_OUT      equ 440                         ; ha_signature_digest's block to fill
SV_FRAME    equ 456                         ; (8 mod 16: with the six pushes, rsp 16-aligned)

; A digest block (httpasm_crl_record's digest_hash, digest_length, digest): the hash (dword), its
; octets (dword), the digest (64 octets). The layout is the record's, checked when this assembles.
DG_HASH     equ 0
DG_LENGTH   equ 4
DG_OCTETS   equ 8
    times -((httpasm_crl_record.digest_length - httpasm_crl_record.digest_hash != DG_LENGTH) | (httpasm_crl_record.digest - httpasm_crl_record.digest_hash != DG_OCTETS)) db 0

global httpasm_signature_verify:function (httpasm_signature_verify.end - httpasm_signature_verify)
align 16
httpasm_signature_verify:
    CS_PROLOGUE SV_FRAME
    mov     qword [rbp + SV_GIVEN], 0       ; no digest given: the data hashed here
.verify:
    ; (ha_signature_verify_given joins here, SV_GIVEN its block: its arguments are these and one more)
    mov     rax, [rbp + SV_FRAME + 56]      ; the seventh argument (past the pushes and the return)
    mov     [rbp + SV_SIG_LEN], rax
    mov     dword [rbp + SV_MODE], 0
.body:
    ; (ha_signature_digest joins here: mode 1, no key, no signature - the algorithm read as for a
    ; verification, so the digest it makes is always the one a verification takes)
    mov     [rbp + SV_KEY], rdi
    mov     [rbp + SV_DATA], rcx
    mov     [rbp + SV_LEN], r8
    mov     [rbp + SV_SIG], r9
    ; AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER, parameters ANY OPTIONAL },
    ; the input exactly that
    mov     r12, rsi
    lea     r13, [rsi + rdx]
    CS_READ [rbp + SV_ALG], r12, r13
    mov     rax, [rbp + SV_ALG + httpasm_asn1.length]
    add     rax, r12
    cmp     rax, r13
    jne     .bad
    cmp     dword [rbp + SV_ALG + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    mov     r12, [rbp + SV_ALG + httpasm_asn1.content]
    mov     r13, [rbp + SV_ALG + httpasm_asn1.content_length]
    add     r13, r12
    CS_READ [rbp + SV_OID], r12, r13
    cmp     dword [rbp + SV_OID + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    add     r12, [rbp + SV_OID + httpasm_asn1.length]
    xor     r14d, r14d                      ; r14d: whether parameters are present
    cmp     r12, r13
    je      .named
    CS_READ [rbp + SV_PARAMS], r12, r13
    add     r12, [rbp + SV_PARAMS + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad                            ; one element of parameters at most
    mov     r14d, 1
.named:
    ; the identifier by its length, then its octets: 3 an Edwards curve, 8 ECDSA, 9 PKCS #1;
    ; anything else is an algorithm this library does not verify
    mov     rsi, [rbp + SV_OID + httpasm_asn1.content]
    mov     rcx, [rbp + SV_OID + httpasm_asn1.content_length]
    cmp     rcx, 3
    je      .edwards_oid
    cmp     rcx, 8
    je      .ecdsa_oid
    cmp     rcx, 9
    je      .pkcs1_oid
    jmp     .unsupported

.edwards_oid:
    ; 1.3.101.112 Ed25519, 1.3.101.113 Ed448 (2B 65 70, 2B 65 71)
    cmp     word [rsi], 0x652B
    jne     .unsupported
    movzx   eax, byte [rsi + 2]
    cmp     eax, 0x70
    je      .ed25519
    cmp     eax, 0x71
    je      .ed448
    jmp     .unsupported

.ecdsa_oid:
    ; 1.2.840.10045.4.3.n: n 2, 3, 4 = SHA-256, -384, -512 (1, SHA-224: not verified)
    mov     rax, [rsi]
    mov     rdx, rax
    shl     rdx, 8                          ; the first seven octets, shifted past the eighth
    mov     r8, CS_ECDSA_SHA2
    cmp     rdx, r8
    jne     .unsupported
    shr     rax, 56                         ; n
    sub     eax, 2
    cmp     eax, 2
    ja      .unsupported
    jmp     .ecdsa

.pkcs1_oid:
    ; 1.2.840.113549.1.1.n: 11, 12, 13 PKCS #1 v1.5 with SHA-256, -384, -512; 10 RSASSA-PSS (2
    ; MD2, 4 MD5, 5 SHA-1, 14 SHA-224, 15 and 16 the SHA-512 truncations: not verified)
    mov     rax, [rsi]
    mov     rdx, CS_PKCS1
    cmp     rax, rdx
    jne     .unsupported
    movzx   eax, byte [rsi + 8]
    cmp     eax, 10
    je      .pss
    sub     eax, 11
    cmp     eax, 2
    ja      .unsupported
    jmp     .pkcs1

    ; ---- ECDSA: eax = 0, 1, 2 for SHA-256, -384, -512
.ecdsa:
    test    r14d, r14d
    jnz     .bad                            ; RFC 5758 3.2: the parameters MUST be absent
    add     eax, HTTPASM_HASH_SHA256        ; (SHA-256, -384, -512: consecutive codes)
    mov     [rbp + SV_HASH], eax
    cmp     dword [rbp + SV_MODE], 0
    jne     .digest_only                    ; ha_signature_digest: the hash known, no key to judge
    mov     rbx, [rbp + SV_KEY]
    mov     eax, [rbx + httpasm_public_key.kind]
    mov     edx, 32                         ; the order's octets, by the curve
    cmp     eax, HTTPASM_KEY_P256
    je      .ecdsa_key
    mov     edx, 48
    cmp     eax, HTTPASM_KEY_P384
    je      .ecdsa_key
    mov     edx, 66
    cmp     eax, HTTPASM_KEY_P521
    jne     .bad                            ; not a curve's key: it made no ECDSA signature
.ecdsa_key:
    mov     rdi, [rbp + SV_SIG]
    mov     rsi, [rbp + SV_SIG_LEN]
    lea     rcx, [rbp + SV_RAW]
    call    cs_ecdsa_raw
    test    eax, eax
    jnz     .bad
    call    .digest
    lea     rdi, [rbx + httpasm_public_key.point]
    lea     rsi, [rbp + SV_DIGEST]
    mov     edx, [rbp + SV_DLEN]
    lea     rcx, [rbp + SV_RAW]
    mov     eax, [rbx + httpasm_public_key.kind]
    cmp     eax, HTTPASM_KEY_P384
    je      .verify_p384
    cmp     eax, HTTPASM_KEY_P521
    je      .verify_p521
    call    httpasm_p256_verify
    jmp     .verdict
.verify_p384:
    call    httpasm_p384_verify
    jmp     .verdict
.verify_p521:
    call    httpasm_p521_verify
    jmp     .verdict

    ; ---- RSASSA-PKCS1-v1_5: eax = 0, 1, 2 for SHA-256, -384, -512
.pkcs1:
    ; the parameters NULL (RFC 8017 A.2.4), or absent (RFC 4055 5: implementations MUST accept
    ; both); anything else is no AlgorithmIdentifier of these
    test    r14d, r14d
    jz      .pkcs1_named
    cmp     dword [rbp + SV_PARAMS + httpasm_asn1.tag], HTTPASM_ASN1_NULL
    jne     .bad
.pkcs1_named:
    add     eax, HTTPASM_HASH_SHA256
    mov     [rbp + SV_HASH], eax
    cmp     dword [rbp + SV_MODE], 0
    jne     .digest_only                    ; ha_signature_digest: the hash known, no key to judge
    mov     rbx, [rbp + SV_KEY]
    cmp     dword [rbx + httpasm_public_key.kind], HTTPASM_KEY_RSA
    jne     .bad                            ; an RSASSA-PSS key signs PSS alone (RFC 4055 1.2)
    call    .digest
    lea     rdi, [rbx + httpasm_public_key.rsa]     ; verify_pkcs1(key, hash, digest, s, n)
    mov     esi, [rbp + SV_HASH]
    lea     rdx, [rbp + SV_DIGEST]
    mov     rcx, [rbp + SV_SIG]
    mov     r8, [rbp + SV_SIG_LEN]
    call    httpasm_rsa_verify_pkcs1
    jmp     .verdict

    ; ---- RSASSA-PSS: the parameters' four fields, then the key's own parameters
.pss:
    test    r14d, r14d
    jz      .bad                            ; RFC 4055 3.1: present with a signature value
    cmp     dword [rbp + SV_PARAMS + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    mov     r12, [rbp + SV_PARAMS + httpasm_asn1.content]
    mov     r13, [rbp + SV_PARAMS + httpasm_asn1.content_length]
    add     r13, r12
    ; the defaults: sha1, mgf1SHA1, 20, trailerFieldBC (each recognized, written out or not)
    mov     dword [rbp + SV_HASH], HTTPASM_HASH_SHA1
    mov     dword [rbp + SV_MGF], HTTPASM_HASH_SHA1
    mov     qword [rbp + SV_SALT], 20
    xor     r15d, r15d                      ; the next field's lowest number: in order, once each
.pss_field:
    cmp     r12, r13
    je      .pss_read
    CS_READ [rbp + SV_E1], r12, r13
    add     r12, [rbp + SV_E1 + httpasm_asn1.length]
    ; [n] EXPLICIT, n 0 to 3, after the field before it
    mov     eax, [rbp + SV_E1 + httpasm_asn1.tag]
    mov     ecx, eax
    and     ecx, ~HTTPASM_ASN1_NUMBER
    cmp     ecx, HTTPASM_ASN1_CONTEXT | HTTPASM_ASN1_CONSTRUCTED
    jne     .bad
    and     eax, HTTPASM_ASN1_NUMBER
    cmp     eax, 3
    ja      .bad
    cmp     eax, r15d
    jb      .bad                            ; out of order, or a field twice
    lea     r15d, [rax + 1]
    mov     rdi, [rbp + SV_E1 + httpasm_asn1.content]
    mov     rsi, [rbp + SV_E1 + httpasm_asn1.content_length]
    cmp     eax, 1
    jb      .pss_hash
    je      .pss_mask
    cmp     eax, 2
    je      .pss_salt
    ; [3] trailerField INTEGER: 1 alone (RFC 4055 3.1: the value MUST be 1, recognized present)
    ; (r8 and r9 carry the field's contents: CS_READ's first move overwrites rdi)
    mov     r8, rdi
    lea     r9, [rdi + rsi]
    CS_READ [rbp + SV_E2], r8, r9
    mov     rax, [rbp + SV_E2 + httpasm_asn1.length]
    cmp     rax, [rbp + SV_E1 + httpasm_asn1.content_length]
    jne     .bad                            ; [3] holds the INTEGER alone
    cmp     dword [rbp + SV_E2 + httpasm_asn1.tag], HTTPASM_ASN1_INTEGER
    jne     .bad
    cmp     qword [rbp + SV_E2 + httpasm_asn1.content_length], 1
    jne     .bad
    mov     rax, [rbp + SV_E2 + httpasm_asn1.content]
    cmp     byte [rax], 1
    jne     .bad
    jmp     .pss_field
.pss_hash:
    ; [0] hashAlgorithm: one AlgorithmIdentifier of a hash (0: one this library does not know)
    call    cs_hash_algorithm
    test    eax, eax
    js      .bad
    mov     [rbp + SV_HASH], eax
    jmp     .pss_field
.pss_mask:
    ; [1] maskGenAlgorithm: MGF1 and its hash (0: another function, or a hash not known)
    call    cs_mask_algorithm
    test    eax, eax
    js      .bad
    mov     [rbp + SV_MGF], eax
    jmp     .pss_field
.pss_salt:
    ; [2] saltLength INTEGER: 0 to 2^63 - 1 (a negative one is no length; a length the modulus
    ; cannot hold, the primitive refuses)
    mov     r8, rdi
    lea     r9, [rdi + rsi]
    CS_READ [rbp + SV_E2], r8, r9
    mov     rax, [rbp + SV_E2 + httpasm_asn1.length]
    cmp     rax, [rbp + SV_E1 + httpasm_asn1.content_length]
    jne     .bad                            ; [2] holds the INTEGER alone
    cmp     dword [rbp + SV_E2 + httpasm_asn1.tag], HTTPASM_ASN1_INTEGER
    jne     .bad
    mov     rsi, [rbp + SV_E2 + httpasm_asn1.content]
    mov     rcx, [rbp + SV_E2 + httpasm_asn1.content_length]
    test    byte [rsi], 0x80
    jnz     .bad                            ; negative (the reader guarantees one octet at least)
    cmp     rcx, 8
    ja      .bad                            ; past 2^63 - 1 (DER's minimal form: nine octets mean more)
    xor     eax, eax
.salt_octet:
    shl     rax, 8
    movzx   edx, byte [rsi]
    or      rax, rdx
    inc     rsi
    dec     rcx
    jnz     .salt_octet
    mov     [rbp + SV_SALT], rax
    jmp     .pss_field
.pss_read:
    ; the hash SHA-256, -384 or -512, MGF1 over the same one; else not verified here (SHA-1 and
    ; SHA-224 among them, and an MGF1 hash other than the signature's: RFC 4055 3.1 strongly
    ; recommends them equal, and the primitive's MGF1 uses the signature's)
    mov     eax, [rbp + SV_HASH]
    cmp     eax, HTTPASM_HASH_SHA256
    jb      .unsupported
    cmp     eax, HTTPASM_HASH_SHA512
    ja      .unsupported
    cmp     eax, [rbp + SV_MGF]
    jne     .unsupported
    cmp     dword [rbp + SV_MODE], 0
    jne     .digest_only                    ; ha_signature_digest: the parameters read, no key to judge
    ; the key: rsaEncryption's takes any PSS parameters, and so does an id-RSASSA-PSS key without
    ; parameters (pss_hash 0); one with parameters binds the signature's to its own: the same
    ; hash, and the same salt length - RFC 9846 4.3.3 has a certificate signature's parameters
    ; "identical to those in the public key", stricter than RFC 4055 3.3's "greater or equal"
    ; salt, which constrains signers (a validator refusing a longer salt breaks no MUST of 4055's)
    mov     rbx, [rbp + SV_KEY]
    mov     ecx, [rbx + httpasm_public_key.kind]
    cmp     ecx, HTTPASM_KEY_RSA
    je      .pss_verify
    cmp     ecx, HTTPASM_KEY_RSA_PSS
    jne     .bad
    mov     ecx, [rbx + httpasm_public_key.pss_hash]
    test    ecx, ecx
    jz      .pss_verify                     ; no parameters: any hash, any salt
    cmp     ecx, eax
    jne     .bad                            ; another hash than the key's parameters bind
    mov     ecx, [rbx + httpasm_public_key.pss_salt]
    cmp     [rbp + SV_SALT], rcx
    jne     .bad                            ; another salt length than the key's
.pss_verify:
    call    .digest
    lea     rdi, [rbx + httpasm_public_key.rsa]     ; verify_pss(key, hash, digest, salt, s, n)
    mov     esi, [rbp + SV_HASH]
    lea     rdx, [rbp + SV_DIGEST]
    mov     rcx, [rbp + SV_SALT]
    mov     r8, [rbp + SV_SIG]
    mov     r9, [rbp + SV_SIG_LEN]
    call    httpasm_rsa_verify_pss
    jmp     .verdict

    ; ---- EdDSA: the signed octets themselves (pure EdDSA)
.ed25519:
    cmp     dword [rbp + SV_MODE], 0
    jne     .no_digest                      ; pure EdDSA signs the octets themselves: no digest to make
    test    r14d, r14d
    jnz     .bad                            ; RFC 8410 6: the parameters MUST be absent
    mov     rbx, [rbp + SV_KEY]
    cmp     dword [rbx + httpasm_public_key.kind], HTTPASM_KEY_ED25519
    jne     .bad
    cmp     qword [rbp + SV_SIG_LEN], 64
    jne     .bad
    lea     rdi, [rbx + httpasm_public_key.point]   ; verify(key, message, n, signature)
    mov     rsi, [rbp + SV_DATA]
    mov     rdx, [rbp + SV_LEN]
    mov     rcx, [rbp + SV_SIG]
    call    httpasm_ed25519_verify
    jmp     .verdict
.ed448:
    cmp     dword [rbp + SV_MODE], 0
    jne     .no_digest                      ; (as Ed25519)
    test    r14d, r14d
    jnz     .bad
    mov     rbx, [rbp + SV_KEY]
    cmp     dword [rbx + httpasm_public_key.kind], HTTPASM_KEY_ED448
    jne     .bad
    cmp     qword [rbp + SV_SIG_LEN], 114
    jne     .bad
    lea     rdi, [rbx + httpasm_public_key.point]   ; verify(key, message, n, no context, s)
    mov     rsi, [rbp + SV_DATA]
    mov     rdx, [rbp + SV_LEN]
    xor     ecx, ecx
    xor     r8d, r8d
    mov     r9, [rbp + SV_SIG]
    call    httpasm_ed448_verify

.verdict:
    test    eax, eax
    jnz     .bad
    xor     eax, eax
    jmp     .out
.unsupported:
    mov     eax, -4
    jmp     .out
.bad:
    mov     eax, -1
.out:
    CS_EPILOGUE SV_FRAME

    ; ---- ha_signature_digest's end: the data's digest under SV_HASH into the caller's block - its
    ; hash, its octets, the digest - and the hash as the answer
.digest_only:
    call    .digest
    mov     rdi, [rbp + SV_OUT]
    mov     eax, [rbp + SV_HASH]
    mov     [rdi + DG_HASH], eax
    mov     ecx, [rbp + SV_DLEN]
    mov     [rdi + DG_LENGTH], ecx
    lea     rsi, [rbp + SV_DIGEST]
    add     rdi, DG_OCTETS
    rep     movsb                           ; (32, 48 or 64 octets)
    mov     eax, [rbp + SV_HASH]
    jmp     .out
.no_digest:
    xor     eax, eax
    jmp     .out

; .digest (local; called from the body, rsp 8 mod 16 inside: it pads): the data's digest under
; SV_HASH into SV_DIGEST, its octets into SV_DLEN - the given block's when SV_GIVEN names one made
; under this hash (ha_signature_verify_given: the data then not read at all), else the data hashed.
; The block's octets are SV_HASH's own (32, 48 or 64: (hash - 1) x 16 for SHA-256, -384, -512),
; never its length field: a block in the caller's memory cannot make the copy overrun the frame.
; Clobbers the caller-saved registers.
.digest:
    sub     rsp, 8
    mov     rax, [rbp + SV_GIVEN]
    test    rax, rax
    jz      .digest_hash
    mov     ecx, [rax + DG_HASH]
    cmp     ecx, [rbp + SV_HASH]
    jne     .digest_hash                    ; (never: the block was made for this very algorithm)
    dec     ecx
    shl     ecx, 4                          ; SHA-256 (3) 32, SHA-384 (4) 48, SHA-512 (5) 64
    mov     [rbp + SV_DLEN], ecx
    lea     rsi, [rax + DG_OCTETS]
    lea     rdi, [rbp + SV_DIGEST]
    rep     movsb
    add     rsp, 8
    ret
.digest_hash:
    mov     edi, [rbp + SV_HASH]
    mov     rsi, [rbp + SV_DATA]
    mov     rdx, [rbp + SV_LEN]
    lea     rcx, [rbp + SV_DIGEST]
    call    cs_digest
    mov     [rbp + SV_DLEN], eax
    add     rsp, 8
    ret
.end:

; -----------------------------------------------------------------------------
; int ha_signature_verify_given(const httpasm_public_key *key, const uint8_t *algorithm,
;                               size_t algorithm_length, const uint8_t *data, size_t length,
;                               const uint8_t *signature, size_t signature_length,
;                               const void *given)
;   httpasm_signature_verify's answers (0, -1, -4), the data's digest given: given is a digest
;   block (DG_*: httpasm_crl_record's digest_hash, digest_length, digest) that ha_signature_digest
;   made of these very data under this very algorithm, taken instead of hashing the data again when
;   its hash is the algorithm's (a block of another hash is never taken: the data are hashed then).
;   data and length stay the signed octets: pure EdDSA signs them, and has no digest. The cost a
;   CRL's signature would pay in every validation - hashing its whole TBSCertList (290 us for one
;   of 10,000 entries) - is paid once, when the store adds it. Internal (ha_): asn1/revocation.asm.
;   Footgun (for internal callers): a block not made of these data verifies a signature over
;   other octets - the store makes it of the very DER it keeps, read-only after the add.
; -----------------------------------------------------------------------------
global ha_signature_verify_given:function hidden (ha_signature_verify_given.end - ha_signature_verify_given)
align 16
ha_signature_verify_given:
    CS_PROLOGUE SV_FRAME
    mov     rax, [rbp + SV_FRAME + 64]      ; the eighth argument (past the pushes, the return and the seventh)
    mov     [rbp + SV_GIVEN], rax
    jmp     httpasm_signature_verify.verify ; (the same frame: its body reads the seventh argument there)
.end:

; -----------------------------------------------------------------------------
; int ha_signature_digest(const uint8_t *algorithm, size_t algorithm_length, const uint8_t *data,
;                         size_t length, void *block)
;   The digest httpasm_signature_verify verifies a signature under that AlgorithmIdentifier over:
;   the algorithm read exactly as there (its very body, in a mode with no key and no signature, so
;   a block made here always meets its verification's hash), data[0..length) hashed under its hash
;   into block (DG_*: the hash, its octets, the digest in 64 octets of room). Returns the hash
;   (HTTPASM_HASH_SHA256, _SHA384, _SHA512); 0 when the algorithm signs the data themselves
;   (Ed25519, Ed448: no digest to make); -4 or -1 as httpasm_signature_verify answers an algorithm
;   it does not verify or a malformed one. block is written only for a hash. Internal (ha_):
;   asn1/crlstore.asm, once a CRL is added.
; -----------------------------------------------------------------------------
global ha_signature_digest:function hidden (ha_signature_digest.end - ha_signature_digest)
align 16
ha_signature_digest:
    CS_PROLOGUE SV_FRAME
    mov     [rbp + SV_OUT], r8
    mov     qword [rbp + SV_GIVEN], 0
    mov     qword [rbp + SV_SIG_LEN], 0
    mov     dword [rbp + SV_MODE], 1
    mov     r8, rcx                         ; the body's registers: no key, the algorithm, its
    mov     rcx, rdx                        ; octets, the data, theirs, no signature
    mov     rdx, rsi
    mov     rsi, rdi
    xor     edi, edi
    xor     r9d, r9d
    jmp     httpasm_signature_verify.body
.end:

; -----------------------------------------------------------------------------
; int httpasm_certificate_verify(const httpasm_certificate *c, const httpasm_public_key *issuer)
;   The certificate's signature (signatureAlgorithm over tbsCertificate) by the issuer's key:
;   httpasm_signature_verify's answers (0, -1, -4). An RFC 9925 unsigned certificate
;   (HTTPASM_CERTIFICATE_UNSIGNED) answers -1: it carries no signature, and 9925 4 has a
;   validator never take it in a certification path.
; -----------------------------------------------------------------------------
global httpasm_certificate_verify:function (httpasm_certificate_verify.end - httpasm_certificate_verify)
align 16
httpasm_certificate_verify:
    test    dword [rdi + httpasm_certificate.flags], HTTPASM_CERTIFICATE_UNSIGNED
    jnz     .unsigned
    sub     rsp, 24                         ; the seventh argument at [rsp], rsp 16-aligned at the call
    mov     rax, [rdi + httpasm_certificate.signature_length]
    mov     [rsp], rax
    mov     rax, rdi
    mov     rdi, rsi                        ; (key, algorithm, its octets, tbs, its octets, s)
    mov     rsi, [rax + httpasm_certificate.signature_algorithm]
    mov     rdx, [rax + httpasm_certificate.signature_algorithm_length]
    mov     rcx, [rax + httpasm_certificate.tbs]
    mov     r8, [rax + httpasm_certificate.tbs_length]
    mov     r9, [rax + httpasm_certificate.signature]
    call    httpasm_signature_verify
    add     rsp, 24
    ret
.unsigned:
    mov     eax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; cs_digest: edi = HTTPASM_HASH_SHA256, _SHA384 or _SHA512, rsi = the data, rdx = its octets,
;   rcx = room for the digest (64 octets) -> eax = the digest's octets (32, 48, 64). Any other
;   hash code is SHA-256's (the callers pass these three alone). Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
cs_digest:
    push    rbx                             ; (one push: rsp 16-aligned at the calls)
    mov     ebx, edi
    mov     rdi, rsi                        ; (data, n, digest)
    mov     rsi, rdx
    mov     rdx, rcx
    cmp     ebx, HTTPASM_HASH_SHA384
    je      .sha384
    cmp     ebx, HTTPASM_HASH_SHA512
    je      .sha512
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

; -----------------------------------------------------------------------------
; cs_ecdsa_raw: rdi = an ECDSA signature's octets (an ECDSA-Sig-Value's DER), rsi = their count,
;   edx = the curve order's octets (32, 48, 66), rcx = room for r || s (2 x edx octets) -> eax = 0
;   with r and s each written right-aligned in its edx octets (zeros before it); -1 when the octets
;   are not exactly SEQUENCE { r INTEGER, s INTEGER } in DER (the reader's rules: minimal lengths
;   and INTEGERs), an INTEGER is negative, or one is wider than the order (the sign octet of a
;   value whose top bit is set aside). Zero, and values past the order, are the curve's verify's to
;   refuse. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
ER_SEQ      equ 0                           ; httpasm_asn1: the SEQUENCE
ER_INT      equ 32                          ; an INTEGER
ER_END      equ 64                          ; the SEQUENCE's contents' end
ER_OUT      equ 72                          ; r || s
ER_N        equ 80                          ; the order's octets
ER_FRAME    equ 88                          ; (8 mod 16: with the six pushes, rsp 16-aligned)

align 16
cs_ecdsa_raw:
    CS_PROLOGUE ER_FRAME
    mov     [rbp + ER_OUT], rcx
    mov     edx, edx
    mov     [rbp + ER_N], rdx
    mov     r12, rdi
    lea     r13, [rdi + rsi]
    CS_READ [rbp + ER_SEQ], r12, r13
    mov     rax, [rbp + ER_SEQ + httpasm_asn1.length]
    add     rax, r12
    cmp     rax, r13
    jne     .bad                            ; the signature is the SEQUENCE exactly
    cmp     dword [rbp + ER_SEQ + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    mov     r12, [rbp + ER_SEQ + httpasm_asn1.content]
    mov     rax, [rbp + ER_SEQ + httpasm_asn1.content_length]
    add     rax, r12
    mov     [rbp + ER_END], rax
    ; r || s zeroed first: each value is copied right-aligned over its zeros
    mov     rdi, [rbp + ER_OUT]
    mov     rcx, [rbp + ER_N]
    add     rcx, rcx
    xor     eax, eax
    rep     stosb
    xor     r14d, r14d                      ; 0: r, 1: s
.integer:
    CS_READ [rbp + ER_INT], r12, [rbp + ER_END]
    cmp     dword [rbp + ER_INT + httpasm_asn1.tag], HTTPASM_ASN1_INTEGER
    jne     .bad
    add     r12, [rbp + ER_INT + httpasm_asn1.length]
    mov     rsi, [rbp + ER_INT + httpasm_asn1.content]
    mov     rcx, [rbp + ER_INT + httpasm_asn1.content_length]
    test    byte [rsi], 0x80                ; (the reader guarantees one contents octet at least)
    jnz     .bad                            ; negative
    cmp     rcx, 1
    je      .sized
    cmp     byte [rsi], 0
    jne     .sized
    inc     rsi                             ; the sign octet before a top bit set (DER's minimal
    dec     rcx                             ; form has it only there)
.sized:
    cmp     rcx, [rbp + ER_N]
    ja      .bad                            ; wider than the order
    mov     rdi, [rbp + ER_OUT]             ; its end: out + n (r) or out + 2n (s), less its octets
    mov     rax, [rbp + ER_N]
    add     rdi, rax
    test    r14d, r14d
    jz      .place
    add     rdi, rax
.place:
    sub     rdi, rcx
    rep     movsb
    inc     r14d
    cmp     r14d, 2
    jb      .integer
    cmp     r12, [rbp + ER_END]
    jne     .bad                            ; nothing after s
    xor     eax, eax
    jmp     .out
.bad:
    mov     eax, -1
.out:
    CS_EPILOGUE ER_FRAME

; -----------------------------------------------------------------------------
; cs_hash_algorithm: rdi = an AlgorithmIdentifier's whole DER (exactly), rsi = its octets -> eax =
;   the hash it names - HTTPASM_HASH_SHA1 (1.3.14.3.2.26), _SHA224, _SHA256, _SHA384, _SHA512
;   (2.16.840.1.101.3.4.2.4, .1, .2, .3) - or 0 for another identifier; -1 when it is not
;   SEQUENCE { OBJECT IDENTIFIER, NULL OPTIONAL } exactly (RFC 8017 B.1 and RFC 4055 2.1: the
;   hashes' parameters NULL, or absent - implementations MUST accept both). Clobbers the
;   caller-saved registers.
;   (M3 step 7b) ha_hash_algorithm is the same function for asn1/ocsp.asm - an OCSP CertID's
;   hashAlgorithm (RFC 6960 4.1.1) is a hash's AlgorithmIdentifier of this very shape, so one
;   recognizer decides both and a CertID's hash can never be read differently from a signature's.
;   Hidden: the library's alone.
; -----------------------------------------------------------------------------
HA_E1       equ 0                           ; httpasm_asn1: the SEQUENCE
HA_E2       equ 32                          ; its algorithm
HA_E3       equ 64                          ; its parameters
HA_FRAME    equ 104                         ; (8 mod 16)

global ha_hash_algorithm:function hidden (cs_hash_algorithm.end - ha_hash_algorithm)
align 16
ha_hash_algorithm:
cs_hash_algorithm:
    CS_PROLOGUE HA_FRAME
    mov     r12, rdi
    lea     r13, [rdi + rsi]
    CS_READ [rbp + HA_E1], r12, r13
    mov     rax, [rbp + HA_E1 + httpasm_asn1.length]
    add     rax, r12
    cmp     rax, r13
    jne     .bad
    cmp     dword [rbp + HA_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    mov     r12, [rbp + HA_E1 + httpasm_asn1.content]
    mov     r13, [rbp + HA_E1 + httpasm_asn1.content_length]
    add     r13, r12
    CS_READ [rbp + HA_E2], r12, r13
    cmp     dword [rbp + HA_E2 + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    add     r12, [rbp + HA_E2 + httpasm_asn1.length]
    cmp     r12, r13
    je      .named
    CS_READ [rbp + HA_E3], r12, r13
    cmp     dword [rbp + HA_E3 + httpasm_asn1.tag], HTTPASM_ASN1_NULL
    jne     .bad
    add     r12, [rbp + HA_E3 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad
.named:
    mov     rsi, [rbp + HA_E2 + httpasm_asn1.content]
    mov     rcx, [rbp + HA_E2 + httpasm_asn1.content_length]
    cmp     rcx, 5
    je      .sha1
    cmp     rcx, 9
    jne     .other
    mov     rax, [rsi]
    mov     rdx, CS_NIST_HASH
    cmp     rax, rdx
    jne     .other
    movzx   ecx, byte [rsi + 8]
    mov     eax, HTTPASM_HASH_SHA256
    cmp     ecx, 1
    je      .out
    mov     eax, HTTPASM_HASH_SHA384
    cmp     ecx, 2
    je      .out
    mov     eax, HTTPASM_HASH_SHA512
    cmp     ecx, 3
    je      .out
    mov     eax, HTTPASM_HASH_SHA224
    cmp     ecx, 4
    je      .out
    jmp     .other
.sha1:
    cmp     dword [rsi], CS_SHA1_HEAD
    jne     .other
    cmp     byte [rsi + 4], 0x1A
    jne     .other
    mov     eax, HTTPASM_HASH_SHA1
    jmp     .out
.other:
    xor     eax, eax
    jmp     .out
.bad:
    mov     eax, -1
.out:
    CS_EPILOGUE HA_FRAME
.end:

; -----------------------------------------------------------------------------
; cs_mask_algorithm: rdi = a MaskGenAlgorithm's whole DER (exactly), rsi = its octets -> eax = the
;   hash of MGF1's parameters (cs_hash_algorithm's answers, 0 for a hash not known), or 0 for
;   another mask generation function; -1 when it is not SEQUENCE { OBJECT IDENTIFIER, parameters
;   OPTIONAL } exactly, or is MGF1 whose parameters are not one HashAlgorithm (RFC 4055 6 and RFC
;   8017 C: present, a HashAlgorithm). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
MA_E1       equ 0                           ; httpasm_asn1: the SEQUENCE
MA_E2       equ 32                          ; its algorithm
MA_E3       equ 64                          ; its parameters
MA_PARAMS   equ 96                          ; the parameters' first octet
MA_FRAME    equ 104                         ; (8 mod 16)

align 16
cs_mask_algorithm:
    CS_PROLOGUE MA_FRAME
    mov     r12, rdi
    lea     r13, [rdi + rsi]
    CS_READ [rbp + MA_E1], r12, r13
    mov     rax, [rbp + MA_E1 + httpasm_asn1.length]
    add     rax, r12
    cmp     rax, r13
    jne     .bad
    cmp     dword [rbp + MA_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    mov     r12, [rbp + MA_E1 + httpasm_asn1.content]
    mov     r13, [rbp + MA_E1 + httpasm_asn1.content_length]
    add     r13, r12
    CS_READ [rbp + MA_E2], r12, r13
    cmp     dword [rbp + MA_E2 + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    add     r12, [rbp + MA_E2 + httpasm_asn1.length]
    xor     r14d, r14d                      ; parameters: absent
    cmp     r12, r13
    je      .named
    mov     [rbp + MA_PARAMS], r12
    CS_READ [rbp + MA_E3], r12, r13
    add     r12, [rbp + MA_E3 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad                            ; one element of parameters at most
    mov     r14d, 1
.named:
    ; id-mgf1, 1.2.840.113549.1.1.8 (2A 86 48 86 F7 0D 01 01 08); another function: 0
    cmp     qword [rbp + MA_E2 + httpasm_asn1.content_length], 9
    jne     .other
    mov     rsi, [rbp + MA_E2 + httpasm_asn1.content]
    mov     rax, [rsi]
    mov     rdx, CS_PKCS1
    cmp     rax, rdx
    jne     .other
    cmp     byte [rsi + 8], 8
    jne     .other
    test    r14d, r14d
    jz      .bad                            ; MGF1's parameters MUST be present
    mov     rdi, [rbp + MA_PARAMS]          ; its HashAlgorithm, whole
    mov     rsi, [rbp + MA_E3 + httpasm_asn1.length]
    call    cs_hash_algorithm
    jmp     .out
.other:
    xor     eax, eax
    jmp     .out
.bad:
    mov     eax, -1
.out:
    CS_EPILOGUE MA_FRAME
