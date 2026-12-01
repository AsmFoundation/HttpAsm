; =============================================================================
; asn1/pkcs12.asm - PKCS #12 files (RFC 7292; M3 step 5): a .pfx / .p12's private key and
; certificates, handed over as PEM's are - the key prepared as httpasm_private_key_load prepares
; one, the certificates' DER in an array with the leaf first and its issuers after it, as
; httpasm_pem_certificates gives a fullchain.pem's - for httpasm_tls13_server_config_init (or
; the client's).
;
; httpasm_pkcs12_load(p12, key, pfx, length, password, password_length):
;   - PFX ::= SEQUENCE { version 3, authSafe ContentInfo, macData MacData OPTIONAL }, nothing
;     after it; BER throughout (RFC 7292 4: "BER-encoding"; Windows, macOS and Java write
;     indefinite lengths and constructed strings), read by asn1/asn1.asm's reader.
;   - authSafe: password integrity mode only - contentType data, its content [0] an OCTET
;     STRING holding the AuthenticatedSafe; signedData (public-key integrity) is unsupported.
;   - macData verified before anything is decrypted (asn1/pbe.asm: the legacy HMAC under
;     Appendix B's key, or RFC 9879's PBMAC1). A file without it reads only under
;     HTTPASM_PKCS12_ALLOW_NO_MAC (footgun: nothing then says the file is the one written).
;   - AuthenticatedSafe ::= SEQUENCE OF ContentInfo: data (a SafeContents in the clear), or
;     encryptedData (RFC 5652 8: version 0, or 2 with unprotectedAttrs; EncryptedContentInfo
;     { data, the algorithm, encryptedContent [0] IMPLICIT }) decrypted by asn1/pbe.asm;
;     envelopedData (public-key privacy) is unsupported.
;   - SafeContents ::= SEQUENCE OF SafeBag { bagId, bagValue [0] EXPLICIT, bagAttributes SET
;     OF OPTIONAL }: keyBag (a PrivateKeyInfo), pkcs8ShroudedKeyBag (an EncryptedPrivateKeyInfo,
;     asn1/pbe.asm's ha_pbe_key) - the first key loaded, later ones counted; certBag with
;     x509Certificate (its DER copied into the room), other certificate types counted as
;     skipped; crlBag, secretBag and unknown bag types skipped and counted; safeContentsBag
;     followed, four levels deep at most. localKeyId (PKCS #9) read from the attributes.
;   - The certificates in order: the leaf - the first whose public key is the key's
;     (httpasm_private_key_matches), preferring one whose localKeyId is the key's - then its
;     issuer, its issuer's issuer (RFC 5280 7.1's name comparison), up to
;     HTTPASM_PKCS12_CHAIN_MAX, stopping at a self-issued one; the rest after them in the file's
;     order. p12->chain counts the leaf's chain.
;
; The room: 3 x the file's length - the certificates' records first (a certificate is never
; larger than its bag in the file), then two work areas, each as long as the file: one for a
; BER-constructed authSafe's value, one for each SafeContents decrypted (or gathered). Both are
; wiped before the function returns (a decrypted SafeContents may hold a keyBag in the clear),
; and so is the context (the password's forms, the derived keys) and the frame's key room.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "asn1/pbe.inc"

extern ha_asn1_read                         ; asn1/asn1.asm
extern ha_asn1_gather
extern httpasm_asn1_check
extern ha_pkcs_oid                          ; asn1/pbe.asm
extern ha_pbe_init
extern ha_pbe_wipe
extern ha_pkcs12_mac
extern ha_pbe_decrypt
extern ha_pbe_key
extern httpasm_private_key_load             ; asn1/keys.asm
extern httpasm_certificate_read             ; asn1/x509.asm
extern httpasm_public_key_read
extern httpasm_private_key_matches
extern httpasm_name_equal                   ; asn1/x500.asm

P12_NEST_MAX    equ 4                       ; safeContentsBag levels followed
P12_KEYID_MAX   equ 64                      ; a localKeyId kept for matching (longer: none)
P12_CONTEXT_0   equ HTTPASM_ASN1_CONTEXT | HTTPASM_ASN1_CONSTRUCTED      ; [0], constructed
P12_IMPLICIT_0  equ HTTPASM_ASN1_CONTEXT                                  ; [0], primitive
P12_IMPLICIT_1  equ HTTPASM_ASN1_CONTEXT | HTTPASM_ASN1_CONSTRUCTED | 1   ; [1] IMPLICIT SET

; P12_READ slot, cursor, end: the BER element at cursor (before end) read into slot; a jump to
; the enclosing function's .bad when none is there. Clobbers the caller-saved registers.
%macro P12_READ 3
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

; P12_END slot: rax = the end of the element's contents.
%macro P12_END 1
    mov     rax, [%1 + httpasm_asn1.content]
    add     rax, [%1 + httpasm_asn1.content_length]
%endmacro

; P12_WHOLE slot: rax = the element's whole encoding's start, rdx = its length. The encoding ends
; past its contents - and past its two end-of-contents octets when its length is BER's indefinite
; one (.length counts them, .content_length does not) - so the start is that end less .length.
%macro P12_WHOLE 1
    mov     rax, [%1 + httpasm_asn1.content]
    add     rax, [%1 + httpasm_asn1.content_length]
    test    dword [%1 + httpasm_asn1.flags], HTTPASM_ASN1_INDEFINITE
    jz      %%ended
    add     rax, 2                          ; the end-of-contents octets
%%ended:
    mov     rdx, [%1 + httpasm_asn1.length]
    sub     rax, rdx
%endmacro

; The load's frame (rbp = rsp after it is taken; the helpers below address it through rbp).
PL_PBE          equ 0                                       ; the context (asn1/pbe.inc)
PL_KEYROOM      equ (ha_pbe_size + 15) & ~15                ; a shrouded key's plaintext
PL_PUB          equ PL_KEYROOM + HTTPASM_PKCS12_KEY_MAX     ; httpasm_public_key
PL_CERT         equ (PL_PUB + httpasm_public_key_size + 15) & ~15   ; httpasm_certificate x 2
PL_CERT2        equ PL_CERT + ((httpasm_certificate_size + 15) & ~15)
PL_E            equ PL_CERT2 + ((httpasm_certificate_size + 15) & ~15)  ; 16 element slots
PL_KEYID        equ PL_E + 16 * 32                          ; the loaded key's localKeyId
PL_P12          equ PL_KEYID + P12_KEYID_MAX                ; the arguments
PL_KEYOUT       equ PL_P12 + 8
PL_PFX          equ PL_KEYOUT + 8
PL_LENGTH       equ PL_PFX + 8
PL_PASSWORD     equ PL_LENGTH + 8
PL_PASSWORD_LEN equ PL_PASSWORD + 8
PL_NEXT         equ PL_PASSWORD_LEN + 8                     ; the next record's place
PL_CERTS_END    equ PL_NEXT + 8                             ; the records' area's end
PL_AREA_A       equ PL_CERTS_END + 8                        ; the work areas
PL_AREA_B       equ PL_AREA_A + 8
PL_RECORDS      equ PL_AREA_B + 8                           ; certificates recorded
PL_KIND         equ PL_RECORDS + 8                          ; the key loaded (0: none yet)
PL_KEYID_LEN    equ PL_KIND + 8
PL_VALUE        equ PL_KEYID_LEN + 8                        ; the authSafe's value, its octets
PL_VALUE_LEN    equ PL_VALUE + 8
PL_CURSOR       equ PL_VALUE_LEN + 8                        ; the AuthenticatedSafe's walk
PL_END          equ PL_CURSOR + 8
PL_RESULT       equ PL_END + 8
PL_LEAF         equ PL_RESULT + 8
PL_USED         equ PL_LEAF + 8
PL_FRAME        equ ((PL_USED + 15) & ~15) + 8              ; (8 mod 16 after six pushes)

; the element slots
E_PFX           equ PL_E + 0 * 32
E_VERSION       equ PL_E + 1 * 32
E_AUTH          equ PL_E + 2 * 32
E_TYPE          equ PL_E + 3 * 32
E_CONTENT       equ PL_E + 4 * 32
E_OCTETS        equ PL_E + 5 * 32
E_MAC           equ PL_E + 6 * 32
E_SAFE          equ PL_E + 7 * 32
E_CI            equ PL_E + 8 * 32
E_CI_TYPE       equ PL_E + 9 * 32
E_CI_CONTENT    equ PL_E + 10 * 32
E_ED            equ PL_E + 11 * 32
E_ED_VERSION    equ PL_E + 12 * 32
E_ECI           equ PL_E + 13 * 32
E_ECI_ALG       equ PL_E + 14 * 32
E_ECI_CONTENT   equ PL_E + 15 * 32

section .text

; -----------------------------------------------------------------------------
; int httpasm_pkcs12_load(httpasm_pkcs12 *p12, httpasm_private_key *key, const uint8_t *pfx,
;                         size_t length, const uint8_t *password, size_t password_length)
;   See the header above and httpasm.h. Returns the key's kind (HTTPASM_KEY_*), 0 when the file
;   holds no key (or key is NULL); -1 malformed (or a key the loader refuses, or arguments out of
;   range); -2 the wrong password; -3 the room or the arrays too small (p12->capacity or
;   p12->count then say what is needed); -4 unsupported; -5 refused by policy (the KDF work over
;   p12->work_max, or no MAC without HTTPASM_PKCS12_ALLOW_NO_MAC). On anything but a kind or 0,
;   key is all zeros. Needs about 125 KiB of stack: this frame (24 KiB, touched a page at a time)
;   and the key loader's under it.
; -----------------------------------------------------------------------------
global httpasm_pkcs12_load:function (httpasm_pkcs12_load.end - httpasm_pkcs12_load)
align 16
httpasm_pkcs12_load:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    HA_STACK_DOWN PL_FRAME, eax             ; (over a page: a page at a time, no stack clash)
    mov     rbp, rsp
    mov     rbx, rdi                        ; the struct, throughout
    mov     [rbp + PL_P12], rdi
    mov     [rbp + PL_KEYOUT], rsi
    mov     [rbp + PL_PFX], rdx
    mov     [rbp + PL_LENGTH], rcx
    mov     [rbp + PL_PASSWORD], r8
    mov     [rbp + PL_PASSWORD_LEN], r9
    xor     eax, eax
    mov     [rbp + PL_RECORDS], rax
    mov     [rbp + PL_KIND], rax
    mov     [rbp + PL_KEYID_LEN], rax
    mov     [rbp + PL_AREA_A], rax          ; (no areas yet: nothing to wipe on an early refusal)
    mov     [rbp + PL_AREA_B], rax
    ; the outputs start empty; the key all zeros
    mov     [rbx + httpasm_pkcs12.chain], rax
    mov     [rbx + httpasm_pkcs12.work], rax
    mov     [rbx + httpasm_pkcs12.mac], eax
    mov     [rbx + httpasm_pkcs12.mac_hash], eax
    mov     [rbx + httpasm_pkcs12.encryptions], eax
    mov     [rbx + httpasm_pkcs12.keys], eax
    mov     [rbx + httpasm_pkcs12.skipped], eax
    lea     rdi, [rbp + PL_PBE]             ; the context zeroed (a refusal before its init
    call    ha_pbe_wipe                     ; wipes it again: harmless)
    mov     rdi, [rbp + PL_KEYOUT]
    test    rdi, rdi
    jz      .arguments
    mov     ecx, httpasm_private_key_size / 8
    xor     eax, eax
    rep     stosq
.arguments:
    test    dword [rbx + httpasm_pkcs12.flags], ~HTTPASM_PKCS12_ALLOW_NO_MAC
    jnz     .bad                            ; a flag this library does not know
    mov     rax, [rbp + PL_LENGTH]
    mov     rcx, rax
    shr     rcx, 60
    jnz     .bad                            ; (3 x length must not wrap)
    lea     rax, [rax + rax * 2]
    cmp     [rbx + httpasm_pkcs12.capacity], rax
    jae     .room_ok
    mov     [rbx + httpasm_pkcs12.capacity], rax
    mov     eax, -3
    jmp     .finish
.room_ok:
    cmp     qword [rbx + httpasm_pkcs12.room], 0
    je      .bad
    cmp     qword [rbx + httpasm_pkcs12.count], 0
    je      .arrays_ok
    cmp     qword [rbx + httpasm_pkcs12.certificates], 0
    je      .bad
    cmp     qword [rbx + httpasm_pkcs12.lengths], 0
    je      .bad
.arrays_ok:
    mov     rax, [rbx + httpasm_pkcs12.room]
    mov     rcx, [rbp + PL_LENGTH]
    mov     [rbp + PL_NEXT], rax            ; the records from the room's start
    add     rax, rcx
    mov     [rbp + PL_CERTS_END], rax
    mov     [rbp + PL_AREA_A], rax
    add     rax, rcx
    mov     [rbp + PL_AREA_B], rax
    lea     rdi, [rbp + PL_PBE]
    mov     rsi, [rbp + PL_PASSWORD]
    mov     rdx, [rbp + PL_PASSWORD_LEN]
    mov     rcx, [rbx + httpasm_pkcs12.work_max]
    call    ha_pbe_init
    test    eax, eax
    jnz     .bad                            ; a password over 512 octets, or not UTF-8
    ; ---- PFX ::= SEQUENCE { version INTEGER {v3(3)}, authSafe ContentInfo, macData OPTIONAL }
    mov     r15, [rbp + PL_PFX]
    add     r15, [rbp + PL_LENGTH]          ; the input's end
    P12_READ [rbp + E_PFX], [rbp + PL_PFX], r15
    mov     rax, [rbp + E_PFX + httpasm_asn1.length]
    cmp     rax, [rbp + PL_LENGTH]
    jne     .bad                            ; the input is one element exactly
    cmp     dword [rbp + E_PFX + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    P12_END rbp + E_PFX
    mov     r15, rax
    mov     r14, [rbp + E_PFX + httpasm_asn1.content]
    P12_READ [rbp + E_VERSION], r14, r15
    add     r14, [rbp + E_VERSION + httpasm_asn1.length]
    cmp     dword [rbp + E_VERSION + httpasm_asn1.tag], HTTPASM_ASN1_INTEGER
    jne     .bad
    cmp     qword [rbp + E_VERSION + httpasm_asn1.content_length], 1
    jne     .bad
    mov     rax, [rbp + E_VERSION + httpasm_asn1.content]
    cmp     byte [rax], 3
    jne     .bad                            ; v3, this document's version (4)
    ; authSafe ContentInfo ::= SEQUENCE { contentType, content [0] EXPLICIT OPTIONAL }
    P12_READ [rbp + E_AUTH], r14, r15
    add     r14, [rbp + E_AUTH + httpasm_asn1.length]
    cmp     dword [rbp + E_AUTH + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    P12_END rbp + E_AUTH
    mov     r13, rax
    mov     r12, [rbp + E_AUTH + httpasm_asn1.content]
    P12_READ [rbp + E_TYPE], r12, r13
    add     r12, [rbp + E_TYPE + httpasm_asn1.length]
    cmp     dword [rbp + E_TYPE + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    lea     rdi, [rbp + E_TYPE]
    call    ha_pkcs_oid
    cmp     eax, PKCS_SIGNED_DATA
    je      .unsupported                    ; public-key integrity mode
    cmp     eax, PKCS_DATA
    jne     .bad                            ; 4.1: data or signedData only
    P12_READ [rbp + E_CONTENT], r12, r13
    add     r12, [rbp + E_CONTENT + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad
    cmp     dword [rbp + E_CONTENT + httpasm_asn1.tag], P12_CONTEXT_0
    jne     .bad
    lea     rdi, [rbp + E_CONTENT]
    lea     rsi, [rbp + E_OCTETS]
    mov     rdx, [rbp + PL_AREA_A]
    call    p12_data                        ; the OCTET STRING's value, in place or gathered
    test    rax, rax
    jz      .bad
    mov     [rbp + PL_VALUE], rax
    mov     [rbp + PL_VALUE_LEN], rdx
    ; macData MacData OPTIONAL, last
    cmp     r14, r15
    je      .no_mac
    P12_READ [rbp + E_MAC], r14, r15
    add     r14, [rbp + E_MAC + httpasm_asn1.length]
    cmp     r14, r15
    jne     .bad
    lea     rdi, [rbp + PL_PBE]
    lea     rsi, [rbp + E_MAC]
    mov     rdx, [rbp + PL_VALUE]
    mov     rcx, [rbp + PL_VALUE_LEN]
    call    ha_pkcs12_mac                   ; integrity first: nothing decrypted before it
    test    eax, eax
    js      .finish
    mov     [rbx + httpasm_pkcs12.mac], eax
    mov     [rbx + httpasm_pkcs12.mac_hash], edx
    jmp     .safe
.no_mac:
    test    dword [rbx + httpasm_pkcs12.flags], HTTPASM_PKCS12_ALLOW_NO_MAC
    jz      .refused
.safe:
    ; ---- AuthenticatedSafe ::= SEQUENCE OF ContentInfo, the value whole
    mov     r15, [rbp + PL_VALUE]
    add     r15, [rbp + PL_VALUE_LEN]
    P12_READ [rbp + E_SAFE], [rbp + PL_VALUE], r15
    mov     rax, [rbp + E_SAFE + httpasm_asn1.length]
    cmp     rax, [rbp + PL_VALUE_LEN]
    jne     .bad
    cmp     dword [rbp + E_SAFE + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    P12_END rbp + E_SAFE
    mov     [rbp + PL_END], rax
    mov     rax, [rbp + E_SAFE + httpasm_asn1.content]
    mov     [rbp + PL_CURSOR], rax
.content_info:
    mov     r14, [rbp + PL_CURSOR]
    cmp     r14, [rbp + PL_END]
    je      .order
    P12_READ [rbp + E_CI], r14, [rbp + PL_END]
    add     r14, [rbp + E_CI + httpasm_asn1.length]
    mov     [rbp + PL_CURSOR], r14
    cmp     dword [rbp + E_CI + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    P12_END rbp + E_CI
    mov     r13, rax
    mov     r12, [rbp + E_CI + httpasm_asn1.content]
    P12_READ [rbp + E_CI_TYPE], r12, r13
    add     r12, [rbp + E_CI_TYPE + httpasm_asn1.length]
    cmp     dword [rbp + E_CI_TYPE + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    P12_READ [rbp + E_CI_CONTENT], r12, r13 ; content [0] EXPLICIT: present in every kind here
    add     r12, [rbp + E_CI_CONTENT + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad
    cmp     dword [rbp + E_CI_CONTENT + httpasm_asn1.tag], P12_CONTEXT_0
    jne     .bad
    lea     rdi, [rbp + E_CI_TYPE]
    call    ha_pkcs_oid
    cmp     eax, PKCS_DATA
    je      .plain
    cmp     eax, PKCS_ENCRYPTED_DATA
    je      .encrypted
    cmp     eax, PKCS_ENVELOPED_DATA
    je      .unsupported                    ; public-key privacy mode
    jmp     .bad                            ; 4.1: data, encryptedData or envelopedData
.plain:
    ; data: [0] holds an OCTET STRING whose value is a SafeContents
    lea     rdi, [rbp + E_CI_CONTENT]
    lea     rsi, [rbp + E_OCTETS]
    mov     rdx, [rbp + PL_AREA_B]
    call    p12_data
    test    rax, rax
    jz      .bad
    jmp     .contents
.encrypted:
    ; EncryptedData ::= SEQUENCE { version, EncryptedContentInfo, unprotectedAttrs [1] OPTIONAL }
    P12_END rbp + E_CI_CONTENT
    mov     r13, rax
    mov     r12, [rbp + E_CI_CONTENT + httpasm_asn1.content]
    P12_READ [rbp + E_ED], r12, r13
    add     r12, [rbp + E_ED + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad                            ; [0] holds the EncryptedData alone
    cmp     dword [rbp + E_ED + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    P12_END rbp + E_ED
    mov     r13, rax
    mov     r12, [rbp + E_ED + httpasm_asn1.content]
    P12_READ [rbp + E_ED_VERSION], r12, r13
    add     r12, [rbp + E_ED_VERSION + httpasm_asn1.length]
    cmp     dword [rbp + E_ED_VERSION + httpasm_asn1.tag], HTTPASM_ASN1_INTEGER
    jne     .bad
    cmp     qword [rbp + E_ED_VERSION + httpasm_asn1.content_length], 1
    jne     .bad
    mov     rax, [rbp + E_ED_VERSION + httpasm_asn1.content]
    movzx   eax, byte [rax]
    mov     [rbp + PL_RESULT], rax          ; the version, checked once the attributes are known
    P12_READ [rbp + E_ECI], r12, r13
    add     r12, [rbp + E_ECI + httpasm_asn1.length]
    ; unprotectedAttrs [1] IMPLICIT, and RFC 5652 8's versions: 2 with them, 0 without
    xor     ecx, ecx                        ; the version they ask for
    cmp     r12, r13
    je      .ed_version
    P12_READ [rbp + E_ED_VERSION], r12, r13 ; (the version's slot: its value is kept)
    add     r12, [rbp + E_ED_VERSION + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad
    cmp     dword [rbp + E_ED_VERSION + httpasm_asn1.tag], P12_IMPLICIT_1
    jne     .bad
    mov     ecx, 2
.ed_version:
    cmp     [rbp + PL_RESULT], rcx
    jne     .bad
    ; EncryptedContentInfo ::= SEQUENCE { contentType data, algorithm, encryptedContent [0] }
    cmp     dword [rbp + E_ECI + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    P12_END rbp + E_ECI
    mov     r13, rax
    mov     r12, [rbp + E_ECI + httpasm_asn1.content]
    P12_READ [rbp + E_CI_TYPE], r12, r13
    add     r12, [rbp + E_CI_TYPE + httpasm_asn1.length]
    cmp     dword [rbp + E_CI_TYPE + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    lea     rdi, [rbp + E_CI_TYPE]
    call    ha_pkcs_oid
    cmp     eax, PKCS_DATA
    jne     .bad                            ; the plaintext is a SafeContents (4.1)
    P12_READ [rbp + E_ECI_ALG], r12, r13
    add     r12, [rbp + E_ECI_ALG + httpasm_asn1.length]
    P12_READ [rbp + E_ECI_CONTENT], r12, r13 ; (absent: no ciphertext to read - refused)
    add     r12, [rbp + E_ECI_CONTENT + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad
    mov     eax, [rbp + E_ECI_CONTENT + httpasm_asn1.tag]
    and     eax, ~HTTPASM_ASN1_CONSTRUCTED
    cmp     eax, P12_IMPLICIT_0
    jne     .bad                            ; [0] IMPLICIT OCTET STRING, either form
    lea     rdi, [rbp + E_ECI_CONTENT]
    mov     esi, HTTPASM_ASN1_OCTET_STRING
    mov     edx, HTTPASM_ASN1_BER
    call    httpasm_asn1_check              ; its segments OCTET STRINGs, before gathering them
    test    eax, eax
    jnz     .bad
    ; the ciphertext into area B (gathered, or copied), decrypted there in place
    lea     rdi, [rbp + E_ECI_CONTENT]
    mov     rsi, [rbp + PL_AREA_B]
    mov     rdx, [rbp + PL_LENGTH]
    call    p12_value
    test    rax, rax
    jz      .bad
    lea     rdi, [rbp + PL_PBE]
    lea     rsi, [rbp + E_ECI_ALG]
    mov     rcx, rdx
    mov     rdx, [rbp + PL_AREA_B]
    mov     r8, rdx
    call    ha_pbe_decrypt
    test    rax, rax
    js      .finish
    mov     rdx, rax
    mov     rax, [rbp + PL_AREA_B]
.contents:
    ; a SafeContents at rax, rdx octets
    mov     rsi, rax
    xor     ecx, ecx                        ; the outermost level
    call    p12_safe_contents
    test    eax, eax
    jnz     .finish
    jmp     .content_info

    ; ---- the certificates: into the caller's arrays, the key's chain first
.order:
    mov     rcx, [rbp + PL_RECORDS]
    cmp     rcx, [rbx + httpasm_pkcs12.count]
    jbe     .arrays_fit
    mov     [rbx + httpasm_pkcs12.count], rcx
    mov     eax, -3
    jmp     .finish
.arrays_fit:
    mov     [rbx + httpasm_pkcs12.count], rcx
    mov     rsi, [rbx + httpasm_pkcs12.room]
    mov     r8, [rbx + httpasm_pkcs12.certificates]
    mov     r9, [rbx + httpasm_pkcs12.lengths]
    xor     edx, edx
.fill:
    cmp     rdx, rcx
    jae     .filled
    mov     r10, [rsi]                      ; a record: its DER's octets, its localKeyId's,
    mov     rax, [rsi + 8]                  ; then both
    lea     r11, [rsi + 16]
    mov     [r8 + rdx * 8], r11
    mov     [r9 + rdx * 8], r10
    lea     rsi, [rsi + r10 + 16]
    add     rsi, rax                        ; the next record
    inc     rdx
    jmp     .fill
.filled:
    cmp     qword [rbp + PL_KIND], 0
    je      .done                           ; no key: no leaf, no chain
    call    p12_leaf                        ; -> rax = the leaf's index, or -1; -2 malformed
    cmp     rax, -2
    je      .bad
    test    rax, rax
    js      .done                           ; no certificate of the key: chain 0
    call    p12_chain                       ; the leaf to the front, its issuers after it
    test    rax, rax
    js      .bad
    mov     [rbx + httpasm_pkcs12.chain], rax
.done:
    mov     rax, [rbp + PL_KIND]
    jmp     .finish
.refused:
    mov     eax, -5
    jmp     .finish
.unsupported:
    mov     eax, -4
    jmp     .finish
.bad:
    mov     eax, -1
.finish:
    ; every path ends here: the counts out, the key zeroed unless the answer is a kind or 0,
    ; the work areas, the key room and the context wiped
    movsxd  rax, eax
    mov     [rbp + PL_RESULT], rax
    mov     rax, [rbp + PL_PBE + ha_pbe.work]
    mov     [rbx + httpasm_pkcs12.work], rax
    mov     eax, [rbp + PL_PBE + ha_pbe.met]
    mov     [rbx + httpasm_pkcs12.encryptions], eax
    cmp     qword [rbp + PL_RESULT], 0
    jge     .keep_key
    mov     rdi, [rbp + PL_KEYOUT]
    test    rdi, rdi
    jz      .keep_key
    mov     ecx, httpasm_private_key_size / 8
    xor     eax, eax
    rep     stosq
    mov     qword [rbx + httpasm_pkcs12.chain], 0
.keep_key:
    mov     rdi, [rbp + PL_AREA_A]
    test    rdi, rdi
    jz      .wiped_areas
    mov     rcx, [rbp + PL_LENGTH]
    add     rcx, rcx                        ; areas A and B, adjacent
    xor     eax, eax
    rep     stosb
.wiped_areas:
    lea     rdi, [rbp + PL_KEYROOM]
    mov     ecx, HTTPASM_PKCS12_KEY_MAX / 8
    xor     eax, eax
    rep     stosq
    lea     rdi, [rbp + PL_PBE]
    call    ha_pbe_wipe
    mov     rax, [rbp + PL_RESULT]
    add     rsp, PL_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; p12_value: rdi = an OCTET STRING element (read under its own tag, or checked as one under an
;   implicit tag), rsi = room for its value, rdx = the room's octets -> rax = the value's first
;   octet in the room (a primitive one copied, a constructed one gathered) and rdx = its octets;
;   rax = 0 when it does not fit. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
p12_value:
    push    rbx
    push    r12
    push    r13                             ; (three pushes: rsp 16-aligned at the call)
    mov     rbx, rsi
    test    dword [rdi + httpasm_asn1.tag], HTTPASM_ASN1_CONSTRUCTED
    jnz     .gather
    mov     rcx, [rdi + httpasm_asn1.content_length]
    cmp     rcx, rdx
    ja      .none
    mov     r12, rcx
    mov     rsi, [rdi + httpasm_asn1.content]
    mov     rdi, rbx
    rep     movsb
    mov     rax, rbx
    mov     rdx, r12
    jmp     .out
.gather:
    mov     ecx, HTTPASM_ASN1_BER
    mov     r8d, PB_DEPTH
    call    ha_asn1_gather
    test    rax, rax
    js      .none
    mov     rdx, rax
    mov     rax, rbx
    jmp     .out
.none:
    xor     eax, eax
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; p12_data: rdi = a [0] EXPLICIT element holding one OCTET STRING, rsi = a slot for it, rdx =
;   room for a constructed one's value (as long as the file) -> rax = the value's first octet
;   (in place when primitive, the room's when gathered) and rdx = its octets; rax = 0 when [0]
;   holds anything else, or more. rbp = the load's frame (PL_LENGTH: the room's size).
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
p12_data:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; (five pushes: rsp 16-aligned at the calls)
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, rdx
    P12_END rbx
    mov     r15, rax
    P12_READ [r12], [rbx + httpasm_asn1.content], r15
    mov     rax, [rbx + httpasm_asn1.content]
    add     rax, [r12 + httpasm_asn1.length]
    cmp     rax, r15
    jne     .bad                            ; [0] holds the OCTET STRING alone
    cmp     dword [r12 + httpasm_asn1.tag], HTTPASM_ASN1_OCTET_STRING
    je      .value
    cmp     dword [r12 + httpasm_asn1.tag], HTTPASM_ASN1_OCTET_STRING | HTTPASM_ASN1_CONSTRUCTED
    jne     .bad
    mov     rdi, r12
    mov     rsi, r13
    mov     rdx, [rbp + PL_LENGTH]
    call    p12_value
    jmp     .out
.value:
    mov     rax, [r12 + httpasm_asn1.content]
    mov     rdx, [r12 + httpasm_asn1.content_length]
    jmp     .out
.bad:
    xor     eax, eax
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; p12_safe_contents: rsi = a SafeContents' encoding (one element exactly), rdx = its octets,
;   ecx = the nesting level (0 outermost; safeContentsBag adds one, P12_NEST_MAX at most) ->
;   eax = 0 with every bag taken (the first key loaded, certificates recorded, the rest
;   counted), or the answer to end with (-1, -2, -4, -5). rbp = the load's frame, rbx the
;   httpasm_pkcs12. Recursive (a level takes this frame and the six pushes). Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
SC_E1           equ 0                       ; the SafeContents; then a bag's value's parts
SC_E2           equ 32                      ; a SafeBag
SC_E3           equ 64                      ; bagId; an attribute
SC_E4           equ 96                      ; [0]
SC_E5           equ 128                     ; bagValue
SC_E6           equ 160                     ; bagAttributes; certId
SC_E7           equ 192                     ; attrId; [0] of a CertBag
SC_E8           equ 224                     ; attrValues; certValue
SC_E9           equ 256                     ; a value
SC_KEYID        equ 288                     ; this bag's localKeyId, gathered (64)
SC_KEYID_LEN    equ 352
SC_LEVEL        equ 360
SC_CURSOR       equ 368                     ; the walk over the bags
SC_END          equ 376
SC_BAG          equ 384                     ; the bag's number
SC_FRAME        equ 392                     ; (8 mod 16: with the six pushes, rsp 16-aligned)

align 16
p12_safe_contents:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp                             ; (the load's frame: kept in rbp, restored below)
    sub     rsp, SC_FRAME
    mov     r12, rsp                        ; this level's frame
    mov     [r12 + SC_LEVEL], ecx
    mov     r14, rsi                        ; (kept: the reader's call clobbers rsi and rdx)
    lea     r15, [rsi + rdx]
    P12_READ [r12 + SC_E1], r14, r15
    mov     rax, r15
    sub     rax, r14
    cmp     rax, [r12 + SC_E1 + httpasm_asn1.length]
    jne     .bad                            ; the SafeContents whole
    cmp     dword [r12 + SC_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    P12_END r12 + SC_E1
    mov     [r12 + SC_END], rax
    mov     rax, [r12 + SC_E1 + httpasm_asn1.content]
    mov     [r12 + SC_CURSOR], rax
.bag:
    mov     r14, [r12 + SC_CURSOR]
    cmp     r14, [r12 + SC_END]
    je      .done
    ; SafeBag ::= SEQUENCE { bagId, bagValue [0] EXPLICIT, bagAttributes SET OF OPTIONAL }
    P12_READ [r12 + SC_E2], r14, [r12 + SC_END]
    add     r14, [r12 + SC_E2 + httpasm_asn1.length]
    mov     [r12 + SC_CURSOR], r14
    cmp     dword [r12 + SC_E2 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    P12_END r12 + SC_E2
    mov     r15, rax
    mov     r14, [r12 + SC_E2 + httpasm_asn1.content]
    P12_READ [r12 + SC_E3], r14, r15
    add     r14, [r12 + SC_E3 + httpasm_asn1.length]
    cmp     dword [r12 + SC_E3 + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    lea     rdi, [r12 + SC_E3]
    call    ha_pkcs_oid
    mov     [r12 + SC_BAG], eax
    P12_READ [r12 + SC_E4], r14, r15
    add     r14, [r12 + SC_E4 + httpasm_asn1.length]
    cmp     dword [r12 + SC_E4 + httpasm_asn1.tag], P12_CONTEXT_0
    jne     .bad
    P12_END r12 + SC_E4
    mov     r13, rax
    P12_READ [r12 + SC_E5], [r12 + SC_E4 + httpasm_asn1.content], r13
    mov     rax, [r12 + SC_E4 + httpasm_asn1.content]
    add     rax, [r12 + SC_E5 + httpasm_asn1.length]
    cmp     rax, r13
    jne     .bad                            ; [0] holds the bag's value alone
    ; bagAttributes: localKeyId's first value kept; the set's other attributes read past
    mov     qword [r12 + SC_KEYID_LEN], 0
    cmp     r14, r15
    je      .typed
    P12_READ [r12 + SC_E6], r14, r15
    add     r14, [r12 + SC_E6 + httpasm_asn1.length]
    cmp     r14, r15
    jne     .bad                            ; nothing after the attributes
    cmp     dword [r12 + SC_E6 + httpasm_asn1.tag], HTTPASM_ASN1_SET
    jne     .bad
    P12_END r12 + SC_E6
    mov     r13, rax
    mov     r14, [r12 + SC_E6 + httpasm_asn1.content]
.attribute:
    cmp     r14, r13
    je      .typed
    ; PKCS12Attribute ::= SEQUENCE { attrId, attrValues SET OF }
    P12_READ [r12 + SC_E3], r14, r13
    add     r14, [r12 + SC_E3 + httpasm_asn1.length]
    cmp     dword [r12 + SC_E3 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    P12_END r12 + SC_E3
    mov     r15, rax
    P12_READ [r12 + SC_E7], [r12 + SC_E3 + httpasm_asn1.content], r15
    cmp     dword [r12 + SC_E7 + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    mov     rax, [r12 + SC_E3 + httpasm_asn1.content]
    add     rax, [r12 + SC_E7 + httpasm_asn1.length]
    P12_READ [r12 + SC_E8], rax, r15
    mov     rax, [r12 + SC_E3 + httpasm_asn1.content]
    add     rax, [r12 + SC_E7 + httpasm_asn1.length]
    add     rax, [r12 + SC_E8 + httpasm_asn1.length]
    cmp     rax, r15
    jne     .bad
    cmp     dword [r12 + SC_E8 + httpasm_asn1.tag], HTTPASM_ASN1_SET
    jne     .bad
    lea     rdi, [r12 + SC_E7]
    call    ha_pkcs_oid
    cmp     eax, PKCS_LOCAL_KEY_ID
    jne     .attribute
    cmp     qword [r12 + SC_KEYID_LEN], 0
    jne     .attribute                      ; the first localKeyId kept
    cmp     qword [r12 + SC_E8 + httpasm_asn1.content_length], 0
    je      .bad                            ; a SET of no value
    P12_END r12 + SC_E8
    mov     r15, rax
    P12_READ [r12 + SC_E9], [r12 + SC_E8 + httpasm_asn1.content], r15
    mov     eax, [r12 + SC_E9 + httpasm_asn1.tag]
    and     eax, ~HTTPASM_ASN1_CONSTRUCTED
    cmp     eax, HTTPASM_ASN1_OCTET_STRING
    jne     .bad                            ; PKCS #9: localKeyId is an OCTET STRING
    lea     rdi, [r12 + SC_E9]
    lea     rsi, [r12 + SC_KEYID]
    mov     edx, P12_KEYID_MAX
    call    p12_value
    test    rax, rax
    jz      .attribute                      ; over 64 octets: kept as none (matched by key alone)
    ; (public by design: a bag's label, as its friendlyName is - writers make it a certificate's
    ; SHA-1, a count or a time, and p12_leaf compares it octet by octet with the key's; read out
    ; of an encrypted SafeContents it derives from the password as far as memcheck can tell)
    HA_DECLASSIFY_MEM r12 + SC_KEYID, rdx
    mov     [r12 + SC_KEYID_LEN], rdx
    jmp     .attribute
.typed:
    mov     eax, [r12 + SC_BAG]
    cmp     eax, PKCS_KEY_BAG
    je      .key_bag
    cmp     eax, PKCS_SHROUDED_KEY_BAG
    je      .shrouded
    cmp     eax, PKCS_CERT_BAG
    je      .cert_bag
    cmp     eax, PKCS_SAFE_CONTENTS_BAG
    je      .nested
    inc     dword [rbx + httpasm_pkcs12.skipped]    ; crlBag, secretBag, an unknown type
    jmp     .bag
.key_bag:
    ; keyBag: a PrivateKeyInfo, loaded when it is the first key and a key is wanted
    inc     dword [rbx + httpasm_pkcs12.keys]
    cmp     dword [rbx + httpasm_pkcs12.keys], 1
    jne     .bag
    mov     rdi, [rbp + PL_KEYOUT]
    test    rdi, rdi
    jz      .bag
    P12_WHOLE r12 + SC_E5
    mov     rdi, [rbp + PL_KEYOUT]
    mov     rsi, rax
    call    httpasm_private_key_load        ; (its first octet a SEQUENCE's: the DER path)
    test    eax, eax
    jle     .bad                            ; a key the loader refuses
    mov     eax, eax                        ; (the kind, zero-extended)
    jmp     .loaded
.shrouded:
    inc     dword [rbx + httpasm_pkcs12.keys]
    cmp     dword [rbx + httpasm_pkcs12.keys], 1
    jne     .bag
    cmp     qword [rbp + PL_KEYOUT], 0
    je      .bag
    lea     rdi, [rbp + PL_PBE]
    lea     rsi, [r12 + SC_E5]
    mov     rdx, [rbp + PL_KEYOUT]
    lea     rcx, [rbp + PL_KEYROOM]
    call    ha_pbe_key
    test    eax, eax
    js      .out                            ; -1, -2, -4, -5: the load's answer
    mov     eax, eax                        ; (the kind, zero-extended)
.loaded:
    mov     [rbp + PL_KIND], rax
    mov     rcx, [r12 + SC_KEYID_LEN]       ; the key's localKeyId, for the leaf's match
    mov     [rbp + PL_KEYID_LEN], rcx
    lea     rsi, [r12 + SC_KEYID]
    lea     rdi, [rbp + PL_KEYID]
    rep     movsb
    jmp     .bag
.cert_bag:
    ; CertBag ::= SEQUENCE { certId, certValue [0] EXPLICIT }: x509Certificate an OCTET STRING
    cmp     dword [r12 + SC_E5 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    P12_END r12 + SC_E5
    mov     r15, rax
    mov     r14, [r12 + SC_E5 + httpasm_asn1.content]
    P12_READ [r12 + SC_E6], r14, r15
    add     r14, [r12 + SC_E6 + httpasm_asn1.length]
    cmp     dword [r12 + SC_E6 + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    P12_READ [r12 + SC_E7], r14, r15
    add     r14, [r12 + SC_E7 + httpasm_asn1.length]
    cmp     r14, r15
    jne     .bad
    cmp     dword [r12 + SC_E7 + httpasm_asn1.tag], P12_CONTEXT_0
    jne     .bad
    lea     rdi, [r12 + SC_E6]
    call    ha_pkcs_oid
    cmp     eax, PKCS_X509_CERTIFICATE
    je      .x509
    inc     dword [rbx + httpasm_pkcs12.skipped]    ; sdsiCertificate, or another type
    jmp     .bag
.x509:
    ; the certificate's DER as a record: [its octets][the localKeyId's octets][DER][localKeyId]
    mov     rdx, [rbp + PL_NEXT]
    add     rdx, 16                         ; the DER's place, after the header
    cmp     rdx, [rbp + PL_CERTS_END]
    ja      .bad                            ; (cannot happen: a record is shorter than its bag)
    lea     rdi, [r12 + SC_E7]
    lea     rsi, [r12 + SC_E8]
    call    p12_data_into
    test    rax, rax
    jz      .bad
    ; rax = the DER's first octet (the record's place, filled), rdx = its octets
    ; (public by design: a certificate - a server sends it to every client - which p12_leaf and
    ; p12_chain read, names and public key, and compare; decrypted out of an encryptedData it
    ; derives from the password as far as memcheck can tell)
    HA_DECLASSIFY_MEM rax, rdx
    mov     rdi, [rbp + PL_NEXT]
    mov     [rdi], rdx
    mov     rcx, [r12 + SC_KEYID_LEN]
    mov     [rdi + 8], rcx
    lea     rdi, [rdi + 16 + rdx]
    lea     rax, [rdi + rcx]
    cmp     rax, [rbp + PL_CERTS_END]
    ja      .bad                            ; (cannot happen: as above)
    lea     rsi, [r12 + SC_KEYID]
    rep     movsb
    mov     [rbp + PL_NEXT], rdi
    inc     qword [rbp + PL_RECORDS]
    jmp     .bag
.nested:
    ; safeContentsBag: its value a SafeContents, followed one level deeper
    mov     ecx, [r12 + SC_LEVEL]
    inc     ecx
    cmp     ecx, P12_NEST_MAX
    ja      .bad
    P12_WHOLE r12 + SC_E5
    mov     rsi, rax
    call    p12_safe_contents
    test    eax, eax
    jnz     .out
    jmp     .bag
.done:
    xor     eax, eax
    jmp     .out
.bad:
    mov     eax, -1
.out:
    add     rsp, SC_FRAME
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; p12_data_into: rdi = a [0] EXPLICIT element holding one OCTET STRING, rsi = a slot for it,
;   rdx = the record's DER place (room to the records' end: PL_CERTS_END) -> rax = that place
;   with the value copied or gathered into it, rdx = its octets; rax = 0 when [0] holds
;   anything else or more, or the value does not fit. rbp = the load's frame. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
p12_data_into:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; (five pushes: rsp 16-aligned at the calls)
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, rdx
    P12_END rbx
    mov     r15, rax
    P12_READ [r12], [rbx + httpasm_asn1.content], r15
    mov     rax, [rbx + httpasm_asn1.content]
    add     rax, [r12 + httpasm_asn1.length]
    cmp     rax, r15
    jne     .bad
    mov     eax, [r12 + httpasm_asn1.tag]
    and     eax, ~HTTPASM_ASN1_CONSTRUCTED
    cmp     eax, HTTPASM_ASN1_OCTET_STRING
    jne     .bad
    mov     rdi, r12
    mov     rsi, r13
    mov     rdx, [rbp + PL_CERTS_END]
    sub     rdx, r13
    call    p12_value
    jmp     .out
.bad:
    xor     eax, eax
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; p12_leaf: (rbp = the load's frame, rbx the httpasm_pkcs12, the arrays filled in the file's
;   order, a key loaded) -> rax = the index of the key's certificate: the first whose public key
;   is the key's and whose localKeyId is the key's, else the first whose public key is the
;   key's; -1 when none is; -2 when a certificate does not read. A public key the library cannot
;   read is no match. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
p12_leaf:
    push    r12
    push    r13
    push    r14                             ; (three pushes on a call: rsp 16-aligned)
    xor     r14d, r14d                      ; the pass: 0 with localKeyId, 1 by key alone
.pass:
    cmp     r14d, 0
    jne     .any
    cmp     qword [rbp + PL_KEYID_LEN], 0
    je      .next_pass                      ; the key has no localKeyId: the second pass only
.any:
    xor     r12d, r12d                      ; i
.candidate:
    cmp     r12, [rbx + httpasm_pkcs12.count]
    jae     .next_pass
    mov     rax, [rbx + httpasm_pkcs12.certificates]
    mov     r13, [rax + r12 * 8]            ; the DER (a record's: its header 16 octets before)
    test    r14d, r14d
    jnz     .key
    mov     rcx, [r13 - 8]                  ; the record's localKeyId octets
    cmp     rcx, [rbp + PL_KEYID_LEN]
    jne     .no
    mov     rax, [rbx + httpasm_pkcs12.lengths]
    mov     rsi, r13
    add     rsi, [rax + r12 * 8]            ; its localKeyId, after the DER
    lea     rdi, [rbp + PL_KEYID]
    repe    cmpsb
    jne     .no
.key:
    lea     rdi, [rbp + PL_CERT]
    mov     rsi, r13
    mov     rax, [rbx + httpasm_pkcs12.lengths]
    mov     rdx, [rax + r12 * 8]
    call    httpasm_certificate_read
    test    eax, eax
    jnz     .unreadable
    lea     rdi, [rbp + PL_PUB]
    mov     rsi, [rbp + PL_CERT + httpasm_certificate.spki]
    mov     rdx, [rbp + PL_CERT + httpasm_certificate.spki_length]
    call    httpasm_public_key_read
    test    eax, eax
    jle     .no
    mov     rdi, [rbp + PL_KEYOUT]
    lea     rsi, [rbp + PL_PUB]
    call    httpasm_private_key_matches
    test    eax, eax
    jnz     .no
    mov     rax, r12
    jmp     .out
.no:
    inc     r12
    jmp     .candidate
.next_pass:
    inc     r14d
    cmp     r14d, 2
    jb      .pass
    mov     rax, -1
    jmp     .out
.unreadable:
    mov     rax, -2
.out:
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; p12_chain: rax = the leaf's index (rbp = the load's frame, rbx the httpasm_pkcs12) -> rax =
;   the chain's length, the arrays reordered: the leaf first, then each certificate's issuer
;   (the first not yet placed whose subject matches its issuer under RFC 5280 7.1), until a
;   self-issued certificate, one whose issuer is not there, or HTTPASM_PKCS12_CHAIN_MAX; the
;   others after them in the file's order. rax = -1 when a certificate does not read.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
p12_chain:
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 8                          ; (four pushes and 8 on a call: rsp 16-aligned)
    mov     rsi, rax
    xor     edi, edi
    call    p12_move                        ; the leaf to place 0
    xor     r12d, r12d                      ; cur: the chain's last placed
.link:
    lea     rax, [r12 + 1]
    cmp     rax, HTTPASM_PKCS12_CHAIN_MAX
    jae     .full
    lea     rdi, [rbp + PL_CERT]
    mov     rax, [rbx + httpasm_pkcs12.certificates]
    mov     rsi, [rax + r12 * 8]
    mov     rax, [rbx + httpasm_pkcs12.lengths]
    mov     rdx, [rax + r12 * 8]
    call    httpasm_certificate_read
    test    eax, eax
    jnz     .bad
    ; self-issued: the chain ends at it
    mov     rdi, [rbp + PL_CERT + httpasm_certificate.issuer]
    mov     rsi, [rbp + PL_CERT + httpasm_certificate.issuer_length]
    mov     rdx, [rbp + PL_CERT + httpasm_certificate.subject]
    mov     rcx, [rbp + PL_CERT + httpasm_certificate.subject_length]
    call    httpasm_name_equal
    cmp     eax, 1
    je      .full
    lea     r13, [r12 + 1]                  ; j, among the certificates not placed
.issuer:
    cmp     r13, [rbx + httpasm_pkcs12.count]
    jae     .full                           ; its issuer is not in the file
    lea     rdi, [rbp + PL_CERT2]
    mov     rax, [rbx + httpasm_pkcs12.certificates]
    mov     rsi, [rax + r13 * 8]
    mov     rax, [rbx + httpasm_pkcs12.lengths]
    mov     rdx, [rax + r13 * 8]
    call    httpasm_certificate_read
    test    eax, eax
    jnz     .bad
    mov     rdi, [rbp + PL_CERT + httpasm_certificate.issuer]
    mov     rsi, [rbp + PL_CERT + httpasm_certificate.issuer_length]
    mov     rdx, [rbp + PL_CERT2 + httpasm_certificate.subject]
    mov     rcx, [rbp + PL_CERT2 + httpasm_certificate.subject_length]
    call    httpasm_name_equal
    cmp     eax, 1
    je      .found
    inc     r13
    jmp     .issuer
.found:
    lea     rdi, [r12 + 1]
    mov     rsi, r13
    call    p12_move                        ; the issuer next in the chain
    inc     r12
    jmp     .link
.full:
    lea     rax, [r12 + 1]
    jmp     .out
.bad:
    mov     rax, -1
.out:
    add     rsp, 8
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; p12_move: rdi = a place, rsi = an index at or after it (rbx the httpasm_pkcs12) -> the entry
;   at rsi moved to rdi in both arrays, the entries between moved one up (their order kept).
;   Clobbers rax, rcx, rdx, rsi, r8-r11.
; -----------------------------------------------------------------------------
align 16
p12_move:
    mov     r8, [rbx + httpasm_pkcs12.certificates]
    mov     r9, [rbx + httpasm_pkcs12.lengths]
    mov     r10, [r8 + rsi * 8]             ; the entry moved
    mov     r11, [r9 + rsi * 8]
.shift:
    cmp     rsi, rdi
    jbe     .placed
    mov     rax, [r8 + rsi * 8 - 8]
    mov     [r8 + rsi * 8], rax
    mov     rax, [r9 + rsi * 8 - 8]
    mov     [r9 + rsi * 8], rax
    dec     rsi
    jmp     .shift
.placed:
    mov     [r8 + rdi * 8], r10
    mov     [r9 + rdi * 8], r11
    ret
