; =============================================================================
; asn1/pbe.asm - password-based encryption and integrity, as PKCS #12 (RFC 7292) and encrypted
; PKCS #8 keys (RFC 5958 3) use them (M3 step 5).
;
;   httpasm_pkcs12_password     a UTF-8 password as RFC 7292 B.1's BMPString (UTF-16BE, 00 00)
;   httpasm_private_key_load_encrypted
;                               an EncryptedPrivateKeyInfo (DER, or PEM's "ENCRYPTED PRIVATE KEY")
;                               decrypted and loaded as httpasm_private_key_load loads a key
;   ha_pbe_init, ha_pbe_wipe    the context (asn1/pbe.inc): the password's two forms, the work
;   ha_pkcs12_mac               a PFX's MacData verified: RFC 7292's HMAC under Appendix B's key,
;                               or RFC 9879's PBMAC1 (PBKDF2's key, an HMAC)
;   ha_pbe_decrypt              one encryption undone: PBES2 (PBKDF2 under any of RFC 8018's
;                               seven PRFs; AES-128/192/256-CBC, 3DES, DES or RC2), RFC 7292 C's
;                               PKCS #12 PBEs (3DES of three keys or two, RC2 of 128 or 40 bits),
;                               PBES1 under SHA-1 (DES, RC2 of 64 bits)
;   ha_pbe_key                  an EncryptedPrivateKeyInfo element decrypted and loaded
;   ha_pkcs_oid                 the object identifiers of all this, by number (asn1/pbe.inc)
;
; Refused as unsupported (-4): RC4 (RFC 7292 C's first two), PBES1 over MD2 or MD5, PBKDF2's
; otherSource salts, envelopedData and signedData (asn1/pkcs12.asm), any other algorithm.
;
; The password's two forms: PBES2, PBES1 and PBMAC1 take its UTF-8 octets as given (RFC 8018 3
; leaves the encoding open, RFC 9879 6 says UTF-8 without a terminator); RFC 7292's own KDF takes
; its BMPString with the two-octet terminator (B.1). An empty password is ambiguous there - the
; terminator alone, or no octets at all (OpenSSL's NULL password) - so the legacy MAC is tried
; under both, and the form that verifies is the one the file's PKCS #12 PBEs then use.
;
; Work: every derivation adds iterations x output blocks to the context's count, refused (-5)
; once past its limit - a file names its own iteration counts, and an attacker's file could ask
; for billions (a denial of service); .NET bounds them too (its loader limits).
;
; Constant time in the password and every derived key (the KDFs', HMACs' and ciphers' own
; guarantees; the comparisons of MACs by OR-ing differences); the structures, algorithm choices,
; salts, counts and IVs are public. A MAC compares whole, then answers. Wrong passwords: a MAC
; that differs, or (no MAC) a padding refused, or a plaintext that is no key: -2 alike.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "asn1/pbe.inc"

extern ha_asn1_read                         ; asn1/asn1.asm
extern ha_asn1_gather
extern httpasm_asn1_check
extern httpasm_pem_read                     ; asn1/pem.asm
extern httpasm_private_key_load             ; asn1/keys.asm
extern ha_pkcs12_kdf                        ; crypto/pkcs12kdf.asm
extern httpasm_pbkdf1_sha1
extern httpasm_pbkdf2                       ; crypto/pbkdf2.asm
extern httpasm_aes_cbc_decrypt              ; crypto/cbc.asm (httpasm_aes_init: httpasm_core.inc)
extern httpasm_des_ede3_cbc_decrypt         ; crypto/des.asm
extern httpasm_rc2_cbc_decrypt              ; crypto/rc2.asm
extern httpasm_pkcs7_unpad                  ; crypto/cbc.asm
extern httpasm_hmac_sha1_init               ; crypto/hmac.asm: the seven HMACs
extern httpasm_hmac_sha1_update
extern httpasm_hmac_sha1_final
extern httpasm_hmac_sha224_init
extern httpasm_hmac_sha224_update
extern httpasm_hmac_sha224_final
extern httpasm_hmac_sha256_init
extern httpasm_hmac_sha256_update
extern httpasm_hmac_sha256_final
extern httpasm_hmac_sha384_init
extern httpasm_hmac_sha384_update
extern httpasm_hmac_sha384_final
extern httpasm_hmac_sha512_init
extern httpasm_hmac_sha512_update
extern httpasm_hmac_sha512_final
extern httpasm_hmac_sha512_224_init
extern httpasm_hmac_sha512_224_update
extern httpasm_hmac_sha512_224_final
extern httpasm_hmac_sha512_256_init
extern httpasm_hmac_sha512_256_update
extern httpasm_hmac_sha512_256_final

; crypto/pkcs12kdf.asm's argument layout (its A_*), filled in the context's .args
KA_ID           equ 0
KA_PASSWORD     equ 8
KA_PASSWORD_LEN equ 16
KA_SALT         equ 24
KA_SALT_LEN     equ 32
KA_ITERATIONS   equ 40
KA_OUT          equ 48
KA_LENGTH       equ 56

; PB_PROLOGUE frame / PB_EPILOGUE frame: the six pushes, the frame (8 mod 16), rbp its base.
%macro PB_PROLOGUE 1
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, %1
    mov     rbp, rsp
%endmacro
%macro PB_EPILOGUE 1
    add     rsp, %1
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
%endmacro

; PB_READ slot, cursor, end: the BER element at cursor (before end) read into slot; a jump to the
; enclosing function's .bad when none is there. Clobbers the caller-saved registers.
%macro PB_READ 3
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

; PB_IS_OCTETS slot: ZF set when the element is an OCTET STRING, primitive or in BER's constructed
; form (the reader checked a constructed one's segments: pbe_value gathers them). Clobbers eax.
%macro PB_IS_OCTETS 1
    mov     eax, [%1 + httpasm_asn1.tag]
    and     eax, ~HTTPASM_ASN1_CONSTRUCTED
    cmp     eax, HTTPASM_ASN1_OCTET_STRING
%endmacro

; PB_END slot: rax = the end of the element's contents.
%macro PB_END 1
    mov     rax, [%1 + httpasm_asn1.content]
    add     rax, [%1 + httpasm_asn1.content_length]
%endmacro

; PB_WHOLE slot: rax = the element's whole encoding's start, rdx = its length. The encoding ends
; past its contents - and past its two end-of-contents octets when its length is BER's indefinite
; one (.length counts them, .content_length does not) - so the start is that end less .length.
%macro PB_WHOLE 1
    mov     rax, [%1 + httpasm_asn1.content]
    add     rax, [%1 + httpasm_asn1.content_length]
    test    dword [%1 + httpasm_asn1.flags], HTTPASM_ASN1_INDEFINITE
    jz      %%ended
    add     rax, 2                          ; the end-of-contents octets
%%ended:
    mov     rdx, [%1 + httpasm_asn1.length]
    sub     rax, rdx
%endmacro

section .rodata
; The object identifiers, each { number, length, contents }; a number 0 ends the table.
pkcs_oids:
    db PKCS_DATA, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01
    db PKCS_SIGNED_DATA, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02
    db PKCS_ENVELOPED_DATA, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x03
    db PKCS_ENCRYPTED_DATA, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x06
    db PKCS_KEY_BAG, 11, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01, 0x01
    db PKCS_SHROUDED_KEY_BAG, 11, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01, 0x02
    db PKCS_CERT_BAG, 11, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01, 0x03
    db PKCS_CRL_BAG, 11, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01, 0x04
    db PKCS_SECRET_BAG, 11, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01, 0x05
    db PKCS_SAFE_CONTENTS_BAG, 11, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01, 0x06
    db PKCS_X509_CERTIFICATE, 10, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x16, 0x01
    db PKCS_LOCAL_KEY_ID, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x15
    db PKCS_PBES2, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0D
    db PKCS_PBKDF2, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0C
    db PKCS_PBMAC1, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0E
    db PKCS_P12_RC4_128, 10, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x01, 0x01
    db PKCS_P12_RC4_40, 10, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x01, 0x02
    db PKCS_P12_3DES, 10, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x01, 0x03
    db PKCS_P12_2DES, 10, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x01, 0x04
    db PKCS_P12_RC2_128, 10, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x01, 0x05
    db PKCS_P12_RC2_40, 10, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x01, 0x06
    db PKCS_PBES1_MD2_DES, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x01
    db PKCS_PBES1_MD5_DES, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x03
    db PKCS_PBES1_MD2_RC2, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x04
    db PKCS_PBES1_MD5_RC2, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x06
    db PKCS_PBES1_SHA1_DES, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0A
    db PKCS_PBES1_SHA1_RC2, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0B
    db PKCS_HMAC_SHA1, 8, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x07
    db PKCS_HMAC_SHA224, 8, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x08
    db PKCS_HMAC_SHA256, 8, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x09
    db PKCS_HMAC_SHA384, 8, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x0A
    db PKCS_HMAC_SHA512, 8, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x0B
    db PKCS_HMAC_SHA512_224, 8, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x0C
    db PKCS_HMAC_SHA512_256, 8, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x0D
    db PKCS_SHA1, 5, 0x2B, 0x0E, 0x03, 0x02, 0x1A
    db PKCS_SHA224, 9, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04
    db PKCS_SHA256, 9, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01
    db PKCS_SHA384, 9, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02
    db PKCS_SHA512, 9, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03
    db PKCS_SHA512_224, 9, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x05
    db PKCS_SHA512_256, 9, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x06
    db PKCS_AES128_CBC, 9, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02
    db PKCS_AES192_CBC, 9, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x16
    db PKCS_AES256_CBC, 9, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2A
    db PKCS_DES_EDE3_CBC, 8, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x03, 0x07
    db PKCS_RC2_CBC, 8, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x03, 0x02
    db PKCS_DES_CBC, 5, 0x2B, 0x0E, 0x03, 0x02, 0x07
    db 0

; Each hash's digest and, for Appendix B's work count, its digest again (u: one block per u).
pbe_lengths:
    db 0, 20, 28, 32, 48, 64, 28, 32
; "ENCRYPTED PRIVATE KEY", the PEM label httpasm_private_key_load_encrypted decrypts.
pbe_label:
    db "ENCRYPTED PRIVATE KEY"
PBE_LABEL_LENGTH equ $ - pbe_label

section .text

; -----------------------------------------------------------------------------
; int64_t httpasm_pkcs12_password(uint8_t *out, size_t capacity, const uint8_t *utf8,
;                                 size_t length)
;   RFC 7292 B.1's password from UTF-8 text: each character's UTF-16 code units big-endian (one
;   past U+FFFF as its surrogate pair, as OpenSSL and .NET write it), then 00 00. Returns the
;   octets written (2 for an empty password), or -1 for a capacity under 2 * length + 2 (what
;   the longest form takes: every UTF-8 octet makes at most one code unit) or text that is not
;   UTF-8 - an octet no sequence starts with (80-C1, F5-FF), a continuation missing, a sequence
;   cut by the end, an overlong form, a surrogate (U+D800-DFFF), or past U+10FFFF; out is then
;   wiped. No branch or address depends on a code point's value: each character's sequence
;   length and validity are computed by setcc and cmov, its code point by masks, its units
;   chosen by cmov. Its sequence length steers the next position, and whether it makes two
;   units the output's - the password's shape (its characters' UTF-8 and UTF-16 lengths), which
;   the KDF's I reveals in blocks anyway: declassified for the constant-time check.
;   In: rdi, rsi, rdx, rcx. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_pkcs12_password:function (httpasm_pkcs12_password.end - httpasm_pkcs12_password)
align 16
httpasm_pkcs12_password:
    mov     rax, rcx
    shr     rax, 61
    jnz     .refuse                         ; (2 * length + 2 must not wrap)
    lea     rax, [rcx + rcx + 2]
    cmp     rsi, rax
    jb      .refuse
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r15, rdi                        ; the first octet out (the length, and a wipe)
    xor     r9d, r9d                        ; the errors seen (any bit set: not UTF-8)
    xor     r10d, r10d                      ; i, the next character's first octet
.char:
    cmp     r10, rcx
    jae     .finished
    ; b0-b3 from i, 0 past the end (the position and the length are public)
    mov     r11, rcx
    sub     r11, r10                        ; octets left, 1 or more
    movzx   eax, byte [rdx + r10]
    xor     ebx, ebx
    xor     r12d, r12d
    xor     r13d, r13d
    cmp     r11, 1
    jbe     .loaded
    movzx   ebx, byte [rdx + r10 + 1]
    cmp     r11, 2
    jbe     .loaded
    movzx   r12d, byte [rdx + r10 + 2]
    cmp     r11, 3
    jbe     .loaded
    movzx   r13d, byte [rdx + r10 + 3]
.loaded:
    ; n, the sequence's length from b0: 1 for 00-7F, 2 for C2-DF, 3 for E0-EF, 4 for F0-F4,
    ; 0 for an octet that starts none (80-BF continue one; C0, C1 and F5-FF are never UTF-8)
    xor     r14d, r14d
    mov     esi, 1
    cmp     eax, 0x80
    cmovb   r14d, esi
    lea     r8d, [rax - 0xC2]
    mov     esi, 2
    cmp     r8d, 0xE0 - 0xC2
    cmovb   r14d, esi
    lea     r8d, [rax - 0xE0]
    mov     esi, 3
    cmp     r8d, 0x10
    cmovb   r14d, esi
    lea     r8d, [rax - 0xF0]
    mov     esi, 4
    cmp     r8d, 5
    cmovb   r14d, esi
    ; errors: no sequence; fewer octets left than n
    xor     esi, esi
    test    r14d, r14d
    setz    sil
    or      r9d, esi
    xor     esi, esi
    cmp     r14, r11
    seta    sil
    or      r9d, esi
    ; continuations (10xxxxxx): b1 when n >= 2, b2 when n >= 3, b3 when n = 4
  %assign pc_n 2
  %rep 3
    %if pc_n == 2
    mov     r8d, ebx
    %elif pc_n == 3
    mov     r8d, r12d
    %else
    mov     r8d, r13d
    %endif
    and     r8d, 0xC0
    xor     esi, esi
    cmp     r8d, 0x80
    setne   sil
    xor     r8d, r8d
    cmp     r14d, pc_n
    setae   r8b
    and     esi, r8d
    or      r9d, esi
    %assign pc_n pc_n + 1
  %endrep
    ; the code point of each length; n's kept
    and     ebx, 0x3F
    and     r12d, 0x3F
    and     r13d, 0x3F
    mov     esi, eax                        ; 1: b0
    mov     r8d, eax
    and     r8d, 0x1F
    shl     r8d, 6
    or      r8d, ebx
    cmp     r14d, 2
    cmove   esi, r8d                        ; 2: 5 + 6 bits
    mov     r8d, eax
    and     r8d, 0x0F
    shl     r8d, 6
    or      r8d, ebx
    shl     r8d, 6
    or      r8d, r12d
    cmp     r14d, 3
    cmove   esi, r8d                        ; 3: 4 + 6 + 6
    mov     r8d, eax
    and     r8d, 0x07
    shl     r8d, 6
    or      r8d, ebx
    shl     r8d, 6
    or      r8d, r12d
    shl     r8d, 6
    or      r8d, r13d
    cmp     r14d, 4
    cmove   esi, r8d                        ; 4: 3 + 6 + 6 + 6
    ; n 3: U+0800 at least (no overlong form), and no surrogate
    xor     r8d, r8d
    cmp     esi, 0x800
    setb    r8b
    lea     ebx, [rsi - 0xD800]
    cmp     ebx, 0x800
    adc     r8d, 0                          ; + 1 inside U+D800-DFFF
    xor     ebx, ebx
    cmp     r14d, 3
    sete    bl
    and     r8d, ebx
    or      r9d, r8d
    ; n 4: U+10000 to U+10FFFF (C2-DF already excludes 2's overlong forms)
    lea     r8d, [rsi - 0x10000]
    xor     ebx, ebx
    cmp     r8d, 0x100000
    setae   bl
    xor     r8d, r8d
    cmp     r14d, 4
    sete    r8b
    and     ebx, r8d
    or      r9d, ebx
    ; the units: past U+FFFF a surrogate pair (U+10000 subtracted, 10 bits each), else the
    ; code point; four octets written either way, the position advanced by 2 or 4 (the next
    ; unit, or the terminator, writes over the 2 a lone unit leaves)
    lea     r8d, [rsi - 0x10000]
    mov     ebx, r8d
    shr     ebx, 10
    or      ebx, 0xD800                     ; the high surrogate
    and     r8d, 0x3FF
    or      r8d, 0xDC00                     ; the low one
    xor     r12d, r12d
    cmp     esi, 0x10000
    cmovae  esi, ebx                        ; (cmov leaves the flags: setae reads the cmp's)
    setae   r12b
    HA_DECLASSIFY r12                       ; the password's shape (the header)
    rol     si, 8
    rol     r8w, 8
    mov     [rdi], si
    mov     [rdi + 2], r8w
    lea     rdi, [rdi + r12 * 2 + 2]
    mov     esi, 1
    test    r14d, r14d
    cmovz   r14d, esi                       ; an octet refused still moves one on
    HA_DECLASSIFY r14
    add     r10, r14
    jmp     .char
.finished:
    mov     word [rdi], 0                   ; the terminator
    add     rdi, 2
    HA_DECLASSIFY r9                        ; UTF-8 or not: the answer says it
    test    r9d, r9d
    jnz     .not_utf8
    mov     rax, rdi
    sub     rax, r15
    jmp     .out
.not_utf8:
    mov     rcx, rdi                        ; a password's partial form: wiped
    sub     rcx, r15
    mov     rdi, r15
    xor     eax, eax
    rep     stosb
    mov     rax, -1
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.refuse:
    mov     rax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; ha_pkcs_oid: rdi = an OBJECT IDENTIFIER element (the caller checked its tag) -> eax = its
;   number (asn1/pbe.inc's PKCS_*), or 0 for one the table lacks. Variable time: identifiers are
;   public. Clobbers rcx, rdx, rsi, r8-r10, the flags.
; -----------------------------------------------------------------------------
global ha_pkcs_oid:function hidden (ha_pkcs_oid.end - ha_pkcs_oid)
align 16
ha_pkcs_oid:
    mov     rsi, [rdi + httpasm_asn1.content]
    mov     rdx, [rdi + httpasm_asn1.content_length]
    lea     r8, [rel pkcs_oids]
.entry:
    movzx   eax, byte [r8]
    test    eax, eax
    jz      .out                            ; the table's end: none
    movzx   ecx, byte [r8 + 1]
    cmp     rcx, rdx
    jne     .next
    xor     r9d, r9d
.octet:
    movzx   r10d, byte [r8 + 2 + r9]
    cmp     r10b, [rsi + r9]
    jne     .next
    inc     r9
    cmp     r9, rcx
    jb      .octet
    ret                                     ; every octet: eax = the number
.next:
    lea     r8, [r8 + rcx + 2]
    jmp     .entry
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_pbe_init: rdi = the context, rsi = the password (UTF-8), rdx = its octets, rcx = the work
;   limit (0: HTTPASM_PKCS12_WORK_DEFAULT) -> eax = 0, or -1 for a password over
;   HTTPASM_PKCS12_PASSWORD_MAX octets or not UTF-8. The context is zeroed first, so on -1 it
;   holds nothing of the password. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_pbe_init:function hidden (ha_pbe_init.end - ha_pbe_init)
align 16
ha_pbe_init:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, 8                          ; (four pushes and 8: rsp 16-aligned at the calls)
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, rdx
    mov     r14, rcx
    call    ha_pbe_wipe
    mov     [rbx + ha_pbe.utf8], r12
    mov     [rbx + ha_pbe.utf8_length], r13
    mov     rax, HTTPASM_PKCS12_WORK_DEFAULT
    test    r14, r14
    cmovz   r14, rax
    mov     [rbx + ha_pbe.work_max], r14
    cmp     r13, HTTPASM_PKCS12_PASSWORD_MAX
    ja      .bad
    lea     rdi, [rbx + ha_pbe.bmp]
    mov     esi, 1040
    mov     rdx, r12
    mov     rcx, r13
    call    httpasm_pkcs12_password
    test    rax, rax
    js      .bad
    mov     [rbx + ha_pbe.bmp_length], rax
    xor     eax, eax
    jmp     .out
.bad:
    mov     rdi, rbx
    call    ha_pbe_wipe
    mov     eax, -1
.out:
    add     rsp, 8
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_pbe_wipe: rdi = a context -> every octet of it zero (its password forms, keys, states).
;   Keeps rdi. Clobbers rax, rcx, the flags.
; -----------------------------------------------------------------------------
global ha_pbe_wipe:function hidden (ha_pbe_wipe.end - ha_pbe_wipe)
align 16
ha_pbe_wipe:
    push    rdi
    mov     ecx, ha_pbe_size / 8
    xor     eax, eax
    rep     stosq
    pop     rdi
    ret
.end:

; -----------------------------------------------------------------------------
; pbe_work: rdi = the context, rsi = an iteration count, rdx = the output blocks a derivation
;   makes -> eax = 0 with their product added to the work, or -5 when it would pass the limit
;   (the work then unchanged). Clobbers rax, rdx, the flags.
; -----------------------------------------------------------------------------
align 16
pbe_work:
    mov     rax, rsi
    mul     rdx
    jc      .over                           ; (the product past 64 bits)
    add     rax, [rdi + ha_pbe.work]
    jc      .over
    cmp     rax, [rdi + ha_pbe.work_max]
    ja      .over
    mov     [rdi + ha_pbe.work], rax
    xor     eax, eax
    ret
.over:
    mov     eax, -5
    ret

; -----------------------------------------------------------------------------
; pbe_uint: rdi = an element -> rax = its value when it is a non-negative INTEGER of 8 contents
;   octets at most (below 2^63), else -1. The reader checked the INTEGER's encoding. Clobbers
;   rcx, rdx, rsi, the flags.
; -----------------------------------------------------------------------------
align 16
pbe_uint:
    cmp     dword [rdi + httpasm_asn1.tag], HTTPASM_ASN1_INTEGER
    jne     .bad
    mov     rsi, [rdi + httpasm_asn1.content]
    mov     rcx, [rdi + httpasm_asn1.content_length]
    cmp     rcx, 8
    ja      .bad
    test    byte [rsi], 0x80
    jnz     .bad                            ; negative
    xor     eax, eax
.octet:
    shl     rax, 8
    movzx   edx, byte [rsi]
    or      rax, rdx
    inc     rsi
    dec     rcx
    jnz     .octet
    ret
.bad:
    mov     rax, -1
    ret

; -----------------------------------------------------------------------------
; pbe_value: rdi = an OCTET STRING element (read under its own tag, or checked as one), rsi =
;   room for a constructed one's value, rdx = its capacity -> rax = the value's first octet (in
;   place, or the room) and rdx = its octets; rax = 0 when a constructed value does not fit.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
pbe_value:
    test    dword [rdi + httpasm_asn1.tag], HTTPASM_ASN1_CONSTRUCTED
    jnz     .gather
    mov     rax, [rdi + httpasm_asn1.content]
    mov     rdx, [rdi + httpasm_asn1.content_length]
    ret
.gather:
    push    rbx                             ; (rsp 16-aligned at the call)
    mov     rbx, rsi
    mov     ecx, HTTPASM_ASN1_BER
    mov     r8d, PB_DEPTH
    call    ha_asn1_gather
    test    rax, rax
    js      .none
    mov     rdx, rax
    mov     rax, rbx
    pop     rbx
    ret
.none:
    xor     eax, eax
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; pbe_alg: rdi = an AlgorithmIdentifier element, rsi = a slot for its algorithm, rdx = a slot
;   for its parameters -> eax = the algorithm's number (0: none ha_pkcs_oid knows) and edx = 1
;   with the parameters read, 0 without them; eax = -1 when it is no SEQUENCE { OBJECT
;   IDENTIFIER, ANY OPTIONAL } with nothing after. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
pbe_alg:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; (five pushes: rsp 16-aligned at the calls)
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, rdx
    cmp     dword [rbx + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    PB_END  rbx
    mov     r15, rax                        ; the contents' end
    PB_READ [r12], [rbx + httpasm_asn1.content], r15
    cmp     dword [r12 + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    mov     r14, [r12 + httpasm_asn1.content]
    add     r14, [r12 + httpasm_asn1.content_length]       ; past the algorithm
    xor     eax, eax
    cmp     r14, r15
    je      .named                          ; no parameters
    PB_READ [r13], r14, r15
    add     r14, [r13 + httpasm_asn1.length]
    cmp     r14, r15
    jne     .bad                            ; nothing after the parameters
    mov     eax, 1
.named:
    mov     r14d, eax                       ; the parameters' flag
    mov     rdi, r12
    call    ha_pkcs_oid
    mov     edx, r14d
    jmp     .out
.bad:
    mov     eax, -1
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; pbe_no_params: edx = pbe_alg's flag, rsi = its parameters' slot -> ZF set when the parameters
;   are absent or NULL (what RFC 8018's PRFs, and digest algorithms, may carry). Clobbers the
;   flags.
; -----------------------------------------------------------------------------
%macro PB_NO_PARAMS 2
    test    %1, %1
    jz      %%ok
    cmp     dword [%2 + httpasm_asn1.tag], HTTPASM_ASN1_NULL
%%ok:
%endmacro

; -----------------------------------------------------------------------------
; PB_HMAC_CASE name, digest: one hash's HMAC over the data into the context's .mac - init with
;   the key (r15, r12 octets), update with the data (r13, r14 octets), final - then eax = its
;   digest's octets and a jump to .out. Direct calls (a table of the functions' addresses
;   would need relocations a shared library's read-only data cannot take).
; -----------------------------------------------------------------------------
%macro PB_HMAC_CASE 2
    lea     rdi, [rbx + ha_pbe.hmac]
    mov     rsi, r15
    mov     rdx, r12
    call    httpasm_hmac_%1_init
    lea     rdi, [rbx + ha_pbe.hmac]
    mov     rsi, r13
    mov     rdx, r14
    call    httpasm_hmac_%1_update
    lea     rdi, [rbx + ha_pbe.hmac]
    lea     rsi, [rbx + ha_pbe.mac]
    call    httpasm_hmac_%1_final
    mov     eax, %2
    jmp     .out
%endmacro

; -----------------------------------------------------------------------------
; pbe_hmac: rdi = the context, esi = the hash (1-7, the caller's checked number), rdx = the key,
;   rcx = its octets, r8 = the data, r9 = its octets -> the MAC in the context's .mac (the
;   hash's digest length of it), eax = that length. The HMAC's state stays in the context's
;   .hmac until its owner wipes it. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
pbe_hmac:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; (five pushes: rsp 16-aligned at the calls)
    mov     rbx, rdi
    mov     r15, rdx                        ; the key
    mov     r12, rcx
    mov     r13, r8                         ; the data
    mov     r14, r9
    cmp     esi, HTTPASM_HASH_SHA1
    je      .sha1
    cmp     esi, HTTPASM_HASH_SHA224
    je      .sha224
    cmp     esi, HTTPASM_HASH_SHA256
    je      .sha256
    cmp     esi, HTTPASM_HASH_SHA384
    je      .sha384
    cmp     esi, HTTPASM_HASH_SHA512
    je      .sha512
    cmp     esi, HTTPASM_HASH_SHA512_224
    je      .sha512_224
    PB_HMAC_CASE sha512_256, 32             ; (7: the callers checked 1-7)
.sha1:
    PB_HMAC_CASE sha1, 20
.sha224:
    PB_HMAC_CASE sha224, 28
.sha256:
    PB_HMAC_CASE sha256, 32
.sha384:
    PB_HMAC_CASE sha384, 48
.sha512:
    PB_HMAC_CASE sha512, 64
.sha512_224:
    PB_HMAC_CASE sha512_224, 28
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; pbe_pbkdf2_params: rdi = the context, rsi = a PBKDF2-params element (RFC 8018 A.2), rdx = a
;   frame of four element slots (128 octets) -> eax = 0 with r8 = the salt, r9 = its octets,
;   r10 = the iteration count, r11 = keyLength (0 when absent), ecx = the PRF's hash (1-7:
;   hmacWithSHA1 by DEFAULT); eax = -1 when malformed (no SEQUENCE { salt, iterationCount
;   1..MAX, keyLength 1..MAX OPTIONAL, prf DEFAULT } in order with nothing after, a salt over
;   512 octets), -4 for an otherSource salt or a PRF not of the seven. A constructed salt is
;   gathered into the context's .salt. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
PP_SALT         equ 0                       ; httpasm_asn1 slots in the given frame
PP_COUNT        equ 32
PP_NEXT         equ 64
PP_PARAMS       equ 96
align 16
pbe_pbkdf2_params:
    PB_PROLOGUE 56                          ; the results, kept here
    mov     rbx, rdi                        ; the context
    mov     r12, rsi                        ; the parameters
    mov     r13, rdx                        ; the slots
    cmp     dword [r12 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    PB_END  r12
    mov     r15, rax
    ; salt: specified OCTET STRING, or otherSource (an AlgorithmIdentifier: unsupported)
    PB_READ [r13 + PP_SALT], [r12 + httpasm_asn1.content], r15
    cmp     dword [r13 + PP_SALT + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    je      .unsupported
    PB_IS_OCTETS r13 + PP_SALT
    jne     .bad
    lea     rdi, [r13 + PP_SALT]
    lea     rsi, [rbx + ha_pbe.salt]
    mov     edx, 512
    call    pbe_value
    test    rax, rax
    jz      .bad
    cmp     rdx, 512
    ja      .bad
    mov     [rbp + 0], rax                  ; the salt
    mov     [rbp + 8], rdx
    ; the cursor past the salt
    PB_WHOLE r13 + PP_SALT
    lea     r14, [rax + rdx]
    ; iterationCount INTEGER (1..MAX)
    PB_READ [r13 + PP_COUNT], r14, r15
    lea     rdi, [r13 + PP_COUNT]
    call    pbe_uint
    test    rax, rax
    jle     .bad                            ; (-1, or 0: not 1..MAX)
    mov     [rbp + 16], rax
    add     r14, [r13 + PP_COUNT + httpasm_asn1.length]
    mov     qword [rbp + 24], 0             ; keyLength: absent
    mov     dword [rbp + 32], HTTPASM_HASH_SHA1     ; prf: DEFAULT algid-hmacWithSHA1
    cmp     r14, r15
    je      .done
    PB_READ [r13 + PP_NEXT], r14, r15
    cmp     dword [r13 + PP_NEXT + httpasm_asn1.tag], HTTPASM_ASN1_INTEGER
    jne     .prf
    ; keyLength INTEGER (1..MAX) OPTIONAL
    lea     rdi, [r13 + PP_NEXT]
    call    pbe_uint
    test    rax, rax
    jle     .bad
    mov     [rbp + 24], rax
    add     r14, [r13 + PP_NEXT + httpasm_asn1.length]
    cmp     r14, r15
    je      .done
    PB_READ [r13 + PP_NEXT], r14, r15
.prf:
    ; prf AlgorithmIdentifier: hmacWithSHA1 ... hmacWithSHA512-256, parameters NULL or absent
    add     r14, [r13 + PP_NEXT + httpasm_asn1.length]
    cmp     r14, r15
    jne     .bad                            ; nothing after the prf
    lea     rdi, [r13 + PP_NEXT]
    lea     rsi, [r13 + PP_SALT]            ; (the salt's slot is free now: its value is kept)
    lea     rdx, [r13 + PP_PARAMS]
    call    pbe_alg
    test    eax, eax
    js      .bad
    PB_NO_PARAMS edx, r13 + PP_PARAMS
    jne     .bad
    sub     eax, PKCS_HMAC_SHA1
    cmp     eax, PKCS_HMAC_SHA512_256 - PKCS_HMAC_SHA1
    ja      .unsupported
    inc     eax
    mov     [rbp + 32], eax
.done:
    mov     r8, [rbp + 0]
    mov     r9, [rbp + 8]
    mov     r10, [rbp + 16]
    mov     r11, [rbp + 24]
    mov     ecx, [rbp + 32]
    xor     eax, eax
    jmp     .out
.unsupported:
    mov     eax, -4
    jmp     .out
.bad:
    mov     eax, -1
.out:
    PB_EPILOGUE 56

; -----------------------------------------------------------------------------
; ha_pkcs12_mac: rdi = the context, rsi = a MacData element (RFC 7292 4), rdx = the authSafe's
;   value (the octets MACed), rcx = its octets -> eax = HTTPASM_PKCS12_MAC_HMAC (RFC 7292's HMAC
;   under Appendix B's key) or HTTPASM_PKCS12_MAC_PBMAC1 (RFC 9879) with edx = the MAC's hash,
;   when the MAC verifies; -1 malformed; -2 the MAC differs (the wrong password); -4 a hash or
;   KDF not supported; -5 the work over its limit. MacData ::= SEQUENCE { mac DigestInfo,
;   macSalt OCTET STRING, iterations INTEGER DEFAULT 1 }; DigestInfo ::= SEQUENCE {
;   digestAlgorithm, digest OCTET STRING }.
;   The legacy HMAC: the digest algorithm one of Appendix B's seven hashes (parameters NULL or
;   absent), the key Appendix B's ID 3 derivation over the password's BMPString, macSalt and
;   iterations (1 to the work limit), the digest that hash's length; an empty password tried
;   as the terminator alone, then as no octets (B.1's form, OpenSSL's NULL), the form that
;   verifies kept in the context for the file's PKCS #12 PBEs.
;   PBMAC1 (RFC 9879 4): parameters PBMAC1-params { keyDerivationFunc PBKDF2, messageAuthScheme
;   hmacWithSHA* }, keyLength present (5-2#4: MUST NOT accept it absent) and 20 octets at least
;   (9-3#2's RECOMMENDED refusal) and 64 at most (the context's room: a key past a block is
;   hashed by HMAC anyway); the key PBKDF2 of the UTF-8 password (6-1); macSalt and iterations
;   read and ignored (4-2.1.3#1, 4-2.1.4#1); the digest the scheme's length.
;   The MACs compare whole, constant time. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
HM_E1           equ 0                       ; httpasm_asn1 slots: the DigestInfo; the digest
HM_E2           equ 32                      ; the digestAlgorithm; macSalt; PBMAC1's KDF
HM_E3           equ 64                      ; its algorithm; iterations; PBMAC1's scheme
HM_E4           equ 96                      ; its parameters
HM_P1           equ 128                     ; PBMAC1's: an algorithm, its parameters
HM_P2           equ 160
HM_S            equ 192                     ; four slots: pbe_pbkdf2_params' (192-319)
HM_DATA         equ 320                     ; the data, its length
HM_DATA_LEN     equ 328
HM_DIGEST       equ 336                     ; the digest's value, its length
HM_DIGEST_LEN   equ 344
HM_SALT         equ 352                     ; macSalt's value, its length
HM_SALT_LEN     equ 360
HM_COUNT        equ 368                     ; iterations: pbe_uint's answer (-1: none usable)
HM_ALG          equ 376                     ; the digest algorithm's number
HM_FLAGS        equ 380                     ; its parameters' flag
HM_HASH         equ 384                     ; the MAC's hash
HM_KEYLEN       equ 388                     ; PBMAC1: keyLength
HM_PRF          equ 392                     ; PBMAC1: PBKDF2's PRF
HM_DIG_ROOM     equ 400                     ; a constructed digest gathered (64)
HM_MSALT_ROOM   equ 464                     ; a constructed macSalt gathered (512)
HM_FRAME        equ HM_MSALT_ROOM + 512 + 8 ; (984: 8 mod 16)

global ha_pkcs12_mac:function hidden (ha_pkcs12_mac.end - ha_pkcs12_mac)
align 16
ha_pkcs12_mac:
    PB_PROLOGUE HM_FRAME
    mov     rbx, rdi                        ; the context
    mov     r12, rsi                        ; MacData
    mov     [rbp + HM_DATA], rdx
    mov     [rbp + HM_DATA_LEN], rcx
    cmp     dword [r12 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    PB_END  r12
    mov     r15, rax
    mov     r14, [r12 + httpasm_asn1.content]
    ; mac DigestInfo
    PB_READ [rbp + HM_E1], r14, r15
    cmp     dword [rbp + HM_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    add     r14, [rbp + HM_E1 + httpasm_asn1.length]
    PB_END  rbp + HM_E1
    mov     r13, rax                        ; the DigestInfo's end
    PB_READ [rbp + HM_E2], [rbp + HM_E1 + httpasm_asn1.content], r13
    lea     rdi, [rbp + HM_E2]
    lea     rsi, [rbp + HM_E3]
    lea     rdx, [rbp + HM_E4]
    call    pbe_alg
    test    eax, eax
    js      .bad
    mov     [rbp + HM_ALG], eax
    mov     [rbp + HM_FLAGS], edx
    ; digest OCTET STRING, last in the DigestInfo
    PB_WHOLE rbp + HM_E2
    add     rax, rdx
    PB_READ [rbp + HM_E1], rax, r13         ; (the DigestInfo's slot: its end is in r13)
    PB_IS_OCTETS rbp + HM_E1
    jne     .bad
    PB_WHOLE rbp + HM_E1
    add     rax, rdx
    cmp     rax, r13
    jne     .bad
    lea     rdi, [rbp + HM_E1]
    lea     rsi, [rbp + HM_DIG_ROOM]
    mov     edx, 64
    call    pbe_value
    test    rax, rax
    jz      .bad                            ; a constructed digest over 64 octets: no MAC's
    mov     [rbp + HM_DIGEST], rax
    mov     [rbp + HM_DIGEST_LEN], rdx
    ; macSalt OCTET STRING
    PB_READ [rbp + HM_E2], r14, r15
    PB_IS_OCTETS rbp + HM_E2
    jne     .bad
    add     r14, [rbp + HM_E2 + httpasm_asn1.length]
    lea     rdi, [rbp + HM_E2]
    lea     rsi, [rbp + HM_MSALT_ROOM]
    mov     edx, 512
    call    pbe_value
    test    rax, rax
    jz      .bad
    cmp     rdx, HTTPASM_PKCS12_KDF_SALT_MAX
    ja      .bad
    mov     [rbp + HM_SALT], rax
    mov     [rbp + HM_SALT_LEN], rdx
    ; iterations INTEGER DEFAULT 1 (present or absent: DER leaves 1 out, BER may write it);
    ; its value judged where it is used - the legacy MAC's count, 1 at least; PBMAC1 ignores it
    ; (RFC 9879 4-2.1.4#1: a 0 there SHOULD NOT be written, and MUST NOT matter)
    mov     qword [rbp + HM_COUNT], 1
    cmp     r14, r15
    je      .read
    PB_READ [rbp + HM_E3], r14, r15
    add     r14, [rbp + HM_E3 + httpasm_asn1.length]
    cmp     r14, r15
    jne     .bad                            ; nothing after
    cmp     dword [rbp + HM_E3 + httpasm_asn1.tag], HTTPASM_ASN1_INTEGER
    jne     .bad
    lea     rdi, [rbp + HM_E3]
    call    pbe_uint
    mov     [rbp + HM_COUNT], rax           ; (-1: negative or past 2^63)
.read:
    mov     eax, [rbp + HM_ALG]
    cmp     eax, PKCS_PBMAC1
    je      .pbmac1
    ; ---- RFC 7292's HMAC: the hash's number from the digest algorithm's
    sub     eax, PKCS_SHA1
    cmp     eax, PKCS_SHA512_256 - PKCS_SHA1
    ja      .unsupported
    inc     eax
    mov     [rbp + HM_HASH], eax
    mov     edx, [rbp + HM_FLAGS]
    PB_NO_PARAMS edx, rbp + HM_E4
    jne     .bad
    lea     rcx, [rel pbe_lengths]
    movzx   ecx, byte [rcx + rax]
    cmp     rcx, [rbp + HM_DIGEST_LEN]
    jne     .bad                            ; the digest: the hash's length
    cmp     qword [rbp + HM_COUNT], 0
    jle     .bad                            ; the KDF's r: 1 or more
    mov     rdi, rbx
    mov     rsi, [rbp + HM_COUNT]
    mov     edx, 1                          ; (a MAC key is one digest: one block of B's)
    call    pbe_work
    test    eax, eax
    jnz     .out
    call    .legacy                         ; the password's form in force
    jz      .hmac_ok
    cmp     qword [rbx + ha_pbe.bmp_length], 2
    jne     .wrong                          ; a password with characters has one form
    mov     qword [rbx + ha_pbe.bmp_length], 0
    mov     rdi, rbx
    mov     rsi, [rbp + HM_COUNT]
    mov     edx, 1
    call    pbe_work
    test    eax, eax
    jnz     .out
    call    .legacy                         ; the empty password's other form: no octets
    jz      .hmac_ok
    mov     qword [rbx + ha_pbe.bmp_length], 2
    jmp     .wrong
.hmac_ok:
    mov     eax, HTTPASM_PKCS12_MAC_HMAC
    mov     edx, [rbp + HM_HASH]
    jmp     .out
    ; ---- PBMAC1 (RFC 9879)
.pbmac1:
    cmp     dword [rbp + HM_FLAGS], 0
    je      .bad                            ; 4-2.1.1: the parameters MUST be present
    cmp     dword [rbp + HM_E4 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    PB_END  rbp + HM_E4
    mov     r13, rax                        ; PBMAC1-params' end
    mov     r14, [rbp + HM_E4 + httpasm_asn1.content]
    PB_READ [rbp + HM_E2], r14, r13         ; keyDerivationFunc
    add     r14, [rbp + HM_E2 + httpasm_asn1.length]
    PB_READ [rbp + HM_E3], r14, r13         ; messageAuthScheme
    add     r14, [rbp + HM_E3 + httpasm_asn1.length]
    cmp     r14, r13
    jne     .bad
    lea     rdi, [rbp + HM_E2]
    lea     rsi, [rbp + HM_P1]
    lea     rdx, [rbp + HM_P2]
    call    pbe_alg
    test    eax, eax
    js      .bad
    cmp     eax, PKCS_PBKDF2
    jne     .unsupported                    ; 5-1#4: other KDFs MAY be; this library's is PBKDF2
    test    edx, edx
    jz      .bad
    mov     rdi, rbx
    lea     rsi, [rbp + HM_P2]
    lea     rdx, [rbp + HM_S]               ; (its four slots, apart from the element it reads)
    call    pbe_pbkdf2_params
    test    eax, eax
    jnz     .out
    mov     [rbp + HM_SALT], r8             ; PBKDF2's salt, count, key length and PRF: macSalt
    mov     [rbp + HM_SALT_LEN], r9         ; and iterations are ignored (4-2.1.3#1, 4-2.1.4#1)
    mov     [rbp + HM_COUNT], r10
    mov     [rbp + HM_KEYLEN], r11d
    mov     [rbp + HM_PRF], ecx
    test    r11, r11
    jz      .bad                            ; 5-2#4: keyLength MUST be there
    cmp     r11, 20
    jb      .bad                            ; 9-3#2: under 20 octets refused
    cmp     r11, 64
    ja      .bad
    lea     rdi, [rbp + HM_E3]
    lea     rsi, [rbp + HM_P1]
    lea     rdx, [rbp + HM_P2]
    call    pbe_alg                         ; messageAuthScheme: an HMAC of the seven
    test    eax, eax
    js      .bad
    PB_NO_PARAMS edx, rbp + HM_P2
    jne     .bad
    sub     eax, PKCS_HMAC_SHA1
    cmp     eax, PKCS_HMAC_SHA512_256 - PKCS_HMAC_SHA1
    ja      .unsupported
    inc     eax
    mov     [rbp + HM_HASH], eax
    lea     rcx, [rel pbe_lengths]
    movzx   ecx, byte [rcx + rax]
    cmp     rcx, [rbp + HM_DIGEST_LEN]
    jne     .bad
    ; the work: iterations x the key's blocks of the PRF's output
    mov     ecx, [rbp + HM_PRF]
    lea     rax, [rel pbe_lengths]
    movzx   ecx, byte [rax + rcx]
    mov     eax, [rbp + HM_KEYLEN]
    add     eax, ecx
    dec     eax
    xor     edx, edx
    div     ecx                             ; ceil(keyLength / hLen)
    mov     rdi, rbx
    mov     rsi, [rbp + HM_COUNT]
    mov     edx, eax
    call    pbe_work
    test    eax, eax
    jnz     .out
    ; key = PBKDF2(prf, the UTF-8 password, salt, count, keyLength)
    mov     edi, [rbp + HM_PRF]
    mov     rsi, [rbx + ha_pbe.utf8]
    mov     rdx, [rbx + ha_pbe.utf8_length]
    mov     rcx, [rbp + HM_SALT]
    mov     r8, [rbp + HM_SALT_LEN]
    mov     r9, [rbp + HM_COUNT]
    mov     eax, [rbp + HM_KEYLEN]
    push    rax                             ; length
    lea     rax, [rbx + ha_pbe.key]
    push    rax                             ; out
    call    httpasm_pbkdf2
    add     rsp, 16
    test    eax, eax
    jnz     .bad
    mov     rdi, rbx
    mov     esi, [rbp + HM_HASH]
    lea     rdx, [rbx + ha_pbe.key]
    mov     ecx, [rbp + HM_KEYLEN]
    mov     r8, [rbp + HM_DATA]
    mov     r9, [rbp + HM_DATA_LEN]
    call    pbe_hmac
    mov     ecx, eax
    call    .compare
    jnz     .wrong
    mov     eax, HTTPASM_PKCS12_MAC_PBMAC1
    mov     edx, [rbp + HM_HASH]
    jmp     .out
.wrong:
    mov     eax, -2
    jmp     .out
.unsupported:
    mov     eax, -4
    jmp     .out
.bad:
    mov     eax, -1
.out:
    ; the derived key and the MAC computed are the password's: wiped from the context here
    ; (its owner wipes the rest)
    lea     rdi, [rbx + ha_pbe.key]
    mov     ecx, (128 + 16 + 64) / 8        ; .key, .iv and .mac, contiguous
    push    rax
    push    rdx
    xor     eax, eax
    rep     stosq
    pop     rdx
    pop     rax
    PB_EPILOGUE HM_FRAME

; .legacy (local; rsp 8 mod 16 inside, so its calls are made from an odd depth: it pads): the
;   legacy MAC under the context's BMPString form in force -> ZF set when it verifies. Uses
;   HM_HASH, HM_SALT, HM_COUNT, the data and the digest.
.legacy:
    sub     rsp, 8
    lea     rdi, [rbx + ha_pbe.args]
    mov     dword [rdi + KA_ID], 3          ; B.3: the MAC key
    lea     rax, [rbx + ha_pbe.bmp]
    mov     [rdi + KA_PASSWORD], rax
    mov     rax, [rbx + ha_pbe.bmp_length]
    mov     [rdi + KA_PASSWORD_LEN], rax
    mov     rax, [rbp + HM_SALT]
    mov     [rdi + KA_SALT], rax
    mov     rax, [rbp + HM_SALT_LEN]
    mov     [rdi + KA_SALT_LEN], rax
    mov     rax, [rbp + HM_COUNT]
    mov     [rdi + KA_ITERATIONS], rax
    lea     rax, [rbx + ha_pbe.key]
    mov     [rdi + KA_OUT], rax
    mov     eax, [rbp + HM_HASH]
    lea     rcx, [rel pbe_lengths]
    movzx   eax, byte [rcx + rax]
    mov     [rdi + KA_LENGTH], rax          ; B.4: the key the hash's output long
    mov     esi, [rbp + HM_HASH]
    call    ha_pkcs12_kdf
    mov     rdi, rbx
    mov     esi, [rbp + HM_HASH]
    lea     rdx, [rbx + ha_pbe.key]
    mov     rcx, [rbx + ha_pbe.args + KA_LENGTH]
    mov     r8, [rbp + HM_DATA]
    mov     r9, [rbp + HM_DATA_LEN]
    call    pbe_hmac
    mov     ecx, eax
    add     rsp, 8
    ; (falls into .compare's body through a tail: the same comparison)
    jmp     .compare

; .compare (local): ecx = the MAC's octets (the digest's, checked) -> ZF set when the computed
;   MAC equals the digest. Every octet compared, the differences OR-ed (constant time).
.compare:
    mov     rsi, [rbp + HM_DIGEST]
    xor     eax, eax
    xor     edx, edx
.compare_octet:
    movzx   r8d, byte [rbx + ha_pbe.mac + rdx]
    xor     r8b, [rsi + rdx]
    or      eax, r8d
    inc     edx
    cmp     edx, ecx
    jb      .compare_octet
    HA_DECLASSIFY rax                       ; the verdict is public (it is the answer)
    test    eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; ha_pbe_decrypt: rdi = the context, rsi = the encryption's AlgorithmIdentifier element, rdx =
;   the ciphertext, rcx = its octets, r8 = room for them (the plaintext; may be rdx itself: the
;   ciphers decrypt in place) -> rax = the plaintext's octets, its padding taken off; -1
;   malformed (the parameters, an IV not the block's size, a ciphertext no whole number of
;   blocks or empty, a keyLength that is not the cipher's); -2 the padding refused (the wrong
;   password, or a file damaged under it); -4 unsupported (RC4, PBES1 over MD2 or MD5, an
;   otherSource salt, a PRF or cipher not listed, any other algorithm); -5 the work over its
;   limit. The context's .met gets the scheme's HTTPASM_PKCS12_ENC_* bit; its key, IV and AES
;   schedule are wiped before it returns.
;     PBES2 (RFC 8018 6.2): PBES2-params { keyDerivationFunc PBKDF2, encryptionScheme }:
;       aes128/192/256-CBC-Pad (an IV of 16), des-EDE3-CBC-Pad and desCBC (8), rc2CBC
;       (RC2-CBC-Parameter: version's effective bits, 160 -> 40, 120 -> 64, 58 -> 128, 256 and
;       up as is, absent 32 - B.2.3; the key keyLength's octets, else 16). The UTF-8 password.
;     PKCS #12's PBEs (RFC 7292 C): pkcs-12PbeParams { salt, iterations }; Appendix B over
;       SHA-1, the BMPString password: ID 1 the key (24, 16, 16, 5 octets), ID 2 the IV (8);
;       2-key 3DES as K1 K2 K1.
;     PBES1 (RFC 8018 6.1): PBEParameter { salt (8), iterationCount }; PBKDF1 over SHA-1, the
;       UTF-8 password; DES (K K K for the 3DES code) or RC2 of 64 bits, the key 8 octets.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
PD_E1           equ 0                       ; httpasm_asn1 slots: the algorithm, the parameters,
PD_E2           equ 32                      ; then the scheme's own (KDF, cipher, ...)
PD_E3           equ 64
PD_E4           equ 96
PD_E5           equ 128
PD_E6           equ 160
PD_E7           equ 192
PD_E8           equ 224
PD_S            equ 256                     ; four slots: pbe_pbkdf2_params' (256-383)
PD_IN           equ 384                     ; the ciphertext, its octets, the room
PD_LEN          equ 392
PD_OUT          equ 400
PD_SALT         equ 408                     ; the salt, its octets
PD_SALT_LEN     equ 416
PD_COUNT        equ 424                     ; the iteration count
PD_KEYLEN       equ 432                     ; the cipher's key octets
PD_IVPTR        equ 440                     ; the IV (the parameters', or the context's .iv)
PD_CIPHER       equ 448                     ; PD_AES, PD_DES3, PD_RC2
PD_BITS         equ 452                     ; RC2's effective bits
PD_BLOCK        equ 456                     ; 8 or 16
PD_PRF          equ 460                     ; PBES2's PRF hash
PD_MET          equ 464                     ; the HTTPASM_PKCS12_ENC_* bit
PD_PARAMS       equ 468                     ; pbe_alg's flag
PD_FRAME        equ 472                     ; (8 mod 16)

PD_AES          equ 1
PD_DES3         equ 2
PD_RC2          equ 3

global ha_pbe_decrypt:function hidden (ha_pbe_decrypt.end - ha_pbe_decrypt)
align 16
ha_pbe_decrypt:
    PB_PROLOGUE PD_FRAME
    mov     rbx, rdi                        ; the context
    mov     r12, rsi                        ; the AlgorithmIdentifier
    mov     [rbp + PD_IN], rdx
    mov     [rbp + PD_LEN], rcx
    mov     [rbp + PD_OUT], r8
    mov     rdi, r12
    lea     rsi, [rbp + PD_E1]
    lea     rdx, [rbp + PD_E2]
    call    pbe_alg
    test    eax, eax
    js      .bad
    mov     [rbp + PD_PARAMS], edx
    cmp     eax, PKCS_PBES2
    je      .pbes2
    cmp     eax, PKCS_P12_3DES
    je      .p12
    cmp     eax, PKCS_P12_2DES
    je      .p12
    cmp     eax, PKCS_P12_RC2_128
    je      .p12
    cmp     eax, PKCS_P12_RC2_40
    je      .p12
    cmp     eax, PKCS_PBES1_SHA1_DES
    je      .pbes1
    cmp     eax, PKCS_PBES1_SHA1_RC2
    je      .pbes1
    jmp     .unsupported                    ; RC4, MD2, MD5, and everything else

    ; ---- PBES2: PBES2-params ::= SEQUENCE { keyDerivationFunc, encryptionScheme }
.pbes2:
    cmp     dword [rbp + PD_PARAMS], 0
    je      .bad
    cmp     dword [rbp + PD_E2 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    PB_END  rbp + PD_E2
    mov     r15, rax
    mov     r14, [rbp + PD_E2 + httpasm_asn1.content]
    PB_READ [rbp + PD_E3], r14, r15         ; keyDerivationFunc
    add     r14, [rbp + PD_E3 + httpasm_asn1.length]
    PB_READ [rbp + PD_E4], r14, r15         ; encryptionScheme
    add     r14, [rbp + PD_E4 + httpasm_asn1.length]
    cmp     r14, r15
    jne     .bad
    lea     rdi, [rbp + PD_E3]
    lea     rsi, [rbp + PD_E5]
    lea     rdx, [rbp + PD_E6]
    call    pbe_alg
    test    eax, eax
    js      .bad
    cmp     eax, PKCS_PBKDF2
    jne     .unsupported                    ; (RFC 8018's PBES2 names PBKDF2 alone)
    test    edx, edx
    jz      .bad
    mov     rdi, rbx
    lea     rsi, [rbp + PD_E6]
    lea     rdx, [rbp + PD_S]               ; (its four slots, apart from the element it reads)
    call    pbe_pbkdf2_params
    test    eax, eax
    jnz     .fail
    mov     [rbp + PD_SALT], r8
    mov     [rbp + PD_SALT_LEN], r9
    mov     [rbp + PD_COUNT], r10
    mov     [rbp + PD_KEYLEN], r11          ; (0: absent; the cipher decides below)
    mov     [rbp + PD_PRF], ecx
    lea     rdi, [rbp + PD_E4]
    lea     rsi, [rbp + PD_E5]
    lea     rdx, [rbp + PD_E6]
    call    pbe_alg
    test    eax, eax
    js      .bad
    mov     r14d, eax
    cmp     r14d, PKCS_AES128_CBC
    jb      .unsupported
    cmp     r14d, PKCS_DES_CBC
    ja      .unsupported                    ; (42-47: AES x3, 3DES, RC2, DES - nothing else)
    test    edx, edx
    jz      .bad                            ; every cipher here carries its IV
    cmp     r14d, PKCS_RC2_CBC
    je      .rc2_params
    ; the AES, 3DES and DES schemes: the parameters an IV OCTET STRING of the block's size
    PB_IS_OCTETS rbp + PD_E6
    jne     .bad
    mov     ecx, 16
    mov     edx, 8
    cmp     r14d, PKCS_DES_EDE3_CBC
    cmove   ecx, edx
    cmp     r14d, PKCS_DES_CBC
    cmove   ecx, edx
    mov     [rbp + PD_BLOCK], ecx
    lea     rdi, [rbp + PD_E6]
    lea     rsi, [rbx + ha_pbe.iv]
    mov     edx, 16
    call    pbe_value
    test    rax, rax
    jz      .bad
    mov     ecx, [rbp + PD_BLOCK]
    cmp     rdx, rcx
    jne     .bad                            ; the IV: one block
    mov     [rbp + PD_IVPTR], rax
    ; the key: AES 16, 24, 32; 3DES 24; DES 8 - a keyLength given must say the same
    mov     ecx, 16
    mov     edx, 24
    cmp     r14d, PKCS_AES192_CBC
    cmove   ecx, edx
    mov     edx, 32
    cmp     r14d, PKCS_AES256_CBC
    cmove   ecx, edx
    mov     edx, 24
    cmp     r14d, PKCS_DES_EDE3_CBC
    cmove   ecx, edx
    mov     edx, 8
    cmp     r14d, PKCS_DES_CBC
    cmove   ecx, edx
    mov     rax, [rbp + PD_KEYLEN]
    test    rax, rax
    jz      .key_length
    cmp     rax, rcx
    jne     .bad                            ; a keyLength that is not the cipher's
.key_length:
    mov     [rbp + PD_KEYLEN], rcx
    mov     dword [rbp + PD_CIPHER], PD_AES
    mov     dword [rbp + PD_MET], HTTPASM_PKCS12_ENC_PBES2_AES
    cmp     r14d, PKCS_DES_EDE3_CBC
    jne     .not_des3
    mov     dword [rbp + PD_CIPHER], PD_DES3
    mov     dword [rbp + PD_MET], HTTPASM_PKCS12_ENC_PBES2_DES3
.not_des3:
    cmp     r14d, PKCS_DES_CBC
    jne     .pbes2_key
    mov     dword [rbp + PD_CIPHER], PD_DES3        ; DES as 3DES of one key thrice (K K K)
    mov     dword [rbp + PD_MET], HTTPASM_PKCS12_ENC_PBES2_DES
    jmp     .pbes2_key
.rc2_params:
    ; RC2-CBC-Parameter ::= SEQUENCE { rc2ParameterVersion INTEGER OPTIONAL, iv OCTET STRING (8) }
    cmp     dword [rbp + PD_E6 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    PB_END  rbp + PD_E6
    mov     r15, rax
    mov     r14, [rbp + PD_E6 + httpasm_asn1.content]
    mov     dword [rbp + PD_BITS], 32       ; B.2.3: the version absent, 32 effective bits
    PB_READ [rbp + PD_E7], r14, r15
    add     r14, [rbp + PD_E7 + httpasm_asn1.length]
    cmp     dword [rbp + PD_E7 + httpasm_asn1.tag], HTTPASM_ASN1_INTEGER
    jne     .rc2_iv
    lea     rdi, [rbp + PD_E7]
    call    pbe_uint
    test    rax, rax
    js      .bad
    ; the version's encodings: 160 -> 40, 120 -> 64, 58 -> 128, 256 to 1,024 as is
    mov     ecx, 40
    cmp     rax, 160
    je      .rc2_bits
    mov     ecx, 64
    cmp     rax, 120
    je      .rc2_bits
    mov     ecx, 128
    cmp     rax, 58
    je      .rc2_bits
    cmp     rax, 256
    jb      .bad
    cmp     rax, 1024
    ja      .bad
    mov     ecx, eax
.rc2_bits:
    mov     [rbp + PD_BITS], ecx
    PB_READ [rbp + PD_E7], r14, r15
    add     r14, [rbp + PD_E7 + httpasm_asn1.length]
.rc2_iv:
    cmp     r14, r15
    jne     .bad
    PB_IS_OCTETS rbp + PD_E7
    jne     .bad
    lea     rdi, [rbp + PD_E7]
    lea     rsi, [rbx + ha_pbe.iv]
    mov     edx, 16
    call    pbe_value
    test    rax, rax
    jz      .bad
    cmp     rdx, 8
    jne     .bad
    mov     [rbp + PD_IVPTR], rax
    mov     dword [rbp + PD_BLOCK], 8
    mov     rax, [rbp + PD_KEYLEN]
    mov     ecx, 16
    test    rax, rax
    cmovz   rax, rcx                        ; no keyLength: 16 octets (RC2's usual 128 bits)
    cmp     rax, 128
    ja      .bad                            ; RFC 2268: 1 to 128 octets
    mov     [rbp + PD_KEYLEN], rax
    mov     dword [rbp + PD_CIPHER], PD_RC2
    mov     dword [rbp + PD_MET], HTTPASM_PKCS12_ENC_PBES2_RC2
.pbes2_key:
    ; the work: iterations x ceil(key / hLen); the key = PBKDF2(prf, UTF-8 password, ...)
    mov     ecx, [rbp + PD_PRF]
    lea     rax, [rel pbe_lengths]
    movzx   ecx, byte [rax + rcx]
    mov     rax, [rbp + PD_KEYLEN]
    add     rax, rcx
    dec     rax
    xor     edx, edx
    div     rcx
    mov     rdx, rax
    mov     rdi, rbx
    mov     rsi, [rbp + PD_COUNT]
    call    pbe_work
    test    eax, eax
    jnz     .fail
    mov     edi, [rbp + PD_PRF]
    mov     rsi, [rbx + ha_pbe.utf8]
    mov     rdx, [rbx + ha_pbe.utf8_length]
    mov     rcx, [rbp + PD_SALT]
    mov     r8, [rbp + PD_SALT_LEN]
    mov     r9, [rbp + PD_COUNT]
    push    qword [rbp + PD_KEYLEN]         ; length
    lea     rax, [rbx + ha_pbe.key]
    push    rax                             ; out
    call    httpasm_pbkdf2
    add     rsp, 16
    test    eax, eax
    jnz     .bad
    jmp     .decrypt

    ; ---- RFC 7292 C: pkcs-12PbeParams ::= SEQUENCE { salt OCTET STRING, iterations INTEGER }
.p12:
    mov     r13d, eax                       ; the PBE
    cmp     dword [rbp + PD_PARAMS], 0
    je      .bad
    lea     rdi, [rbp + PD_E2]
    call    .salt_count                     ; the salt and the count from the parameters
    test    eax, eax
    jnz     .fail
    ; the key's octets and the cipher
    mov     dword [rbp + PD_BLOCK], 8
    mov     dword [rbp + PD_CIPHER], PD_DES3
    mov     qword [rbp + PD_KEYLEN], 24
    mov     dword [rbp + PD_MET], HTTPASM_PKCS12_ENC_P12_3DES
    cmp     r13d, PKCS_P12_2DES
    jne     .p12_rc2
    mov     qword [rbp + PD_KEYLEN], 16
    mov     dword [rbp + PD_MET], HTTPASM_PKCS12_ENC_P12_2DES
.p12_rc2:
    cmp     r13d, PKCS_P12_RC2_128
    jne     .p12_rc2_40
    mov     dword [rbp + PD_CIPHER], PD_RC2
    mov     qword [rbp + PD_KEYLEN], 16
    mov     dword [rbp + PD_BITS], 128
    mov     dword [rbp + PD_MET], HTTPASM_PKCS12_ENC_P12_RC2_128
.p12_rc2_40:
    cmp     r13d, PKCS_P12_RC2_40
    jne     .p12_work
    mov     dword [rbp + PD_CIPHER], PD_RC2
    mov     qword [rbp + PD_KEYLEN], 5
    mov     dword [rbp + PD_BITS], 40
    mov     dword [rbp + PD_MET], HTTPASM_PKCS12_ENC_P12_RC2_40
.p12_work:
    ; the work: the key's blocks (ceil(key / 20)) and the IV's one, each the count's hashes
    mov     rax, [rbp + PD_KEYLEN]
    add     rax, 20 - 1
    xor     edx, edx
    mov     ecx, 20
    div     rcx
    lea     rdx, [rax + 1]
    mov     rdi, rbx
    mov     rsi, [rbp + PD_COUNT]
    call    pbe_work
    test    eax, eax
    jnz     .fail
    mov     esi, 1                          ; B.3: ID 1, the key
    lea     rdx, [rbx + ha_pbe.key]
    mov     rcx, [rbp + PD_KEYLEN]
    call    .p12_derive
    mov     esi, 2                          ; ID 2, the IV
    lea     rdx, [rbx + ha_pbe.iv]
    mov     ecx, 8
    call    .p12_derive
    lea     rax, [rbx + ha_pbe.iv]
    mov     [rbp + PD_IVPTR], rax
    cmp     r13d, PKCS_P12_2DES
    jne     .decrypt
    mov     rax, [rbx + ha_pbe.key]         ; two keys: K1 K2 K1
    mov     [rbx + ha_pbe.key + 16], rax
    jmp     .decrypt

    ; ---- PBES1: PBEParameter ::= SEQUENCE { salt OCTET STRING (SIZE(8)), iterationCount }
.pbes1:
    mov     r13d, eax
    cmp     dword [rbp + PD_PARAMS], 0
    je      .bad
    lea     rdi, [rbp + PD_E2]
    call    .salt_count
    test    eax, eax
    jnz     .fail
    cmp     qword [rbp + PD_SALT_LEN], 8
    jne     .bad
    mov     rdi, rbx
    mov     rsi, [rbp + PD_COUNT]
    mov     edx, 1                          ; (PBKDF1: one digest)
    call    pbe_work
    test    eax, eax
    jnz     .fail
    mov     rdi, [rbx + ha_pbe.utf8]
    mov     rsi, [rbx + ha_pbe.utf8_length]
    mov     rdx, [rbp + PD_SALT]
    mov     rcx, [rbp + PD_COUNT]
    lea     r8, [rbx + ha_pbe.key]          ; DK: the key's 8 octets, then the IV's 8
    call    httpasm_pbkdf1_sha1
    test    eax, eax
    jnz     .bad
    mov     rax, [rbx + ha_pbe.key + 8]
    mov     [rbx + ha_pbe.iv], rax
    lea     rax, [rbx + ha_pbe.iv]
    mov     [rbp + PD_IVPTR], rax
    mov     dword [rbp + PD_BLOCK], 8
    mov     qword [rbp + PD_KEYLEN], 8
    mov     dword [rbp + PD_CIPHER], PD_RC2
    mov     dword [rbp + PD_BITS], 64
    mov     dword [rbp + PD_MET], HTTPASM_PKCS12_ENC_PBES1_RC2
    cmp     r13d, PKCS_PBES1_SHA1_RC2
    je      .decrypt
    mov     rax, [rbx + ha_pbe.key]         ; DES: K K K for the 3DES code
    mov     [rbx + ha_pbe.key + 8], rax
    mov     [rbx + ha_pbe.key + 16], rax
    mov     qword [rbp + PD_KEYLEN], 24
    mov     dword [rbp + PD_CIPHER], PD_DES3
    mov     dword [rbp + PD_MET], HTTPASM_PKCS12_ENC_PBES1_DES

    ; ---- the decryption: whole blocks, then the padding
.decrypt:
    mov     rcx, [rbp + PD_LEN]
    test    rcx, rcx
    jz      .bad
    mov     eax, [rbp + PD_BLOCK]
    dec     eax
    test    rcx, rax
    jnz     .bad                            ; no whole number of blocks
    cmp     dword [rbp + PD_CIPHER], PD_DES3
    je      .des3
    cmp     dword [rbp + PD_CIPHER], PD_RC2
    je      .rc2
    lea     rdi, [rbx + ha_pbe.aes]
    lea     rsi, [rbx + ha_pbe.key]
    mov     rdx, [rbp + PD_KEYLEN]
    call    httpasm_aes_init
    test    eax, eax
    jnz     .bad
    lea     rdi, [rbx + ha_pbe.aes]
    mov     rsi, [rbp + PD_IVPTR]
    mov     rdx, [rbp + PD_IN]
    mov     rcx, [rbp + PD_LEN]
    mov     r8, [rbp + PD_OUT]
    call    httpasm_aes_cbc_decrypt
    jmp     .decrypted
.des3:
    lea     rdi, [rbx + ha_pbe.key]
    mov     rsi, [rbp + PD_IVPTR]
    mov     rdx, [rbp + PD_IN]
    mov     rcx, [rbp + PD_LEN]
    mov     r8, [rbp + PD_OUT]
    call    httpasm_des_ede3_cbc_decrypt
    jmp     .decrypted
.rc2:
    lea     rdi, [rbx + ha_pbe.key]
    mov     rsi, [rbp + PD_KEYLEN]
    mov     edx, [rbp + PD_BITS]
    mov     rcx, [rbp + PD_IVPTR]
    mov     r8, [rbp + PD_IN]
    mov     r9, [rbp + PD_LEN]
    sub     rsp, 8
    push    qword [rbp + PD_OUT]
    call    httpasm_rc2_cbc_decrypt
    add     rsp, 16
.decrypted:
    test    eax, eax
    jnz     .bad
    mov     eax, [rbp + PD_MET]
    or      [rbx + ha_pbe.met], eax
    mov     rdi, [rbp + PD_OUT]
    mov     rsi, [rbp + PD_LEN]
    mov     edx, [rbp + PD_BLOCK]
    call    httpasm_pkcs7_unpad
    HA_DECLASSIFY rax                       ; padding or not: the answer (no oracle: a local file)
    test    rax, rax
    jns     .out
    mov     eax, -2
    jmp     .fail
.unsupported:
    mov     eax, -4
    jmp     .fail
.bad:
    mov     eax, -1
.fail:
    movsxd  rax, eax                        ; an answer from eax, as the 64-bit one returned
.out:
    ; the derived key, IV and the AES schedule are the password's: wiped (rax, the answer -
    ; the plaintext's octets, or minus a reason - kept)
    push    rax
    sub     rsp, 8
    lea     rdi, [rbx + ha_pbe.key]
    mov     ecx, (128 + 16) / 8
    xor     eax, eax
    rep     stosq
    lea     rdi, [rbx + ha_pbe.aes]
    mov     ecx, httpasm_aes_key_size / 8
    rep     stosq
    add     rsp, 8
    pop     rax
    PB_EPILOGUE PD_FRAME

; .salt_count (local; called from the body, rsp 8 mod 16 inside: it pads): rdi = a
;   SEQUENCE { salt OCTET STRING, count INTEGER } element -> eax = 0 with PD_SALT, PD_SALT_LEN
;   and PD_COUNT set (a constructed salt gathered into the context's .salt); -1 malformed.
.salt_count:
    push    r14
    push    r15
    sub     rsp, 8
    mov     r14, rdi
    cmp     dword [r14 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .sc_bad
    PB_END  r14
    mov     r15, rax
    lea     rdi, [rbp + PD_E3]
    mov     rsi, [r14 + httpasm_asn1.content]
    mov     rdx, r15
    sub     rdx, rsi
    mov     ecx, HTTPASM_ASN1_BER
    mov     r8d, PB_DEPTH
    call    ha_asn1_read
    test    eax, eax
    jnz     .sc_bad
    PB_IS_OCTETS rbp + PD_E3
    jne     .sc_bad
    PB_WHOLE rbp + PD_E3
    lea     r14, [rax + rdx]                ; past the salt
    lea     rdi, [rbp + PD_E4]
    mov     rsi, r14
    mov     rdx, r15
    sub     rdx, rsi
    mov     ecx, HTTPASM_ASN1_BER
    mov     r8d, PB_DEPTH
    call    ha_asn1_read
    test    eax, eax
    jnz     .sc_bad
    add     r14, [rbp + PD_E4 + httpasm_asn1.length]
    cmp     r14, r15
    jne     .sc_bad
    lea     rdi, [rbp + PD_E4]
    call    pbe_uint
    test    rax, rax
    jle     .sc_bad
    mov     [rbp + PD_COUNT], rax
    lea     rdi, [rbp + PD_E3]
    lea     rsi, [rbx + ha_pbe.salt]
    mov     edx, 512
    call    pbe_value
    test    rax, rax
    jz      .sc_bad
    cmp     rdx, HTTPASM_PKCS12_KDF_SALT_MAX
    ja      .sc_bad
    mov     [rbp + PD_SALT], rax
    mov     [rbp + PD_SALT_LEN], rdx
    xor     eax, eax
    jmp     .sc_out
.sc_bad:
    mov     eax, -1
.sc_out:
    add     rsp, 8
    pop     r15
    pop     r14
    ret

; .p12_derive (local, rsp 8 mod 16 inside: it pads): esi = the ID, rdx = out, rcx = octets ->
;   Appendix B over SHA-1 with the BMPString password, the salt and count of the frame.
.p12_derive:
    sub     rsp, 8
    lea     rdi, [rbx + ha_pbe.args]
    mov     [rdi + KA_ID], esi
    lea     rax, [rbx + ha_pbe.bmp]
    mov     [rdi + KA_PASSWORD], rax
    mov     rax, [rbx + ha_pbe.bmp_length]
    mov     [rdi + KA_PASSWORD_LEN], rax
    mov     rax, [rbp + PD_SALT]
    mov     [rdi + KA_SALT], rax
    mov     rax, [rbp + PD_SALT_LEN]
    mov     [rdi + KA_SALT_LEN], rax
    mov     rax, [rbp + PD_COUNT]
    mov     [rdi + KA_ITERATIONS], rax
    mov     [rdi + KA_OUT], rdx
    mov     [rdi + KA_LENGTH], rcx
    mov     esi, HTTPASM_HASH_SHA1          ; (C: "all ... use the hash function SHA-1")
    call    ha_pkcs12_kdf
    add     rsp, 8
    ret
.end:

; -----------------------------------------------------------------------------
; ha_pbe_key: rdi = the context, rsi = an EncryptedPrivateKeyInfo element (RFC 5958 3:
;   SEQUENCE { encryptionAlgorithm, encryptedData OCTET STRING }), rdx = the key to fill (an
;   httpasm_private_key), rcx = room for the plaintext (16,384 octets: HTTPASM_PKCS12_KEY_MAX)
;   -> eax = the key's kind (HTTPASM_KEY_*); -1 malformed (or a ciphertext over the room); -2
;   the wrong password (the padding refused, or a plaintext that is no key: a wrong key's
;   padding passes by chance once in 256); -4 unsupported; -5 the work over its limit. The room
;   is wiped before it returns, whatever it answers; the key is all zeros unless a kind is
;   returned. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
PK_E1           equ 0                       ; httpasm_asn1: the algorithm, the encryptedData
PK_E2           equ 32
PK_KEY          equ 64                      ; the key, the room
PK_ROOM         equ 72
PK_FRAME        equ 80 + 8                  ; (8 mod 16)

global ha_pbe_key:function hidden (ha_pbe_key.end - ha_pbe_key)
align 16
ha_pbe_key:
    PB_PROLOGUE PK_FRAME
    mov     rbx, rdi
    mov     r12, rsi
    mov     [rbp + PK_KEY], rdx
    mov     [rbp + PK_ROOM], rcx
    mov     rdi, rdx                        ; the key starts all zeros
    mov     ecx, httpasm_private_key_size / 8
    xor     eax, eax
    rep     stosq
    cmp     dword [r12 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    PB_END  r12
    mov     r15, rax
    mov     r14, [r12 + httpasm_asn1.content]
    PB_READ [rbp + PK_E1], r14, r15         ; encryptionAlgorithm
    add     r14, [rbp + PK_E1 + httpasm_asn1.length]
    PB_READ [rbp + PK_E2], r14, r15         ; encryptedData
    add     r14, [rbp + PK_E2 + httpasm_asn1.length]
    cmp     r14, r15
    jne     .bad
    PB_IS_OCTETS rbp + PK_E2
    jne     .bad
    ; the ciphertext into the room (gathered when constructed, copied when not: decrypted there
    ; in place, the input left as it was)
    lea     rdi, [rbp + PK_E2]
    mov     rsi, [rbp + PK_ROOM]
    mov     edx, HTTPASM_PKCS12_KEY_MAX
    call    pbe_value
    test    rax, rax
    jz      .bad
    cmp     rdx, HTTPASM_PKCS12_KEY_MAX
    ja      .bad
    mov     r13, rdx                        ; the ciphertext's octets
    cmp     rax, [rbp + PK_ROOM]
    je      .in_room
    mov     rdi, [rbp + PK_ROOM]
    mov     rsi, rax
    mov     rcx, rdx
    rep     movsb
.in_room:
    mov     rdi, rbx
    lea     rsi, [rbp + PK_E1]
    mov     rdx, [rbp + PK_ROOM]
    mov     rcx, r13
    mov     r8, rdx
    call    ha_pbe_decrypt
    test    rax, rax
    js      .answer
    mov     rdi, [rbp + PK_KEY]
    mov     rsi, [rbp + PK_ROOM]
    mov     rdx, rax
    call    httpasm_private_key_load
    test    eax, eax
    jg      .answer
    mov     eax, -2                         ; decrypted, no key: the wrong password, or damage
    jmp     .answer
.bad:
    mov     eax, -1
.answer:
    ; the room held the key's plaintext: wiped (its whole capacity: what was written is in it)
    push    rax
    sub     rsp, 8
    mov     rdi, [rbp + PK_ROOM]
    mov     ecx, HTTPASM_PKCS12_KEY_MAX / 8
    xor     eax, eax
    rep     stosq
    add     rsp, 8
    pop     rax
    PB_EPILOGUE PK_FRAME
.end:

; -----------------------------------------------------------------------------
; int httpasm_private_key_load_encrypted(httpasm_private_key *key, const uint8_t *data,
;                                        size_t length, const uint8_t *password,
;                                        size_t password_length)
;   A private key file decrypted with the password and loaded (httpasm.h): an unencrypted key
;   loads as httpasm_private_key_load loads it (the password unused); DER EncryptedPrivateKeyInfo
;   (a SEQUENCE whose first element is a SEQUENCE: the algorithm, where a key's is an INTEGER),
;   or PEM whose only private key is an "ENCRYPTED PRIVATE KEY" block, is decrypted with
;   ha_pbe_key under HTTPASM_PKCS12_WORK_DEFAULT. Needs about 125 KiB of stack: this frame
;   (36 KiB, touched a page at a time) and the key loader's under it.
; -----------------------------------------------------------------------------
LE_PBE          equ 0                       ; the context
LE_E1           equ ha_pbe_size             ; httpasm_asn1: the outer element, its first
LE_E2           equ LE_E1 + 32
LE_PEM          equ LE_E2 + 32              ; httpasm_pem
LE_KEY          equ LE_PEM + 32             ; the arguments
LE_DATA         equ LE_KEY + 8
LE_LENGTH       equ LE_DATA + 8
LE_PASSWORD     equ LE_LENGTH + 8
LE_PASSWORD_LEN equ LE_PASSWORD + 8
LE_DER          equ (LE_PASSWORD_LEN + 8 + 15) & ~15        ; a PEM block decoded
LE_PLAIN        equ LE_DER + HTTPASM_PKCS12_KEY_MAX         ; the plaintext's room
LE_USED         equ LE_PLAIN + HTTPASM_PKCS12_KEY_MAX
LE_FRAME        equ LE_USED + 8             ; (8 mod 16)

global httpasm_private_key_load_encrypted:function (httpasm_private_key_load_encrypted.end - httpasm_private_key_load_encrypted)
align 16
httpasm_private_key_load_encrypted:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    HA_STACK_DOWN LE_FRAME, eax             ; (over a page: a page at a time, no stack clash)
    mov     rbp, rsp
    mov     [rbp + LE_KEY], rdi
    mov     [rbp + LE_DATA], rsi
    mov     [rbp + LE_LENGTH], rdx
    mov     [rbp + LE_PASSWORD], rcx
    mov     [rbp + LE_PASSWORD_LEN], r8
    ; an unencrypted key: the loader's answer stands (it is -2 only for an encrypted one)
    call    httpasm_private_key_load
    cmp     eax, -2
    je      .encrypted
    test    eax, eax
    jg      .done_plain
    ; -1 from the loader: DER that may be an EncryptedPrivateKeyInfo still (the loader reads
    ; DER keys only, so its -1 says nothing of an encrypted DER structure)
    mov     rsi, [rbp + LE_DATA]
    cmp     qword [rbp + LE_LENGTH], 0
    je      .done_plain
    cmp     byte [rsi], 0x30
    jne     .done_plain
    mov     r12, rsi                        ; the DER as given
    mov     r13, [rbp + LE_LENGTH]
    jmp     .der
.encrypted:
    ; PEM: the "ENCRYPTED PRIVATE KEY" block - each block measured first (a capacity of 0
    ; decodes nothing: a certificate before the key, of any size, is passed over), the key's
    ; then decoded into the frame
    xor     r14d, r14d                      ; the text's offset
.block:
    lea     rdi, [rbp + LE_PEM]
    mov     rsi, [rbp + LE_DATA]
    add     rsi, r14
    mov     rdx, [rbp + LE_LENGTH]
    sub     rdx, r14
    xor     ecx, ecx
    xor     r8d, r8d
    call    httpasm_pem_read                ; -> 0 (an empty block) or -2 (measured): labeled
    cmp     eax, 1
    je      .bad                            ; (the loader saw the block: the text has one)
    cmp     eax, -1
    je      .bad
    cmp     qword [rbp + LE_PEM + httpasm_pem.label_length], PBE_LABEL_LENGTH
    jne     .next_block
    mov     rsi, [rbp + LE_PEM + httpasm_pem.label]
    lea     rdi, [rel pbe_label]
    mov     ecx, PBE_LABEL_LENGTH
    repe    cmpsb
    je      .decode
.next_block:
    add     r14, [rbp + LE_PEM + httpasm_pem.end]
    jmp     .block
.decode:
    lea     rdi, [rbp + LE_PEM]
    mov     rsi, [rbp + LE_DATA]
    add     rsi, r14
    mov     rdx, [rbp + LE_LENGTH]
    sub     rdx, r14
    lea     rcx, [rbp + LE_DER]
    mov     r8d, HTTPASM_PKCS12_KEY_MAX
    call    httpasm_pem_read
    test    eax, eax
    jnz     .bad                            ; malformed, or over 16 KiB
    lea     r12, [rbp + LE_DER]
    mov     r13, [rbp + LE_PEM + httpasm_pem.der_length]
.der:
    ; EncryptedPrivateKeyInfo: one element exactly, a SEQUENCE whose first is a SEQUENCE
    lea     rdi, [rbp + LE_E1]
    mov     rsi, r12
    mov     rdx, r13
    mov     ecx, HTTPASM_ASN1_BER
    mov     r8d, PB_DEPTH
    call    ha_asn1_read
    test    eax, eax
    jnz     .bad
    cmp     [rbp + LE_E1 + httpasm_asn1.length], r13
    jne     .bad
    cmp     dword [rbp + LE_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    lea     rdi, [rbp + LE_E2]
    mov     rsi, [rbp + LE_E1 + httpasm_asn1.content]
    mov     rdx, [rbp + LE_E1 + httpasm_asn1.content_length]
    mov     ecx, HTTPASM_ASN1_BER
    mov     r8d, PB_DEPTH
    call    ha_asn1_read
    test    eax, eax
    jnz     .bad
    cmp     dword [rbp + LE_E2 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad                            ; a plain key's first element is an INTEGER
    lea     rdi, [rbp + LE_PBE]
    mov     rsi, [rbp + LE_PASSWORD]
    mov     rdx, [rbp + LE_PASSWORD_LEN]
    xor     ecx, ecx                        ; the default work limit
    call    ha_pbe_init
    test    eax, eax
    jnz     .bad
    lea     rdi, [rbp + LE_PBE]
    lea     rsi, [rbp + LE_E1]
    mov     rdx, [rbp + LE_KEY]
    lea     rcx, [rbp + LE_PLAIN]
    call    ha_pbe_key
    jmp     .done
.bad:
    mov     eax, -1
.done:
    ; the context and the decoded block (an encrypted key, public; wiped with the rest) zeroed
    mov     r15d, eax
    lea     rdi, [rbp + LE_PBE]
    mov     ecx, LE_PLAIN / 8
    xor     eax, eax
    rep     stosq
    mov     eax, r15d
.done_plain:
    add     rsp, LE_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:
