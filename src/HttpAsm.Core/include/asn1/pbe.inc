; =============================================================================
; asn1/pbe.inc - what asn1/pbe.asm and asn1/pkcs12.asm share (M3 step 5): the password-based
; encryption context, and the numbers of the object identifiers either looks up.
;
; The context lives in its caller's frame and holds secrets - the password's BMPString form,
; derived keys and IVs, an AES key schedule, HMAC states: its owner wipes it whole before
; returning (ha_pbe_wipe), on every path. Footgun: a context copied anywhere is a copy of the
; password.
; =============================================================================

struc ha_pbe
    .utf8:              resq 1      ; the password as the caller gave it (UTF-8): PBES2's, PBES1's
    .utf8_length:       resq 1      ; and PBMAC1's (RFC 9879 6: UTF-8, no terminator)
    .bmp_length:        resq 1      ; .bmp's octets in force, terminator included (RFC 7292 B.1);
                                    ; 0 when an empty password's other form verified the MAC
    .work:              resq 1      ; the KDF work done: iterations x output blocks, summed
    .work_max:          resq 1      ; its limit (HTTPASM_PKCS12_WORK_DEFAULT for a caller's 0)
    .met:               resd 1      ; HTTPASM_PKCS12_ENC_*: the encryptions decrypted so far
    .reserved:          resd 1
    .args:              resb 64     ; crypto/pkcs12kdf.asm's arguments (its A_* layout)
    .key:               resb 128    ; a derived key (RC2's up to 128 octets, a MAC key's 64)
    .iv:                resb 16     ; an IV, derived or gathered
    .mac:               resb 64     ; a MAC computed
    .salt:              resb 512    ; a BER-constructed salt, gathered
    .hmac:              resb 416    ; an HMAC context (SHA-512's, the largest)
    .aes:               resb httpasm_aes_key_size
    .bmp:               resb 1040   ; the BMPString form (1,026 octets at most) and slack
endstruc

; The object identifiers ha_pkcs_oid knows (asn1/pbe.asm's table), by number; 0 is none of them.
PKCS_DATA               equ 1       ; 1.2.840.113549.1.7.1     (RFC 7292 4.1: ContentInfo types)
PKCS_SIGNED_DATA        equ 2       ; 1.2.840.113549.1.7.2
PKCS_ENVELOPED_DATA     equ 3       ; 1.2.840.113549.1.7.3
PKCS_ENCRYPTED_DATA     equ 4       ; 1.2.840.113549.1.7.6
PKCS_KEY_BAG            equ 5       ; 1.2.840.113549.1.12.10.1.1 (4.2: bag types, 1-6)
PKCS_SHROUDED_KEY_BAG   equ 6
PKCS_CERT_BAG           equ 7
PKCS_CRL_BAG            equ 8
PKCS_SECRET_BAG         equ 9
PKCS_SAFE_CONTENTS_BAG  equ 10
PKCS_X509_CERTIFICATE   equ 11      ; 1.2.840.113549.1.9.22.1 (4.2.3: certTypes)
PKCS_LOCAL_KEY_ID       equ 12      ; 1.2.840.113549.1.9.21 (PKCS #9)
PKCS_PBES2              equ 13      ; 1.2.840.113549.1.5.13 (RFC 8018)
PKCS_PBKDF2             equ 14      ; 1.2.840.113549.1.5.12
PKCS_PBMAC1             equ 15      ; 1.2.840.113549.1.5.14
PKCS_P12_RC4_128        equ 16      ; 1.2.840.113549.1.12.1.1 (RFC 7292 C: 1-6)
PKCS_P12_RC4_40         equ 17
PKCS_P12_3DES           equ 18
PKCS_P12_2DES           equ 19
PKCS_P12_RC2_128        equ 20
PKCS_P12_RC2_40         equ 21
PKCS_PBES1_MD2_DES      equ 22      ; 1.2.840.113549.1.5.1 (RFC 8018 A.3: PBES1)
PKCS_PBES1_MD5_DES      equ 23      ; .5.3
PKCS_PBES1_MD2_RC2      equ 24      ; .5.4
PKCS_PBES1_MD5_RC2      equ 25      ; .5.6
PKCS_PBES1_SHA1_DES     equ 26      ; .5.10
PKCS_PBES1_SHA1_RC2     equ 27      ; .5.11
PKCS_HMAC_SHA1          equ 28      ; 1.2.840.113549.2.7 ... .13: HTTPASM_HASH_* order, so
PKCS_HMAC_SHA224        equ 29      ; hash = number - PKCS_HMAC_SHA1 + 1
PKCS_HMAC_SHA256        equ 30
PKCS_HMAC_SHA384        equ 31
PKCS_HMAC_SHA512        equ 32
PKCS_HMAC_SHA512_224    equ 33
PKCS_HMAC_SHA512_256    equ 34
PKCS_SHA1               equ 35      ; 1.3.14.3.2.26, then 2.16.840.1.101.3.4.2.{4,1,2,3,5,6}: the
PKCS_SHA224             equ 36      ; same order (hash = number - PKCS_SHA1 + 1)
PKCS_SHA256             equ 37
PKCS_SHA384             equ 38
PKCS_SHA512             equ 39
PKCS_SHA512_224         equ 40
PKCS_SHA512_256         equ 41
PKCS_AES128_CBC         equ 42      ; 2.16.840.1.101.3.4.1.2, .22, .42 (RFC 8018 B.2.5)
PKCS_AES192_CBC         equ 43
PKCS_AES256_CBC         equ 44
PKCS_DES_EDE3_CBC       equ 45      ; 1.2.840.113549.3.7 (B.2.2)
PKCS_RC2_CBC            equ 46      ; 1.2.840.113549.3.2 (B.2.3)
PKCS_DES_CBC            equ 47      ; 1.3.14.3.2.7 (B.2.1)

; The nesting levels the reader may follow inside one element (asn1.asm's HA_ASN1_DEPTH).
PB_DEPTH                equ 32
