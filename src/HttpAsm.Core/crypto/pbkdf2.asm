; =============================================================================
; crypto/pbkdf2.asm - PBKDF2 (RFC 8018 5.2; M3 step 2): PBES2's key derivation and PKCS #12's
; PBMAC1 (RFC 9879), under each PRF RFC 8018 B.1 names - HMAC over SHA-1, SHA-224, SHA-256,
; SHA-384, SHA-512, SHA-512/224, SHA-512/256.
;
;   T_i = U_1 ^ U_2 ^ ... ^ U_c,  U_1 = PRF(P, S || INT(i)),  U_j = PRF(P, U_(j-1)),
;   DK = T_1 || T_2 || ... cut to dkLen.
;
; The iterations are the cost (thousands to hundreds of thousands), so they are not run through
; HMAC's update and final: the password keys the HMAC once (its inner and outer hashes, each past
; its key block), and U_(j-1) and the inner digest are each shorter than a block, so
; PRF(P, U_(j-1)) is exactly two compressions - the inner hash's state over one block holding
; U_(j-1) and its padding, the outer's over one block holding the inner digest and its padding.
; Both blocks' padding (0x80, zeros, the length: the key block and hLen octets) is the same for
; every iteration and written once; each iteration writes only the hLen digest octets into them,
; big-endian, straight from the compression's state. U_1 alone takes the HMAC API (the salt may be
; any length). T accumulates as octets, 64 at a time (the XOR covers the block's padding too,
; which never reaches the output).
;
; One instance per PRF (PBKDF2_PRF), the sizes and the word width literals, so every move and
; conversion unrolls. The compressions keep their own versions per call (SHA extensions, AVX2,
; v1) - nothing here picks a tier. Constant time in the password and salt octets: the branches
; and addresses depend on the lengths, the count and the PRF alone. The frame holds the keyed
; states, U and T - the password's secrets - and is wiped before returning.
; =============================================================================
default rel
%include "httpasm_core.inc"

extern httpasm_hmac_sha1_init               ; crypto/hmac.asm: the seven HMACs PBKDF2 keys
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

section .text

; -----------------------------------------------------------------------------
; The arguments, as httpasm_pbkdf2 collects them for an instance (rdi points at them).
; -----------------------------------------------------------------------------
A_PASSWORD      equ 0
A_PASSWORD_LEN  equ 8
A_SALT          equ 16
A_SALT_LEN      equ 24
A_ITERATIONS    equ 32
A_OUT           equ 40
A_LENGTH        equ 48
A_SIZE          equ 56

; -----------------------------------------------------------------------------
; An instance's frame: the keyed HMAC context and its working copy (416 octets: the largest,
; SHA-512's), the keyed inner and outer states, the working state, the two padded blocks (128:
; SHA-512's block), T, and INT(i) - F_USED octets, all 16-octet aligned. Entry is 8 mod 16 and
; six pushes keep it so: F_FRAME is F_USED + 8, which brings rsp to 0 mod 16 for the calls and
; movdqa. The whole of it under the 4,032 octets a frame may take unprobed.
; -----------------------------------------------------------------------------
F_HMAC          equ 0                       ; the keyed HMAC context
F_WORKCTX       equ 416                     ; its copy, for U_1
F_INNER         equ 832                     ; the inner hash's state past its key block
F_OUTER         equ 896                     ; the outer's
F_WORK          equ 960                     ; the compression's state
F_IN            equ 1024                    ; U || padding: the inner hash's block
F_OUT           equ 1152                    ; the inner digest || padding: the outer's block
F_T             equ 1280                    ; T_i
F_INT           equ 1344                    ; INT(i), four octets big-endian
F_USED          equ 1360                    ; the frame's used octets (what the wipe clears)
F_FRAME         equ F_USED + 8

; -----------------------------------------------------------------------------
; PK_TO_BE dst, word, hlen: the first hlen octets of the state at F_WORK, big-endian, into the
; frame at dst - full words, and for SHA-512/224 (28 octets of 8-octet words) the high half of
; the fourth: after bswap its first four octets are the low dword, written alone, so nothing
; lands past hlen (where the block's padding starts). Clobbers rax.
; -----------------------------------------------------------------------------
%macro PK_TO_BE 3
  %assign pk_full (%3) / (%2)
  %assign pk_k 0
  %rep pk_full
    %if %2 == 4
    mov     eax, [rsp + F_WORK + 4 * pk_k]
    bswap   eax
    mov     [rsp + %1 + 4 * pk_k], eax
    %else
    mov     rax, [rsp + F_WORK + 8 * pk_k]
    bswap   rax
    mov     [rsp + %1 + 8 * pk_k], rax
    %endif
    %assign pk_k pk_k + 1
  %endrep
  %if (%3) % (%2)
    mov     rax, [rsp + F_WORK + 8 * pk_k]
    bswap   rax
    mov     [rsp + %1 + 8 * pk_k], eax
  %endif
%endmacro

; -----------------------------------------------------------------------------
; PK_COPY dst, src, n16: n16 16-octet moves within the frame (movdqa: both 16-octet aligned).
;   Clobbers xmm0.
; -----------------------------------------------------------------------------
%macro PK_COPY 3
  %assign pk_c 0
  %rep %3
    movdqa  xmm0, [rsp + %2 + 16 * pk_c]
    movdqa  [rsp + %1 + 16 * pk_c], xmm0
    %assign pk_c pk_c + 1
  %endrep
%endmacro

; -----------------------------------------------------------------------------
; PK_PAD block, hlen, blocksize: the constant padding of an HMAC block that holds a digest of
; hlen octets after the key block (FIPS 180-4 5.1.1, 5.1.2): 0x80 at hlen, zeros, and the message
; length in bits - (blocksize + hlen) * 8 - big-endian in the block's last 8 octets (of the 8
; that SHA-256 takes, of the 16 that SHA-512 takes: the high 8 stay zero). The block is zeroed
; first. Clobbers rax, xmm0.
; -----------------------------------------------------------------------------
%macro PK_PAD 3
    pxor    xmm0, xmm0
  %assign pk_z 0
  %rep (%3) / 16
    movdqa  [rsp + %1 + 16 * pk_z], xmm0
    %assign pk_z pk_z + 1
  %endrep
    mov     byte [rsp + %1 + %2], 0x80
    mov     rax, ((%3) + (%2)) * 8
    bswap   rax
    mov     [rsp + %1 + (%3) - 8], rax
%endmacro

; -----------------------------------------------------------------------------
; PBKDF2_PRF name, init, update, final, compress, inner, block, hlen, word, ctx16, inner16
;   pbkdf2_<name>: PBKDF2 under HMAC over one hash.
;     init, update, final   the HMAC's C ABI functions (crypto/hmac.asm)
;     compress              the hash's block compression (rdi state, rsi blocks, rdx count;
;                           keeps rbx, rbp, r12-r15)
;     inner                 the hash context's size: the outer hash's offset in the HMAC context
;     block, hlen, word     the block, the digest, the state's word (4 or 8), in octets
;     ctx16, inner16        the HMAC context's size / 16, the state's size / 16 rounded up (as
;                           literals: the copies' counts)
;   In: rdi = the arguments (A_*: checked by httpasm_pbkdf2). Out: the derived octets at A_OUT.
;   Keeps the callee-saved registers. Clobbers the caller-saved ones.
; -----------------------------------------------------------------------------
%macro PBKDF2_PRF 11
align 16
pbkdf2_%1:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, F_FRAME
    mov     rbx, rdi                        ; the arguments
    lea     rdi, [rsp + F_HMAC]
    mov     rsi, [rbx + A_PASSWORD]
    mov     rdx, [rbx + A_PASSWORD_LEN]
    call    %2                              ; the password keys the HMAC once
    PK_COPY F_INNER, F_HMAC, %11            ; the inner hash's state past its key block
    PK_COPY F_OUTER, F_HMAC + %6, %11       ; the outer's
    PK_PAD  F_IN, %8, %7
    PK_PAD  F_OUT, %8, %7
    mov     r12, [rbx + A_OUT]              ; the next output octet
    mov     r13, [rbx + A_LENGTH]           ; the octets still to derive
    mov     r14d, 1                         ; i
.block:
    ; U_1 = PRF(P, S || INT(i)): a copy of the keyed context fed the salt and i
    PK_COPY F_WORKCTX, F_HMAC, %10
    lea     rdi, [rsp + F_WORKCTX]
    mov     rsi, [rbx + A_SALT]
    mov     rdx, [rbx + A_SALT_LEN]
    call    %3
    mov     eax, r14d
    bswap   eax
    mov     [rsp + F_INT], eax
    lea     rdi, [rsp + F_WORKCTX]
    lea     rsi, [rsp + F_INT]
    mov     edx, 4
    call    %3
    lea     rdi, [rsp + F_WORKCTX]
    lea     rsi, [rsp + F_IN]               ; U_1 into the inner block's head (exactly hlen
    call    %4                              ; octets: the padding after it stays)
    PK_COPY F_T, F_IN, 4                    ; T = U_1 (its 64 octets: the tail is never output)
    mov     r15, [rbx + A_ITERATIONS]
.iterate:
    dec     r15
    jz      .derived                        ; c iterations: U_1 and c - 1 more
    PK_COPY F_WORK, F_INNER, 4              ; the inner hash over U_(j-1)'s block
    lea     rdi, [rsp + F_WORK]
    lea     rsi, [rsp + F_IN]
    mov     edx, 1
    call    %5
    PK_TO_BE F_OUT, %9, %8                  ; its digest into the outer block's head
    PK_COPY F_WORK, F_OUTER, 4              ; the outer hash over it
    lea     rdi, [rsp + F_WORK]
    lea     rsi, [rsp + F_OUT]
    mov     edx, 1
    call    %5
    PK_TO_BE F_IN, %9, %8                   ; U_j: the next inner block's head
  %assign pk_x 0
  %rep 4
    movdqa  xmm0, [rsp + F_T + 16 * pk_x]
    pxor    xmm0, [rsp + F_IN + 16 * pk_x]
    movdqa  [rsp + F_T + 16 * pk_x], xmm0   ; T ^= U_j
    %assign pk_x pk_x + 1
  %endrep
    jmp     .iterate
.derived:
    ; T_i's first min(hlen, still to derive) octets out
    mov     ecx, %8
    cmp     r13, rcx
    cmovb   rcx, r13
    mov     rdi, r12
    lea     rsi, [rsp + F_T]
    call    ha_copy_short                   ; keeps rcx
    add     r12, rcx
    sub     r13, rcx
    inc     r14d
    test    r13, r13
    jnz     .block
    ; The frame held the keyed states, U and T: wiped (its used octets; the 8 above them are the
    ; alignment's, never written).
    pxor    xmm0, xmm0
    xor     eax, eax
.wipe:
    movdqa  [rsp + rax], xmm0
    add     eax, 16
    cmp     eax, F_USED
    jb      .wipe
    add     rsp, F_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
%endmacro

; The seven PRFs of RFC 8018 B.1: SHA-1's and SHA-256's contexts are 112 octets (the HMAC context
; 224 = 14 x 16), SHA-512's 208 (416 = 26 x 16); the states 20 or 32 (2 x 16) and 64 (4 x 16).
PBKDF2_PRF sha1, httpasm_hmac_sha1_init, httpasm_hmac_sha1_update, httpasm_hmac_sha1_final, ha_sha1_blocks, 112, 64, 20, 4, 14, 2
PBKDF2_PRF sha224, httpasm_hmac_sha224_init, httpasm_hmac_sha224_update, httpasm_hmac_sha224_final, ha_sha256_blocks, 112, 64, 28, 4, 14, 2
PBKDF2_PRF sha256, httpasm_hmac_sha256_init, httpasm_hmac_sha256_update, httpasm_hmac_sha256_final, ha_sha256_blocks, 112, 64, 32, 4, 14, 2
PBKDF2_PRF sha384, httpasm_hmac_sha384_init, httpasm_hmac_sha384_update, httpasm_hmac_sha384_final, ha_sha512_blocks, 208, 128, 48, 8, 26, 4
PBKDF2_PRF sha512, httpasm_hmac_sha512_init, httpasm_hmac_sha512_update, httpasm_hmac_sha512_final, ha_sha512_blocks, 208, 128, 64, 8, 26, 4
PBKDF2_PRF sha512_224, httpasm_hmac_sha512_224_init, httpasm_hmac_sha512_224_update, httpasm_hmac_sha512_224_final, ha_sha512_blocks, 208, 128, 28, 8, 26, 4
PBKDF2_PRF sha512_256, httpasm_hmac_sha512_256_init, httpasm_hmac_sha512_256_update, httpasm_hmac_sha512_256_final, ha_sha512_blocks, 208, 128, 32, 8, 26, 4

; -----------------------------------------------------------------------------
; int httpasm_pbkdf2(int prf, const uint8_t *password, size_t password_length, const uint8_t *salt,
;                    size_t salt_length, uint64_t iterations, uint8_t *out, size_t length)
;   Checks the arguments (httpasm.h: -1 for an unknown PRF, 0 iterations, a length of 0 or past
;   (2^32 - 1) * hLen - nothing written then), collects them for the PRF's instance, calls it.
;   In: edi, rsi, rdx, rcx, r8, r9, [rsp + 8] out, [rsp + 16] length. Out: eax 0 or -1.
; -----------------------------------------------------------------------------
global httpasm_pbkdf2:function (httpasm_pbkdf2.end - httpasm_pbkdf2)
align 16
httpasm_pbkdf2:
    test    r9, r9
    jz      .refused                        ; 0 iterations
    mov     r11, [rsp + 16]                 ; length
    test    r11, r11
    jz      .refused                        ; nothing to derive
    ; the PRF: its instance (rax) and its hLen (r10)
    lea     rax, [rel pbkdf2_sha1]
    mov     r10d, 20
    cmp     edi, HTTPASM_PRF_HMAC_SHA1
    je      .chosen
    lea     rax, [rel pbkdf2_sha224]
    mov     r10d, 28
    cmp     edi, HTTPASM_PRF_HMAC_SHA224
    je      .chosen
    lea     rax, [rel pbkdf2_sha256]
    mov     r10d, 32
    cmp     edi, HTTPASM_PRF_HMAC_SHA256
    je      .chosen
    lea     rax, [rel pbkdf2_sha384]
    mov     r10d, 48
    cmp     edi, HTTPASM_PRF_HMAC_SHA384
    je      .chosen
    lea     rax, [rel pbkdf2_sha512]
    mov     r10d, 64
    cmp     edi, HTTPASM_PRF_HMAC_SHA512
    je      .chosen
    lea     rax, [rel pbkdf2_sha512_224]
    mov     r10d, 28
    cmp     edi, HTTPASM_PRF_HMAC_SHA512_224
    je      .chosen
    lea     rax, [rel pbkdf2_sha512_256]
    mov     r10d, 32
    cmp     edi, HTTPASM_PRF_HMAC_SHA512_256
    jne     .refused
.chosen:
    ; RFC 8018 5.2 step 1: dkLen above (2^32 - 1) * hLen is refused (INT(i) is four octets)
    mov     edi, 0xFFFFFFFF                 ; (zero-extended into rdi)
    imul    r10, rdi                        ; (2^32 - 1) * hLen: below 2^38, no overflow
    cmp     r11, r10
    ja      .refused
    mov     r10, [rsp + 8]                  ; out
    ; the arguments for the instance, collected where A_* names them: entry is 8 mod 16, and
    ; A_SIZE (56) brings rsp to 0 mod 16 for the call
    sub     rsp, A_SIZE
    mov     [rsp + A_PASSWORD], rsi
    mov     [rsp + A_PASSWORD_LEN], rdx
    mov     [rsp + A_SALT], rcx
    mov     [rsp + A_SALT_LEN], r8
    mov     [rsp + A_ITERATIONS], r9
    mov     [rsp + A_OUT], r10
    mov     [rsp + A_LENGTH], r11
    mov     rdi, rsp
    call    rax
    add     rsp, A_SIZE
    xor     eax, eax
    ret
.refused:
    mov     eax, -1
    ret
.end:
