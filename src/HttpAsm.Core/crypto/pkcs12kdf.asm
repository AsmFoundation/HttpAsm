; =============================================================================
; crypto/pkcs12kdf.asm - the password-based key derivations of the older PKCS #12 and PKCS #8
; files (M3 step 5): RFC 7292 Appendix B's, which every legacy .pfx derives its MAC key from (and
; its 3DES and RC2 keys and IVs, Appendix C), under SHA-1, SHA-224, SHA-256, SHA-384, SHA-512,
; SHA-512/224 and SHA-512/256; and RFC 8018 5.1's PBKDF1 under SHA-1, for PBES1's
; pbeWithSHA1AndDES-CBC and pbeWithSHA1AndRC2-CBC.
;
; Appendix B, for a hash with a u-octet digest and a v-octet block (SHA-1 and the SHA-256 family
; 64, the SHA-512 family 128):
;   D = v copies of ID (1 key, 2 IV, 3 MAC key); S = the salt repeated to whole v-octet blocks
;   (none when empty); P = the password repeated likewise; I = S || P (k blocks);
;   for each u octets wanted: A = H^r(D || I); B = A repeated to v octets;
;   I_j = (I_j + B + 1) mod 2^(8v) for each v-octet block of I (big-endian integers).
; The iterations are the cost (r is thousands), so they are not run through the hash's update
; and final: D || I is whole blocks, so the first hash is compressions of D, of I's k blocks and
; of one constant padding block (0x80, zeros, the bit length of D || I); every later hash is of
; the u-octet digest alone - one compression of a block holding it and its constant padding,
; from the initial state. Each iteration writes only the digest's words, big-endian, into that
; block's head (PBKDF2's way, crypto/pbkdf2.asm). The hash's initial state is taken from its own
; init (the context's state words lead it), so nothing here repeats FIPS 180-4's constants.
;
; One instance per hash (P12_KDF), the sizes as literals, so every move unrolls. The compressions
; keep their own versions per call (SHA extensions, AVX2, v1). Constant time in the password and
; salt octets: branches and addresses depend on the lengths, the iteration count and the hash
; alone (I's addition is one adc chain a block). The frame holds I, B and the digests - the
; password's secrets - and is wiped before returning.
;
; PBKDF1 (RFC 8018 5.1): T_1 = SHA-1(P || S), T_i = SHA-1(T_(i-1)), DK = T_c's first 16 octets
; (PBES1: DES's key, then its IV). The first hash through the API (P || S has any length), every
; later one a single compression, as above.
; =============================================================================
default rel
%include "httpasm_core.inc"

; httpasm_core.inc declares the initial states' inits (crypto/sha1.asm, sha256.asm, sha512.asm:
; the contexts' leading words), SHA-1's update and final, the compressions ha_sha1_blocks,
; ha_sha256_blocks and ha_sha512_blocks (rdi state, rsi blocks, rdx count) and ha_copy_short
; (rdi <- rsi, rcx octets); SHA-512's own init is the one it leaves out.
extern httpasm_sha512_init

; (HTTPASM_PKCS12_KDF_PASSWORD_MAX, 1,026 octets - a BMPString of 512 code units and its
; terminator - and HTTPASM_PKCS12_KDF_SALT_MAX, 512, are httpasm_abi.inc's: together they size
; I in the frame below.)

section .text

; -----------------------------------------------------------------------------
; The arguments, as httpasm_pkcs12_kdf collects them (rdi points at them; pkcs12.asm fills the
; same struct for its own derivations).
; -----------------------------------------------------------------------------
A_ID            equ 0                       ; the purpose (1, 2, 3), a dword
A_PASSWORD      equ 8
A_PASSWORD_LEN  equ 16
A_SALT          equ 24
A_SALT_LEN      equ 32
A_ITERATIONS    equ 40
A_OUT           equ 48
A_LENGTH        equ 56
A_SIZE          equ 64

; -----------------------------------------------------------------------------
; An instance's frame, 16-octet aligned slots: the initial state, the working state, a hash
; context for the init (SHA-512's, the largest: 208 octets), D, the padding block after D || I,
; the iteration block (a digest and its padding), B, and I (the salt's blocks and the password's:
; 512 + 1,152 octets at most, under the SHA-512 family's 128-octet blocks). Entry is 8 mod 16 and
; six pushes keep it so: F_FRAME is F_USED + 8, which brings rsp to 0 mod 16 for the calls and
; movdqa. Under the 4,032 octets a frame may take unprobed.
; -----------------------------------------------------------------------------
F_H0            equ 0                       ; the hash's initial state (64)
F_WORK          equ 64                      ; the compression's state (64)
F_CTX           equ 128                     ; a context for the hash's init (208)
F_D             equ 336                     ; D: v copies of ID (128)
F_PAD           equ 464                     ; the padding block after D || I (128)
F_ITER          equ 592                     ; A || padding: every later hash's block (128)
F_B             equ 720                     ; B, as native words (128)
F_I             equ 848                     ; I = S || P (1,664)
F_I_SIZE        equ 1664
F_USED          equ F_I + F_I_SIZE          ; the frame's used octets (what the wipe clears)
F_FRAME         equ F_USED + 8

; -----------------------------------------------------------------------------
; P12_COPY dst, src, n16: n16 16-octet moves within the frame (both 16-octet aligned).
;   Clobbers xmm0.
; -----------------------------------------------------------------------------
%macro P12_COPY 3
  %assign pc_c 0
  %rep %3
    movdqa  xmm0, [rsp + %2 + 16 * pc_c]
    movdqa  [rsp + %1 + 16 * pc_c], xmm0
    %assign pc_c pc_c + 1
  %endrep
%endmacro

; -----------------------------------------------------------------------------
; P12_TO_BE dst, word, hlen: the first hlen octets of the state at F_WORK, big-endian, into the
; frame at dst - full words, and for SHA-512/224 (28 octets of 8-octet words) the high half of
; the fourth: after bswap its first four octets are the low dword, written alone, so nothing
; lands past hlen (where the block's padding starts). Clobbers rax.
; -----------------------------------------------------------------------------
%macro P12_TO_BE 3
  %assign pt_full (%3) / (%2)
  %assign pt_k 0
  %rep pt_full
    %if %2 == 4
    mov     eax, [rsp + F_WORK + 4 * pt_k]
    bswap   eax
    mov     [rsp + %1 + 4 * pt_k], eax
    %else
    mov     rax, [rsp + F_WORK + 8 * pt_k]
    bswap   rax
    mov     [rsp + %1 + 8 * pt_k], rax
    %endif
    %assign pt_k pt_k + 1
  %endrep
  %if (%3) % (%2)
    mov     rax, [rsp + F_WORK + 8 * pt_k]
    bswap   rax
    mov     [rsp + %1 + 8 * pt_k], eax
  %endif
%endmacro

; -----------------------------------------------------------------------------
; P12_ZERO block, size: the frame's block zeroed (size a multiple of 16). Clobbers xmm0.
; -----------------------------------------------------------------------------
%macro P12_ZERO 2
    pxor    xmm0, xmm0
  %assign pz_z 0
  %rep (%2) / 16
    movdqa  [rsp + %1 + 16 * pz_z], xmm0
    %assign pz_z pz_z + 1
  %endrep
%endmacro

; -----------------------------------------------------------------------------
; p12_repeat: rdi = where to write, rsi = the octets, rdx = their count, rcx = the block size (a
; power of two) -> rdi past what it wrote: the octets repeated to fill ceil(count / block) whole
; blocks, the last copy cut short (Appendix B steps 2 and 3); nothing for a count of 0. One octet
; at a time, the source index wrapping by cmov: the loop runs a public number of times and no
; branch or address depends on the octets. Clobbers rax, r8, r9, r10 and the flags.
; -----------------------------------------------------------------------------
align 16
p12_repeat:
    test    rdx, rdx
    jz      .done
    lea     rax, [rdx + rcx - 1]
    mov     r8, rcx
    neg     r8
    and     rax, r8                         ; the octets to write: whole blocks
    xor     r9d, r9d                        ; the source index
    xor     r8d, r8d
.octet:
    movzx   r10d, byte [rsi + r9]
    mov     [rdi], r10b
    inc     rdi
    inc     r9
    cmp     r9, rdx
    cmovae  r9, r8                          ; wrapped to the first octet again
    dec     rax
    jnz     .octet
.done:
    ret

; -----------------------------------------------------------------------------
; P12_KDF name, init, compress, block, hlen, word, state16, shift
;   p12kdf_<name>: Appendix B under one hash.
;     init                  the hash's C ABI init (its context's state words lead it)
;     compress              the hash's block compression (rdi state, rsi blocks, rdx count;
;                           keeps rbx, rbp, r12-r15)
;     block, hlen, word     v, u and the state's word (4 or 8), in octets
;     state16               the state's size / 16 rounded up (the copies' count)
;     shift                 log2(block): I's octets to its block count
;   In: rdi = the arguments (A_*: checked by the caller). Out: the derived octets at A_OUT.
;   Keeps the callee-saved registers. Clobbers the caller-saved ones.
; -----------------------------------------------------------------------------
%macro P12_KDF 8
align 16
p12kdf_%1:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, F_FRAME
    mov     rbx, rdi                        ; the arguments
    lea     rdi, [rsp + F_CTX]
    call    %2
    P12_COPY F_H0, F_CTX, %7                ; H(0): the init's state words
    ; D: v copies of ID
    movzx   eax, byte [rbx + A_ID]
    imul    eax, eax, 0x01010101
    movd    xmm0, eax
    pshufd  xmm0, xmm0, 0
  %assign pk_d 0
  %rep (%4) / 16
    movdqa  [rsp + F_D + 16 * pk_d], xmm0
    %assign pk_d pk_d + 1
  %endrep
    ; I = S || P, each repeated to whole blocks
    lea     rdi, [rsp + F_I]
    mov     rsi, [rbx + A_SALT]
    mov     rdx, [rbx + A_SALT_LEN]
    mov     ecx, %4
    call    p12_repeat
    mov     rsi, [rbx + A_PASSWORD]
    mov     rdx, [rbx + A_PASSWORD_LEN]
    mov     ecx, %4
    call    p12_repeat
    lea     r14, [rsp + F_I]
    sub     rdi, r14
    mov     r14, rdi                        ; I's octets: k blocks
    ; the padding block after D || I: 0x80, zeros, (v + k v) * 8 bits big-endian at its end
    ; (SHA-512's 16-octet length field: its high half stays zero)
    P12_ZERO F_PAD, %4
    mov     byte [rsp + F_PAD], 0x80
    lea     rax, [r14 + %4]
    shl     rax, 3
    bswap   rax
    mov     [rsp + F_PAD + (%4) - 8], rax
    ; the iteration block: the digest's room, 0x80, zeros, hlen * 8 bits
    P12_ZERO F_ITER, %4
    mov     byte [rsp + F_ITER + %5], 0x80
    mov     rax, (%5) * 8
    bswap   rax
    mov     [rsp + F_ITER + (%4) - 8], rax
    mov     r12, [rbx + A_OUT]              ; the next output octet
    mov     r13, [rbx + A_LENGTH]           ; the octets still to derive
.chunk:
    ; A_i = H^r(D || I): the first hash from H(0) over D, I's blocks and the padding block
    P12_COPY F_WORK, F_H0, %7
    lea     rdi, [rsp + F_WORK]
    lea     rsi, [rsp + F_D]
    mov     edx, 1
    call    %3
    mov     rdx, r14
    shr     rdx, %8                         ; I's blocks (none when salt and password are empty)
    jz      .padded
    lea     rdi, [rsp + F_WORK]
    lea     rsi, [rsp + F_I]
    call    %3
.padded:
    lea     rdi, [rsp + F_WORK]
    lea     rsi, [rsp + F_PAD]
    mov     edx, 1
    call    %3
    P12_TO_BE F_ITER, %6, %5                ; the digest into the iteration block's head
    mov     r15, [rbx + A_ITERATIONS]
.iterate:
    dec     r15
    jz      .derived                        ; r hashes: the first and r - 1 more
    P12_COPY F_WORK, F_H0, %7
    lea     rdi, [rsp + F_WORK]
    lea     rsi, [rsp + F_ITER]
    mov     edx, 1
    call    %3
    P12_TO_BE F_ITER, %6, %5
    jmp     .iterate
.derived:
    ; A_i's first min(u, still to derive) octets out
    mov     ecx, %5
    cmp     r13, rcx
    cmovb   rcx, r13
    mov     rdi, r12
    lea     rsi, [rsp + F_ITER]
    call    ha_copy_short                   ; keeps rcx
    add     r12, rcx
    sub     r13, rcx
    jz      .done
    ; B = A_i repeated to v octets, then held as native words for the addition below
    lea     rdi, [rsp + F_B]
    lea     rsi, [rsp + F_ITER]
    mov     edx, %5
    mov     ecx, %4
    call    p12_repeat
  %assign pk_b 0
  %rep (%4) / 8
    mov     rax, [rsp + F_B + 8 * pk_b]
    bswap   rax
    mov     [rsp + F_B + 8 * pk_b], rax
    %assign pk_b pk_b + 1
  %endrep
    ; I_j = (I_j + B + 1) mod 2^(8v) for every block of I: big-endian integers, so the chain
    ; runs from each block's last word to its first, the + 1 the first carry
    lea     rdi, [rsp + F_I]
    mov     rdx, r14
    shr     rdx, %8
    jz      .chunk
.add:
    stc
  %assign pk_w ((%4) / 8) - 1
  %rep (%4) / 8
    mov     rax, [rdi + 8 * pk_w]
    bswap   rax
    adc     rax, [rsp + F_B + 8 * pk_w]
    bswap   rax
    mov     [rdi + 8 * pk_w], rax
    %assign pk_w pk_w - 1
  %endrep
    add     rdi, %4
    dec     rdx                             ; (dec keeps CF; each block starts its own chain)
    jnz     .add
    jmp     .chunk
.done:
    ; the frame held I, B and the digests: wiped (its used octets; the 8 above them are the
    ; alignment's, never written)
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

; The seven hashes of Appendix B's table: SHA-1 and the SHA-256 family on 64-octet blocks, the
; SHA-512 family on 128; the states 20 or 32 octets (2 x 16) and 64 (4 x 16).
P12_KDF sha1, httpasm_sha1_init, ha_sha1_blocks, 64, 20, 4, 2, 6
P12_KDF sha224, httpasm_sha224_init, ha_sha256_blocks, 64, 28, 4, 2, 6
P12_KDF sha256, httpasm_sha256_init, ha_sha256_blocks, 64, 32, 4, 2, 6
P12_KDF sha384, httpasm_sha384_init, ha_sha512_blocks, 128, 48, 8, 4, 7
P12_KDF sha512, httpasm_sha512_init, ha_sha512_blocks, 128, 64, 8, 4, 7
P12_KDF sha512_224, httpasm_sha512_224_init, ha_sha512_blocks, 128, 28, 8, 4, 7
P12_KDF sha512_256, httpasm_sha512_256_init, ha_sha512_blocks, 128, 32, 8, 4, 7

; -----------------------------------------------------------------------------
; ha_pkcs12_kdf: rdi = the arguments (A_*, checked: an ID of 1-3, iterations and length
;   non-zero, the bounds held), esi = the hash (HTTPASM_HASH_SHA1 ... _SHA512_256, checked) ->
;   the derived octets at A_OUT. The derivation asn1/pbe.asm runs for MAC keys, keys and IVs.
;   The instance chosen by comparisons, each address rip-relative (a table of addresses would
;   need relocations a shared library's read-only data cannot take). Keeps the callee-saved
;   registers; clobbers the caller-saved ones.
; -----------------------------------------------------------------------------
global ha_pkcs12_kdf:function hidden (ha_pkcs12_kdf.end - ha_pkcs12_kdf)
align 16
ha_pkcs12_kdf:
    lea     rax, [rel p12kdf_sha1]
    cmp     esi, HTTPASM_HASH_SHA1
    je      .chosen
    lea     rax, [rel p12kdf_sha224]
    cmp     esi, HTTPASM_HASH_SHA224
    je      .chosen
    lea     rax, [rel p12kdf_sha256]
    cmp     esi, HTTPASM_HASH_SHA256
    je      .chosen
    lea     rax, [rel p12kdf_sha384]
    cmp     esi, HTTPASM_HASH_SHA384
    je      .chosen
    lea     rax, [rel p12kdf_sha512]
    cmp     esi, HTTPASM_HASH_SHA512
    je      .chosen
    lea     rax, [rel p12kdf_sha512_224]
    cmp     esi, HTTPASM_HASH_SHA512_224
    je      .chosen
    lea     rax, [rel p12kdf_sha512_256]        ; (the callers checked: 1-7 only)
.chosen:
    jmp     rax
.end:

; -----------------------------------------------------------------------------
; int httpasm_pkcs12_kdf(int hash, int id, const uint8_t *password, size_t password_length,
;                        const uint8_t *salt, size_t salt_length, uint64_t iterations,
;                        uint8_t *out, size_t length)
;   Checks the arguments (httpasm.h: -1 for an unknown hash or ID, 0 iterations, a length of 0,
;   a password over 1,026 octets or a salt over 512 - nothing written then), collects them, and
;   runs the hash's instance. In: edi, esi, rdx, rcx, r8, r9, [rsp + 8] iterations, [rsp + 16]
;   out, [rsp + 24] length. Out: eax 0 or -1. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_pkcs12_kdf:function (httpasm_pkcs12_kdf.end - httpasm_pkcs12_kdf)
align 16
httpasm_pkcs12_kdf:
    lea     eax, [rdi - 1]
    cmp     eax, HTTPASM_HASH_SHA512_256 - 1
    ja      .bad                            ; (unsigned: 0 and negatives too)
    lea     eax, [rsi - 1]
    cmp     eax, 2
    ja      .bad                            ; the IDs B.3 defines: 1, 2, 3
    cmp     rcx, HTTPASM_PKCS12_KDF_PASSWORD_MAX
    ja      .bad
    cmp     r9, HTTPASM_PKCS12_KDF_SALT_MAX
    ja      .bad
    cmp     qword [rsp + 8], 0
    je      .bad                            ; r >= 1
    cmp     qword [rsp + 24], 0
    je      .bad                            ; n >= 1
    sub     rsp, A_SIZE + 8                 ; the arguments (rsp 16-aligned at the call)
    mov     [rsp + A_ID], esi
    mov     [rsp + A_PASSWORD], rdx
    mov     [rsp + A_PASSWORD_LEN], rcx
    mov     [rsp + A_SALT], r8
    mov     [rsp + A_SALT_LEN], r9
    mov     rax, [rsp + A_SIZE + 8 + 8]
    mov     [rsp + A_ITERATIONS], rax
    mov     rax, [rsp + A_SIZE + 8 + 16]
    mov     [rsp + A_OUT], rax
    mov     rax, [rsp + A_SIZE + 8 + 24]
    mov     [rsp + A_LENGTH], rax
    mov     esi, edi
    mov     rdi, rsp
    call    ha_pkcs12_kdf
    add     rsp, A_SIZE + 8
    xor     eax, eax
    ret
.bad:
    mov     eax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; PBKDF1 under SHA-1 (RFC 8018 5.1) for PBES1: the frame - a SHA-1 context, the initial state,
; the working state, the iteration block (T || padding). Entry is 8 mod 16 and three pushes make
; it 0 mod 16: the frame, a multiple of 16, keeps it so for the calls and movdqa.
; -----------------------------------------------------------------------------
P1_CTX          equ 0                       ; httpasm_sha1_ctx (112)
P1_H0           equ 112                     ; H(0) (32: 20 used)
P1_WORK         equ 144                     ; the compression's state (32)
P1_ITER         equ 176                     ; T || padding (64)
P1_USED         equ 240
P1_FRAME        equ P1_USED

; -----------------------------------------------------------------------------
; int httpasm_pbkdf1_sha1(const uint8_t *password, size_t password_length, const uint8_t salt[8],
;                         uint64_t iterations, uint8_t out[16])
;   PBKDF1 (RFC 8018 5.1) under SHA-1 with PBES1's sizes: DK = T_c's first 16 octets, T_1 =
;   SHA-1(P || S), T_i = SHA-1(T_(i-1)). Returns 0, or -1 for 0 iterations (nothing written).
;   Constant time in the password and salt octets; the frame is wiped before returning.
;   In: rdi, rsi, rdx, rcx, r8. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_pbkdf1_sha1:function (httpasm_pbkdf1_sha1.end - httpasm_pbkdf1_sha1)
align 16
httpasm_pbkdf1_sha1:
    test    rcx, rcx
    jz      .bad
    push    rbx
    push    r12
    push    r13
    sub     rsp, P1_FRAME
    mov     r12, rcx                        ; the iterations
    mov     r13, r8                         ; out
    mov     rbx, rdx                        ; the salt
    mov     [rsp + P1_WORK], rdi            ; (the password, until the context takes it)
    mov     [rsp + P1_WORK + 8], rsi
    lea     rdi, [rsp + P1_CTX]
    call    httpasm_sha1_init
    P12_COPY P1_H0, P1_CTX, 2               ; H(0) before anything is fed
    lea     rdi, [rsp + P1_CTX]
    mov     rsi, [rsp + P1_WORK]
    mov     rdx, [rsp + P1_WORK + 8]
    call    httpasm_sha1_update             ; P
    lea     rdi, [rsp + P1_CTX]
    mov     rsi, rbx
    mov     edx, 8
    call    httpasm_sha1_update             ; S
    P12_ZERO P1_ITER, 64
    lea     rdi, [rsp + P1_CTX]
    lea     rsi, [rsp + P1_ITER]
    call    httpasm_sha1_final              ; T_1, into the iteration block's head
    mov     byte [rsp + P1_ITER + 20], 0x80
    mov     rax, 20 * 8
    bswap   rax
    mov     [rsp + P1_ITER + 56], rax
.iterate:
    dec     r12
    jz      .derived
    P12_COPY P1_WORK, P1_H0, 2
    lea     rdi, [rsp + P1_WORK]
    lea     rsi, [rsp + P1_ITER]
    mov     edx, 1
    call    ha_sha1_blocks
  %assign p1_k 0
  %rep 5
    mov     eax, [rsp + P1_WORK + 4 * p1_k]
    bswap   eax
    mov     [rsp + P1_ITER + 4 * p1_k], eax
    %assign p1_k p1_k + 1
  %endrep
    jmp     .iterate
.derived:
    movdqa  xmm0, [rsp + P1_ITER]           ; DK: T_c's first 16 octets
    movdqu  [r13], xmm0
    pxor    xmm0, xmm0                      ; the frame held the password's hashes: wiped
    xor     eax, eax
.wipe:
    movdqa  [rsp + rax], xmm0
    add     eax, 16
    cmp     eax, P1_USED
    jb      .wipe
    add     rsp, P1_FRAME
    pop     r13
    pop     r12
    pop     rbx
    xor     eax, eax
    ret
.bad:
    mov     eax, -1
    ret
.end:
