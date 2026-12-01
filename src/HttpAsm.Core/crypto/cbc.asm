; =============================================================================
; crypto/cbc.asm - the CBC mode (NIST SP 800-38A 6.2) over AES, both ways, raw (whole blocks, no
; padding), and PKCS #7's padding checked in constant time (M3 step 2): what PBES2 - PKCS #12's
; encryption since OpenSSL 3.0, RFC 8018 6.2 and B.2.5's aes*-CBC-Pad - decrypts with. Padding is
; the caller's to add when it encrypts and to check, with httpasm_pkcs7_unpad, when it decrypts:
; NIST's known answers are raw CBC, and the same check serves DES's and RC2's 8-octet blocks.
;
; Two versions each, chosen once per call (HA_CPU_PICK1 on HTTPASM_CPU_AESNI):
;   AES-NI   the round keys copied to an aligned frame first (legacy-encoded aesenc/aesdec fault
;            on an unaligned memory operand), wiped after. Encryption is a chain - each block's
;            input is the last block's output - so one block at a time; decryption takes eight
;            blocks side by side (each block's inverse cipher needs only its own ciphertext; the
;            chain is the XOR after it), with FIPS 197 5.3.5's equivalent inverse cipher keys
;            made once a call by aesimc.
;   v1       constant time: the bitsliced cipher of crypto/aes.asm (ha_aes_ct_encrypt8 and
;            _decrypt8), its round keys expanded once a call onto the stack; encryption one block
;            an eight-block pass (the chain allows no other), decryption eight blocks a pass.
; out may be in itself (in place) - every input block is read before the output it would cover
; is written - but no other overlap. Branches and addresses depend on the lengths and the key's
; size alone.
;
; Measured (benchmarks/README.md, 41 rounds, OpenSSL 3.0.13's EVP beside): AES-128 decryption
; 117 ns a KiB (OpenSSL 223: 1.91x) and 9.1 octets/ns on 16 KiB (OpenSSL 8.6) - both at aesdec's
; throughput, two an instruction cycle; AES-256 1.65x and 1.04x; the chained encryption 1.19x
; (aesenc's latency sets it). No VAES version yet: two blocks an instruction could double the
; 16 KiB figure, but CBC here decrypts a .pfx's few kilobytes once per file, where the AES-NI
; loop is already under 200 ns.
; =============================================================================
default rel
%include "httpasm_core.inc"

extern ha_aes_ct_decrypt8                   ; crypto/aes.asm: v1's inverse cipher, eight blocks

section .text

; -----------------------------------------------------------------------------
; int httpasm_aes_cbc_encrypt(const httpasm_aes_key *k, const uint8_t iv[16], const uint8_t *in,
;                             size_t length, uint8_t *out)
;   C_i = E_K(P_i ^ C_(i-1)), C_0's predecessor the IV. length must be a multiple of 16: 0 (no
;   block: nothing written) or the blocks' octets. Returns 0, or -1 for a partial block (nothing
;   written).
; -----------------------------------------------------------------------------
NE_KEYS     equ 0                           ; the AES-NI round keys' aligned copy, 240 octets
NE_FRAME    equ 248                         ; + 8: rsp 16-byte aligned (entry is 8 mod 16)

global httpasm_aes_cbc_encrypt:function (httpasm_aes_cbc_encrypt.end - httpasm_aes_cbc_encrypt)
align 16
httpasm_aes_cbc_encrypt:
    test    cl, 15
    jnz     .refused                        ; a partial block: CBC without padding takes none
    test    rcx, rcx
    jz      .empty
    HA_CPU_PICK1 HTTPASM_CPU_AESNI, .ni
    jmp     cbc_encrypt_v1                  ; the same arguments
.ni:
    sub     rsp, NE_FRAME
    mov     r10d, [rdi + httpasm_aes_key.rounds]
    shl     r10d, 4                         ; the last round key's offset
    xor     eax, eax
.copy:
    movdqu  xmm1, [rdi + httpasm_aes_key.round_keys + rax]
    movdqa  [rsp + NE_KEYS + rax], xmm1
    add     eax, 16
    cmp     eax, r10d
    jbe     .copy
    movdqu  xmm0, [rsi]                     ; the chaining value: the IV
    add     rcx, rdx                        ; the input's end
.block:
    movdqu  xmm1, [rdx]                     ; read before the output (in place) covers it
    pxor    xmm0, xmm1                      ; P_i ^ C_(i-1)
    pxor    xmm0, [rsp + NE_KEYS]           ; AddRoundKey(0)
    mov     eax, 16
.round:
    aesenc  xmm0, [rsp + NE_KEYS + rax]
    add     eax, 16
    cmp     eax, r10d
    jb      .round
    aesenclast xmm0, [rsp + NE_KEYS + rax]  ; rax = the last round key's offset here
    movdqu  [r8], xmm0                      ; C_i, and the next block's chaining value
    add     rdx, 16
    add     r8, 16
    cmp     rdx, rcx
    jb      .block
    ; The round keys' copy is the key: wiped (a loop: the frame is an equ, which the coverage
    ; build's preprocessor cannot count a %rep with); and the plaintext's last block from xmm1.
    pxor    xmm1, xmm1
    xor     eax, eax
.wipe:
    movdqa  [rsp + rax], xmm1
    add     eax, 16
    cmp     eax, NE_FRAME - 8
    jb      .wipe
    add     rsp, NE_FRAME
.empty:
    xor     eax, eax
    ret
.refused:
    mov     eax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; cbc_encrypt_v1: httpasm_aes_cbc_encrypt's v1, its arguments (rdi k, rsi iv, rdx in, rcx a
;   positive multiple of 16, r8 out) as the function took them. Each block through
;   ha_aes_ct_encrypt8 in slot 0 of an eight-block buffer; the round keys expanded once onto the
;   stack; the frame wiped after (the keys, the last plaintext block). Returns eax 0.
;   Frame: five pushes + CV_FRAME (a multiple of 16) keep rsp aligned for the calls, under the
;   4,032 octets a frame may take without a stack probe.
; -----------------------------------------------------------------------------
CV_KEYS     equ 0                           ; ha_aes_ct_expand's keys: up to 15 * 128 octets
CV_BLOCKS   equ CV_KEYS + 15 * 128          ; the eight blocks a pass works on
CV_CIPHER   equ CV_BLOCKS + 128             ; (decryption) the batch's ciphertext, copied
CV_CHAIN    equ CV_CIPHER + 128             ; the chaining value
CV_FRAME    equ CV_CHAIN + 16

align 16
cbc_encrypt_v1:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, CV_FRAME
    mov     rbx, rdi                        ; k
    mov     r12, rdx                        ; the next input block
    lea     r13, [rdx + rcx]                ; the input's end
    mov     r14, r8                         ; the next output block
    movdqu  xmm0, [rsi]
    movdqa  [rsp + CV_CHAIN], xmm0          ; the IV
    pxor    xmm0, xmm0
    xor     eax, eax
.zero:                                      ; slots 1-7 run zeros through the cipher: their
    movdqa  [rsp + CV_BLOCKS + rax], xmm0   ; outputs are never read
    add     eax, 16
    cmp     eax, 128
    jb      .zero
    lea     rsi, [rsp + CV_KEYS]            ; (rdi = k)
    call    ha_aes_ct_expand
.block:
    movdqu  xmm0, [r12]
    pxor    xmm0, [rsp + CV_CHAIN]
    movdqa  [rsp + CV_BLOCKS], xmm0         ; P_i ^ C_(i-1) in slot 0
    lea     rdi, [rsp + CV_KEYS]
    mov     esi, [rbx + httpasm_aes_key.rounds]
    lea     rdx, [rsp + CV_BLOCKS]
    mov     rcx, rdx
    call    ha_aes_ct_encrypt8
    movdqa  xmm0, [rsp + CV_BLOCKS]
    movdqa  [rsp + CV_CHAIN], xmm0
    movdqu  [r14], xmm0                     ; C_i (in place: P_i was read above)
    add     r12, 16
    add     r14, 16
    cmp     r12, r13
    jb      .block
    jmp     cbc_v1_wipe

; -----------------------------------------------------------------------------
; cbc_v1_wipe: the end of both v1 routines - their frame (round keys, blocks, plaintext) wiped,
;   the registers popped, eax 0. Reached by a jmp with rsp as the routines left it.
; -----------------------------------------------------------------------------
cbc_v1_wipe:
    pxor    xmm0, xmm0
    xor     eax, eax
.wipe:
    movdqa  [rsp + rax], xmm0
    add     eax, 16
    cmp     eax, CV_FRAME
    jb      .wipe
    add     rsp, CV_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    xor     eax, eax
    ret

; -----------------------------------------------------------------------------
; int httpasm_aes_cbc_decrypt(const httpasm_aes_key *k, const uint8_t iv[16], const uint8_t *in,
;                             size_t length, uint8_t *out)
;   P_i = D_K(C_i) ^ C_(i-1), C_0's predecessor the IV; raw (any padding stays in the output:
;   httpasm_pkcs7_unpad checks it). length a multiple of 16: 0 (nothing written) or the blocks'
;   octets. Returns 0, or -1 for a partial block (nothing written).
; -----------------------------------------------------------------------------
global httpasm_aes_cbc_decrypt:function (httpasm_aes_cbc_decrypt.end - httpasm_aes_cbc_decrypt)
align 16
httpasm_aes_cbc_decrypt:
    test    cl, 15
    jnz     .refused
    test    rcx, rcx
    jz      .empty
    HA_CPU_PICK1 HTTPASM_CPU_AESNI, .ni
    jmp     cbc_decrypt_v1                  ; the same arguments
.ni:
    sub     rsp, NE_FRAME
    ; FIPS 197 5.3.5's keys at [rsp]: dk(0) = K(Nr), dk(j) = InvMixColumns(K(Nr - j)) for j from
    ; 1 to Nr - 1 (aesimc), dk(Nr) = K(0) - what aesdec and aesdeclast take, in their order.
    mov     r10d, [rdi + httpasm_aes_key.rounds]
    shl     r10d, 4                         ; 16 Nr
    movdqu  xmm1, [rdi + httpasm_aes_key.round_keys + r10]
    movdqa  [rsp + NE_KEYS], xmm1
    mov     eax, 16                         ; dk's offset
    mov     r11d, r10d                      ; K's offset
.imc:
    sub     r11d, 16
    jz      .imc_done
    movdqu  xmm1, [rdi + httpasm_aes_key.round_keys + r11]
    aesimc  xmm1, xmm1
    movdqa  [rsp + NE_KEYS + rax], xmm1
    add     eax, 16
    jmp     .imc
.imc_done:
    movdqu  xmm1, [rdi + httpasm_aes_key.round_keys]
    movdqa  [rsp + NE_KEYS + rax], xmm1     ; dk(Nr): rax = 16 Nr here
    movdqu  xmm8, [rsi]                     ; the chaining value: the IV
    add     rcx, rdx                        ; the input's end
.eight:
    lea     rax, [rdx + 128]
    cmp     rax, rcx
    ja      .tail                           ; fewer than eight blocks left
%assign j 0
%rep 8
    movdqu  xmm%[j], [rdx + 16 * j]
  %assign j j + 1
%endrep
    movdqa  xmm9, [rsp + NE_KEYS]
%assign j 0
%rep 8
    pxor    xmm%[j], xmm9                   ; AddRoundKey(dk(0))
  %assign j j + 1
%endrep
    mov     eax, 16
.round8:
    movdqa  xmm9, [rsp + NE_KEYS + rax]
%assign j 0
%rep 8
    aesdec  xmm%[j], xmm9
  %assign j j + 1
%endrep
    add     eax, 16
    cmp     eax, r10d
    jb      .round8
    movdqa  xmm9, [rsp + NE_KEYS + rax]     ; dk(Nr)
%assign j 0
%rep 8
    aesdeclast xmm%[j], xmm9
  %assign j j + 1
%endrep
    ; The chain: block 0 takes the chaining value, block j the ciphertext before it - read from
    ; the input before any output is written (in place, out covers those octets), and C_(i+7),
    ; the next chaining value, too.
    pxor    xmm0, xmm8
%assign j 1
%rep 7
  %assign jp j - 1
    movdqu  xmm9, [rdx + 16 * jp]
    pxor    xmm%[j], xmm9
  %assign j j + 1
%endrep
    movdqu  xmm8, [rdx + 112]
%assign j 0
%rep 8
    movdqu  [r8 + 16 * j], xmm%[j]
  %assign j j + 1
%endrep
    add     rdx, 128
    add     r8, 128
    jmp     .eight
.tail:
    cmp     rdx, rcx
    jae     .done
    movdqu  xmm0, [rdx]
    movdqa  xmm10, xmm0                     ; C_i: the next chaining value
    pxor    xmm0, [rsp + NE_KEYS]
    mov     eax, 16
.round1:
    aesdec  xmm0, [rsp + NE_KEYS + rax]
    add     eax, 16
    cmp     eax, r10d
    jb      .round1
    aesdeclast xmm0, [rsp + NE_KEYS + rax]
    pxor    xmm0, xmm8
    movdqa  xmm8, xmm10
    movdqu  [r8], xmm0
    add     rdx, 16
    add     r8, 16
    jmp     .tail
.done:
    ; The decryption keys are the key: the frame wiped, and the key register (xmm9). The
    ; plaintext's last blocks stay in xmm0-xmm7 as they do in the caller's buffer.
    pxor    xmm9, xmm9
    xor     eax, eax
.wipe:
    movdqa  [rsp + rax], xmm9
    add     eax, 16
    cmp     eax, NE_FRAME - 8
    jb      .wipe
    add     rsp, NE_FRAME
.empty:
    xor     eax, eax
    ret
.refused:
    mov     eax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; cbc_decrypt_v1: httpasm_aes_cbc_decrypt's v1, its arguments as the function took them. Eight
;   blocks a pass (fewer at the end, the empty slots zeros): the batch's ciphertext copied to the
;   frame first (in place, the output covers it), ha_aes_ct_decrypt8 from that copy into the
;   block buffer, the chain XORed from the copy, the last ciphertext kept as the next chaining
;   value. The frame wiped after (cbc_v1_wipe). Returns eax 0.
; -----------------------------------------------------------------------------
align 16
cbc_decrypt_v1:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, CV_FRAME
    mov     rbx, rdi                        ; k
    mov     r12, rdx                        ; the next input block
    lea     r13, [rdx + rcx]                ; the input's end
    mov     r14, r8                         ; the next output block
    movdqu  xmm0, [rsi]
    movdqa  [rsp + CV_CHAIN], xmm0          ; the IV
    lea     rsi, [rsp + CV_KEYS]            ; (rdi = k)
    call    ha_aes_ct_expand
.batch:
    mov     r15, r13
    sub     r15, r12                        ; the octets left
    cmp     r15, 128
    jbe     .sized
    mov     r15d, 128                       ; a whole batch
.sized:
    ; The batch's ciphertext into the copy, zeros after it (the slots past the end decrypt
    ; zeros, which nothing reads).
    xor     eax, eax
    pxor    xmm1, xmm1
.copy:
    movdqa  xmm0, xmm1
    cmp     rax, r15
    jae     .copied                         ; past the batch: a zero slot
    movdqu  xmm0, [r12 + rax]
.copied:
    movdqa  [rsp + CV_CIPHER + rax], xmm0
    add     eax, 16
    cmp     eax, 128
    jb      .copy
    lea     rdi, [rsp + CV_KEYS]
    mov     esi, [rbx + httpasm_aes_key.rounds]
    lea     rdx, [rsp + CV_CIPHER]
    lea     rcx, [rsp + CV_BLOCKS]
    call    ha_aes_ct_decrypt8
    ; P_j = D_j ^ (the chaining value for j = 0, the batch's C_(j-1) after), j below the batch's
    ; blocks; then the chaining value is the batch's last ciphertext.
    movdqa  xmm1, [rsp + CV_CHAIN]          ; what block 0 takes
    xor     eax, eax
.chain:
    movdqa  xmm0, [rsp + CV_BLOCKS + rax]
    pxor    xmm0, xmm1
    movdqu  [r14 + rax], xmm0
    movdqa  xmm1, [rsp + CV_CIPHER + rax]   ; the next block's predecessor: this ciphertext
    add     eax, 16
    cmp     rax, r15
    jb      .chain
    movdqa  [rsp + CV_CHAIN], xmm1          ; the batch's last ciphertext
    add     r12, r15
    add     r14, r15
    cmp     r12, r13
    jb      .batch
    jmp     cbc_v1_wipe
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_pkcs7_unpad(const uint8_t *data, size_t length, size_t block)
;   The length of data without its PKCS #7 padding (RFC 5652 6.3, RFC 8018 6.1.1 and B.2.5: the
;   last octet n, 1 <= n <= block, and the last n octets all n), or -1 when the padding is not
;   that - or length is 0 or no multiple of block, or block is not 8 (DES, RC2) or 16 (AES).
;   Constant time in data's octets: the last `block` octets are all read, each compared under a
;   mask, the verdict made without a branch, so how far a forged padding is from a valid one does
;   not show (the padding-oracle attack's signal). The length, the block and the verdict are
;   public.
;   In: rdi = data, rsi = length, rdx = block. Out: rax. Clobbers rcx, r8-r11 and the flags.
; -----------------------------------------------------------------------------
global httpasm_pkcs7_unpad:function (httpasm_pkcs7_unpad.end - httpasm_pkcs7_unpad)
align 16
httpasm_pkcs7_unpad:
    mov     rax, -1
    cmp     rdx, 8
    je      .block
    cmp     rdx, 16
    jne     .out
.block:
    test    rsi, rsi
    jz      .out
    lea     rcx, [rdx - 1]
    test    rsi, rcx
    jnz     .out                            ; no multiple of the block
    movzx   r8d, byte [rdi + rsi - 1]       ; n: secret from here on
    ; n in [1, block]: n - 1 below block, unsigned (n = 0 wraps above it)
    lea     r9, [r8 - 1]
    cmp     r9, rdx
    sbb     r9, r9                          ; all ones when n is in range
    ; every octet among the last n equal to n: the last `block` octets each XORed with n, kept
    ; when its index (from the end, 0-based) is below n, ORed together - 0 exactly when they match
    xor     r10d, r10d
    xor     ecx, ecx
.scan:
    mov     rax, rsi
    sub     rax, rcx
    movzx   eax, byte [rdi + rax - 1]       ; the octet rcx from the end
    xor     eax, r8d
    cmp     rcx, r8
    sbb     r11, r11                        ; all ones when that octet is padding (rcx < n)
    and     eax, r11d
    or      r10d, eax
    inc     rcx
    cmp     rcx, rdx
    jb      .scan
    cmp     r10, 1
    sbb     r11, r11                        ; all ones when nothing differed
    and     r9, r11                         ; the verdict as a mask
    mov     rax, rsi
    sub     rax, r8                         ; the content's length
    and     rax, r9
    not     r9
    or      rax, r9                         ; -1 when refused
.out:
    ret
.end:
