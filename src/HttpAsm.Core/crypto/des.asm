; =============================================================================
; crypto/des.asm - 3DES decryption in CBC mode (TDEA: NIST SP 800-67, FIPS 46-3's DES three
; times; M3 step 2): the cipher older PKCS #12 files encrypt their keys with -
; pbeWithSHAAnd3-KeyTripleDES-CBC (RFC 7292 App. C), the default of OpenSSL before 3.0 and of
; Windows' exports - and RFC 8018 B.2.1/B.2.2's DES-CBC-Pad and DES-EDE3-CBC-Pad under PBES2.
; Single DES and two-key 3DES are the same call with the keys repeated (K K K; K1 K2 K1).
; Decryption only: the library opens such files and writes none.
;
; Bitsliced, 128 blocks a pass: DES's 64 bits become 64 planes of 16 octets, plane i holding bit
; i (after the initial permutation) of all 128 blocks, so a round is the eight S-boxes as gates
; on whole registers - Roman Rusakov's circuits (specs/circuits/des_sboxes.txt), allocated and
; emitted by specs/des.cs as HA_DES_ROUND_SSE2 (include/generated/des.inc), proven there as
; whole DES and 3DES operations. Nothing is looked up by key or data: no table, no branch, no
; address depends on either - constant time, at every tier (one version: SSE2).
;   - the key schedule is only a choice of bits (PC-1, the rotations, PC-2): each key's 64 bits
;     are broadcast to planes of 16 octets (all ones or zeros), and HA_DES_KEY_PLANES copies the
;     768 a key's sixteen rounds read;
;   - the blocks go in by a byte transposition of 16 blocks (unpacks) and pmovmskb, which takes
;     one bit of 16 octets at once (HA_DES_IN_BYTE stores each where IP puts it);
;   - the three stages - D under K3, E under K2, D under K1 - run on the planes in place, the
;     halves' names swapped after every round and traded between the stages (IP and the final
;     permutation cancel between them);
;   - the blocks come out by gathering 16 planes (HA_DES_OUT_GATHER, the final permutation
;     folded in), a 16 x 16 byte transposition and pmovmskb again: 16 bits of one block a step.
; A pass of fewer than 128 blocks runs with zeros in the other lanes (the count is public). The
; pass copies its ciphertext first, so out may be in itself (the chain XOR reads the copy); no
; other overlap. The frame - the three keys' 2,304 planes, the state, the copies - is wiped.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "generated/des.inc"

section .rodata
align 16
ha_des_ones:    times 16 db 0xFF            ; the round's not

section .text

; -----------------------------------------------------------------------------
; The frame of httpasm_des_ede3_cbc_decrypt (16-byte aligned offsets from rsp).
; -----------------------------------------------------------------------------
DS_KEYS     equ 0                           ; 3 x 768 x 16: the stages' round key planes (K3, K2, K1)
DS_STAGE    equ 768 * 16                    ; one stage's planes
DS_BITS     equ DS_KEYS + 3 * DS_STAGE      ; 64 x 16: a key's bits, broadcast (while its stage is made)
DS_STATE    equ DS_BITS + 64 * 16           ; 64 x 16: the planes - 0-31 A (L0), 32-63 B (R0)
DS_SPILL    equ DS_STATE + 64 * 16          ; the round's spill slots
DS_XA       equ DS_SPILL + ((HA_DES_SPILLS * 16 + 15) & -16)  ; 16 x 16: the output transposition's planes
DS_XB       equ DS_XA + 256                 ; 16 x 16: and their transposition's other half
DS_IN       equ DS_XB + 256                 ; 128 x 8: the pass's ciphertext (zeros after a short one's)
DS_OUT      equ DS_IN + 1024                ; 128 x 8: the pass's decryption, before the chain
DS_CHAIN    equ DS_OUT + 1024               ; 16: the chaining value (8 octets used)
DS_END      equ DS_CHAIN + 16
DS_FRAME    equ DS_END + 8                  ; six pushes + the frame: rsp 16-byte aligned

; -----------------------------------------------------------------------------
; DES_UNPACK_PAIR op_lo, op_hi, a, b, from, to: one step of the 16 x 16 byte transposition through
; memory - the 16-octet lines [from + 16 a] and [from + 16 b] unpacked (op_lo, op_hi: punpcklbw
; and punpckhbw, or the word, dword, qword ones) into [to + 16 a] (low halves) and [to + 16 b]
; (high halves). Clobbers xmm0, xmm1.
; -----------------------------------------------------------------------------
%macro DES_UNPACK_PAIR 6
    movdqa  xmm0, [%5 + 16 * (%3)]
    movdqa  xmm1, xmm0
    %1      xmm0, [%5 + 16 * (%4)]
    %2      xmm1, [%5 + 16 * (%4)]
    movdqa  [%6 + 16 * (%3)], xmm0
    movdqa  [%6 + 16 * (%4)], xmm1
%endmacro

; -----------------------------------------------------------------------------
; DES_OUT_LINE t, q: line t of the transposed planes (DS_XA: octet t of each of the 16 gathered
; planes, in the order HA_DES_OUT_GATHER arranged for it) to the 8 blocks 8t + 7 down to 8t: each
; pmovmskb takes the 16 planes' top bits - lane 8t + 7's first - as that block's output octets
; 2q and 2q + 1 (DS_OUT), and a doubling brings the next lane's bit to the top. Clobbers eax, xmm0.
; -----------------------------------------------------------------------------
%macro DES_OUT_LINE 2
    movdqa  xmm0, [rsp + DS_XA + 16 * (%1)]
%assign %%u 7
%rep 8
    pmovmskb eax, xmm0
    mov     [rsp + DS_OUT + 8 * (8 * (%1) + %%u) + 2 * (%2)], ax
  %if %%u > 0
    paddb   xmm0, xmm0
  %endif
  %assign %%u %%u - 1
%endrep
%endmacro

; -----------------------------------------------------------------------------
; des_key_planes: rsi = a key's 64 bit planes, rdi = where its stage's 768 round key planes go
; (HA_DES_KEY_PLANES, expanded once here for the three keys). Clobbers xmm0.
; -----------------------------------------------------------------------------
align 16
des_key_planes:
    HA_DES_KEY_PLANES rsi, rdi
    ret

; -----------------------------------------------------------------------------
; int httpasm_des_ede3_cbc_decrypt(const uint8_t key[24], const uint8_t iv[8], const uint8_t *in,
;                                  size_t length, uint8_t *out)
;   P_i = D_K1(E_K2(D_K3(C_i))) ^ C_(i-1), C_0's predecessor the IV; key = K1 || K2 || K3 (each
;   8 octets, their parity bits ignored, as DES does). Raw: any padding stays in the output
;   (httpasm_pkcs7_unpad checks it, block 8). length a multiple of 8: 0 writes nothing. Returns 0,
;   or -1 for a partial block (nothing written).
; -----------------------------------------------------------------------------
global httpasm_des_ede3_cbc_decrypt:function (httpasm_des_ede3_cbc_decrypt.end - httpasm_des_ede3_cbc_decrypt)
align 16
httpasm_des_ede3_cbc_decrypt:
    mov     eax, -1
    test    cl, 7
    jnz     .out_early                      ; whole 8-octet blocks
    xor     eax, eax
    test    rcx, rcx
    jz      .out_early                      ; no block: nothing to do
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    HA_STACK_DOWN DS_FRAME, eax             ; 40 KiB: a page at a time (a stack clash faults on its guard)
    mov     r12, rdx                        ; in
    mov     r13, rcx                        ; octets left
    mov     r14, r8                         ; out
    mov     rax, [rsi]
    mov     [rsp + DS_CHAIN], rax           ; the chaining value: the IV
    ; ---- The three stages' round key planes: stage 1 decrypts under K3, stage 2 encrypts under
    ; K2, stage 3 decrypts under K1. A key's bit b (from the top) is broadcast to plane b by
    ; shifting it to the sign and back (sar 63): the shift count is the bit's number, public.
    mov     r15, rdi                        ; the key
    xor     ebp, ebp                        ; the stage
.stage_keys:
    mov     eax, 2
    sub     eax, ebp                        ; K3, K2, K1
    mov     rbx, [r15 + 8 * rax]
    bswap   rbx                             ; bit 1 (DES's numbering) at the top
    xor     ecx, ecx
.key_bit:
    mov     rdx, rbx
    shl     rdx, cl
    sar     rdx, 63                         ; all ones when key bit ecx + 1 is set
    movq    xmm0, rdx
    punpcklqdq xmm0, xmm0
    mov     eax, ecx
    shl     eax, 4
    movdqa  [rsp + DS_BITS + rax], xmm0
    inc     ecx
    cmp     ecx, 64
    jb      .key_bit
    lea     rsi, [rsp + DS_BITS]
    imul    eax, ebp, DS_STAGE
    lea     rdi, [rsp + DS_KEYS + rax]
    call    des_key_planes
    inc     ebp
    cmp     ebp, 3
    jb      .stage_keys
    ; ---- The passes: up to 128 blocks each.
.pass:
    mov     rbx, r13
    shr     rbx, 3                          ; blocks left
    mov     eax, 128
    cmp     rbx, rax
    cmovae  rbx, rax                        ; this pass's blocks
    ; The ciphertext to DS_IN (the chain XOR reads it there, so out may be in), zeros after a short
    ; pass's blocks (the empty lanes then compute on zeros, never on stale octets).
    lea     rdi, [rsp + DS_IN]
    mov     rsi, r12
    lea     rcx, [rbx * 8]
    rep     movsb
    mov     ecx, 128
    sub     ecx, ebx
    shl     ecx, 3
    xor     eax, eax
    rep     stosb
    ; Into planes: 8 groups of 16 blocks; each group's octet k of every block gathered into one
    ; register by the byte transposition, then HA_DES_IN_BYTE stores its 8 bits' words.
    xor     ebp, ebp                        ; the group
.group_in:
    mov     eax, ebp
    shl     eax, 7
    lea     rsi, [rsp + DS_IN + rax]        ; the group's 16 blocks
    lea     rdi, [rsp + DS_STATE + 2 * rbp] ; its lanes' words in the planes
%assign m 0
%rep 8
    movq    xmm%[m], [rsi + 16 * m]
    movq    xmm8, [rsi + 16 * m + 8]
    punpcklbw xmm%[m], xmm8                 ; blocks 2m and 2m + 1, octet by octet
  %assign m m + 1
%endrep
%assign n 0
%rep 4
  %assign qn 8 + n                          ; (%[] pastes a name's value; the sums are assigned first)
  %assign pe 2 * n
  %assign po 2 * n + 1
    movdqa  xmm%[qn], xmm%[pe]
    punpcklwd xmm%[qn], xmm%[po]            ; octets 0-3 of blocks 4n .. 4n + 3
    punpckhwd xmm%[pe], xmm%[po]            ; octets 4-7 of them
  %assign n n + 1
%endrep
    movdqa  xmm1, xmm8
    punpckldq xmm1, xmm9                    ; octets 0, 1 of blocks 0-7
    punpckhdq xmm8, xmm9                    ; octets 2, 3 of blocks 0-7
    movdqa  xmm3, xmm10
    punpckldq xmm3, xmm11                   ; octets 0, 1 of blocks 8-15
    punpckhdq xmm10, xmm11                  ; octets 2, 3 of blocks 8-15
    movdqa  xmm5, xmm0
    punpckldq xmm5, xmm2                    ; octets 4, 5 of blocks 0-7
    punpckhdq xmm0, xmm2                    ; octets 6, 7 of blocks 0-7
    movdqa  xmm7, xmm4
    punpckldq xmm7, xmm6                    ; octets 4, 5 of blocks 8-15
    punpckhdq xmm4, xmm6                    ; octets 6, 7 of blocks 8-15
    movdqa  xmm2, xmm1
    punpcklqdq xmm2, xmm3                   ; octet 0 of the 16 blocks
    punpckhqdq xmm1, xmm3                   ; octet 1
    movdqa  xmm3, xmm8
    punpcklqdq xmm3, xmm10                  ; octet 2
    punpckhqdq xmm8, xmm10                  ; octet 3
    movdqa  xmm6, xmm5
    punpcklqdq xmm6, xmm7                   ; octet 4
    punpckhqdq xmm5, xmm7                   ; octet 5
    movdqa  xmm7, xmm0
    punpcklqdq xmm7, xmm4                   ; octet 6
    punpckhqdq xmm0, xmm4                   ; octet 7
    HA_DES_IN_BYTE xmm2, 0, rdi
    HA_DES_IN_BYTE xmm1, 1, rdi
    HA_DES_IN_BYTE xmm3, 2, rdi
    HA_DES_IN_BYTE xmm8, 3, rdi
    HA_DES_IN_BYTE xmm6, 4, rdi
    HA_DES_IN_BYTE xmm5, 5, rdi
    HA_DES_IN_BYTE xmm7, 6, rdi
    HA_DES_IN_BYTE xmm0, 7, rdi
    inc     ebp
    cmp     ebp, 8
    jb      .group_in
    ; ---- The three stages, 16 rounds each: rsi = R's planes, rdi = L's, rdx = the round's keys
    ; (backwards through a decrypting stage), r8 the step. After a stage the names trade (its R16
    ; is the next stage's L0); after the third, R16 is at planes 32-63 and L16 at 0-31, where the
    ; output gather reads them (specs/des.cs proves the whole sequence).
    lea     rdi, [rsp + DS_STATE]           ; L: A
    lea     rsi, [rsp + DS_STATE + 512]     ; R: B
    xor     ebp, ebp                        ; the stage
.stage:
    imul    eax, ebp, DS_STAGE
    lea     rdx, [rsp + DS_KEYS + rax]
    mov     r8, 48 * 16                     ; encrypting: round 1 first
    test    ebp, 1
    jnz     .direction                      ; stage 2 encrypts
    add     rdx, 15 * 48 * 16               ; stages 1 and 3 decrypt: round 16 first
    neg     r8
.direction:
    mov     ecx, 16
.round:
    HA_DES_ROUND_SSE2 rsi, rdi, rdx, DS_SPILL
    xchg    rsi, rdi
    add     rdx, r8
    dec     ecx
    jnz     .round
    xchg    rsi, rdi                        ; the next stage's L0 is this one's R16
    inc     ebp
    cmp     ebp, 3
    jb      .stage
    ; ---- Out of planes: for each pair of output octets (q), its 16 planes gathered in the order
    ; pmovmskb wants (HA_DES_OUT_GATHER), transposed so line c holds octet c of each plane (16 x
    ; 16 octets: four unpack stages, DS_XA and DS_XB in turn), then each line's top bits (8c + 7,
    ; then down by doublings) are the 16 bits of one block's octets 2q and 2q + 1.
    lea     r9, [rsp + DS_STATE]
    lea     r10, [rsp + DS_XA]
    lea     r11, [rsp + DS_XB]
%assign q 0
%rep 4
    HA_DES_OUT_GATHER q, r9, r10
  %assign p 0
  %rep 8
    DES_UNPACK_PAIR punpcklbw, punpckhbw, p, p + 8, r10, r11
    %assign p p + 1
  %endrep
    ; (after the octets: line p is lines p and p + 8 interleaved, low halves; p + 8 the high ones)
  %assign p 0
  %rep 4
    DES_UNPACK_PAIR punpcklwd, punpckhwd, p, p + 4, r11, r10
    DES_UNPACK_PAIR punpcklwd, punpckhwd, p + 8, p + 12, r11, r10
    %assign p p + 1
  %endrep
  %assign p 0
  %rep 2
    DES_UNPACK_PAIR punpckldq, punpckhdq, p, p + 2, r10, r11
    DES_UNPACK_PAIR punpckldq, punpckhdq, p + 4, p + 6, r10, r11
    DES_UNPACK_PAIR punpckldq, punpckhdq, p + 8, p + 10, r10, r11
    DES_UNPACK_PAIR punpckldq, punpckhdq, p + 12, p + 14, r10, r11
    %assign p p + 1
  %endrep
  %assign p 0
  %rep 8
    DES_UNPACK_PAIR punpcklqdq, punpckhqdq, 2 * p, 2 * p + 1, r11, r10
    %assign p p + 1
  %endrep
    ; DS_XA line t holds octet t of the 16 planes, their order bit-reversed by the network (the
    ; gather placed them for it): its eight bits are lanes 8t + 7 down to 8t.
  %assign t 0
  %rep 16
    DES_OUT_LINE t, q
    %assign t t + 1
  %endrep
  %assign q q + 1
%endrep
    ; ---- The chain: P_i = D(C_i) ^ C_(i-1), the pass's first block against the chaining value,
    ; then out; the last ciphertext block is the next pass's chaining value.
    mov     rax, [rsp + DS_CHAIN]
    xor     ecx, ecx
.chain:
    mov     rdx, [rsp + DS_OUT + 8 * rcx]
    xor     rdx, rax
    mov     [r14 + 8 * rcx], rdx
    mov     rax, [rsp + DS_IN + 8 * rcx]
    inc     ecx
    cmp     ecx, ebx
    jb      .chain
    mov     [rsp + DS_CHAIN], rax
    lea     r12, [r12 + 8 * rbx]
    lea     r14, [r14 + 8 * rbx]
    shl     rbx, 3
    sub     r13, rbx
    jnz     .pass
    ; ---- The frame held the keys, their planes and the plaintext: wiped, 16 octets a step.
    pxor    xmm0, xmm0
    xor     eax, eax
.wipe:
    movdqa  [rsp + rax], xmm0
    add     eax, 16
    cmp     eax, DS_END
    jb      .wipe
    add     rsp, DS_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    xor     eax, eax
.out_early:
    ret
.end:
