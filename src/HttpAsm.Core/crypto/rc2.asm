; =============================================================================
; crypto/rc2.asm - RC2 (RFC 2268) decryption in CBC mode (M3 step 2): the cipher older PKCS #12
; files encrypt their certificate bags with - pbeWithSHAAnd40BitRC2-CBC (RFC 7292 App. C), the
; default of OpenSSL before 3.0 and of older Windows exports - and RFC 8018 B.2.3's RC2-CBC-Pad
; under PBES2. Decryption only: the library opens such files and writes none.
;
; RC2 works on four 16-bit words, R[0] .. R[3] (a block's octets as little-endian words). Its
; key expansion runs PITABLE, a permutation of the octets, over the key; its decryption
; subtracts key words, sixteen rounds of them by position and eight chosen by the data (r-mash:
; K[R[i-1] & 63]). A lookup by address would leak the key or the data through the cache, so
; there is none:
;   - each PITABLE lookup of the key expansion reads the whole table, sixteen rows of sixteen,
;     every octet compared with the index under a mask (rc2_pi): about 90 instructions a lookup,
;     at most 255 lookups a key, once per call;
;   - the blocks are decrypted eight at a time, word i of each block in a 16-bit lane of one XMM
;     register (R[i] for eight blocks), and an r-mash finds K[index] for all eight lanes from
;     every key word:
;       v1 (SSE2)   the 64 key words each compared with the eight indices (pcmpeqw), the equal
;                   one kept under the mask (rc2_mash_v1: 256 instructions a mash);
;       v2 (SSSE3)  the 64 words as eight registers of eight, pshufb picking each lane's word
;                   out of every register by the index's low three bits and the high three
;                   choosing which register's pick stays (rc2_mash_v2: 57 instructions).
;     The mixing rounds are word arithmetic and rotations, the same in every lane.
; The chain (P_i = D(C_i) ^ C_(i-1)) is XORed after each pass of eight; a last pass of fewer
; blocks runs with zeros in the other lanes (the count is public). out may be in itself: a pass
; reads all its input before it writes. Branches and addresses depend on the lengths alone; the
; frame (the expanded key in both forms, the key buffer, a short pass's blocks) is wiped.
; =============================================================================
default rel
%include "httpasm_core.inc"

section .rodata
align 16
; PITABLE (RFC 2268 2), row by row: the digits of pi made a permutation of 0-255.
rc2_pitable:
    db 0xd9, 0x78, 0xf9, 0xc4, 0x19, 0xdd, 0xb5, 0xed, 0x28, 0xe9, 0xfd, 0x79, 0x4a, 0xa0, 0xd8, 0x9d
    db 0xc6, 0x7e, 0x37, 0x83, 0x2b, 0x76, 0x53, 0x8e, 0x62, 0x4c, 0x64, 0x88, 0x44, 0x8b, 0xfb, 0xa2
    db 0x17, 0x9a, 0x59, 0xf5, 0x87, 0xb3, 0x4f, 0x13, 0x61, 0x45, 0x6d, 0x8d, 0x09, 0x81, 0x7d, 0x32
    db 0xbd, 0x8f, 0x40, 0xeb, 0x86, 0xb7, 0x7b, 0x0b, 0xf0, 0x95, 0x21, 0x22, 0x5c, 0x6b, 0x4e, 0x82
    db 0x54, 0xd6, 0x65, 0x93, 0xce, 0x60, 0xb2, 0x1c, 0x73, 0x56, 0xc0, 0x14, 0xa7, 0x8c, 0xf1, 0xdc
    db 0x12, 0x75, 0xca, 0x1f, 0x3b, 0xbe, 0xe4, 0xd1, 0x42, 0x3d, 0xd4, 0x30, 0xa3, 0x3c, 0xb6, 0x26
    db 0x6f, 0xbf, 0x0e, 0xda, 0x46, 0x69, 0x07, 0x57, 0x27, 0xf2, 0x1d, 0x9b, 0xbc, 0x94, 0x43, 0x03
    db 0xf8, 0x11, 0xc7, 0xf6, 0x90, 0xef, 0x3e, 0xe7, 0x06, 0xc3, 0xd5, 0x2f, 0xc8, 0x66, 0x1e, 0xd7
    db 0x08, 0xe8, 0xea, 0xde, 0x80, 0x52, 0xee, 0xf7, 0x84, 0xaa, 0x72, 0xac, 0x35, 0x4d, 0x6a, 0x2a
    db 0x96, 0x1a, 0xd2, 0x71, 0x5a, 0x15, 0x49, 0x74, 0x4b, 0x9f, 0xd0, 0x5e, 0x04, 0x18, 0xa4, 0xec
    db 0xc2, 0xe0, 0x41, 0x6e, 0x0f, 0x51, 0xcb, 0xcc, 0x24, 0x91, 0xaf, 0x50, 0xa1, 0xf4, 0x70, 0x39
    db 0x99, 0x7c, 0x3a, 0x85, 0x23, 0xb8, 0xb4, 0x7a, 0xfc, 0x02, 0x36, 0x5b, 0x25, 0x55, 0x97, 0x31
    db 0x2d, 0x5d, 0xfa, 0x98, 0xe3, 0x8a, 0x92, 0xae, 0x05, 0xdf, 0x29, 0x10, 0x67, 0x6c, 0xba, 0xc9
    db 0xd3, 0x00, 0xe6, 0xcf, 0xe1, 0x9e, 0xa8, 0x2c, 0x63, 0x16, 0x01, 0x3f, 0x58, 0xe2, 0x89, 0xa9
    db 0x0d, 0x38, 0x34, 0x1b, 0xab, 0x33, 0xff, 0xb0, 0xbb, 0x48, 0x0c, 0x5f, 0xb9, 0xb1, 0xcd, 0x2e
    db 0xc5, 0xf3, 0xdb, 0x47, 0xe5, 0xa5, 0x9c, 0x77, 0x0a, 0xa6, 0x20, 0x68, 0xfe, 0x7f, 0xc1, 0xad
rc2_positions:  db 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15    ; the first row's
rc2_sixteens:   times 16 db 16                                          ; a row's step
rc2_mask63:     times 8 dw 63                                           ; an r-mash's index
rc2_mask7:      times 8 dw 7                                            ; v2: the word in a register
rc2_byte_pair:  times 8 dw 0x0100                                       ; v2: a word's second octet
; rc2_index: 64 rows, row j holding j in all eight word lanes - what an r-mash index is compared
; with (v1: every key word's position; v2: rows 0-7, the register numbers).
rc2_index:
%assign j 0
%rep 64
    times 8 dw j
  %assign j j + 1
%endrep

section .text

; -----------------------------------------------------------------------------
; The frame of httpasm_rc2_cbc_decrypt, rbx pointing at it while the passes run.
; -----------------------------------------------------------------------------
RC_KB       equ 0                           ; 64 x 16: K[j] in all eight word lanes
RC_L        equ 1024                        ; 128: the key buffer L, then K[0..63] (little-endian words)
RC_BUF      equ 1152                        ; 64: a short last pass's blocks, zeros after them
RC_OUT      equ 1216                        ; 64: that pass's output before its blocks go out
RC_END      equ 1280
RC_FRAME    equ RC_END + 8                  ; six pushes + the frame: rsp 16-byte aligned

; -----------------------------------------------------------------------------
; RC2_RMIX ri, ri1, ri2, ri3, s, j: RFC 2268 4.1's "R-Mix up R[i]" on eight lanes -
;   R[i] = R[i] ror s;  R[i] = R[i] - K[j] - (R[i-1] & R[i-2]) - (~R[i-1] & R[i-3])
; ri..ri3 the registers of R[i], R[i-1], R[i-2], R[i-3]; s the rotation (1, 2, 3, 5); j the key
; word, a literal (its broadcast row RC_KB + 16 j). Clobbers xmm4.
; -----------------------------------------------------------------------------
%macro RC2_RMIX 6
    movdqa  xmm4, %1
    psrlw   %1, %5
    psllw   xmm4, 16 - %5
    por     %1, xmm4                        ; R[i] ror s (16-bit lanes)
    psubw   %1, [rbx + RC_KB + 16 * (%6)]   ; - K[j] (j may come as "63 - 1": parenthesized)
    movdqa  xmm4, %2
    pand    xmm4, %3
    psubw   %1, xmm4                        ; - (R[i-1] & R[i-2])
    movdqa  xmm4, %2
    pandn   xmm4, %4
    psubw   %1, xmm4                        ; - (~R[i-1] & R[i-3])
%endmacro

; -----------------------------------------------------------------------------
; RC2_RMIX_ROUND j: RFC 2268 4.2's r-mixing round on R[0..3] = xmm0..xmm3 - R-Mix up R[3], R[2],
; R[1], R[0], with the key words j, j - 1, j - 2, j - 3 (j literal: the round's first).
; -----------------------------------------------------------------------------
%macro RC2_RMIX_ROUND 1
    RC2_RMIX xmm3, xmm2, xmm1, xmm0, 5, %1
    RC2_RMIX xmm2, xmm1, xmm0, xmm3, 3, %1 - 1
    RC2_RMIX xmm1, xmm0, xmm3, xmm2, 2, %1 - 2
    RC2_RMIX xmm0, xmm3, xmm2, xmm1, 1, %1 - 3
%endmacro

; -----------------------------------------------------------------------------
; RC2_RMASH ri, ri1: RFC 2268 4.3's "R-Mash R[i]" - R[i] = R[i] - K[R[i-1] & 63] - through the
; version's mash routine in r10 (rc2_mash_v1 or _v2), which takes R[i-1] in xmm6 and answers
; the key words in xmm7. Clobbers xmm4-xmm7, xmm13 (v2).
; -----------------------------------------------------------------------------
%macro RC2_RMASH 2
    movdqa  xmm6, %2
    call    r10
    psubw   %1, xmm7
%endmacro

; -----------------------------------------------------------------------------
; rc2_pi: eax = an index, 0-255 (secret) -> eax = PITABLE[index]. The whole table is read: each
; of its 256 positions compared with the index, sixteen at a time (pcmpeqb against the row's
; positions), and the entry kept under the mask; the one octet left (every other is 0) comes
; out as the sum of all sixteen (psadbw: one sum per half, added). No address or branch depends
; on the index. Clobbers ecx, xmm0-xmm3.
; -----------------------------------------------------------------------------
align 16
rc2_pi:
    movd    xmm0, eax
    punpcklbw xmm0, xmm0
    pshuflw xmm0, xmm0, 0
    punpcklqdq xmm0, xmm0                   ; the index in all sixteen octets
    movdqa  xmm1, [rel rc2_positions]
    pxor    xmm3, xmm3
%assign r 0
%rep 16
    movdqa  xmm2, xmm1
    pcmpeqb xmm2, xmm0                      ; 0xff at the position equal to the index
    pand    xmm2, [rel rc2_pitable + 16 * r]
    por     xmm3, xmm2
    paddb   xmm1, [rel rc2_sixteens]        ; the next row's positions
  %assign r r + 1
%endrep
    pxor    xmm0, xmm0
    psadbw  xmm3, xmm0                      ; the octets' sum in each half: the entry, and 0
    movd    eax, xmm3
    pextrw  ecx, xmm3, 4
    add     eax, ecx
    ret

; -----------------------------------------------------------------------------
; rc2_mash_v1: xmm6 = R[i-1] for eight lanes, rbx = the frame -> xmm7 = K[R[i-1] & 63] for each
; lane (SSE2): every key word's broadcast row taken where the lane's index equals its position.
; Clobbers xmm4, xmm6.
; -----------------------------------------------------------------------------
align 16
rc2_mash_v1:
    pand    xmm6, [rel rc2_mask63]          ; the indices
    pxor    xmm7, xmm7
%assign j 0
%rep 64
    movdqa  xmm4, xmm6
    pcmpeqw xmm4, [rel rc2_index + 16 * j]
    pand    xmm4, [rbx + RC_KB + 16 * j]
    por     xmm7, xmm4
  %assign j j + 1
%endrep
    ret

; -----------------------------------------------------------------------------
; rc2_mash_v2: rc2_mash_v1's answer (SSSE3). The 64 key words lie in the frame as eight 16-octet
; registers of eight (RC_L: K[8k .. 8k+7] in register k); a lane's index picks word index & 7 of
; every register (pshufb, the control being that word's two octet numbers) and keeps the pick
; of register index >> 3. Clobbers xmm4-xmm6, xmm13.
; -----------------------------------------------------------------------------
align 16
rc2_mash_v2:
    pand    xmm6, [rel rc2_mask63]          ; the indices
    movdqa  xmm5, xmm6
    psrlw   xmm5, 3                         ; which register: index >> 3
    pand    xmm6, [rel rc2_mask7]           ; which word in it: index & 7
    psllw   xmm6, 1                         ; its first octet, 2 (index & 7)
    movdqa  xmm4, xmm6
    psllw   xmm4, 8
    por     xmm6, xmm4
    paddw   xmm6, [rel rc2_byte_pair]       ; the control: octets 2w and 2w + 1 in each lane
    pxor    xmm7, xmm7
%assign k 0
%rep 8
    movdqa  xmm4, [rbx + RC_L + 16 * k]     ; K[8k .. 8k + 7]
    pshufb  xmm4, xmm6                      ; each lane's word of them
    movdqa  xmm13, xmm5
    pcmpeqw xmm13, [rel rc2_index + 16 * k] ; the lanes whose index is in register k
    pand    xmm4, xmm13
    por     xmm7, xmm4
  %assign k k + 1
%endrep
    ret

; -----------------------------------------------------------------------------
; rc2_decrypt8: one pass - eight blocks decrypted and chained.
;   In: xmm8-xmm11 = the 64 octets of ciphertext (blocks 0-1, 2-3, 4-5, 6-7), xmm12's low
;       quadword = the chaining value (the IV or the block before), rdi = where the 64 octets of
;       plaintext go, rbx = the frame, r10 = the mash routine.
;   Out: those 64 octets written; xmm12's low quadword = the last block's ciphertext.
;   The ciphertext is held in xmm8-xmm11 throughout, so rdi may be where it was read from.
;   Clobbers xmm0-xmm7, xmm13.
; -----------------------------------------------------------------------------
align 16
rc2_decrypt8:
    ; The transposition: xmm0..xmm3 = R[0..3], word i of block b in lane b of R[i].
    movdqa  xmm0, xmm8
    punpcklwd xmm0, xmm9                    ; b0w0 b2w0 b0w1 b2w1 b0w2 b2w2 b0w3 b2w3
    movdqa  xmm1, xmm8
    punpckhwd xmm1, xmm9                    ; the same of blocks 1 and 3
    movdqa  xmm2, xmm10
    punpcklwd xmm2, xmm11                   ; of blocks 4 and 6
    movdqa  xmm3, xmm10
    punpckhwd xmm3, xmm11                   ; of blocks 5 and 7
    movdqa  xmm4, xmm0
    punpcklwd xmm4, xmm1                    ; w0 of blocks 0-3, then w1 of them
    punpckhwd xmm0, xmm1                    ; w2, then w3 of blocks 0-3
    movdqa  xmm5, xmm2
    punpcklwd xmm5, xmm3                    ; w0, then w1 of blocks 4-7
    punpckhwd xmm2, xmm3                    ; w2, then w3 of blocks 4-7
    movdqa  xmm1, xmm4
    punpckhqdq xmm1, xmm5                   ; R[1]
    punpcklqdq xmm4, xmm5                   ; R[0]
    movdqa  xmm3, xmm0
    punpckhqdq xmm3, xmm2                   ; R[3]
    punpcklqdq xmm0, xmm2                   ; R[2]
    movdqa  xmm2, xmm0
    movdqa  xmm0, xmm4
    ; RFC 2268 4.5: j from 63 down - five r-mixing rounds, an r-mashing round, six r-mixing
    ; rounds, an r-mashing round, five r-mixing rounds.
%assign j 63
%rep 5
    RC2_RMIX_ROUND j
  %assign j j - 4
%endrep
    RC2_RMASH xmm3, xmm2
    RC2_RMASH xmm2, xmm1
    RC2_RMASH xmm1, xmm0
    RC2_RMASH xmm0, xmm3
%rep 6
    RC2_RMIX_ROUND j
  %assign j j - 4
%endrep
    RC2_RMASH xmm3, xmm2
    RC2_RMASH xmm2, xmm1
    RC2_RMASH xmm1, xmm0
    RC2_RMASH xmm0, xmm3
%rep 5
    RC2_RMIX_ROUND j
  %assign j j - 4
%endrep
    ; Back to blocks: v0 = w0,w1 of blocks 0-3 paired, v1 of 4-7, v2 = w2,w3 of 0-3, v3 of 4-7.
    movdqa  xmm4, xmm0
    punpcklwd xmm4, xmm1                    ; v0
    punpckhwd xmm0, xmm1                    ; v1
    movdqa  xmm5, xmm2
    punpcklwd xmm5, xmm3                    ; v2
    punpckhwd xmm2, xmm3                    ; v3
    movdqa  xmm6, xmm4
    punpckldq xmm6, xmm5                    ; blocks 0, 1
    punpckhdq xmm4, xmm5                    ; blocks 2, 3
    movdqa  xmm7, xmm0
    punpckldq xmm7, xmm2                    ; blocks 4, 5
    punpckhdq xmm0, xmm2                    ; blocks 6, 7
    ; The chain: block 0 takes the chaining value, block b the ciphertext block b - 1 (the
    ; ciphertext shifted by one block: shufpd joins one register's high block to the next's low).
    movdqa  xmm1, xmm12
    punpcklqdq xmm1, xmm8                   ; chain, C0
    pxor    xmm6, xmm1
    movdqa  xmm1, xmm8
    shufpd  xmm1, xmm9, 1                   ; C1, C2
    pxor    xmm4, xmm1
    movdqa  xmm1, xmm9
    shufpd  xmm1, xmm10, 1                  ; C3, C4
    pxor    xmm7, xmm1
    movdqa  xmm1, xmm10
    shufpd  xmm1, xmm11, 1                  ; C5, C6
    pxor    xmm0, xmm1
    movdqa  xmm12, xmm11
    psrldq  xmm12, 8                        ; C7: the next pass's chaining value
    movdqu  [rdi], xmm6
    movdqu  [rdi + 16], xmm4
    movdqu  [rdi + 32], xmm7
    movdqu  [rdi + 48], xmm0
    ret

; -----------------------------------------------------------------------------
; int httpasm_rc2_cbc_decrypt(const uint8_t *key, size_t key_length, size_t effective_bits,
;                             const uint8_t iv[8], const uint8_t *in, size_t length, uint8_t *out)
;   P_i = D(C_i) ^ C_(i-1) under RC2 with the key key[0..key_length) (T: 1 to 128 octets) and
;   effective_bits key bits (T1: 1 to 1,024 - PKCS #12's RC2-40 has 5 and 40), raw: any padding
;   stays in the output (httpasm_pkcs7_unpad checks it, block 8). length a multiple of 8: 0
;   (nothing written, no key expanded) or the blocks' octets. Returns 0, or -1 for a key or
;   effective size out of range or a partial block (nothing written).
;   The seventh argument is on the stack.
; -----------------------------------------------------------------------------
global httpasm_rc2_cbc_decrypt:function (httpasm_rc2_cbc_decrypt.end - httpasm_rc2_cbc_decrypt)
align 16
httpasm_rc2_cbc_decrypt:
    mov     eax, -1
    lea     r10, [rsi - 1]
    cmp     r10, 127
    ja      .out_early                      ; T: 1 to 128 octets
    lea     r10, [rdx - 1]
    cmp     r10, 1023
    ja      .out_early                      ; T1: 1 to 1,024 bits
    test    r9b, 7
    jnz     .out_early                      ; whole 8-octet blocks
    xor     eax, eax
    test    r9, r9
    jz      .out_early                      ; no block: nothing to do
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, RC_FRAME
    mov     r12, rcx                        ; iv
    mov     r13, r8                         ; in
    mov     r14, r9                         ; octets left
    mov     r15, [rsp + RC_FRAME + 56]      ; out: past the frame, six pushes, the return address
    mov     rbx, rsi                        ; T
    mov     rbp, rdx                        ; T1
    ; ---- The key expansion (RFC 2268 2), in L. The positions read are public (i, i - T,
    ; i + T8); only the octets are secret, and rc2_pi reads the whole table for each.
    mov     rsi, rdi
    lea     rdi, [rsp + RC_L]
    mov     rcx, rbx
    rep     movsb                           ; L[0 .. T-1] = the key
    mov     r8, rbx                         ; i = T
.forward:                                   ; L[i] = PITABLE[(L[i-1] + L[i-T]) mod 256], i to 127
    cmp     r8, 128
    jae     .forward_done
    lea     r9, [rsp + RC_L + r8]
    movzx   eax, byte [r9 - 1]
    mov     rcx, r9
    sub     rcx, rbx
    add     al, [rcx]                       ; mod 256: al alone, eax's upper bits stay 0
    call    rc2_pi
    mov     [r9], al
    inc     r8
    jmp     .forward
.forward_done:
    lea     rdx, [rbp + 7]
    shr     rdx, 3                          ; T8 = (T1 + 7) / 8
    lea     ecx, [rdx * 8]
    sub     ecx, ebp                        ; 8 T8 - T1: 0 to 7
    mov     r10d, 0xFF
    shr     r10d, cl                        ; TM = 255 mod 2^(8 + T1 - 8 T8)
    mov     r8d, 128
    sub     r8, rdx                         ; 128 - T8
    movzx   eax, byte [rsp + RC_L + r8]
    and     eax, r10d
    call    rc2_pi
    mov     [rsp + RC_L + r8], al           ; L[128 - T8] = PITABLE[L[128 - T8] & TM]
.backward:                                  ; L[i] = PITABLE[L[i+1] ^ L[i+T8]], i from 127 - T8 to 0
    test    r8, r8
    jz      .expanded
    dec     r8
    movzx   eax, byte [rsp + RC_L + r8 + 1]
    lea     rcx, [r8 + rdx]
    xor     al, [rsp + RC_L + rcx]
    call    rc2_pi                          ; (keeps rdx, r8)
    mov     [rsp + RC_L + r8], al
    jmp     .backward
.expanded:
    ; K[j] = L[2j] + 256 L[2j+1]: L's octets read as little-endian words are K already (v2's
    ; tables). Each broadcast to the eight lanes of its row for the r-mixes and v1's mashes
    ; (movd reads two words: the second is dropped; at j = 63 it is RC_BUF's, in the frame).
    xor     ecx, ecx
.broadcast:
    movd    xmm0, [rsp + RC_L + 2 * rcx]
    pshuflw xmm0, xmm0, 0
    punpcklqdq xmm0, xmm0
    mov     eax, ecx
    shl     eax, 4
    movdqa  [rsp + RC_KB + rax], xmm0
    inc     ecx
    cmp     ecx, 64
    jb      .broadcast
    mov     rbx, rsp                        ; the frame, for the passes
    lea     r10, [rel rc2_mash_v1]
    HA_CPU_PICK1 HTTPASM_CPU_V2, .v2
    jmp     .picked
.v2:
    lea     r10, [rel rc2_mash_v2]
.picked:
    movq    xmm12, [r12]                    ; the chaining value: the IV
.pass:
    cmp     r14, 64
    jb      .short                          ; fewer than eight blocks left
    movdqu  xmm8, [r13]
    movdqu  xmm9, [r13 + 16]
    movdqu  xmm10, [r13 + 32]
    movdqu  xmm11, [r13 + 48]
    mov     rdi, r15
    call    rc2_decrypt8
    add     r13, 64
    add     r15, 64
    sub     r14, 64
    jnz     .pass
    jmp     .done
.short:
    ; 1 to 7 blocks: copied in after zeros, decrypted with the empty lanes, copied out.
    pxor    xmm0, xmm0
    movdqa  [rsp + RC_BUF], xmm0
    movdqa  [rsp + RC_BUF + 16], xmm0
    movdqa  [rsp + RC_BUF + 32], xmm0
    movdqa  [rsp + RC_BUF + 48], xmm0
    lea     rdi, [rsp + RC_BUF]
    mov     rsi, r13
    mov     rcx, r14
    rep     movsb
    movdqa  xmm8, [rsp + RC_BUF]
    movdqa  xmm9, [rsp + RC_BUF + 16]
    movdqa  xmm10, [rsp + RC_BUF + 32]
    movdqa  xmm11, [rsp + RC_BUF + 48]
    lea     rdi, [rsp + RC_OUT]
    call    rc2_decrypt8
    mov     rdi, r15
    lea     rsi, [rsp + RC_OUT]
    mov     rcx, r14
    rep     movsb
.done:
    ; The frame held the key, its expansion and a pass's plaintext: wiped, 16 octets a step.
    pxor    xmm0, xmm0
    xor     eax, eax
.wipe:
    movdqa  [rsp + rax], xmm0
    add     eax, 16
    cmp     eax, RC_END
    jb      .wipe
    add     rsp, RC_FRAME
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
