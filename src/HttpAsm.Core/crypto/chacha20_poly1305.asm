; =============================================================================
; crypto/chacha20_poly1305.asm - ChaCha20, Poly1305 and their AEAD (RFC 8439) as TLS 1.3
; (TLS_CHACHA20_POLY1305_SHA256) and QUIC use them: the C ABI's httpasm_chacha20 (the raw
; cipher; QUIC's header protection takes one block of it, RFC 9001 5.4.4), httpasm_poly1305
; (the one-time authenticator alone), httpasm_chacha20_poly1305_seal and _open.
;
; ChaCha20 (RFC 8439 2.1-2.4) has three versions, chosen once per call:
;   v1 (any x86-64, SSE2): four blocks at once, each XMM register one state word of the four
;      blocks (the "vertical" layout: no shuffles between rounds). Sixteen words and two
;      temporaries are eighteen registers, so two words of the third row wait on the stack,
;      swapped in pairs twice a double round (the arrangement of OpenSSL's ChaCha20_4x, by Andy
;      Polyakov). Rotations by 16 are pshuflw + pshufhw, the others two shifts and an or.
;   v2 (SSSE3): the same, with the rotations by 16 and 8 one pshufb each.
;   v3 (AVX2): eight blocks at once in YMM registers, the same arrangement in VEX form.
;   In every version, work of 128 octets or less (and a last piece that short) goes through two
;   blocks side by side in the "horizontal" layout (a block's four rows in four XMM registers,
;   its diagonals lined up by pshufd between the half rounds): one block's chain of dependent
;   instructions sets its time, which is shorter than a whole step of four or eight blocks.
;
; Poly1305 (RFC 8439 2.5) works on 64-bit limbs: h = h0 + 2^64 h1 + 2^128 h2 (h2 small), the
; clamped r = r0 + 2^64 r1, and s1 = r1 + r1 / 4 (r1 is a multiple of 4), so the products past
; 2^128 fold back as 2^130 = 5 (mod 2^130 - 5) does: h r = h0 r0 + h1 s1 + 2^64 (h0 r1 + h1 r0
; + h2 s1) + 2^128 h2 r0, reduced partially after each block (the part from 2^130 up added back
; times 5) and fully once, at the end. Two versions: mul (v1, v2) and BMI2's mulx (v3: it leaves
; the flags alone and takes r from memory). Both are constant time: mul's latency does not
; depend on its operands on the x86-64 cores this library runs on, and the last reduction
; selects with cmov.
;
; The AEAD (RFC 8439 2.8) interleaves the two ("stitching", as BoringSSL's AVX2 code by Shay
; Gueron and Vlad Krasnov does): during the rounds of each step of four or eight ChaCha20 blocks,
; which keep the vector units busy, Poly1305 hashes blocks of text on the integer units, one
; block after each pair of quarter rounds while blocks are waiting (P_SLOT). seal hashes the
; ciphertext it wrote in earlier steps; open hashes its input ahead of the output it writes. A
; step has room for more blocks than it makes (20 for four ChaCha20 blocks' 16, 40 for eight's
; 32), so the hashing keeps up. The one-time Poly1305 key is ChaCha20's block 0 (RFC 8439 2.6),
; made with block 1 (the first 64 octets' keystream) in the horizontal layout before anything
; else.
;
; Every key, keystream and intermediate value stays in registers and the routines' frames; the
; frames are wiped and the vector registers cleared before each C ABI function returns.
; =============================================================================
default rel
%include "httpasm_core.inc"

section .rodata
align 64
cc_rot16:   db 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13     ; pshufb: each dword
            db 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13     ; rotated left by 16
cc_rot8:    db 3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14     ; ... by 8
            db 3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14
cc_lanes:   dd 0, 1, 2, 3, 4, 5, 6, 7       ; the vertical layouts' block counters, lane by lane
cc_eight:   dd 8, 8, 8, 8, 8, 8, 8, 8       ; the next eight blocks' counters
cc_sigma:   dd 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574   ; "expand 32-byte k" (2.3)
cc_four:    dd 4, 4, 4, 4                   ; the next four blocks' counters
cc_one:     dd 1, 0, 0, 0                   ; a horizontal block's counter + 1 (modulo 2^32)
align 16
cc_iota:    db 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15     ; (10e) each octet's place
align 32
cc_mask26:  times 4 dq 0x3ffffff        ; (10e) a 26-bit limb, in each lane (cp_blocks_avx2)
cc_hibit26: times 4 dq 1 << 24          ; (10e) a block's 2^128 in its top limb (2^128 = 2^(104 + 24))

section .text

; -----------------------------------------------------------------------------
; The AEAD's request (built on the stack by the C ABI functions, read by the drivers).
; -----------------------------------------------------------------------------
CR_NONCE    equ 0           ; the 12-octet nonce
CR_AAD      equ 8
CR_AADLEN   equ 16
CR_IN       equ 24
CR_LEN      equ 32
CR_OUT      equ 40
CR_TAG      equ 48          ; where the driver writes the computed tag (16 octets)
CR_OPEN     equ 56          ; byte: 0 seal (hash the output), 1 open (hash the input)
CR_KEY      equ 64          ; the 32-octet key
CR_SIZE     equ 72

; -----------------------------------------------------------------------------
; Poly1305's area in a frame, addressed from rbp (so routines called from a driver reach it at
; any stack depth). PA_PART must be 16-aligned: the frames place the area so.
; -----------------------------------------------------------------------------
PA_R0       equ 0           ; r's low 64 bits, clamped
PA_R1       equ 8           ; r's high 64 bits, clamped (a multiple of 4)
PA_S1       equ 16          ; r1 + (r1 >> 2) = 5 r1 / 4: h1 r1 2^128 and h2 r1 2^192 folded
PA_S        equ 32          ; s, added to the reduced h for the tag (16 octets)
PA_PART     equ 48          ; a block padded with zeros (16): the last octets, the lengths
PA_END      equ 64          ; the stitched hook's limit: it hashes the block at r12 while below
PA_SRC      equ 72          ; the hashed text: out when sealing, in when opening
PA_LEN      equ 80          ; the text's length
PA_AAD      equ 88          ; the AAD's length
PA_TAG      equ 96          ; where the tag goes
PA_OPEN     equ 104         ; 1 when opening, 0 when sealing (qword)
PA_SIZE     equ 112

; -----------------------------------------------------------------------------
; Frame of the four-block (v1, v2) drivers: 64-aligned below the pushes, the caller's rsp kept.
; -----------------------------------------------------------------------------
C4_IN       equ 0                           ; the input state, each word in all four lanes
                                            ; (word 12: the four blocks' counters)
C4_SLOT     equ C4_IN + 16 * 16             ; x8, x9, x10, x11 while out of registers
C4_KEY      equ C4_SLOT + 4 * 16            ; keystream: a buffered step's 256, cc_hz2's 128
C4_STATE    equ C4_KEY + 256                ; the input state (64), word 12 the next counter
C4_POLY     equ C4_STATE + 64               ; Poly1305's area
C4_OLDSP    equ C4_POLY + PA_SIZE           ; the caller's rsp (the wipe stops below it)
C4_END      equ C4_OLDSP + 8
C4_FRAME    equ (C4_END + 63) & -64

; Frame of the eight-block (v3) drivers, the same way.
C8_IN       equ 0                           ; 16 words x 8 lanes
C8_SLOT     equ C8_IN + 16 * 32             ; x8, x9, x10, x11 while out of registers
C8_W        equ C8_SLOT + 4 * 32            ; x12-x15 while the first half is written out
C8_KEY      equ C8_W + 4 * 32               ; keystream: a buffered step's 512, cc_hz2's 128
C8_STATE    equ C8_KEY + 512                ; the input state (64), word 12 the next counter
C8_POLY     equ C8_STATE + 64               ; Poly1305's area
C8_OLDSP    equ C8_POLY + PA_SIZE
C8_END      equ C8_OLDSP + 8
C8_FRAME    equ (C8_END + 63) & -64

; =============================================================================
; ChaCha20's pieces, SSE: v = 1 (SSE2 only) or 2 (SSSE3's pshufb for the byte rotations).
; =============================================================================

; CC_ROL16 v, x: each dword of x rotated left by 16.
%macro CC_ROL16 2
  %if %1 == 1
    pshuflw     %2, %2, 0xB1
    pshufhw     %2, %2, 0xB1
  %else
    pshufb      %2, [rel cc_rot16]
  %endif
%endmacro

; CC_ROL8 v, x, t: each dword of x rotated left by 8 (v1 through the temporary t).
%macro CC_ROL8 3
  %if %1 == 1
    movdqa      %3, %2
    pslld       %2, 8
    psrld       %3, 24
    por         %2, %3
  %else
    pshufb      %2, [rel cc_rot8]
  %endif
%endmacro

; CC_ROL x, n, t: each dword of x rotated left by n, through the temporary t.
%macro CC_ROL 3
    movdqa      %3, %1
    pslld       %1, %2
    psrld       %3, 32 - %2
    por         %1, %3
%endmacro

; CC4_QR2 v, a1, b1, c1, d1, a2, b2, c2, d2: two quarter rounds (RFC 8439 2.1) side by side,
; each operand one state word of four blocks. Temporaries: xmm14, xmm15.
%macro CC4_QR2 9
    paddd       %2, %3
    paddd       %6, %7
    pxor        %5, %2
    pxor        %9, %6
    CC_ROL16    %1, %5
    CC_ROL16    %1, %9
    paddd       %4, %5
    paddd       %8, %9
    pxor        %3, %4
    pxor        %7, %8
    CC_ROL      %3, 12, xmm14
    CC_ROL      %7, 12, xmm15
    paddd       %2, %3
    paddd       %6, %7
    pxor        %5, %2
    pxor        %9, %6
    CC_ROL8     %1, %5, xmm14
    CC_ROL8     %1, %9, xmm15
    paddd       %4, %5
    paddd       %8, %9
    pxor        %3, %4
    pxor        %7, %8
    CC_ROL      %3, 7, xmm14
    CC_ROL      %7, 7, xmm15
%endmacro

; CC4_TRANSPOSE a, b, c, d, t0, t1: four words of four blocks (lane j = block j) turned into
; four blocks' rows: block 0 in a, block 1 in b, block 2 in t0, block 3 in d (c and t1 are
; left as scratch).
%macro CC4_TRANSPOSE 6
    movdqa      %5, %1
    punpckldq   %1, %2                      ; a0 b0 a1 b1
    punpckhdq   %5, %2                      ; a2 b2 a3 b3
    movdqa      %6, %3
    punpckldq   %3, %4                      ; c0 d0 c1 d1
    punpckhdq   %6, %4                      ; c2 d2 c3 d3
    movdqa      %2, %1
    punpcklqdq  %1, %3                      ; block 0
    punpckhqdq  %2, %3                      ; block 1
    movdqa      %4, %5
    punpcklqdq  %5, %6                      ; block 2
    punpckhqdq  %4, %6                      ; block 3
%endmacro

; CC4_PUT mode, off, r0, r1, r2, r3, t: the rows of blocks 0-3 for octets off..off+15 of each.
; mode 0: xored with the input at r13 + rbx into the output at r14 + rbx (each row read before
; it is written, so out may be in); mode 1: into C4_KEY.
%macro CC4_PUT 7
  %if %1 == 0
    movdqu      %7, [r13 + rbx + %2]
    pxor        %3, %7
    movdqu      [r14 + rbx + %2], %3
    movdqu      %7, [r13 + rbx + 64 + %2]
    pxor        %4, %7
    movdqu      [r14 + rbx + 64 + %2], %4
    movdqu      %7, [r13 + rbx + 128 + %2]
    pxor        %5, %7
    movdqu      [r14 + rbx + 128 + %2], %5
    movdqu      %7, [r13 + rbx + 192 + %2]
    pxor        %6, %7
    movdqu      [r14 + rbx + 192 + %2], %6
  %else
    movdqa      [rsp + C4_KEY + %2], %3
    movdqa      [rsp + C4_KEY + 64 + %2], %4
    movdqa      [rsp + C4_KEY + 128 + %2], %5
    movdqa      [rsp + C4_KEY + 192 + %2], %6
  %endif
%endmacro

; CC4_BROADCAST: C4_IN from C4_STATE: each word in all four lanes, word 12 the four counters
; (c, c + 1, c + 2, c + 3 modulo 2^32).
%macro CC4_BROADCAST 0
  %assign w 0
  %rep 16
    movd        xmm0, [rsp + C4_STATE + 4 * w]
    pshufd      xmm0, xmm0, 0
    %if w == 12
    paddd       xmm0, [rel cc_lanes]
    %endif
    movdqa      [rsp + C4_IN + 16 * w], xmm0
    %assign w w + 1
  %endrep
%endmacro

; CC4_ROUNDS v, poly: ChaCha20's twenty rounds (RFC 8439 2.3) on the four blocks whose input
; state is C4_IN, each word's four lanes in one XMM register. After it, words 0-7 are in
; xmm0-xmm7, words 8 and 9 in xmm8 and xmm9, words 10 and 11 in C4_SLOT + 32 and + 48, words
; 12-15 in xmm10-xmm13 - the input not yet added back. poly 1: Poly1305 hashes blocks of its
; backlog between the quarter rounds (P_SLOT, mul). CC4_STEP's first half; ha_chacha20_masks
; (QUIC's header protection, M4) takes the rounds alone, its lanes four different blocks.
; Clobbers ecx, xmm0-xmm15, the flags, and with poly rax, rdx, rsi, rdi, r11, r12, r8-r10.
%macro CC4_ROUNDS 2
    movdqa      xmm0, [rsp + C4_IN + 0 * 16]
    movdqa      xmm1, [rsp + C4_IN + 1 * 16]
    movdqa      xmm2, [rsp + C4_IN + 2 * 16]
    movdqa      xmm3, [rsp + C4_IN + 3 * 16]
    movdqa      xmm4, [rsp + C4_IN + 4 * 16]
    movdqa      xmm5, [rsp + C4_IN + 5 * 16]
    movdqa      xmm6, [rsp + C4_IN + 6 * 16]
    movdqa      xmm7, [rsp + C4_IN + 7 * 16]
    movdqa      xmm8, [rsp + C4_IN + 10 * 16]
    movdqa      xmm9, [rsp + C4_IN + 11 * 16]
    movdqa      [rsp + C4_SLOT + 32], xmm8  ; x10 and x11 start out of registers
    movdqa      [rsp + C4_SLOT + 48], xmm9
    movdqa      xmm8, [rsp + C4_IN + 8 * 16]
    movdqa      xmm9, [rsp + C4_IN + 9 * 16]
    movdqa      xmm10, [rsp + C4_IN + 12 * 16]
    movdqa      xmm11, [rsp + C4_IN + 13 * 16]
    movdqa      xmm12, [rsp + C4_IN + 14 * 16]
    movdqa      xmm13, [rsp + C4_IN + 15 * 16]
    mov         ecx, 10
%%double:
    CC4_QR2     %1, xmm0, xmm4, xmm8, xmm10, xmm1, xmm5, xmm9, xmm11     ; columns 0 and 1
  %if %2
    P_SLOT      0
  %endif
    movdqa      [rsp + C4_SLOT + 0], xmm8   ; x8, x9 out; x10, x11 in
    movdqa      [rsp + C4_SLOT + 16], xmm9
    movdqa      xmm8, [rsp + C4_SLOT + 32]
    movdqa      xmm9, [rsp + C4_SLOT + 48]
    CC4_QR2     %1, xmm2, xmm6, xmm8, xmm12, xmm3, xmm7, xmm9, xmm13     ; columns 2 and 3
    CC4_QR2     %1, xmm0, xmm5, xmm8, xmm13, xmm1, xmm6, xmm9, xmm10     ; diagonals 0 5 10 15
  %if %2                                                                ; and 1 6 11 12
    P_SLOT      0
  %endif
    movdqa      [rsp + C4_SLOT + 32], xmm8  ; x10, x11 out; x8, x9 in
    movdqa      [rsp + C4_SLOT + 48], xmm9
    movdqa      xmm8, [rsp + C4_SLOT + 0]
    movdqa      xmm9, [rsp + C4_SLOT + 16]
    CC4_QR2     %1, xmm2, xmm7, xmm8, xmm11, xmm3, xmm4, xmm9, xmm12     ; diagonals 2 7 8 13
    dec         ecx                                                     ; and 3 4 9 14
    jnz         %%double
%endmacro

; CC4_STEP v, mode, poly: four blocks of keystream from the counters in C4_IN's word 12, then the
; counters advanced by four (in C4_IN and C4_STATE). mode as CC4_PUT's. poly 1: Poly1305 hashes
; blocks of its backlog between the quarter rounds (P_SLOT, mul: v1 and v2 do not assume BMI2).
; Clobbers ecx, xmm0-xmm15, the flags, and with poly rax, rdx, rsi, rdi, r11, r12, r8-r10.
%macro CC4_STEP 3
    CC4_ROUNDS  %1, %3
    ; The input added back (RFC 8439 2.3), word group by word group, each group transposed into
    ; the four blocks' rows and put out.
    paddd       xmm0, [rsp + C4_IN + 0 * 16]
    paddd       xmm1, [rsp + C4_IN + 1 * 16]
    paddd       xmm2, [rsp + C4_IN + 2 * 16]
    paddd       xmm3, [rsp + C4_IN + 3 * 16]
    CC4_TRANSPOSE xmm0, xmm1, xmm2, xmm3, xmm14, xmm15
    CC4_PUT     %2, 0, xmm0, xmm1, xmm14, xmm3, xmm15
    paddd       xmm4, [rsp + C4_IN + 4 * 16]
    paddd       xmm5, [rsp + C4_IN + 5 * 16]
    paddd       xmm6, [rsp + C4_IN + 6 * 16]
    paddd       xmm7, [rsp + C4_IN + 7 * 16]
    CC4_TRANSPOSE xmm4, xmm5, xmm6, xmm7, xmm14, xmm15
    CC4_PUT     %2, 16, xmm4, xmm5, xmm14, xmm7, xmm15
    movdqa      xmm0, [rsp + C4_SLOT + 32]
    movdqa      xmm1, [rsp + C4_SLOT + 48]
    paddd       xmm8, [rsp + C4_IN + 8 * 16]
    paddd       xmm9, [rsp + C4_IN + 9 * 16]
    paddd       xmm0, [rsp + C4_IN + 10 * 16]
    paddd       xmm1, [rsp + C4_IN + 11 * 16]
    CC4_TRANSPOSE xmm8, xmm9, xmm0, xmm1, xmm14, xmm15
    CC4_PUT     %2, 32, xmm8, xmm9, xmm14, xmm1, xmm15
    paddd       xmm10, [rsp + C4_IN + 12 * 16]
    paddd       xmm11, [rsp + C4_IN + 13 * 16]
    paddd       xmm12, [rsp + C4_IN + 14 * 16]
    paddd       xmm13, [rsp + C4_IN + 15 * 16]
    CC4_TRANSPOSE xmm10, xmm11, xmm12, xmm13, xmm14, xmm15
    CC4_PUT     %2, 48, xmm10, xmm11, xmm14, xmm13, xmm15
    movdqa      xmm0, [rsp + C4_IN + 12 * 16]
    paddd       xmm0, [rel cc_four]
    movdqa      [rsp + C4_IN + 12 * 16], xmm0
    add         dword [rsp + C4_STATE + 48], 4
%endmacro

; CC_HZ_QR2 v: a column round of two blocks in the horizontal layout (block A's rows in
; xmm0-xmm3, block B's in xmm4-xmm7: its four quarter rounds at once, one per lane), the two
; blocks interleaved. Diagonalized rows (pshufd) make the same code a diagonal round.
; Temporaries: xmm8, xmm9.
%macro CC_HZ_QR2 1
    paddd       xmm0, xmm1
    paddd       xmm4, xmm5
    pxor        xmm3, xmm0
    pxor        xmm7, xmm4
    CC_ROL16    %1, xmm3
    CC_ROL16    %1, xmm7
    paddd       xmm2, xmm3
    paddd       xmm6, xmm7
    pxor        xmm1, xmm2
    pxor        xmm5, xmm6
    CC_ROL      xmm1, 12, xmm8
    CC_ROL      xmm5, 12, xmm9
    paddd       xmm0, xmm1
    paddd       xmm4, xmm5
    pxor        xmm3, xmm0
    pxor        xmm7, xmm4
    CC_ROL8     %1, xmm3, xmm8
    CC_ROL8     %1, xmm7, xmm9
    paddd       xmm2, xmm3
    paddd       xmm6, xmm7
    pxor        xmm1, xmm2
    pxor        xmm5, xmm6
    CC_ROL      xmm1, 7, xmm8
    CC_ROL      xmm5, 7, xmm9
%endmacro

; CC_CLEAR_XMM: every XMM register zeroed (legacy SSE: the upper halves must already be clean,
; as after vzeroupper).
%macro CC_CLEAR_XMM 0
  %assign x 0
  %rep 16
    pxor        xmm%[x], xmm%[x]
    %assign x x + 1
  %endrep
%endmacro

; CC_WIPE_RANGE from, to: the frame's octets from..to zeroed (offsets from rsp, multiples of 16,
; from below to). A path wipes what it wrote, no more: a short record's driver wrote 300 octets
; of its frame, and wiping all 1,440 of v3's would be a quarter of its time.
; Clobbers eax, xmm0 and the flags.
%macro CC_WIPE_RANGE 2
    pxor        xmm0, xmm0
    mov         eax, %1
%%wipe:
    movdqa      [rsp + rax], xmm0
    add         eax, 16
    cmp         eax, %2
    jb          %%wipe
%endmacro

; CC_WIPE_USED length, limit, key, state, end: the frame's secrets wiped, then every XMM
; register. When the qword at rsp + length (the call's length) is at most limit (the length the
; driver's short path takes: 128 for the raw cipher, 64 for the AEAD), only what that path
; writes: the keystream at key (128 octets) and state..end (the input state and Poly1305's area);
; otherwise the whole frame below end. Clobbers eax, xmm0-xmm15 and the flags.
%macro CC_WIPE_USED 5
    cmp         qword [rsp + %1], %2
    ja          %%all
    CC_WIPE_RANGE %3, %3 + 128
    CC_WIPE_RANGE %4, %5
    jmp         %%clear
%%all:
    CC_WIPE_RANGE 0, %5
%%clear:
    CC_CLEAR_XMM
%endmacro

; =============================================================================
; ChaCha20's pieces, AVX2 (v3): the same arrangement on eight blocks in YMM registers.
; =============================================================================

; CC_VROL x, n, t: each dword of x rotated left by n, through the temporary t.
%macro CC_VROL 3
    vpslld      %3, %1, %2
    vpsrld      %1, %1, 32 - %2
    vpor        %1, %1, %3
%endmacro

; CC8_QR2 a1, b1, c1, d1, a2, b2, c2, d2: two quarter rounds side by side on eight blocks.
; Temporaries: ymm14, ymm15.
%macro CC8_QR2 8
    vpaddd      %1, %1, %2
    vpaddd      %5, %5, %6
    vpxor       %4, %4, %1
    vpxor       %8, %8, %5
    vpshufb     %4, %4, [rel cc_rot16]
    vpshufb     %8, %8, [rel cc_rot16]
    vpaddd      %3, %3, %4
    vpaddd      %7, %7, %8
    vpxor       %2, %2, %3
    vpxor       %6, %6, %7
    CC_VROL     %2, 12, ymm14
    CC_VROL     %6, 12, ymm15
    vpaddd      %1, %1, %2
    vpaddd      %5, %5, %6
    vpxor       %4, %4, %1
    vpxor       %8, %8, %5
    vpshufb     %4, %4, [rel cc_rot8]
    vpshufb     %8, %8, [rel cc_rot8]
    vpaddd      %3, %3, %4
    vpaddd      %7, %7, %8
    vpxor       %2, %2, %3
    vpxor       %6, %6, %7
    CC_VROL     %2, 7, ymm14
    CC_VROL     %6, 7, ymm15
%endmacro

; CC8_TRANSPOSE a, b, c, d, t0, t1, t2, t3: four words of eight blocks turned into rows within
; each 128-bit lane: a = blocks 0 | 4, b = 1 | 5, c = 2 | 6, d = 3 | 7 (low lane | high lane).
%macro CC8_TRANSPOSE 8
    vpunpckldq  %5, %1, %2
    vpunpckhdq  %6, %1, %2
    vpunpckldq  %7, %3, %4
    vpunpckhdq  %8, %3, %4
    vpunpcklqdq %1, %5, %7
    vpunpckhqdq %2, %5, %7
    vpunpcklqdq %3, %6, %8
    vpunpckhqdq %4, %6, %8
%endmacro

; CC8_PUT1 mode, off, j, a, b: octets off..off+31 of blocks j and j + 4, from the rows a (the
; group of octets off..off+15) and b (off+16..off+31). mode 0: xored with the input at r13 + rbx
; into the output at r14 + rbx (each piece read before it is written: out may be in); mode 1:
; into C8_KEY. Clobbers ymm8, ymm9.
%macro CC8_PUT1 5
    vperm2i128  ymm8, %4, %5, 0x20
    vperm2i128  ymm9, %4, %5, 0x31
  %if %1 == 0
    vpxor       ymm8, ymm8, [r13 + rbx + 64 * %3 + %2]
    vmovdqu     [r14 + rbx + 64 * %3 + %2], ymm8
    vpxor       ymm9, ymm9, [r13 + rbx + 64 * (%3 + 4) + %2]
    vmovdqu     [r14 + rbx + 64 * (%3 + 4) + %2], ymm9
  %else
    vmovdqu     [rsp + C8_KEY + 64 * %3 + %2], ymm8
    vmovdqu     [rsp + C8_KEY + 64 * (%3 + 4) + %2], ymm9
  %endif
%endmacro

; CC8_BROADCAST: C8_IN from C8_STATE: each word in all eight lanes, word 12 the eight counters.
%macro CC8_BROADCAST 0
  %assign w 0
  %rep 16
    vpbroadcastd ymm0, [rsp + C8_STATE + 4 * w]
    %if w == 12
    vpaddd      ymm0, ymm0, [rel cc_lanes]
    %endif
    vmovdqu     [rsp + C8_IN + 32 * w], ymm0
    %assign w w + 1
  %endrep
%endmacro

; CC8_ROUNDS poly: ChaCha20's twenty rounds on the eight blocks whose input state is C8_IN, each
; word's eight lanes in one YMM register. After it, words 0-7 are in ymm0-ymm7, words 8 and 9 in
; ymm8 and ymm9, words 10 and 11 in C8_SLOT + 64 and + 96, words 12-15 in ymm10-ymm13 - the
; input not yet added back. poly 1: Poly1305 (mulx) hashes blocks of its backlog after each pair
; of quarter rounds (P_SLOT). CC8_STEP's first half; ha_chacha20_masks takes the rounds alone.
; Clobbers ecx, ymm0-ymm15, the flags, and with poly rax, rdx, rsi, rdi, r11, r12, r8-r10.
%macro CC8_ROUNDS 1
    vmovdqu     ymm0, [rsp + C8_IN + 0 * 32]
    vmovdqu     ymm1, [rsp + C8_IN + 1 * 32]
    vmovdqu     ymm2, [rsp + C8_IN + 2 * 32]
    vmovdqu     ymm3, [rsp + C8_IN + 3 * 32]
    vmovdqu     ymm4, [rsp + C8_IN + 4 * 32]
    vmovdqu     ymm5, [rsp + C8_IN + 5 * 32]
    vmovdqu     ymm6, [rsp + C8_IN + 6 * 32]
    vmovdqu     ymm7, [rsp + C8_IN + 7 * 32]
    vmovdqu     ymm8, [rsp + C8_IN + 10 * 32]
    vmovdqu     ymm9, [rsp + C8_IN + 11 * 32]
    vmovdqu     [rsp + C8_SLOT + 64], ymm8  ; x10 and x11 start out of registers
    vmovdqu     [rsp + C8_SLOT + 96], ymm9
    vmovdqu     ymm8, [rsp + C8_IN + 8 * 32]
    vmovdqu     ymm9, [rsp + C8_IN + 9 * 32]
    vmovdqu     ymm10, [rsp + C8_IN + 12 * 32]
    vmovdqu     ymm11, [rsp + C8_IN + 13 * 32]
    vmovdqu     ymm12, [rsp + C8_IN + 14 * 32]
    vmovdqu     ymm13, [rsp + C8_IN + 15 * 32]
    mov         ecx, 10
%%double:
    CC8_QR2     ymm0, ymm4, ymm8, ymm10, ymm1, ymm5, ymm9, ymm11     ; columns 0 and 1
  %if %1
    P_SLOT      1
  %endif
    vmovdqu     [rsp + C8_SLOT + 0], ymm8   ; x8, x9 out; x10, x11 in
    vmovdqu     [rsp + C8_SLOT + 32], ymm9
    vmovdqu     ymm8, [rsp + C8_SLOT + 64]
    vmovdqu     ymm9, [rsp + C8_SLOT + 96]
    CC8_QR2     ymm2, ymm6, ymm8, ymm12, ymm3, ymm7, ymm9, ymm13     ; columns 2 and 3
  %if %1
    P_SLOT      1
  %endif
    CC8_QR2     ymm0, ymm5, ymm8, ymm13, ymm1, ymm6, ymm9, ymm10     ; diagonals 0 5 10 15
  %if %1                                                            ; and 1 6 11 12
    P_SLOT      1
  %endif
    vmovdqu     [rsp + C8_SLOT + 64], ymm8  ; x10, x11 out; x8, x9 in
    vmovdqu     [rsp + C8_SLOT + 96], ymm9
    vmovdqu     ymm8, [rsp + C8_SLOT + 0]
    vmovdqu     ymm9, [rsp + C8_SLOT + 32]
    CC8_QR2     ymm2, ymm7, ymm8, ymm11, ymm3, ymm4, ymm9, ymm12     ; diagonals 2 7 8 13
  %if %1                                                            ; and 3 4 9 14
    P_SLOT      1
  %endif
    dec         ecx
    jnz         %%double
%endmacro

; CC8_STEP mode, poly: eight blocks of keystream from the counters in C8_IN's word 12, then the
; counters advanced by eight. mode 0: xored from r13 + rbx into r14 + rbx (512 octets); mode 1:
; into C8_KEY. poly 1: Poly1305 (mulx) hashes blocks of its backlog after each pair of quarter
; rounds (P_SLOT: up to 40 blocks a step). Clobbers ecx, ymm0-ymm15, the flags, and with poly
; rax, rdx, rsi, rdi, r11, r12, r8-r10.
%macro CC8_STEP 2
    CC8_ROUNDS  %2
    ; The input added back; x8, x9 to their slots and x12-x15 to C8_W, freeing ymm8-ymm15 for
    ; the transposes. Octets 0-31 of the eight blocks from words 0-7, then 32-63 from 8-15.
    vpaddd      ymm8, ymm8, [rsp + C8_IN + 8 * 32]
    vpaddd      ymm9, ymm9, [rsp + C8_IN + 9 * 32]
    vmovdqu     [rsp + C8_SLOT + 0], ymm8
    vmovdqu     [rsp + C8_SLOT + 32], ymm9
    vpaddd      ymm10, ymm10, [rsp + C8_IN + 12 * 32]
    vpaddd      ymm11, ymm11, [rsp + C8_IN + 13 * 32]
    vpaddd      ymm12, ymm12, [rsp + C8_IN + 14 * 32]
    vpaddd      ymm13, ymm13, [rsp + C8_IN + 15 * 32]
    vmovdqu     [rsp + C8_W + 0], ymm10
    vmovdqu     [rsp + C8_W + 32], ymm11
    vmovdqu     [rsp + C8_W + 64], ymm12
    vmovdqu     [rsp + C8_W + 96], ymm13
    vpaddd      ymm0, ymm0, [rsp + C8_IN + 0 * 32]
    vpaddd      ymm1, ymm1, [rsp + C8_IN + 1 * 32]
    vpaddd      ymm2, ymm2, [rsp + C8_IN + 2 * 32]
    vpaddd      ymm3, ymm3, [rsp + C8_IN + 3 * 32]
    vpaddd      ymm4, ymm4, [rsp + C8_IN + 4 * 32]
    vpaddd      ymm5, ymm5, [rsp + C8_IN + 5 * 32]
    vpaddd      ymm6, ymm6, [rsp + C8_IN + 6 * 32]
    vpaddd      ymm7, ymm7, [rsp + C8_IN + 7 * 32]
    CC8_TRANSPOSE ymm0, ymm1, ymm2, ymm3, ymm8, ymm9, ymm10, ymm11
    CC8_TRANSPOSE ymm4, ymm5, ymm6, ymm7, ymm8, ymm9, ymm10, ymm11
    CC8_PUT1    %1, 0, 0, ymm0, ymm4
    CC8_PUT1    %1, 0, 1, ymm1, ymm5
    CC8_PUT1    %1, 0, 2, ymm2, ymm6
    CC8_PUT1    %1, 0, 3, ymm3, ymm7
    vmovdqu     ymm0, [rsp + C8_SLOT + 0]
    vmovdqu     ymm1, [rsp + C8_SLOT + 32]
    vmovdqu     ymm2, [rsp + C8_SLOT + 64]
    vmovdqu     ymm3, [rsp + C8_SLOT + 96]
    vpaddd      ymm2, ymm2, [rsp + C8_IN + 10 * 32]
    vpaddd      ymm3, ymm3, [rsp + C8_IN + 11 * 32]
    vmovdqu     ymm4, [rsp + C8_W + 0]
    vmovdqu     ymm5, [rsp + C8_W + 32]
    vmovdqu     ymm6, [rsp + C8_W + 64]
    vmovdqu     ymm7, [rsp + C8_W + 96]
    CC8_TRANSPOSE ymm0, ymm1, ymm2, ymm3, ymm8, ymm9, ymm10, ymm11
    CC8_TRANSPOSE ymm4, ymm5, ymm6, ymm7, ymm8, ymm9, ymm10, ymm11
    CC8_PUT1    %1, 32, 0, ymm0, ymm4
    CC8_PUT1    %1, 32, 1, ymm1, ymm5
    CC8_PUT1    %1, 32, 2, ymm2, ymm6
    CC8_PUT1    %1, 32, 3, ymm3, ymm7
    vmovdqu     ymm0, [rsp + C8_IN + 12 * 32]
    vpaddd      ymm0, ymm0, [rel cc_eight]
    vmovdqu     [rsp + C8_IN + 12 * 32], ymm0
    add         dword [rsp + C8_STATE + 48], 8
%endmacro

; =============================================================================
; Poly1305's pieces. h in r8 (h0), r9 (h1), r10 (h2); the key in the area at rbp (PA_*).
; =============================================================================

; P_FOLD: the partial reduction of a product: h2 (r10) holds bits 128 and up; bits 130 and up,
; t >> 2, come back at the low end times 5 (2^130 = 5 modulo 2^130 - 5), as 4 (t >> 2) + (t >> 2)
; = (t & ~3) + (t >> 2), and h2 keeps bits 128-129. Clobbers rax, rdx and the flags.
%macro P_FOLD 0
    mov         rax, r10
    mov         rdx, r10
    and         r10, 3
    shr         rdx, 2
    and         rax, -4
    add         rax, rdx
    add         r8, rax
    adc         r9, 0
    adc         r10, 0
%endmacro

; P_BLOCK bmi, p, hibit: h = (h + the 16 octets at p + hibit 2^128) r, partially reduced.
; Bounds: h2 is at most 4 after a block and at most 6 entering the products, r0 and r1 are
; below 2^60 and s1 below 2^61, so h2 s1 fits 64 bits, the carry word of 2^0 stays below 2^62,
; that of 2^64 below 2^62, and the 2^128 word below 2^64. bmi 1: mulx (BMI2), 0: mul.
; The products land in h's own registers where they can (no moves at the end): in the
; stitched AEAD every scalar instruction here that the scheduler sends to port 0, 1 or 5 takes a
; slot from ChaCha20's vector work, so fewer of them is a faster loop.
; Clobbers rax, rdx, rsi, rdi, r11 and the flags.
%macro P_BLOCK 3
    add         r8, [%2]
    adc         r9, [%2 + 8]
    adc         r10, %3
  %if %1
    ; The products in the order that readies the 2^0 word's carry first (it feeds 2^64, which
    ; feeds 2^128 and the reduction: the chain that sets a block's latency).
    mov         rdx, r8                     ; h0 (r8 is free once rdx holds it)
    mulx        rsi, r8, [rbp + PA_R0]      ; h0 r0: rsi:r8
    mulx        r11, rax, [rbp + PA_R1]     ; h0 r1: r11:rax
    mov         rdx, r9                     ; h1
    mulx        rdi, r9, [rbp + PA_S1]      ; h1 s1: rdi:r9
    add         r8, r9
    adc         rsi, rdi                    ; 2^0: rsi:r8 = h0 r0 + h1 s1
    mulx        rdi, r9, [rbp + PA_R0]      ; h1 r0: rdi:r9
    add         r9, rax
    adc         r11, rdi                    ; 2^64: r11:r9 = h0 r1 + h1 r0
    mov         rdx, r10
    imul        rdx, [rbp + PA_S1]          ; h2 s1 (2^64)
    imul        r10, [rbp + PA_R0]          ; h2 r0 (2^128)
    add         r9, rdx
    adc         r11, 0
    add         r9, rsi                     ; + the carry word of 2^0
    adc         r11, 0
    add         r10, r11                    ; 2^128: h2 r0 + the carry word of 2^64
  %else
    mov         rax, [rbp + PA_R0]
    mul         r8                          ; h0 r0
    mov         rsi, rax
    mov         rdi, rdx
    mov         rax, [rbp + PA_R1]
    mul         r8                          ; h0 r1
    mov         r8, rax
    mov         r11, rdx
    mov         rax, [rbp + PA_S1]
    mul         r9                          ; h1 s1
    add         rsi, rax
    adc         rdi, rdx                    ; 2^0: rdi:rsi = h0 r0 + h1 s1
    mov         rax, [rbp + PA_R0]
    mul         r9                          ; h1 r0
    add         r8, rax
    adc         r11, rdx                    ; 2^64: r11:r8 = h0 r1 + h1 r0
    mov         rax, r10
    imul        rax, [rbp + PA_S1]          ; h2 s1 (2^64)
    imul        r10, [rbp + PA_R0]          ; h2 r0 (2^128)
    add         r8, rax
    adc         r11, 0
    add         r8, rdi                     ; + the carry word of 2^0
    adc         r11, 0
    add         r10, r11                    ; 2^128: h2 r0 + the carry word of 2^64
    mov         r9, r8
    mov         r8, rsi
  %endif
    ; The partial reduction: bits 130 and up of h, times 5, back into its low end.
    P_FOLD
%endmacro

; P_KEY p: the one-time key from the 32 octets at p: r clamped (RFC 8439 2.5: the top four bits
; of r's every 32-bit word and the low two of words 1-3 cleared), s1, s; h = 0.
; Clobbers rax, rdx and the flags.
%macro P_KEY 1
    mov         rax, 0x0ffffffc0fffffff
    and         rax, [%1]
    mov         rdx, 0x0ffffffc0ffffffc
    and         rdx, [%1 + 8]
    mov         [rbp + PA_R0], rax
    mov         [rbp + PA_R1], rdx
    mov         rax, rdx
    shr         rax, 2
    add         rax, rdx
    mov         [rbp + PA_S1], rax
    mov         rax, [%1 + 16]
    mov         rdx, [%1 + 24]
    mov         [rbp + PA_S], rax
    mov         [rbp + PA_S + 8], rdx
    xor         r8d, r8d
    xor         r9d, r9d
    xor         r10d, r10d
%endmacro

; P_FINAL p: the tag into the 16 octets at p: h fully reduced (h is below 2 (2^130 - 5) after a
; partial reduction, so one conditional subtraction does it: h + 5 reaches 2^130 exactly when
; h >= 2^130 - 5, and then its low 128 bits are h - p's; selected with cmov), plus s, modulo
; 2^128. Clobbers rax, rdx, r8-r10 and the flags.
%macro P_FINAL 1
    mov         rax, r8
    mov         rdx, r9
    add         rax, 5
    adc         rdx, 0
    adc         r10, 0
    shr         r10, 2
    cmovnz      r8, rax
    cmovnz      r9, rdx
    add         r8, [rbp + PA_S]
    adc         r9, [rbp + PA_S + 8]
    mov         [%1], r8
    mov         [%1 + 8], r9
%endmacro

; P_SLOT bmi: the stitched hook: one block of Poly1305's backlog, the one at r12, hashed when
; r12 is below the area's PA_END (seal: the end of the ciphertext written; open: the end of the
; input's whole blocks), r12 advanced. Clobbers rax, rdx, rsi, rdi, r11 and the flags.
%macro P_SLOT 1
    cmp         r12, [rbp + PA_END]
    jae         %%skip
    P_BLOCK     %1, r12, 1
    add         r12, 16
%%skip:
%endmacro

; P_LENGTHS bmi: the AEAD's last block, le64(AAD length) || le64(text length), through h.
; Clobbers rax, rdx, rsi, rdi, r11, r12 and the flags.
%macro P_LENGTHS 1
    mov         rax, [rbp + PA_AAD]
    mov         [rbp + PA_PART], rax
    mov         rax, [rbp + PA_LEN]
    mov         [rbp + PA_PART + 8], rax
    lea         r12, [rbp + PA_PART]
    P_BLOCK     %1, r12, 1
%endmacro

; -----------------------------------------------------------------------------
; cp_blocks_vN: h through rcx whole blocks at r12 (each with 2^128), r12 advanced past them.
;   In: rbp = the Poly1305 area, r8-r10 = h. Clobbers rax, rcx, rdx, rsi, rdi, r11, the flags.
; cp_rest_vN: the rest of the text through h: its whole blocks from r12 up, then its last octets
; (if the length is not a multiple of 16) padded with zeros to a block (RFC 8439 2.8's pad16).
;   In: rbp = the area (PA_SRC, PA_LEN set), r12 = the next block (on the text's block grid, at
;   most at the end of its whole blocks), r8-r10 = h. Clobbers rax, rcx, rdx, rsi, rdi, r11,
;   r12, xmm0, the flags. Called once per AEAD, after (seal) or before (open) the last output.
; -----------------------------------------------------------------------------
%macro CP_ROUTINES 2    ; version (1 or 3), bmi
align 16
cp_blocks_v%1:
    test        rcx, rcx
    jz          .done
.block:
    P_BLOCK     %2, r12, 1
    add         r12, 16
    dec         rcx
    jnz         .block
.done:
    ret

align 16
cp_rest_v%1:
    mov         rcx, [rbp + PA_LEN]
    and         rcx, -16
    add         rcx, [rbp + PA_SRC]         ; the end of the text's whole blocks
    sub         rcx, r12
    shr         rcx, 4
    call        cp_blocks_v%1
    mov         rcx, [rbp + PA_LEN]
    and         ecx, 15
    jz          .done
    pxor        xmm0, xmm0
    movdqa      [rbp + PA_PART], xmm0
    lea         rdi, [rbp + PA_PART]
    mov         rsi, r12                    ; the last octets
    call        ha_copy_short
    lea         r12, [rbp + PA_PART]
    P_BLOCK     %2, r12, 1
.done:
    ret
%endmacro

CP_ROUTINES 1, 0
CP_ROUTINES 3, 1

; -----------------------------------------------------------------------------
; cc_hz2_vN (v = 1, 2): two consecutive blocks of keystream, counters c and c + 1 (modulo 2^32),
; in the horizontal layout.
;   In: rdi = the input state (64 octets: sigma, key, counter c, nonce), rsi = the output
;   (128 octets, 16-aligned). Clobbers ecx, xmm0-xmm11, the flags. Legacy SSE: a v3 caller
;   cleans the YMM upper halves first.
; -----------------------------------------------------------------------------
%macro CC_HZ2_ROUTINE 1
align 16
cc_hz2_v%1:
    movdqu      xmm0, [rdi]
    movdqu      xmm1, [rdi + 16]
    movdqu      xmm2, [rdi + 32]
    movdqu      xmm3, [rdi + 48]
    movdqa      xmm4, xmm0
    movdqa      xmm5, xmm1
    movdqa      xmm6, xmm2
    movdqa      xmm7, xmm3
    paddd       xmm7, [rel cc_one]
    mov         ecx, 10
.double:
    CC_HZ_QR2   %1
    pshufd      xmm1, xmm1, 0x39            ; rows 1-3 turned left by 1, 2, 3 words: the
    pshufd      xmm5, xmm5, 0x39            ; diagonals line up as columns
    pshufd      xmm2, xmm2, 0x4E
    pshufd      xmm6, xmm6, 0x4E
    pshufd      xmm3, xmm3, 0x93
    pshufd      xmm7, xmm7, 0x93
    CC_HZ_QR2   %1
    pshufd      xmm1, xmm1, 0x93            ; and back
    pshufd      xmm5, xmm5, 0x93
    pshufd      xmm2, xmm2, 0x4E
    pshufd      xmm6, xmm6, 0x4E
    pshufd      xmm3, xmm3, 0x39
    pshufd      xmm7, xmm7, 0x39
    dec         ecx
    jnz         .double
    movdqu      xmm8, [rdi]
    movdqu      xmm9, [rdi + 16]
    movdqu      xmm10, [rdi + 32]
    movdqu      xmm11, [rdi + 48]
    paddd       xmm0, xmm8
    paddd       xmm4, xmm8
    paddd       xmm1, xmm9
    paddd       xmm5, xmm9
    paddd       xmm2, xmm10
    paddd       xmm6, xmm10
    paddd       xmm3, xmm11
    paddd       xmm11, [rel cc_one]
    paddd       xmm7, xmm11
    movdqa      [rsi], xmm0
    movdqa      [rsi + 16], xmm1
    movdqa      [rsi + 32], xmm2
    movdqa      [rsi + 48], xmm3
    movdqa      [rsi + 64], xmm4
    movdqa      [rsi + 80], xmm5
    movdqa      [rsi + 96], xmm6
    movdqa      [rsi + 112], xmm7
    ret
%endmacro

CC_HZ2_ROUTINE 1
CC_HZ2_ROUTINE 2

; -----------------------------------------------------------------------------
; cc_xor_tail: out[0..rcx) = in[0..rcx) ^ K[0..rcx): sixteen octets at a time, then one at a
; time (each read before its write: out may be in).
;   In: rsi = in, rdi = out, rdx = K (16-aligned), rcx = count. Clobbers rax, rcx, rdx, rsi,
;   rdi, xmm0, the flags. Legacy SSE.
; -----------------------------------------------------------------------------
align 16
cc_xor_tail:
.x16:
    cmp         rcx, 16
    jb          .x1
    movdqu      xmm0, [rsi]
    pxor        xmm0, [rdx]
    movdqu      [rdi], xmm0
    add         rsi, 16
    add         rdi, 16
    add         rdx, 16
    sub         rcx, 16
    jmp         .x16
.x1:
    test        rcx, rcx
    jz          .done
.byte:
    mov         al, [rsi]
    xor         al, [rdx]
    mov         [rdi], al
    inc         rsi
    inc         rdi
    inc         rdx
    dec         rcx
    jnz         .byte
.done:
    ret

; -----------------------------------------------------------------------------
; cc_xor4_vN (v = 1, 2): in[0..length) xored with ChaCha20's keystream into out (out may be in),
; four blocks a step; work of 128 octets or less, and a last piece that short, through
; cc_hz2_vN.
;   In: rdi = the input state (64 octets; word 12 the first block's counter), rsi = in, rdx =
;   out, rcx = length. Keeps rbx, rbp, r12-r15. The frame is wiped and xmm0-xmm15 cleared.
; -----------------------------------------------------------------------------
%macro CC_XOR4_ROUTINE 1
align 16
cc_xor4_v%1:
    push        rbx
    push        r12
    push        r13
    push        r14
    push        r15
    mov         rax, rsp
    and         rsp, -64
    sub         rsp, C4_FRAME
    mov         [rsp + C4_OLDSP], rax
    mov         r13, rsi
    mov         r14, rdx
    mov         r15, rcx
    mov         [rsp + C4_POLY + PA_LEN], rcx   ; (the AEAD's area is free here: the wipe's choice)
    xor         ebx, ebx
    movdqu      xmm0, [rdi]
    movdqu      xmm1, [rdi + 16]
    movdqu      xmm2, [rdi + 32]
    movdqu      xmm3, [rdi + 48]
    movdqa      [rsp + C4_STATE], xmm0
    movdqa      [rsp + C4_STATE + 16], xmm1
    movdqa      [rsp + C4_STATE + 32], xmm2
    movdqa      [rsp + C4_STATE + 48], xmm3
    cmp         r15, 128
    jbe         .last                       ; short: two horizontal blocks do it all
    CC4_BROADCAST
.step:
    cmp         r15, 256
    jb          .tail
    CC4_STEP    %1, 0, 0
    add         rbx, 256
    sub         r15, 256
    jmp         .step
.tail:
    test        r15, r15
    jz          .wipe
    cmp         r15, 128
    jbe         .last
    CC4_STEP    %1, 1, 0
    jmp         .xor
.last:
    lea         rdi, [rsp + C4_STATE]
    lea         rsi, [rsp + C4_KEY]
    call        cc_hz2_v%1
.xor:
    lea         rsi, [r13 + rbx]
    lea         rdi, [r14 + rbx]
    lea         rdx, [rsp + C4_KEY]
    mov         rcx, r15
    call        cc_xor_tail
.wipe:
    CC_WIPE_USED C4_POLY + PA_LEN, 128, C4_KEY, C4_STATE, C4_OLDSP
    mov         rsp, [rsp + C4_OLDSP]
    pop         r15
    pop         r14
    pop         r13
    pop         r12
    pop         rbx
    ret
%endmacro

CC_XOR4_ROUTINE 1
CC_XOR4_ROUTINE 2

; -----------------------------------------------------------------------------
; cc_xor8_v3: cc_xor4's work with AVX2, eight blocks a step; short work and a last piece of 128
; octets or less through cc_hz2_v2 (v3 has SSSE3) after vzeroupper.
;   In, out: as cc_xor4_vN's. Ends with the YMM registers cleared (vzeroupper, then the XMM
;   halves).
; -----------------------------------------------------------------------------
align 16
cc_xor8_v3:
    push        rbx
    push        r12
    push        r13
    push        r14
    push        r15
    mov         rax, rsp
    and         rsp, -64
    sub         rsp, C8_FRAME
    mov         [rsp + C8_OLDSP], rax
    mov         r13, rsi
    mov         r14, rdx
    mov         r15, rcx
    mov         [rsp + C8_POLY + PA_LEN], rcx   ; (the AEAD's area is free here: the wipe's choice)
    xor         ebx, ebx
    movdqu      xmm0, [rdi]
    movdqu      xmm1, [rdi + 16]
    movdqu      xmm2, [rdi + 32]
    movdqu      xmm3, [rdi + 48]
    movdqa      [rsp + C8_STATE], xmm0
    movdqa      [rsp + C8_STATE + 16], xmm1
    movdqa      [rsp + C8_STATE + 32], xmm2
    movdqa      [rsp + C8_STATE + 48], xmm3
    cmp         r15, 128
    jbe         .last
    CC8_BROADCAST
.step:
    cmp         r15, 512
    jb          .tail
    CC8_STEP    0, 0
    add         rbx, 512
    sub         r15, 512
    jmp         .step
.tail:
    vzeroupper                              ; from here on legacy SSE only
    test        r15, r15
    jz          .wipe
    cmp         r15, 128
    jbe         .last
    CC8_STEP    1, 0                        ; (C8_IN is memory: the vzeroupper above left it)
    vzeroupper
    jmp         .xor
.last:
    lea         rdi, [rsp + C8_STATE]
    lea         rsi, [rsp + C8_KEY]
    call        cc_hz2_v2
.xor:
    lea         rsi, [r13 + rbx]
    lea         rdi, [r14 + rbx]
    lea         rdx, [rsp + C8_KEY]
    mov         rcx, r15
    call        cc_xor_tail
.wipe:
    CC_WIPE_USED C8_POLY + PA_LEN, 128, C8_KEY, C8_STATE, C8_OLDSP
    mov         rsp, [rsp + C8_OLDSP]
    pop         r15
    pop         r14
    pop         r13
    pop         r12
    pop         rbx
    ret

; =============================================================================
; The AEAD's drivers.
; =============================================================================

; CP_BEGIN state, key, hz, version: the opening every driver shares: the input state at counter
; 0 from the request (r15), blocks 0 and 1 by cc_hz2_v<hz> into key (128 octets), the one-time
; Poly1305 key from block 0 (RFC 8439 2.6), the request's lengths, pointers and flag into the
; Poly1305 area (rbp), r13 = in, r14 = out, and the AAD hashed with its padding. Then r12 = the
; text's first block (PA_SRC) and rbx = the text's length. Clobbers every caller-saved register.
%macro CP_BEGIN 4
    movdqa      xmm0, [rel cc_sigma]
    movdqa      [rsp + %1], xmm0
    mov         rax, [r15 + CR_KEY]
    movdqu      xmm0, [rax]
    movdqa      [rsp + %1 + 16], xmm0
    movdqu      xmm0, [rax + 16]
    movdqa      [rsp + %1 + 32], xmm0
    mov         rax, [r15 + CR_NONCE]
    mov         dword [rsp + %1 + 48], 0    ; block 0 first
    mov         rdx, [rax]
    mov         [rsp + %1 + 52], rdx
    mov         edx, [rax + 8]
    mov         [rsp + %1 + 60], edx
    lea         rdi, [rsp + %1]
    lea         rsi, [rsp + %2]
    call        cc_hz2_v%3
    P_KEY       rsp + %2
    mov         rax, [r15 + CR_AADLEN]
    mov         [rbp + PA_AAD], rax
    mov         rax, [r15 + CR_LEN]
    mov         [rbp + PA_LEN], rax
    mov         rax, [r15 + CR_TAG]
    mov         [rbp + PA_TAG], rax
    movzx       eax, byte [r15 + CR_OPEN]
    mov         [rbp + PA_OPEN], rax
    mov         r13, [r15 + CR_IN]
    mov         r14, [r15 + CR_OUT]
    mov         rax, r14                    ; seal hashes its output,
    test        byte [r15 + CR_OPEN], 1
    cmovnz      rax, r13                    ; open its input
    mov         [rbp + PA_SRC], rax
    ; The AAD and its pad16 (RFC 8439 2.8).
    mov         r12, [r15 + CR_AAD]
    mov         rcx, [r15 + CR_AADLEN]
    shr         rcx, 4
    call        cp_blocks_v%4
    mov         rcx, [rbp + PA_AAD]
    and         ecx, 15
    jz          %%aad_done
    pxor        xmm0, xmm0
    movdqa      [rbp + PA_PART], xmm0
    lea         rdi, [rbp + PA_PART]
    mov         rsi, r12
    call        ha_copy_short
    lea         r12, [rbp + PA_PART]
    mov         ecx, 1
    call        cp_blocks_v%4
%%aad_done:
    mov         r12, [rbp + PA_SRC]
    mov         rbx, [rbp + PA_LEN]
%endmacro

; CP_FIRST key, version, short: the text's first 64 octets with block 1's keystream (at key +
; 64), when the text is longer (a text of 64 octets or less jumps to short, all of it there).
; open hashes the four blocks before writing over them; afterwards PA_END is the stitched hook's
; limit (seal: the 64 octets written; open: the end of the input's whole blocks), rbx = 64 and
; r15 = the octets left. Clobbers every caller-saved register.
%macro CP_FIRST 3
    cmp         rbx, 64
    jbe         %3
    cmp         qword [rbp + PA_OPEN], 0
    je          %%write
    mov         ecx, 4
    call        cp_blocks_v%2
%%write:
    mov         rsi, r13
    mov         rdi, r14
    lea         rdx, [rsp + %1 + 64]
    mov         ecx, 64
    call        cc_xor_tail
    lea         rax, [r14 + 64]
    mov         rdx, [rbp + PA_LEN]
    and         rdx, -16
    add         rdx, r13
    cmp         qword [rbp + PA_OPEN], 0
    cmovne      rax, rdx
    mov         [rbp + PA_END], rax
    mov         r15, rbx
    sub         r15, 64
    mov         ebx, 64
%endmacro

; CP_SHORT key, version, done: a text of 64 octets or less (rbx = its length) with block 1's
; keystream: open hashes it (pad16 included) before writing, seal after; then jumps to done.
%macro CP_SHORT 3
    cmp         qword [rbp + PA_OPEN], 0
    je          %%seal
    call        cp_rest_v%2
    mov         rsi, r13
    mov         rdi, r14
    lea         rdx, [rsp + %1 + 64]
    mov         rcx, rbx
    call        cc_xor_tail
    jmp         %3
%%seal:
    mov         rsi, r13
    mov         rdi, r14
    lea         rdx, [rsp + %1 + 64]
    mov         rcx, rbx
    call        cc_xor_tail
    call        cp_rest_v%2
    jmp         %3
%endmacro

; CP_FINISH version: the lengths block, the tag to PA_TAG.
%macro CP_FINISH 1
  %if %1 == 3
    P_LENGTHS   1
  %else
    P_LENGTHS   0
  %endif
    mov         rdi, [rbp + PA_TAG]
    P_FINAL     rdi
%endmacro

; -----------------------------------------------------------------------------
; cp_aead4_vN (v = 1, 2): one seal or open with four-block ChaCha20 steps and Poly1305 (mul)
; stitched into them; the tag into the request's CR_TAG.
;   In: rdi = the request. Keeps rbx, rbp, r12-r15. The frame is wiped and xmm0-xmm15 cleared.
; -----------------------------------------------------------------------------
%macro CP_AEAD4_ROUTINE 1
align 16
cp_aead4_v%1:
    push        rbx
    push        rbp
    push        r12
    push        r13
    push        r14
    push        r15
    mov         rax, rsp
    and         rsp, -64
    sub         rsp, C4_FRAME
    mov         [rsp + C4_OLDSP], rax
    lea         rbp, [rsp + C4_POLY]
    mov         r15, rdi
    CP_BEGIN    C4_STATE, C4_KEY, %1, 1
    CP_FIRST    C4_KEY, 1, .short
    mov         dword [rsp + C4_STATE + 48], 2  ; blocks 0 and 1 are spent
    CC4_BROADCAST
.step:
    cmp         r15, 256
    jb          .tail
    CC4_STEP    %1, 0, 1
    add         rbx, 256
    sub         r15, 256
    cmp         qword [rbp + PA_OPEN], 0
    jne         .step
    lea         rax, [r14 + rbx]            ; seal: what is written now may be hashed
    mov         [rbp + PA_END], rax
    jmp         .step
.tail:
    test        r15, r15
    jz          .rest
    CC4_STEP    %1, 1, 1                    ; the last octets' keystream, the hook still hashing
    cmp         qword [rbp + PA_OPEN], 0
    je          .tail_xor
    call        cp_rest_v1                  ; open: all the rest hashed before it is written over
    lea         rsi, [r13 + rbx]
    lea         rdi, [r14 + rbx]
    lea         rdx, [rsp + C4_KEY]
    mov         rcx, r15
    call        cc_xor_tail
    jmp         .finish
.tail_xor:
    lea         rsi, [r13 + rbx]
    lea         rdi, [r14 + rbx]
    lea         rdx, [rsp + C4_KEY]
    mov         rcx, r15
    call        cc_xor_tail
.rest:
    call        cp_rest_v1                  ; seal: the ciphertext not hashed yet (open: none)
    jmp         .finish
.short:
    CP_SHORT    C4_KEY, 1, .finish
.finish:
    CP_FINISH   1
    CC_WIPE_USED C4_POLY + PA_LEN, 64, C4_KEY, C4_STATE, C4_OLDSP
    mov         rsp, [rsp + C4_OLDSP]
    pop         r15
    pop         r14
    pop         r13
    pop         r12
    pop         rbp
    pop         rbx
    ret
%endmacro

CP_AEAD4_ROUTINE 1
CP_AEAD4_ROUTINE 2

; -----------------------------------------------------------------------------
; cp_aead8_v3: one seal or open with eight-block AVX2 ChaCha20 steps and Poly1305 (mulx)
; stitched into them; the tag into the request's CR_TAG.
;   In: rdi = the request. Keeps rbx, rbp, r12-r15. The frame is wiped and the YMM registers
;   cleared (vzeroupper before any legacy SSE, then the XMM halves).
; -----------------------------------------------------------------------------
align 16
cp_aead8_v3:
    push        rbx
    push        rbp
    push        r12
    push        r13
    push        r14
    push        r15
    mov         rax, rsp
    and         rsp, -64
    sub         rsp, C8_FRAME
    mov         [rsp + C8_OLDSP], rax
    lea         rbp, [rsp + C8_POLY]
    mov         r15, rdi
    CP_BEGIN    C8_STATE, C8_KEY, 2, 3
    CP_FIRST    C8_KEY, 3, .short
    mov         dword [rsp + C8_STATE + 48], 2  ; blocks 0 and 1 are spent
    CC8_BROADCAST
.step:
    cmp         r15, 512
    jb          .tail
    CC8_STEP    0, 1
    add         rbx, 512
    sub         r15, 512
    cmp         qword [rbp + PA_OPEN], 0
    jne         .step
    lea         rax, [r14 + rbx]            ; seal: what is written now may be hashed
    mov         [rbp + PA_END], rax
    jmp         .step
.tail:
    test        r15, r15
    jz          .rest
    CC8_STEP    1, 1                        ; the last octets' keystream, the hook still hashing
    vzeroupper                              ; legacy SSE from here on
    cmp         qword [rbp + PA_OPEN], 0
    je          .tail_xor
    call        cp_rest_v3                  ; open: all the rest hashed before it is written over
    lea         rsi, [r13 + rbx]
    lea         rdi, [r14 + rbx]
    lea         rdx, [rsp + C8_KEY]
    mov         rcx, r15
    call        cc_xor_tail
    jmp         .finish
.tail_xor:
    lea         rsi, [r13 + rbx]
    lea         rdi, [r14 + rbx]
    lea         rdx, [rsp + C8_KEY]
    mov         rcx, r15
    call        cc_xor_tail
.rest:
    vzeroupper                              ; (already clean when coming from .tail_xor)
    call        cp_rest_v3                  ; seal: the ciphertext not hashed yet (open: none)
    jmp         .finish
.short:
    CP_SHORT    C8_KEY, 3, .finish
.finish:
    CP_FINISH   3
    CC_WIPE_USED C8_POLY + PA_LEN, 64, C8_KEY, C8_STATE, C8_OLDSP
    mov         rsp, [rsp + C8_OLDSP]
    pop         r15
    pop         r14
    pop         r13
    pop         r12
    pop         rbp
    pop         rbx
    ret

; =============================================================================
; The C ABI.
; =============================================================================

; -----------------------------------------------------------------------------
; void httpasm_chacha20(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12],
;                       const uint8_t *in, size_t length, uint8_t *out)
;   out[0..length) = in[0..length) ^ ChaCha20's keystream from block counter on (RFC 8439 2.4);
;   the counter wraps modulo 2^32 with the nonce unchanged, so more than (2^32 - counter) * 64
;   octets repeat the keystream: the caller keeps below that.
; -----------------------------------------------------------------------------
CH_FRAME    equ 64 + 8                      ; the input state; + 8: rsp aligned for the call

global httpasm_chacha20:function (httpasm_chacha20.end - httpasm_chacha20)
align 16
httpasm_chacha20:
    sub         rsp, CH_FRAME
    movdqa      xmm0, [rel cc_sigma]
    movdqu      [rsp], xmm0
    movdqu      xmm0, [rdi]
    movdqu      [rsp + 16], xmm0
    movdqu      xmm0, [rdi + 16]
    movdqu      [rsp + 32], xmm0
    mov         [rsp + 48], esi
    mov         rax, [rdx]
    mov         [rsp + 52], rax
    mov         eax, [rdx + 8]
    mov         [rsp + 60], eax
    mov         rdi, rsp
    mov         rsi, rcx
    mov         rdx, r9
    mov         rcx, r8
    HA_CPU_PICK1 HTTPASM_CPU_V3, .v3
    HA_CPU_PICK1 HTTPASM_CPU_V2, .v2
    call        cc_xor4_v1
    jmp         .done
.v3:
    call        cc_xor8_v3
    jmp         .done
.v2:
    call        cc_xor4_v2
.done:
    pxor        xmm0, xmm0                  ; the state held the key
    movdqu      [rsp], xmm0
    movdqu      [rsp + 16], xmm0
    movdqu      [rsp + 32], xmm0
    movdqu      [rsp + 48], xmm0
    add         rsp, CH_FRAME
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_poly1305(const uint8_t key[32], const uint8_t *message, size_t length,
;                       uint8_t tag[16])
;   The one-time authenticator of RFC 8439 2.5: a message's last octets (when its length is not
;   a multiple of 16) are padded with 1 and zeros, without 2^128. A key must never authenticate
;   two messages.
; -----------------------------------------------------------------------------
PO_FRAME    equ PA_SIZE + 8                 ; two pushes + 120: rsp aligned, the area 16-aligned

; P_PARTIAL bmi: the raw Poly1305's last octets (PA_LEN & 15 of them, at r12): a block of them,
; a 1 and zeros (RFC 8439 2.5.1), hashed without 2^128.
%macro P_PARTIAL 1
    mov         rcx, [rbp + PA_LEN]
    and         ecx, 15
    jz          %%none
    pxor        xmm0, xmm0
    movdqa      [rbp + PA_PART], xmm0
    lea         rdi, [rbp + PA_PART]
    mov         rsi, r12
    call        ha_copy_short
    mov         byte [rbp + PA_PART + rcx], 1
    lea         r12, [rbp + PA_PART]
    P_BLOCK     %1, r12, 0
%%none:
%endmacro

global httpasm_poly1305:function (httpasm_poly1305.end - httpasm_poly1305)
align 16
httpasm_poly1305:
    push        rbp
    push        r12
    sub         rsp, PO_FRAME
    mov         rbp, rsp
    mov         [rbp + PA_LEN], rdx
    mov         [rbp + PA_TAG], rcx
    P_KEY       rdi
    mov         r12, rsi
    mov         rcx, [rbp + PA_LEN]
    shr         rcx, 4
    HA_CPU_PICK1 HTTPASM_CPU_V3, .v3
    call        cp_blocks_v1
    P_PARTIAL   0
    jmp         .final
.v3:
    call        cp_blocks_v3
    P_PARTIAL   1
.final:
    mov         rdi, [rbp + PA_TAG]
    P_FINAL     rdi
    pxor        xmm0, xmm0                  ; r, s and the padded block wiped
    movdqa      [rbp], xmm0
    movdqa      [rbp + 16], xmm0
    movdqa      [rbp + 32], xmm0
    movdqa      [rbp + 48], xmm0
    add         rsp, PO_FRAME
    pop         r12
    pop         rbp
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_chacha20_poly1305_seal(const uint8_t key[32], const uint8_t nonce[12],
;                                    const uint8_t *aad, size_t aad_length, const uint8_t *in,
;                                    size_t length, uint8_t *out, uint8_t tag[16])
;   Returns 0, or -1 when length exceeds 2^38 - 64 octets (RFC 8439 2.8: ChaCha20's 32-bit block
;   counter, from 1; nothing is written then).
; -----------------------------------------------------------------------------
CS_FRAME    equ CR_SIZE                     ; 72: rsp aligned for the call
CS_ARGS     equ CS_FRAME + 8                ; the caller's stack arguments: out, then tag

global httpasm_chacha20_poly1305_seal:function (httpasm_chacha20_poly1305_seal.end - httpasm_chacha20_poly1305_seal)
align 16
httpasm_chacha20_poly1305_seal:
    mov         rax, 0x3FFFFFFFC0           ; (2^32 - 1) blocks of 64 octets
    cmp         r9, rax
    ja          .refused
    sub         rsp, CS_FRAME
    mov         [rsp + CR_KEY], rdi
    mov         [rsp + CR_NONCE], rsi
    mov         [rsp + CR_AAD], rdx
    mov         [rsp + CR_AADLEN], rcx
    mov         [rsp + CR_IN], r8
    mov         [rsp + CR_LEN], r9
    mov         rax, [rsp + CS_ARGS]
    mov         [rsp + CR_OUT], rax
    mov         rax, [rsp + CS_ARGS + 8]
    mov         [rsp + CR_TAG], rax
    mov         byte [rsp + CR_OPEN], 0
    mov         rdi, rsp
    HA_CPU_PICK1 HTTPASM_CPU_V3, .v3
    HA_CPU_PICK1 HTTPASM_CPU_V2, .v2
    call        cp_aead4_v1
    jmp         .sealed
.v3:
    call        cp_aead8_v3
    jmp         .sealed
.v2:
    call        cp_aead4_v2
.sealed:
    add         rsp, CS_FRAME
    xor         eax, eax
    ret
.refused:
    mov         eax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_chacha20_poly1305_open(const uint8_t key[32], const uint8_t nonce[12],
;                                    const uint8_t *aad, size_t aad_length, const uint8_t *in,
;                                    size_t length, const uint8_t tag[16], uint8_t *out)
;   Decrypts while hashing the input, then compares the computed tag with tag: the sixteen
;   differences or-ed together whatever they are (pcmpeqb, pmovmskb). On a mismatch out[0..length)
;   is zeroed and -1 returned; 0 otherwise. The limit as seal's (nothing written past it).
; -----------------------------------------------------------------------------
CO_TAG      equ CR_SIZE                     ; the computed tag
CO_FRAME    equ CR_SIZE + 16                ; 88: rsp aligned for the call
CO_ARGS     equ CO_FRAME + 8                ; the caller's stack arguments: tag, then out

global httpasm_chacha20_poly1305_open:function (httpasm_chacha20_poly1305_open.end - httpasm_chacha20_poly1305_open)
align 16
httpasm_chacha20_poly1305_open:
    mov         rax, 0x3FFFFFFFC0
    cmp         r9, rax
    ja          .refused
    sub         rsp, CO_FRAME
    mov         [rsp + CR_KEY], rdi
    mov         [rsp + CR_NONCE], rsi
    mov         [rsp + CR_AAD], rdx
    mov         [rsp + CR_AADLEN], rcx
    mov         [rsp + CR_IN], r8
    mov         [rsp + CR_LEN], r9
    mov         rax, [rsp + CO_ARGS + 8]
    mov         [rsp + CR_OUT], rax
    lea         rax, [rsp + CO_TAG]
    mov         [rsp + CR_TAG], rax
    mov         byte [rsp + CR_OPEN], 1
    mov         rdi, rsp
    HA_CPU_PICK1 HTTPASM_CPU_V3, .v3
    HA_CPU_PICK1 HTTPASM_CPU_V2, .v2
    call        cp_aead4_v1
    jmp         .compare
.v3:
    call        cp_aead8_v3
    jmp         .compare
.v2:
    call        cp_aead4_v2
.compare:
    mov         rax, [rsp + CO_ARGS]        ; the tag given
    movdqu      xmm0, [rax]
    movdqu      xmm1, [rsp + CO_TAG]
    pcmpeqb     xmm0, xmm1
    pmovmskb    eax, xmm0
    xor         eax, 0xFFFF                 ; 0 when all sixteen octets matched
    neg         eax                         ; CF: some octet differed
    sbb         eax, eax                    ; the verdict: all ones on a mismatch
    HA_DECLASSIFY rax                       ; (public by design; which octets matched is not)
    pxor        xmm1, xmm1
    movdqu      [rsp + CO_TAG], xmm1        ; the computed tag wiped either way
    test        eax, eax
    jz          .match
    ; A mismatch: no unauthenticated plaintext may stay. (The comparison above took the same
    ; instructions whichever octets differed; this branch only says that some did.)
    mov         rdi, [rsp + CR_OUT]
    mov         rcx, [rsp + CR_LEN]
    xor         eax, eax
    rep         stosb
    add         rsp, CO_FRAME
    mov         eax, -1
    ret
.match:
    add         rsp, CO_FRAME
    xor         eax, eax
    ret
.refused:
    mov         eax, -1
    ret
.end:

; =============================================================================
; QUIC's header protection masks under ChaCha20 (M4 step 2). RFC 9001 5.4.4: a packet's mask is
; the first five octets of ChaCha20's block for counter = its sample's first four octets
; (little-endian) and nonce = the other twelve, under the header protection key - one block per
; packet, each from its own counter and nonce. The vertical layouts above take that unchanged,
; their lanes four or eight packets' blocks (words 12-15 differing lane by lane, where the
; stream cipher's lanes differ only in the counter), and only words 0 and 1 of each block are
; kept. These routines sit after everything else in this file so that adding them moved none of
; the cipher's and the AEAD's code (their machine code was compared byte for byte).
;
; What it buys, measured against httpasm_chacha20 called once a sample (benchmarks/README.md,
; M4 step 2): that call made two blocks in the horizontal layout for five octets and wiped a
; driver's frame. Here one or two samples take two horizontal blocks side by side, each its own
; sample's, and three or more take vertical steps of four (SSE) or eight (AVX2).
; =============================================================================

; CC_MASKS_OUT base, lanes: the masks of a vertical step's blocks, whose words 0 (lane j at rsp +
; base + 4 j) and 1 (at rsp + base + 4 lanes + 4 j) the frame holds with the input added: block
; j's word 0, then the low octet of its word 1 - its first five keystream octets - to r15 + 5 j,
; for each lane j that held a record (min(r14, lanes) of them). Then r12 advances `lanes`
; strides, r14 drops by the masks written and r15 is past them. lanes: 4 or 8 (an address
; scale). Clobbers eax, ecx, edx, the flags.
%macro CC_MASKS_OUT 2
    mov         ecx, %2
    cmp         r14, rcx
    cmovb       rcx, r14                    ; the lanes that held a record (r14 is public)
    xor         edx, edx
%%one:
    mov         eax, [rsp + %1 + 4 * rdx]
    mov         [r15], eax
    mov         al, [rsp + %1 + 4 * %2 + 4 * rdx]
    mov         [r15 + 4], al
    add         r15, 5
    inc         edx
    cmp         edx, ecx
    jb          %%one
    sub         r14, rcx
    lea         r12, [r12 + %2 * r13]       ; (past the last record only when r14 is now 0,
                                            ; and then never read)
%endmacro

; -----------------------------------------------------------------------------
; cc_masks4_vN (v = 1, 2): ha_chacha20_masks's vertical path on SSE - four records a step while
; more than two remain (a step of three leaves its fourth lane's block unused), leaving none,
; one or two for the horizontal pair.
;   In: rbx = the key (32 octets), r12 = the next record, r13 = the stride, r14 = the records
;   left (3 or more), r15 = the next mask. Out: r12, r14 and r15 past the records done.
;   Clobbers rax, rcx, rdx, xmm0-xmm15, the flags. Frame: C4's layout (CC4_ROUNDS reads it),
;   64-aligned below rbp; C4_IN (the key, in all four lanes), C4_SLOT (two words mid-round) and
;   the words kept at C4_KEY are wiped before it returns.
; -----------------------------------------------------------------------------
%macro CC_MASKS4_ROUTINE 1
align 16
cc_masks4_v%1:
    push        rbp
    mov         rbp, rsp
    and         rsp, -64
    sub         rsp, C4_FRAME
    ; Words 0-11 once for every step, each in all four lanes: sigma, then the key's eight words.
  %assign w 0
  %rep 4
    movd        xmm0, [rel cc_sigma + 4 * w]
    pshufd      xmm0, xmm0, 0
    movdqa      [rsp + C4_IN + 16 * w], xmm0
    %assign w w + 1
  %endrep
  %rep 8
    movd        xmm0, [rbx + 4 * (w - 4)]
    pshufd      xmm0, xmm0, 0
    movdqa      [rsp + C4_IN + 16 * w], xmm0
    %assign w w + 1
  %endrep
.step:
    ; Words 12-15: record j's four words in lane j - its rows transposed into columns. Records
    ; 0-2 exist (more than two remain); record 3 only when four do: no octet past the last
    ; record is read, and an absent lane's block (its record zeros) is computed and dropped.
    movdqu      xmm0, [r12]
    lea         rax, [r12 + r13]
    movdqu      xmm1, [rax]
    movdqu      xmm2, [rax + r13]
    pxor        xmm3, xmm3
    cmp         r14, 4
    jb          .three
    lea         rax, [rax + 2 * r13]
    movdqu      xmm3, [rax]
.three:
    CC4_TRANSPOSE xmm0, xmm1, xmm2, xmm3, xmm4, xmm5
    movdqa      [rsp + C4_IN + 12 * 16], xmm0
    movdqa      [rsp + C4_IN + 13 * 16], xmm1
    movdqa      [rsp + C4_IN + 14 * 16], xmm4
    movdqa      [rsp + C4_IN + 15 * 16], xmm3
    CC4_ROUNDS  %1, 0
    paddd       xmm0, [rsp + C4_IN + 0 * 16]    ; words 0 and 1 with the input added back
    paddd       xmm1, [rsp + C4_IN + 1 * 16]    ; (RFC 8439 2.3): the masks' octets
    movdqa      [rsp + C4_KEY], xmm0
    movdqa      [rsp + C4_KEY + 16], xmm1
    CC_MASKS_OUT C4_KEY, 4
    cmp         r14, 2
    ja          .step
    CC_WIPE_RANGE C4_IN, C4_KEY + 32
    mov         rsp, rbp
    pop         rbp
    ret
%endmacro

CC_MASKS4_ROUTINE 1
CC_MASKS4_ROUTINE 2

; -----------------------------------------------------------------------------
; cc_masks8_v3: cc_masks4's work with AVX2, eight records a step while more than two remain (a
; step of three to seven leaves its other lanes' blocks unused). A step of eight costs about
; what one of four does on SSE (the vector units take 256 bits a cycle as they take 128), so
; the masks cost half as much each.
;   In, out: as cc_masks4_vN's. Frame: C8's layout; C8_IN, C8_SLOT and the words kept at C8_KEY
;   are wiped (C8_W, which only CC8_STEP's output half writes, is never touched here). Ends with
;   vzeroupper, the YMM upper halves clean for the caller's legacy SSE.
; -----------------------------------------------------------------------------
align 16
cc_masks8_v3:
    push        rbp
    mov         rbp, rsp
    and         rsp, -64
    sub         rsp, C8_FRAME
  %assign w 0
  %rep 4
    vpbroadcastd ymm0, [rel cc_sigma + 4 * w]
    vmovdqu     [rsp + C8_IN + 32 * w], ymm0
    %assign w w + 1
  %endrep
  %rep 8
    vpbroadcastd ymm0, [rbx + 4 * (w - 4)]
    vmovdqu     [rsp + C8_IN + 32 * w], ymm0
    %assign w w + 1
  %endrep
.step:
    ; Records 0-7 as rows a = 0 | 4, b = 1 | 5, c = 2 | 6, d = 3 | 7 (low | high 128-bit lane),
    ; whose transpose within each 128-bit lane (CC8_TRANSPOSE) puts record j's words in lane j
    ; of words 12-15. Records 0-2 exist; each further one only while that many remain. A VEX
    ; load of 128 bits zeroes the upper half, so absent lanes hold zeros.
    vmovdqu     xmm0, [r12]
    lea         rax, [r12 + r13]
    vmovdqu     xmm1, [rax]
    add         rax, r13
    vmovdqu     xmm2, [rax]
    vpxor       xmm3, xmm3, xmm3
    cmp         r14, 4
    jb          .loaded
    add         rax, r13
    vmovdqu     xmm3, [rax]
    cmp         r14, 5
    jb          .loaded
    add         rax, r13
    vinserti128 ymm0, ymm0, [rax], 1
    cmp         r14, 6
    jb          .loaded
    add         rax, r13
    vinserti128 ymm1, ymm1, [rax], 1
    cmp         r14, 7
    jb          .loaded
    add         rax, r13
    vinserti128 ymm2, ymm2, [rax], 1
    cmp         r14, 8
    jb          .loaded
    add         rax, r13
    vinserti128 ymm3, ymm3, [rax], 1
.loaded:
    CC8_TRANSPOSE ymm0, ymm1, ymm2, ymm3, ymm4, ymm5, ymm6, ymm7
    vmovdqu     [rsp + C8_IN + 12 * 32], ymm0
    vmovdqu     [rsp + C8_IN + 13 * 32], ymm1
    vmovdqu     [rsp + C8_IN + 14 * 32], ymm2
    vmovdqu     [rsp + C8_IN + 15 * 32], ymm3
    CC8_ROUNDS  0
    vpaddd      ymm0, ymm0, [rsp + C8_IN + 0 * 32]
    vpaddd      ymm1, ymm1, [rsp + C8_IN + 1 * 32]
    vmovdqu     [rsp + C8_KEY], ymm0
    vmovdqu     [rsp + C8_KEY + 32], ymm1
    CC_MASKS_OUT C8_KEY, 8
    cmp         r14, 2
    ja          .step
    vzeroupper                              ; legacy SSE from here on (the wipe, the caller)
    CC_WIPE_RANGE C8_IN, C8_W
    CC_WIPE_RANGE C8_KEY, C8_KEY + 64
    mov         rsp, rbp
    pop         rbp
    ret

; -----------------------------------------------------------------------------
; cc_hzm_vN (v = 1, 2): ha_chacha20_masks's last one or two blocks in the horizontal layout,
; side by side as cc_hz2_vN's two are, but each from its own record (cc_hz2's second block is
; the first's counter + 1). One block's chain of dependent instructions sets the time - shorter
; than a vertical step's, which the vector units' throughput sets - so two masks, or one, cost
; less this way than a step whose other lanes go unused.
;   The diagonals are lined up by turning rows 0, 2 and 3 (right by 1, left by 1, by 2), not
;   cc_hz2's rows 1-3: row 1 (b) is the last row a half round finishes (its rotation by 7), and
;   the next half round starts with a += b, so a shuffle of row 1 would add its latency to the
;   chain twenty times a block; rows 0, 2 and 3 finish earlier (a at the half round's seventh
;   step, d at its ninth, c at its tenth), and their shuffles complete while b's rotations run.
;   Lane j then holds b_j with a_(j-1), c_(j+1), d_(j+2): RFC 8439 2.2's diagonals (0 5 10 15,
;   1 6 11 12, 2 7 8 13, 3 4 9 14), each in the lane of its b word.
;   In: rdi = the key (32 octets), rsi = record A, rdx = record B (16 octets each: the counter,
;   little-endian, then the nonce; B may be A). Out: rax = block A's keystream octets 0-7
;   (little-endian: its word 0, then its word 1), rdx = block B's. Clobbers ecx, xmm0-xmm9, the
;   flags. Legacy SSE: a v3 caller runs vzeroupper first. The caller clears the registers.
; -----------------------------------------------------------------------------
%macro CC_HZM_ROUTINE 1
align 16
cc_hzm_v%1:
    movdqa      xmm0, [rel cc_sigma]        ; block A's rows: sigma, the key, its record
    movdqu      xmm1, [rdi]
    movdqu      xmm2, [rdi + 16]
    movdqu      xmm3, [rsi]
    movdqa      xmm4, xmm0                  ; block B's: the same, but its own record
    movdqa      xmm5, xmm1
    movdqa      xmm6, xmm2
    movdqu      xmm7, [rdx]
    mov         ecx, 10
.double:
    CC_HZ_QR2   %1
    pshufd      xmm0, xmm0, 0x93            ; row 0 right by 1 (lane j: a_(j-1)), row 2 left
    pshufd      xmm4, xmm4, 0x93            ; by 1 (c_(j+1)), row 3 by 2 (d_(j+2)); row 1 stays:
    pshufd      xmm2, xmm2, 0x39            ; the diagonals line up as columns, and no shuffle
    pshufd      xmm6, xmm6, 0x39            ; waits on row 1's last rotation
    pshufd      xmm3, xmm3, 0x4E
    pshufd      xmm7, xmm7, 0x4E
    CC_HZ_QR2   %1
    pshufd      xmm0, xmm0, 0x39            ; and back
    pshufd      xmm4, xmm4, 0x39
    pshufd      xmm2, xmm2, 0x93
    pshufd      xmm6, xmm6, 0x93
    pshufd      xmm3, xmm3, 0x4E
    pshufd      xmm7, xmm7, 0x4E
    dec         ecx
    jnz         .double
    paddd       xmm0, [rel cc_sigma]        ; row 0 with the input added: octets 0-15
    paddd       xmm4, [rel cc_sigma]
    movq        rax, xmm0
    movq        rdx, xmm4
    ret
%endmacro

CC_HZM_ROUTINE 1
CC_HZM_ROUTINE 2

; -----------------------------------------------------------------------------
; ha_chacha20_masks: the first five octets of ChaCha20's block (RFC 8439 2.3) for each of
; `count` records - a record being 16 octets: the block counter, little-endian, then the nonce -
; at records + i * stride, into masks[5 i .. 5 i + 5): QUIC's header protection masks under
; ChaCha20 (RFC 9001 5.4.4, the record a packet's sample), for httpasm_quic_hp_masks.
;   Three or more records: vertical steps of four (v1 SSE2, v2 SSSE3) or eight (v3 AVX2) while
;   more than two remain; the last one or two (or a count of one or two): cc_hzm, two
;   horizontal blocks at once. No branch or address depends on a record's content or the key:
;   only on count and the stride, which are public.
;   In: rdi = the key (32 octets), rsi = the records, rdx = the stride, rcx = count, r8 = masks
;   (5 * count octets, overlapping no record). Keeps rbx, rbp, r12-r15 (the C ABI's). Every
;   vector register is cleared before it returns (they held the key and the rounds); the
;   vertical steps' frames are wiped.
; -----------------------------------------------------------------------------
global ha_chacha20_masks:function hidden (ha_chacha20_masks.end - ha_chacha20_masks)
align 16
ha_chacha20_masks:
    push        rbx
    push        r12
    push        r13
    push        r14
    push        r15                         ; five pushes: rsp aligned for the calls
    mov         rbx, rdi
    mov         r12, rsi
    mov         r13, rdx
    mov         r14, rcx
    mov         r15, r8
    cmp         r14, 2
    jbe         .pairs                      ; one or two (or none): the horizontal pair alone
    HA_CPU_PICK1 HTTPASM_CPU_V3, .v3
    HA_CPU_PICK1 HTTPASM_CPU_V2, .v2
    call        cc_masks4_v1
    jmp         .pairs
.v3:
    call        cc_masks8_v3                ; (ends with vzeroupper)
    jmp         .pairs
.v2:
    call        cc_masks4_v2
.pairs:
    test        r14, r14
    jz          .clear
    mov         rdi, rbx
    mov         rsi, r12
    mov         rdx, r12                    ; one left: B repeats A, reading nothing past it
    cmp         r14, 1
    je          .one
    lea         rdx, [r12 + r13]
.one:
    HA_CPU_PICK1 HTTPASM_CPU_V2, .hz2
    call        cc_hzm_v1
    jmp         .store
.hz2:
    call        cc_hzm_v2
.store:
    mov         [r15], eax                  ; A's word 0, then its word 1's low octet
    shr         rax, 32
    mov         [r15 + 4], al
    cmp         r14, 1
    je          .clear
    mov         [r15 + 5], edx              ; B's
    shr         rdx, 32
    mov         [r15 + 9], dl
.clear:
    CC_CLEAR_XMM                            ; (legacy SSE: the upper halves are clean - the
                                            ; v3 step ends with vzeroupper)
    pop         r15
    pop         r14
    pop         r13
    pop         r12
    pop         rbx
    ret
.end:

; =============================================================================
; QUIC's length-oblivious tag check (M4 step 10e, RFC9001-9.5-1): Poly1305's tag of a packet
; whose packet number length is still secret - header protection hid it, and nothing may follow
; it before the tag has verified (RFC 9001 9.5) - checked with every count, address and branch
; independent of it. quic/quic_protect.asm's httpasm_quic_open_ct moves the ciphertext to the
; place the longest number would leave it (ha_quic_ct_move), calls this, and decrypts only after
; a tag that verified, by ChaCha20 alone from counter 1. Placed after everything else in this
; file, as the masks above are: none of the code before it moved.
; =============================================================================

; VC_SAVE: h (r8-r10) kept in the frame before an uncertain block.
%macro VC_SAVE 0
    mov         [rbp + VC_HSAVE], r8
    mov         [rbp + VC_HSAVE + 8], r9
    mov         [rbp + VC_HSAVE + 16], r10
%endmacro

; VC_KEEP: after the uncertain block went through h, h chosen by the mask in rax (all ones: the
; block was there, keep the new h; zero: it was not, take back the saved one) - a select, no
; branch: s decides the mask. Clobbers rdx.
%macro VC_KEEP 0
    mov         rdx, [rbp + VC_HSAVE]
    xor         r8, rdx
    and         r8, rax
    xor         r8, rdx                     ; saved ^ ((new ^ saved) & mask)
    mov         rdx, [rbp + VC_HSAVE + 8]
    xor         r9, rdx
    and         r9, rax
    xor         r9, rdx
    mov         rdx, [rbp + VC_HSAVE + 16]
    xor         r10, rdx
    and         r10, rax
    xor         r10, rdx
%endmacro

; VC_MASKED_BLOCK off: into the area's PA_PART, the 16 associated-data octets at (h0 rounded down
; to 16) + off with those at or past the bound in eax (a signed octet: -2 to 18) zeroed - RFC 8439
; 2.8's pad16 after the associated data's true end (pcmpgtb against each octet's place). The load
; stays in aad[0 .. h0 + 18) (the caller's contract). Clobbers rax, xmm0, xmm1.
%macro VC_MASKED_BLOCK 1
    movd        xmm0, eax
    punpcklbw   xmm0, xmm0
    punpcklwd   xmm0, xmm0
    pshufd      xmm0, xmm0, 0               ; the bound in every octet
    pcmpgtb     xmm0, [rel cc_iota]         ; all ones below it
    mov         rax, r14
    and         rax, -16
    movdqu      xmm1, [r13 + rax + %1]
    pand        xmm1, xmm0
    movdqa      [rbp + PA_PART], xmm1
%endmacro

; VC_FLOW v, bmi: h through the associated data padded, the ciphertext padded and the lengths
; block (RFC 8439 2.8: every block a whole one, with 2^128), the blocks s decides by mask, and the
; tag into the frame's VC_TAG. In: rbp the area (P_KEY done, h = 0), rbx s, r13 the associated
; data, r14 h0, r15 the ciphertext, c_hi in the caller's stack arguments. Clobbers rax, rcx, rdx,
; rsi, rdi, r8-r12, xmm0, xmm1 and the flags; at v3 every vector register (cp_blocks_avx2 leaves
; them all zero).
%macro VC_FLOW 2
    ; The associated data's whole blocks before h0: floor(h0 / 16), associated data whatever s is.
    mov         r12, r13
    mov         rcx, r14
    shr         rcx, 4
    call        cp_blocks_v%1
    ; Its next block, from h0 rounded down: the r = h0 mod 16 + s octets below its true end kept (r
    ; is 0 to 18), through h, and h kept when r > 0 (pad16 adds nothing when the associated data
    ; ends on a block's start, and a zero block is not no block: h moves).
    mov         eax, r14d
    and         eax, 15
    add         eax, ebx                    ; r
    VC_MASKED_BLOCK 0
    VC_SAVE
    lea         r12, [rbp + PA_PART]
    P_BLOCK     %2, r12, 1
    mov         eax, r14d
    and         eax, 15
    add         eax, ebx
    neg         rax
    sar         rax, 63                     ; all ones when r > 0
    VC_KEEP
    ; The block after it holds associated data only when r passes 16, which needs h0 mod 16 of 14
    ; or 15 (public: other headers skip it): its r - 16 octets kept, kept when r > 16.
    mov         eax, r14d
    and         eax, 15
    cmp         eax, 14
    jb          %%aad_done
    lea         rax, [rax + rbx - 16]       ; r - 16: -2 to 2 (64-bit: its sign reaches bit 63)
    VC_MASKED_BLOCK 16
    VC_SAVE
    lea         r12, [rbp + PA_PART]
    P_BLOCK     %2, r12, 1
    mov         eax, r14d
    and         eax, 15
    lea         rax, [rax + rbx - 16]
    neg         rax
    sar         rax, 63                     ; all ones when r > 16
    VC_KEEP
%%aad_done:
    ; The ciphertext's blocks but its last: floor((c_hi - 1) / 16), ciphertext whatever s is - the
    ; bulk of the work, which v3 does four blocks a step (cp_blocks_avx2: from CPV_MIN blocks up,
    ; the scalar loop below that).
    mov         r12, r15
    mov         rcx, [rbp + VC_ARGS]
    dec         rcx
    shr         rcx, 4
  %if %1 == 3
    call        cp_blocks_avx2
  %else
    call        cp_blocks_v%1
  %endif
    ; Its last block: c_hi's last 1 to 16 octets, padded with zeros through the area (a load of 16
    ; could pass the packet's end); the s octets past the true end are zeros already (the caller's
    ; contract). Through h, and h kept when the true ciphertext reaches into it: its octets
    ; outnumber s.
    pxor        xmm0, xmm0
    movdqa      [rbp + PA_PART], xmm0
    mov         rcx, [rbp + VC_ARGS]
    lea         rax, [rcx - 1]
    and         rax, -16
    sub         rcx, rax                    ; its octets: 1 to 16 (public)
    lea         rsi, [r15 + rax]
    lea         rdi, [rbp + PA_PART]
    call        ha_copy_short
    VC_SAVE
    lea         r12, [rbp + PA_PART]
    P_BLOCK     %2, r12, 1
    mov         rcx, [rbp + VC_ARGS]
    lea         rax, [rcx - 1]
    and         rax, -16
    sub         rax, rcx                    ; - its octets
    add         rax, rbx                    ; s - its octets: negative when the block holds ciphertext
    sar         rax, 63
    VC_KEEP
    ; The lengths block: le64(h0 + s) || le64(c_hi - s), always there.
    lea         rax, [r14 + rbx]
    mov         [rbp + PA_PART], rax
    mov         rax, [rbp + VC_ARGS]
    sub         rax, rbx
    mov         [rbp + PA_PART + 8], rax
    lea         r12, [rbp + PA_PART]
    P_BLOCK     %2, r12, 1
    lea         rdi, [rbp + VC_TAG]
    P_FINAL     rdi
%endmacro

; -----------------------------------------------------------------------------
; int ha_chacha20_poly1305_verify_ct(const uint8_t key[32], const uint8_t nonce[12],
;                                    const uint8_t *aad, size_t h0, uint32_t s, const uint8_t *c,
;                                    size_t c_hi, const uint8_t tag[16], uint8_t pair[128])
;   ChaCha20-Poly1305's tag over the associated data aad[0 .. h0 + s) and the ciphertext c[0 ..
;   c_hi - s) checked against tag, with no branch, address or count that follows s - the secret 0
;   to 3 by which both lengths move (QUIC: the packet number's octets less one, unauthenticated
;   yet). Every count is h0's or c_hi's; the blocks whose presence s decides (the associated data's
;   last one or two, the ciphertext's last) go through Poly1305 whatever s is, and h is kept or
;   taken back by mask. The one-time key is ChaCha20's block 0 (RFC 8439 2.6), made here beside
;   block 1 - the horizontal pair, cc_hz2: two blocks in one block's time - into the caller's
;   pair[128]: block 0 there (its first 32 octets the key), then block 1, the payload's first 64
;   octets' keystream, which the caller's decryption takes after a tag that verified
;   (ha_chacha20_ct_decrypt, which wipes the pair). Decrypts nothing itself, so a forgery yields no
;   plaintext. (A ChaCha20 call for the one-time key alone took 140 ns at v3 - a block's chain of
;   dependent rounds - in this routine's first form; the stitched open makes it free beside block
;   1, so this does too.) Poly1305 by mul (v1, v2) or BMI2's mulx (v3), as httpasm_poly1305; at v3
;   the ciphertext's bulk four blocks a step in AVX2 (cp_blocks_avx2) once it has CPV_MIN blocks.
;   Contract (the caller's, unchecked): s is 0 to 3 (only its low 2 bits are read); c_hi is 3 or
;   more (s at most); c[c_hi - s .. c_hi) are zeros (ha_quic_ct_move leaves them so); aad[0 .. h0 +
;   18) and c[0 .. c_hi) are readable (the uncertain associated-data blocks are loaded whole);
;   pair is 16-aligned, and the caller wipes it if it does not decrypt (a forgery). Legacy SSE: a
;   v3 caller cleans the YMM upper halves first.
;   Returns 0 when the tag matches, -1 (all ones in eax) when it does not - still secret: the
;   caller declassifies the verdict. Clobbers the caller-saved registers; the frame (the state with
;   the key, r, s, h's saves, the computed tag) is wiped and xmm0, xmm1 cleared (cc_hz2 leaves
;   xmm2-xmm11 holding keystream rounds: cleared too).
; -----------------------------------------------------------------------------
VC_AREA     equ 0                           ; Poly1305's area (PA_*): PA_PART 16-aligned
VC_STATE    equ VC_AREA + PA_SIZE           ; ChaCha20's input state for the pair (64 octets: the key)
VC_TAG      equ VC_STATE + 64               ; the computed tag
VC_HSAVE    equ VC_TAG + 16                 ; h before an uncertain block (24 octets)
VC_END      equ VC_HSAVE + 32
VC_FRAME    equ VC_END + 8                  ; six pushes + the frame: rsp 16-byte aligned
VC_ARGS     equ VC_FRAME + 56               ; the caller's stack arguments: c_hi, tag, pair

global ha_chacha20_poly1305_verify_ct:function hidden (ha_chacha20_poly1305_verify_ct.end - ha_chacha20_poly1305_verify_ct)
align 16
ha_chacha20_poly1305_verify_ct:
    push        rbx
    push        rbp
    push        r12
    push        r13
    push        r14
    push        r15
    sub         rsp, VC_FRAME
    mov         rbp, rsp                    ; the area: P_* address it from rbp
    mov         ebx, r8d
    and         ebx, 3                      ; s (secret; zero-extended: 64-bit sums below)
    mov         r13, rdx                    ; the associated data
    mov         r14, rcx                    ; h0
    mov         r15, r9                     ; the ciphertext
    ; Blocks 0 and 1 side by side into the caller's pair: the state sigma, key, counter 0, nonce.
    movdqa      xmm0, [rel cc_sigma]
    movdqa      [rbp + VC_STATE], xmm0
    movdqu      xmm0, [rdi]
    movdqa      [rbp + VC_STATE + 16], xmm0
    movdqu      xmm0, [rdi + 16]
    movdqa      [rbp + VC_STATE + 32], xmm0
    mov         dword [rbp + VC_STATE + 48], 0
    mov         rax, [rsi]
    mov         [rbp + VC_STATE + 52], rax
    mov         eax, [rsi + 8]
    mov         [rbp + VC_STATE + 60], eax
    lea         rdi, [rbp + VC_STATE]
    mov         rsi, [rbp + VC_ARGS + 16]   ; the pair (16-aligned)
    HA_CPU_PICK1 HTTPASM_CPU_V2, .pair_v2
    call        cc_hz2_v1
    jmp         .paired
.pair_v2:
    call        cc_hz2_v2
.paired:
    mov         rcx, [rbp + VC_ARGS + 16]
    P_KEY       rcx                         ; block 0's first 32 octets: r clamped, s; h = 0
    pxor        xmm0, xmm0                  ; the state held the key: wiped
    movdqa      [rbp + VC_STATE], xmm0
    movdqa      [rbp + VC_STATE + 16], xmm0
    movdqa      [rbp + VC_STATE + 32], xmm0
    movdqa      [rbp + VC_STATE + 48], xmm0
    HA_CPU_PICK1 HTTPASM_CPU_V3, .v3
    VC_FLOW     1, 0
    jmp         .compare
.v3:
    VC_FLOW     3, 1
.compare:
    mov         rax, [rbp + VC_ARGS + 8]    ; the tag given
    movdqu      xmm0, [rax]
    movdqu      xmm1, [rbp + VC_TAG]
    pcmpeqb     xmm0, xmm1
    pmovmskb    eax, xmm0
    xor         eax, 0xFFFF                 ; 0 when all sixteen octets matched
    neg         eax                         ; CF: some octet differed
    sbb         eax, eax                    ; the verdict: all ones on a mismatch
    ; The frame held r, s, h's saves and the tag: wiped (a loop: its size is an equ, which the
    ; coverage build's preprocessor cannot count a %rep with); the pair's rounds cleared from the
    ; registers (the pair itself is the caller's to wipe).
    pxor        xmm0, xmm0
    pxor        xmm1, xmm1
%assign b 2
%rep 10
    pxor        xmm%[b], xmm%[b]
  %assign b b + 1
%endrep
    xor         ecx, ecx
.wipe:
    movdqa      [rsp + rcx], xmm0
    add         ecx, 16
    cmp         ecx, VC_END
    jb          .wipe
    add         rsp, VC_FRAME
    pop         r15
    pop         r14
    pop         r13
    pop         r12
    pop         rbp
    pop         rbx
    ret
.end:

; -----------------------------------------------------------------------------
; void ha_chacha20_ct_decrypt(const uint8_t key[32], const uint8_t nonce[12], uint8_t pair[128],
;                             uint8_t *c, size_t length)
;   (M4 step 10e) The decryption after ha_chacha20_poly1305_verify_ct's tag verified: c[0 ..
;   length) xored in place with ChaCha20's keystream from counter 1 (RFC 8439 2.8) - its first 64
;   octets from the pair the verifier left (block 1, at pair + 64: no ChaCha20 call for a packet
;   that short), the rest by httpasm_chacha20 from counter 2. length is public (the region's, the
;   longest number's), so every count and branch here is too. The pair is wiped.
;   Clobbers the caller-saved registers (httpasm_chacha20 clears the vector registers it used).
; -----------------------------------------------------------------------------
global ha_chacha20_ct_decrypt:function hidden (ha_chacha20_ct_decrypt.end - ha_chacha20_ct_decrypt)
align 16
ha_chacha20_ct_decrypt:
    push        rbx
    push        r12
    push        r13
    push        r14
    push        r15
    mov         rbx, rdi                    ; the key
    mov         r12, rsi                    ; the nonce
    mov         r13, rdx                    ; the pair
    mov         r14, rcx                    ; c
    mov         r15, r8                     ; its octets
    mov         rcx, r8
    mov         eax, 64
    cmp         rcx, rax
    cmova       rcx, rax                    ; the first min(length, 64): block 1's
    mov         rsi, r14
    mov         rdi, r14                    ; in place
    lea         rdx, [r13 + 64]
    call        cc_xor_tail
    cmp         r15, 64
    jbe         .wipe
    mov         rdi, rbx
    mov         esi, 2                      ; the rest from block 2
    mov         rdx, r12
    lea         rcx, [r14 + 64]
    lea         r8, [r15 - 64]
    mov         r9, rcx                     ; in place
    call        httpasm_chacha20
.wipe:
    pxor        xmm0, xmm0                  ; the pair: block 0 (the one-time key) and block 1
%assign b 0
%rep 8
    movdqa      [r13 + 16 * b], xmm0
  %assign b b + 1
%endrep
    pop         r15
    pop         r14
    pop         r13
    pop         r12
    pop         rbx
    ret
.end:

; =============================================================================
; Poly1305 four blocks a step in AVX2 (M4 step 10e): the length-oblivious verifier's bulk pass at
; v3. The verifier cannot stitch Poly1305 into ChaCha20's rounds as the AEAD does (it decrypts
; nothing until the tag has verified), so its scalar pass ran alone, bound by one block's chain of
; dependent multiplications (about 16 cycles a block: 75 blocks were 400 of the verifier's 575 ns at
; a 1,200-octet payload). Four independent chains in the lanes of YMM registers, each multiplied
; by r^4, break it.
;
; The representation (OpenSSL's poly1305_blocks_avx2, by Andy Polyakov, has the same arrangement):
; five 26-bit limbs, h = h0 + 2^26 h1 + 2^52 h2 + 2^78 h3 + 2^104 h4, one value a 64-bit lane,
; because vpmuludq multiplies the low 32 bits of each lane into 64: a product of two limbs is below
; 2^57, and five of them summed fit a lane with room for four lanes' sums. A limb's product past
; 2^130 folds back times 5 (2^130 = 5 modulo 2^130 - 5), so each multiplier comes with
; s_i = 5 r_i:
;   d0 = h0 r0 + h1 s4 + h2 s3 + h3 s2 + h4 s1      d3 = h0 r3 + h1 r2 + h2 r1 + h3 r0 + h4 s4
;   d1 = h0 r1 + h1 r0 + h2 s4 + h3 s3 + h4 s2      d4 = h0 r4 + h1 r3 + h2 r2 + h3 r1 + h4 r0
;   d2 = h0 r2 + h1 r1 + h2 r0 + h3 s4 + h4 s3
; then a lazy carry (each limb's bits 26 and up into the next, h4's times 5 into h0, in two
; interleaved chains) leaves every limb below 2^26 + 2^9 - small enough that h + a message limb
; stays below 2^28, inside vpmuludq's 32 bits, and the next products inside their bounds.
;
; Horner's rule over blocks m_1 .. m_n is h' = h r^n + m_1 r^n + m_2 r^(n-1) + ... + m_n r. Lane j
; of four takes blocks 4t + j and computes acc_j = (acc_j + m) r^4 for every group of four but the
; last, which multiplies lane j by r^(4-j) instead; h starts in lane 0; the lanes' sum is h'. The
; lanes hold the blocks 0, 2, 1, 3 of a group (vpunpcklqdq pairs the low halves within each
; 128-bit half: two plain loads, no cross-lane permutation a step), so the last group's
; multipliers are r^4, r^2, r^3 and r in lanes 0 to 3.
;
; Constant time as the scalar pass is: every count, address and branch follows the number of
; blocks (public), never h, r or the text; vpmuludq's latency does not depend on its operands.
; =============================================================================

; The frame (32-byte aligned: the multipliers are memory operands of 256-bit multiplications).
PV_LANE     equ 0                           ; the last group's multipliers: R0-R4, S1-S4 at 32 i, lane j's power in qword j
PV_BCAST    equ PV_LANE + 9 * 32            ; r^4's multipliers in all four lanes, in the same order
PV_ZERO     equ PV_BCAST + 9 * 32           ; 16 octets of zeros: P_BLOCK's block while the powers are made
PV_H        equ PV_ZERO + 16                ; h (24 octets), kept while r8-r10 make the powers
PV_COUNT    equ PV_H + 24                   ; the blocks' count
PV_END      equ PV_COUNT + 8
PV_FRAME    equ (PV_END + 31) & -32         ; 640: twenty 32-octet stores wipe it

; CPV_MIN: the fewest blocks cp_blocks_avx2 takes on; fewer go to the scalar loop whole. The vector
; pass pays a fixed price first (three multiplications for r^2 to r^4 in a chain, the tables, the
; lanes' sums at the end: about 30 ns), then about 7.5 cycles a block against the scalar loop's
; 15.4. Measured at v3 on one core (the verifier alone, each count built both ways, three rounds:
; step 10e's record), the two tie at 12 blocks (241 ns), the scalar loop wins at 8 (220 against
; 230) and the vector pass from 14 (243 against 251; 75 blocks: 403 against 575). A preprocessor
; value, so the check below runs under nasm -E too: at least 8 makes two groups of four, so the
; loop over the groups before the last runs at least once and needs no test before its first step.
%assign CPV_MIN 12
%if CPV_MIN < 8
  %error "CPV_MIN below 8: cp_blocks_avx2's loop needs two groups of four"
%endif

; PV_POWER lane: the 130-bit value in r8, r9, r10 (r10 at most 4: P_BLOCK's partial reduction) as
; five 26-bit limbs and four limbs times 5 into the frame's PV_LANE table at qword lane. The value
; is not reduced fully, so its top limb holds bits 104-130 (below 2^27; 5 times it below 2^30):
; only its residue matters, and the products' bounds above allow it. Keeps r8-r10 (the next
; power's input). Clobbers rax, rdx.
%macro PV_POWER 1
    mov         eax, r8d
    and         eax, 0x3ffffff
    mov         [rsp + PV_LANE + 8 * %1], rax               ; R0: bits 0-25
    mov         rax, r8
    shr         rax, 26
    and         eax, 0x3ffffff
    mov         [rsp + PV_LANE + 32 + 8 * %1], rax          ; R1: bits 26-51
    lea         rdx, [rax + 4 * rax]
    mov         [rsp + PV_LANE + 160 + 8 * %1], rdx         ; S1 = 5 R1
    mov         rax, r8
    shrd        rax, r9, 52
    and         eax, 0x3ffffff
    mov         [rsp + PV_LANE + 64 + 8 * %1], rax          ; R2: bits 52-77, across the words
    lea         rdx, [rax + 4 * rax]
    mov         [rsp + PV_LANE + 192 + 8 * %1], rdx         ; S2
    mov         rax, r9
    shr         rax, 14
    and         eax, 0x3ffffff
    mov         [rsp + PV_LANE + 96 + 8 * %1], rax          ; R3: bits 78-103
    lea         rdx, [rax + 4 * rax]
    mov         [rsp + PV_LANE + 224 + 8 * %1], rdx         ; S3
    mov         rax, r9
    shrd        rax, r10, 40                                ; R4: bits 104-130 (r10's bits at 24-26)
    mov         [rsp + PV_LANE + 128 + 8 * %1], rax
    lea         rdx, [rax + 4 * rax]
    mov         [rsp + PV_LANE + 256 + 8 * %1], rdx         ; S4
%endmacro

; PV_LOAD: the next four blocks at r12 as limbs, each with 2^128, added to the accumulators
; (ymm0-ymm4: limb i of the four lanes in ymm i); r12 advanced by 64. Lanes: blocks 0, 2, 1, 3.
; Clobbers ymm10-ymm12 (ymm15 holds the 26-bit mask).
%macro PV_LOAD 0
    vmovdqu     ymm10, [r12]                ; blocks 0 | 1
    vmovdqu     ymm11, [r12 + 32]           ; blocks 2 | 3
    vpunpckhqdq ymm12, ymm10, ymm11         ; bits 64-127 of blocks 0, 2 | 1, 3
    vpunpcklqdq ymm10, ymm10, ymm11         ; bits 0-63, the same lanes
    vpand       ymm11, ymm10, ymm15
    vpaddq      ymm0, ymm0, ymm11           ; + limb 0: bits 0-25
    vpsrlq      ymm11, ymm10, 26
    vpand       ymm11, ymm11, ymm15
    vpaddq      ymm1, ymm1, ymm11           ; + limb 1: bits 26-51
    vpsrlq      ymm10, ymm10, 52
    vpsllq      ymm11, ymm12, 12
    vpor        ymm10, ymm10, ymm11
    vpand       ymm10, ymm10, ymm15
    vpaddq      ymm2, ymm2, ymm10           ; + limb 2: bits 52-77, across the halves
    vpsrlq      ymm11, ymm12, 14
    vpand       ymm11, ymm11, ymm15
    vpaddq      ymm3, ymm3, ymm11           ; + limb 3: bits 78-103
    vpsrlq      ymm12, ymm12, 40
    vpor        ymm12, ymm12, [rel cc_hibit26]
    vpaddq      ymm4, ymm4, ymm12           ; + limb 4: bits 104-127, and the block's 2^128
    add         r12, 64
%endmacro

; PV_MUL table: d = h r lane by lane, the products' sums d0-d4 into ymm5-ymm9, from h in ymm0-ymm4
; and the multipliers at table (an address expression: R0-R4 at +0 to +128, S1-S4 at +160 to +256).
; Every multiplication takes its multiplier from memory (micro-fused: the loads ride along), which
; leaves ymm10-ymm14 for the products. Clobbers ymm10-ymm14.
%macro PV_MUL 1
    vpmuludq    ymm5, ymm0, [%1 + 0]        ; d0 = h0 r0
    vpmuludq    ymm6, ymm0, [%1 + 32]       ; d1 = h0 r1
    vpmuludq    ymm7, ymm0, [%1 + 64]       ; d2 = h0 r2
    vpmuludq    ymm8, ymm0, [%1 + 96]       ; d3 = h0 r3
    vpmuludq    ymm9, ymm0, [%1 + 128]      ; d4 = h0 r4
    vpmuludq    ymm10, ymm1, [%1 + 256]     ; h1 s4
    vpmuludq    ymm11, ymm1, [%1 + 0]       ; h1 r0
    vpmuludq    ymm12, ymm1, [%1 + 32]      ; h1 r1
    vpmuludq    ymm13, ymm1, [%1 + 64]      ; h1 r2
    vpmuludq    ymm14, ymm1, [%1 + 96]      ; h1 r3
    vpaddq      ymm5, ymm5, ymm10
    vpaddq      ymm6, ymm6, ymm11
    vpaddq      ymm7, ymm7, ymm12
    vpaddq      ymm8, ymm8, ymm13
    vpaddq      ymm9, ymm9, ymm14
    vpmuludq    ymm10, ymm2, [%1 + 224]     ; h2 s3
    vpmuludq    ymm11, ymm2, [%1 + 256]     ; h2 s4
    vpmuludq    ymm12, ymm2, [%1 + 0]       ; h2 r0
    vpmuludq    ymm13, ymm2, [%1 + 32]      ; h2 r1
    vpmuludq    ymm14, ymm2, [%1 + 64]      ; h2 r2
    vpaddq      ymm5, ymm5, ymm10
    vpaddq      ymm6, ymm6, ymm11
    vpaddq      ymm7, ymm7, ymm12
    vpaddq      ymm8, ymm8, ymm13
    vpaddq      ymm9, ymm9, ymm14
    vpmuludq    ymm10, ymm3, [%1 + 192]     ; h3 s2
    vpmuludq    ymm11, ymm3, [%1 + 224]     ; h3 s3
    vpmuludq    ymm12, ymm3, [%1 + 256]     ; h3 s4
    vpmuludq    ymm13, ymm3, [%1 + 0]       ; h3 r0
    vpmuludq    ymm14, ymm3, [%1 + 32]      ; h3 r1
    vpaddq      ymm5, ymm5, ymm10
    vpaddq      ymm6, ymm6, ymm11
    vpaddq      ymm7, ymm7, ymm12
    vpaddq      ymm8, ymm8, ymm13
    vpaddq      ymm9, ymm9, ymm14
    vpmuludq    ymm10, ymm4, [%1 + 160]     ; h4 s1
    vpmuludq    ymm11, ymm4, [%1 + 192]     ; h4 s2
    vpmuludq    ymm12, ymm4, [%1 + 224]     ; h4 s3
    vpmuludq    ymm13, ymm4, [%1 + 256]     ; h4 s4
    vpmuludq    ymm14, ymm4, [%1 + 0]       ; h4 r0
    vpaddq      ymm5, ymm5, ymm10
    vpaddq      ymm6, ymm6, ymm11
    vpaddq      ymm7, ymm7, ymm12
    vpaddq      ymm8, ymm8, ymm13
    vpaddq      ymm9, ymm9, ymm14
%endmacro

; PV_CARRY: the lazy carry, d (ymm5-ymm9, each below 2^58) into h (ymm0-ymm4): two chains
; interleaved, d3 -> d4 -> h0 -> h1 and d0 -> d1 -> d2 -> h3 -> h4, so neither waits on the other.
; After it h0, h2 and h3 are below 2^26, h1 below 2^26 + 2^9 and h4 below 2^26 + 2^7 (the carries
; out of h0 and h3 are what a second pass would still move). Clobbers ymm10, ymm11.
%macro PV_CARRY 0
    vpsrlq      ymm10, ymm8, 26
    vpand       ymm3, ymm8, ymm15
    vpaddq      ymm9, ymm9, ymm10           ; d3's carry -> d4
    vpsrlq      ymm10, ymm5, 26
    vpand       ymm0, ymm5, ymm15
    vpaddq      ymm6, ymm6, ymm10           ; d0's -> d1
    vpsrlq      ymm10, ymm9, 26
    vpand       ymm4, ymm9, ymm15
    vpsrlq      ymm11, ymm6, 26
    vpand       ymm1, ymm6, ymm15
    vpaddq      ymm7, ymm7, ymm11           ; d1's -> d2
    vpaddq      ymm0, ymm0, ymm10
    vpsllq      ymm10, ymm10, 2
    vpaddq      ymm0, ymm0, ymm10           ; d4's, times 5 (2^130 = 5) -> h0
    vpsrlq      ymm11, ymm7, 26
    vpand       ymm2, ymm7, ymm15
    vpaddq      ymm3, ymm3, ymm11           ; d2's -> h3
    vpsrlq      ymm10, ymm0, 26
    vpand       ymm0, ymm0, ymm15
    vpaddq      ymm1, ymm1, ymm10           ; h0's -> h1
    vpsrlq      ymm11, ymm3, 26
    vpand       ymm3, ymm3, ymm15
    vpaddq      ymm4, ymm4, ymm11           ; h3's -> h4
%endmacro

; PV_HSUM d, reg: the four lanes of ymm d summed into the 64-bit reg (each below 2^58: the sum
; fits). Clobbers xmm10, xmm11.
%macro PV_HSUM 2
    vextracti128 xmm10, ymm%1, 1
    vpaddq      xmm10, xmm10, xmm%1         ; lanes 0 + 2, 1 + 3
    vpunpckhqdq xmm11, xmm10, xmm10
    vpaddq      xmm10, xmm10, xmm11
    vmovq       %2, xmm10
%endmacro

; -----------------------------------------------------------------------------
; cp_blocks_avx2: cp_blocks_v3's contract, four blocks a step (above): h through rcx whole blocks
; at r12, each with 2^128, r12 advanced past them. Fewer than CPV_MIN blocks go to cp_blocks_v3
; whole (a tail jump). Otherwise the first rcx mod 4 blocks go through the scalar loop, while the
; powers' chain is still in flight (nothing ties the two: the out-of-order core runs them side by
; side), and the rest in groups of four; h comes back partially reduced, as P_BLOCK leaves it (h2
; at most 4), so scalar blocks may follow.
;   In: rbp = the Poly1305 area (PA_R0, PA_R1, PA_S1 from P_KEY), r8-r10 = h, r12 = the blocks,
;   rcx = their count (public). AVX2 and BMI2 (v3 only).
;   Clobbers rax, rcx, rdx, rsi, rdi, r11, the flags and every vector register: they are all zero
;   on return (vzeroall - the lanes held h and r's powers - which also leaves the upper halves
;   clean for the legacy SSE code that follows). The frame (r's powers, h) is wiped.
; -----------------------------------------------------------------------------
align 16
cp_blocks_avx2:
    cmp         rcx, CPV_MIN
    jb          cp_blocks_v3                ; too few to pay for the powers: the scalar loop
    push        rbx
    mov         rbx, rsp
    and         rsp, -32
    sub         rsp, PV_FRAME
    mov         [rsp + PV_COUNT], rcx
    mov         [rsp + PV_H], r8
    mov         [rsp + PV_H + 8], r9
    mov         [rsp + PV_H + 16], r10
    xor         eax, eax
    mov         [rsp + PV_ZERO], rax
    mov         [rsp + PV_ZERO + 8], rax
    ; r^1 to r^4 into the last group's table: r^4 in lane 0 (block 0), r^2 in lane 1 (block 2), r^3
    ; in lane 2 (block 1), r in lane 3 (block 3). Each power is P_BLOCK's product of the one before
    ; and r over a block of zeros with no 2^128: (p + 0) r.
    mov         r8, [rbp + PA_R0]
    mov         r9, [rbp + PA_R1]
    xor         r10d, r10d
    PV_POWER    3
    P_BLOCK     1, rsp + PV_ZERO, 0         ; r^2
    PV_POWER    1
    P_BLOCK     1, rsp + PV_ZERO, 0         ; r^3
    PV_POWER    2
    P_BLOCK     1, rsp + PV_ZERO, 0         ; r^4
    PV_POWER    0
    ; The first count mod 4 blocks, one by one (h's own chain, independent of the powers'), so the
    ; lanes take whole groups of what is left.
    mov         r8, [rsp + PV_H]
    mov         r9, [rsp + PV_H + 8]
    mov         r10, [rsp + PV_H + 16]
    mov         rcx, [rsp + PV_COUNT]
    and         ecx, 3
    call        cp_blocks_v3
    ; r^4 in every lane, for the groups before the last.
%assign pv 0
%rep 9
    vpbroadcastq ymm0, [rsp + PV_LANE + 32 * pv]
    vmovdqa     [rsp + PV_BCAST + 32 * pv], ymm0
  %assign pv pv + 1
%endrep
    ; h into lane 0 as limbs (vmovq zeroes lanes 1-3: they start empty), h2's bits in limb 4's
    ; 24-26.
    mov         eax, r8d
    and         eax, 0x3ffffff
    vmovq       xmm0, rax
    mov         rax, r8
    shr         rax, 26
    and         eax, 0x3ffffff
    vmovq       xmm1, rax
    mov         rax, r8
    shrd        rax, r9, 52
    and         eax, 0x3ffffff
    vmovq       xmm2, rax
    mov         rax, r9
    shr         rax, 14
    and         eax, 0x3ffffff
    vmovq       xmm3, rax
    mov         rax, r9
    shrd        rax, r10, 40
    vmovq       xmm4, rax
    vmovdqa     ymm15, [rel cc_mask26]
    mov         rcx, [rsp + PV_COUNT]
    shr         rcx, 2                      ; the groups of four: at least CPV_MIN / 4
    dec         rcx                         ; all but the last multiply by r^4
.step:
    PV_LOAD
    PV_MUL      rsp + PV_BCAST
    PV_CARRY
    dec         rcx
    jnz         .step
    ; The last group: each lane by its block's power, then the lanes' sums (each limb's below
    ; 2^60) as one number, h = d0 + 2^26 d1 + 2^52 d2 + 2^78 d3 + 2^104 d4, in three words: each d
    ; split where a word ends (d1 at bit 38, d2 at 12, d3 at 50, d4 at 24).
    PV_LOAD
    PV_MUL      rsp + PV_LANE
    PV_HSUM     5, rax
    PV_HSUM     6, rdx
    PV_HSUM     7, rsi
    PV_HSUM     8, rdi
    PV_HSUM     9, r11
    xor         r10d, r10d
    mov         r8, rdx
    shl         r8, 26
    shr         rdx, 38
    add         r8, rax                     ; d0 + the low part of 2^26 d1
    mov         r9, rdx
    adc         r9, 0                       ; its high part (below 2^22: no carry out)
    mov         rax, rsi
    shl         rax, 52
    shr         rsi, 12
    add         r8, rax
    adc         r9, rsi                     ; 2^52 d2 (r9 stays below 2^49: no carry out)
    mov         rax, rdi
    shl         rax, 14
    shr         rdi, 50
    add         r9, rax
    adc         r10, rdi                    ; 2^78 d3
    mov         rax, r11
    shl         rax, 40
    shr         r11, 24
    add         r9, rax
    adc         r10, r11                    ; 2^104 d4: r10 below 2^37
    P_FOLD                                  ; bits 130 and up times 5 back in: h2 at most 4
    ; Wipe: the registers (h's limbs, the products, r^4) and the frame (every power, h) - a loop,
    ; as the verifier's own wipe: the coverage build preprocesses this file alone (nasm -E), which
    ; cannot count a %rep by an equ.
    vzeroall
    xor         ecx, ecx
.wipe:
    vmovdqa     [rsp + rcx], ymm0
    add         ecx, 32
    cmp         ecx, PV_FRAME
    jb          .wipe
    mov         rsp, rbx
    pop         rbx
    ret
