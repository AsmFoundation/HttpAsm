; =============================================================================
; crypto/sha1.asm - SHA-1 (FIPS 180-4 sections 5.1.1, 5.3.1, 6.1): the running hash of the C
; ABI (httpasm_sha1_init, _update, _final), its one-shot form (httpasm_sha1), and
; ha_sha1_blocks, the compression of whole 64-octet blocks (M3 step 2).
;
; What SHA-1 is still for, here: none of it is a signature's or a certificate's hash the library
; trusts. PKCS #12 files keep their integrity and derive their keys with it (RFC 7292 App. B:
; HMAC-SHA-1 and its KDF, the defaults of every older .pfx), PBKDF2 offers HMAC-SHA-1 (RFC 8018:
; the default PRF), OCSP's CertID names a certificate by the SHA-1 of its issuer's name and key
; (RFC 6960 4.1.1, and RFC 9919 2.1.1's profile: SHA-1 only), and the key identifiers of RFC
; 5280 4.2.1.2 are commonly a SHA-1. TLS 1.2's signature schemes with SHA-1 are recognized only
; to be refused (RFC 9155).
;
; ha_sha1_blocks has two versions, chosen once per call (HA_CPU_PICK), never per block:
;   v1   any x86-64: FIPS 180-4 6.1.2's 80 rounds unrolled, the working variables a-e in
;        r8d-r12d and renamed by the assembler from round to round (no moves between rounds),
;        the message schedule's last 16 words on the stack, each W(t) computed just before the
;        round that first reads it.
;   SHA  the SHA extensions: sha1rnds4 does four rounds, sha1nexte the next four rounds' e,
;        sha1msg1 and sha1msg2 the schedule; with SSSE3's pshufb (the big-endian words) and
;        SSE4.1's pextrd, so it needs HTTPASM_CPU_SHA and HTTPASM_CPU_V2 together - the same
;        pair crypto/sha256.asm's SHA version needs.
; Both give the same state for every input: tests/native/tiers compares them octet for octet,
; and the .NET suite runs NIST's vectors at every tier. Neither has a branch or a memory address
; that depends on the data: SHA-1 is constant time by construction, so hashing a password or an
; HMAC key shows nothing but its length.
; =============================================================================
default rel
%include "httpasm_core.inc"

section .rodata
align 16
; pshufb's control that turns the whole 16-octet lane around: the block's first big-endian word
; lands in the high dword, where sha1rnds4 and sha1msg1/2 take W(t) of the lowest t.
sha1_flip:
    db 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0
; H(0), the initial hash value (FIPS 180-4 5.3.1), padded to 32 octets as the context keeps it.
sha1_iv:
    dd 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0, 0, 0, 0

section .text

; -----------------------------------------------------------------------------
; v1's frame: the schedule's 16-word window, then the caller's arguments it keeps.
; -----------------------------------------------------------------------------
SHA1_W      equ 0           ; W(t) for the last 16 t, slot t mod 16
SHA1_STATE  equ 64          ; the state's address
SHA1_END    equ 72          ; the data's end
SHA1_FRAME  equ 88          ; two pushes + 88 + the return address: rsp 16-byte aligned
                            ; (nothing is called, all the same)

; -----------------------------------------------------------------------------
; SHA1_W t: W(t) for t >= 16 (FIPS 180-4 6.1.2 step 1) into the window slot t mod 16, which held
; W(t-16): W(t) = ROTL1(W(t-3) ^ W(t-8) ^ W(t-14) ^ W(t-16)).
;   Clobbers eax.
; -----------------------------------------------------------------------------
%macro SHA1_W 1
    mov     eax, [rsp + SHA1_W + 4 * ((%1 - 3) & 15)]
    xor     eax, [rsp + SHA1_W + 4 * ((%1 - 8) & 15)]
    xor     eax, [rsp + SHA1_W + 4 * ((%1 - 14) & 15)]
    xor     eax, [rsp + SHA1_W + 4 * (%1 & 15)]
    rol     eax, 1
    mov     [rsp + SHA1_W + 4 * (%1 & 15)], eax
%endmacro

; -----------------------------------------------------------------------------
; SHA1_ROUND a, b, c, d, e, t: round t (FIPS 180-4 6.1.2 step 3) on the working variables in the
; five registers named, W(t) in its window slot. T = ROTL5(a) + f_t(b, c, d) + e + K_t + W(t)
; is summed in e's register (e is not read again), and b is turned in place (the next c is
; ROTL30(b)), so the next round names the registers (e, a, b, c, d): the caller renames, nothing
; moves. f_t and K_t by the round's quarter (FIPS 180-4 4.1.1, 4.2.1):
;   0-19  Ch(b, c, d) = (b & c) ^ (~b & d), written d ^ (b & (c ^ d))    K 0x5a827999
;   20-39 Parity(b, c, d) = b ^ c ^ d                                    K 0x6ed9eba1
;   40-59 Maj(b, c, d) = (b & c) ^ (b & d) ^ (c & d), written (b & c) | (d & (b | c))
;                                                                         K 0x8f1bbcdc
;   60-79 Parity                                                          K 0xca62c1d6
;   Clobbers eax, ecx.
; -----------------------------------------------------------------------------
%macro SHA1_ROUND 6
    mov     eax, %1
    rol     eax, 5
    add     %5, eax                         ; e + ROTL5(a)
  %if %6 < 20
    mov     eax, %3
    xor     eax, %4
    and     eax, %2
    xor     eax, %4                         ; Ch
    add     %5, 0x5a827999
  %elif %6 < 40
    mov     eax, %2
    xor     eax, %3
    xor     eax, %4                         ; Parity
    add     %5, 0x6ed9eba1
  %elif %6 < 60
    mov     eax, %2
    or      eax, %3
    and     eax, %4
    mov     ecx, %2
    and     ecx, %3
    or      eax, ecx                        ; Maj
    add     %5, 0x8f1bbcdc
  %else
    mov     eax, %2
    xor     eax, %3
    xor     eax, %4                         ; Parity
    add     %5, 0xca62c1d6
  %endif
    add     %5, eax
    add     %5, [rsp + SHA1_W + 4 * (%6 & 15)]     ; T, the next a
    rol     %2, 30                          ; the next c
%endmacro

; -----------------------------------------------------------------------------
; SHA1_NI_QUAD q: rounds 4q to 4q + 3 of the SHA version (Intel's SHA extensions guide's
; arrangement, written out from the instructions' definitions). xmm0 is ABCD (a in the high
; dword), xmm1 and xmm2 the two e registers in turn - the one sha1rnds4 takes (e + W(4q) in its
; high dword, W(4q+1..4q+3) below), and the one that keeps ABCD from before these rounds, whose
; a sha1nexte turns into the next quad's e (ROTL30) - xmm3-xmm6 the schedule's four 4-word
; groups W(4k..4k+3) in rotation, xmm7 the byte-flip control, rsi the block. Groups 0-3 are the
; block's words; from quad 1 on, sha1msg1 (the XORs of W(t-16) with W(t-14)), pxor (W(t-8)) and
; sha1msg2 (W(t-3), then ROTL1) build each later group from the four before it, as SHA1_W does,
; finished one quad before the rounds that read it. The function and K of sha1rnds4's immediate:
; q / 5, the round's quarter.
; -----------------------------------------------------------------------------
%macro SHA1_NI_QUAD 1
  %assign g_this 3 + ((%1) & 3)             ; the registers of groups q, q - 1, q - 2, q + 1
  %assign g_prev 3 + ((%1 - 1) & 3)
  %assign g_prev2 3 + ((%1 - 2) & 3)
  %assign g_next 3 + ((%1 + 1) & 3)
  %if (%1) & 1
    %define E_IN xmm2                       ; odd quads take xmm2, keep ABCD in xmm1
    %define E_OUT xmm1
  %else
    %define E_IN xmm1
    %define E_OUT xmm2
  %endif
  %if %1 < 4
    movdqu  xmm%[g_this], [rsi + 16 * %1]
    pshufb  xmm%[g_this], xmm7              ; the block's words, W(4q) in the high dword
  %endif
  %if %1 == 0
    paddd   E_IN, xmm%[g_this]              ; e (the state's) + W(0), W(1..3) below (zeros + W)
  %else
    sha1nexte E_IN, xmm%[g_this]            ; ROTL30 of the a before the last four rounds, + W
  %endif
    movdqa  E_OUT, xmm0                     ; ABCD now: the next quad's e comes from its a
  %if %1 >= 3 && %1 <= 18
    sha1msg2 xmm%[g_next], xmm%[g_this]     ; the group after this one, finished
  %endif
    sha1rnds4 xmm0, E_IN, (%1) / 5
  %if %1 >= 1 && %1 <= 16
    sha1msg1 xmm%[g_prev], xmm%[g_this]     ; W(t-16) ^ W(t-14) for a group 3 ahead
  %endif
  %if %1 >= 2 && %1 <= 17
    pxor    xmm%[g_prev2], xmm%[g_this]     ; and its W(t-8)
  %endif
  %undef E_IN
  %undef E_OUT
%endmacro

; -----------------------------------------------------------------------------
; ha_sha1_blocks: SHA-1's compression of whole blocks into a state (FIPS 180-4 6.1.2).
;   In: rdi = the state (5 dwords, H0-H4), rsi = the blocks, rdx = how many (0 does nothing).
;   Out: the state updated. Keeps rbx, rbp, r12-r15 and rdi. Clobbers rax, rcx, rdx, rsi,
;   r8-r11, xmm0-xmm9 and the flags.
;   Memory: reads rsi[0..64 * rdx); writes the state's 20 octets only.
; -----------------------------------------------------------------------------
global ha_sha1_blocks:function hidden (ha_sha1_blocks.end - ha_sha1_blocks)
align 16
ha_sha1_blocks:
    test    rdx, rdx
    jz      .nothing
    HA_CPU_PICK HTTPASM_CPU_SHA | HTTPASM_CPU_V2, .sha
    push    rbp                             ; the block pointer
    push    r12                             ; e (r8d-r11d, the other four, are scratch)
    sub     rsp, SHA1_FRAME
    mov     [rsp + SHA1_STATE], rdi
    shl     rdx, 6
    add     rdx, rsi
    mov     [rsp + SHA1_END], rdx
    mov     rbp, rsi                        ; the block
    mov     r8d, [rdi]
    mov     r9d, [rdi + 4]
    mov     r10d, [rdi + 8]
    mov     r11d, [rdi + 12]
    mov     r12d, [rdi + 16]
.block:
%xdefine SA r8d
%xdefine SB r9d
%xdefine SC r10d
%xdefine SD r11d
%xdefine SE r12d
%assign t 0
%rep 80
  %if t < 16
    mov     eax, [rbp + 4 * t]
    bswap   eax                             ; W(t), t < 16: the block's word, big-endian
    mov     [rsp + SHA1_W + 4 * t], eax
  %else
    SHA1_W t
  %endif
    SHA1_ROUND SA, SB, SC, SD, SE, t
  %xdefine ST SE
  %xdefine SE SD
  %xdefine SD SC
  %xdefine SC SB
  %xdefine SB SA
  %xdefine SA ST
  %assign t t + 1
%endrep
    ; 80 renamings are 16 full turns: a-e are in r8d-r12d again. H(i) = H(i-1) + a..e.
    mov     rdi, [rsp + SHA1_STATE]
    add     r8d, [rdi]
    mov     [rdi], r8d
    add     r9d, [rdi + 4]
    mov     [rdi + 4], r9d
    add     r10d, [rdi + 8]
    mov     [rdi + 8], r10d
    add     r11d, [rdi + 12]
    mov     [rdi + 12], r11d
    add     r12d, [rdi + 16]
    mov     [rdi + 16], r12d
    add     rbp, 64
    cmp     rbp, [rsp + SHA1_END]
    jb      .block
    add     rsp, SHA1_FRAME
    pop     r12
    pop     rbp
.nothing:
    ret

.sha:
    ; The state as the instructions take it: xmm0 = ABCD with a in the high dword, xmm1 = e in
    ; the high dword and zeros below (sha1nexte keeps the lower dwords of its source, so they
    ; stay zero from block to block: the first quad's paddd adds W(1..3) to zeros).
    movdqu  xmm0, [rdi]                     ; D C B A (dword 0 = a)
    pshufd  xmm0, xmm0, 0x1B                ; A B C D (dword 3 = a)
    movd    xmm1, [rdi + 16]
    pslldq  xmm1, 12                        ; e, 0, 0, 0
    movdqa  xmm7, [rel sha1_flip]
    shl     rdx, 6
    add     rdx, rsi                        ; the data's end
.sha_block:
    movdqa  xmm8, xmm0                      ; H(i-1), added back after the 80 rounds
    movdqa  xmm9, xmm1
%assign q 0
%rep 20
    SHA1_NI_QUAD q
  %assign q q + 1
%endrep
    ; Quad 19 (odd) kept ABCD from before its rounds in xmm1: its a, turned, is the e after the
    ; 80th round, and sha1nexte adds the saved e to it (the saved lower dwords, zeros, come
    ; along: the next block's first paddd needs them); ABCD adds the rest.
    sha1nexte xmm1, xmm9
    paddd   xmm0, xmm8
    add     rsi, 64
    cmp     rsi, rdx
    jb      .sha_block
    ; Back to H0-H4's order.
    pshufd  xmm0, xmm0, 0x1B
    movdqu  [rdi], xmm0
    pextrd  [rdi + 16], xmm1, 3
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_sha1_init(httpasm_sha1_ctx *h)
;   A new hash: H(0), nothing fed. Writes the state (H0-H4, then the three zero dwords that give
;   the context SHA-256's layout), the length and the count; the buffer is left as it was, since
;   only its first .buffered octets are ever read.
; -----------------------------------------------------------------------------
global httpasm_sha1_init:function (httpasm_sha1_init.end - httpasm_sha1_init)
align 16
httpasm_sha1_init:
    movdqa  xmm0, [rel sha1_iv]
    movdqa  xmm1, [rel sha1_iv + 16]
    movdqu  [rdi + httpasm_sha1_ctx.state], xmm0
    movdqu  [rdi + httpasm_sha1_ctx.state + 16], xmm1      ; H4 and the state's padding
    xor     eax, eax
    mov     [rdi + httpasm_sha1_ctx.length], rax
    mov     [rdi + httpasm_sha1_ctx.buffered], rax          ; .buffered and .reserved
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_sha1_update(httpasm_sha1_ctx *h, const uint8_t *data, size_t n)
;   Feeds n octets (0 is allowed, data may then be anything). Whole blocks are compressed
;   straight from data; only a partial block's octets are copied into h.
;   The total fed must stay below 2^61 octets (FIPS 180-4: a message below 2^64 bits).
; -----------------------------------------------------------------------------
global httpasm_sha1_update:function (httpasm_sha1_update.end - httpasm_sha1_update)
align 16
httpasm_sha1_update:
    push    rbx
    push    r12
    push    r13                             ; three pushes: rsp 16-byte aligned for the calls
    mov     rbx, rdi                        ; h
    mov     r12, rsi                        ; the octets not taken yet
    mov     r13, rdx                        ; how many
    add     [rbx + httpasm_sha1_ctx.length], rdx
    mov     eax, [rbx + httpasm_sha1_ctx.buffered]
    test    eax, eax
    jz      .blocks
    ; A partial block waits: fill it, if the data can.
    mov     ecx, 64
    sub     ecx, eax                        ; the octets it lacks (1-63)
    cmp     r13, rcx
    jb      .keep                           ; still not a block
    lea     rdi, [rbx + httpasm_sha1_ctx.buffer + rax]
    mov     rsi, r12
    call    ha_copy_short                   ; keeps rcx
    add     r12, rcx
    sub     r13, rcx
    lea     rdi, [rbx + httpasm_sha1_ctx.state]
    lea     rsi, [rbx + httpasm_sha1_ctx.buffer]
    mov     edx, 1
    call    ha_sha1_blocks
    mov     dword [rbx + httpasm_sha1_ctx.buffered], 0
.blocks:
    mov     rdx, r13
    shr     rdx, 6
    jz      .tail
    lea     rdi, [rbx + httpasm_sha1_ctx.state]
    mov     rsi, r12
    call    ha_sha1_blocks
    mov     rax, r13
    and     rax, -64
    add     r12, rax
    and     r13, 63
.tail:
    xor     eax, eax                        ; the buffer is empty here
.keep:                                      ; eax = octets buffered, r13 (< 64 - eax) to add
    lea     rdi, [rbx + httpasm_sha1_ctx.buffer + rax]
    mov     rsi, r12
    mov     rcx, r13
    call    ha_copy_short
    add     [rbx + httpasm_sha1_ctx.buffered], r13d
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_sha1_final(httpasm_sha1_ctx *h, uint8_t digest[20])
;   The padding of FIPS 180-4 5.1.1 (0x80, zeros, the length in bits as 64 bits big-endian: the
;   same as SHA-256's), its last one or two blocks, and the digest, big-endian. The padded blocks
;   are built in a zeroed pad on the stack and compressed from there. Then h and the pad are
;   wiped to zeros: they held the message's last octets (a password's, an HMAC key's padding);
;   another hash starts with httpasm_sha1_init.
; -----------------------------------------------------------------------------
FIN1_PAD    equ 0           ; two blocks: the padding needs the second past 55 octets
FIN1_FRAME  equ 128         ; the pad; the frame takes 8 more, so rsp stays 16-byte aligned

global httpasm_sha1_final:function (httpasm_sha1_final.end - httpasm_sha1_final)
align 16
httpasm_sha1_final:
    push    rbx
    push    r12
    sub     rsp, FIN1_FRAME + 8             ; two pushes + 136: aligned for the calls
    mov     rbx, rdi
    mov     r12, rsi
    pxor    xmm0, xmm0
%assign i 0
%rep 8
    movdqa  [rsp + FIN1_PAD + 16 * i], xmm0
  %assign i i + 1
%endrep
    lea     rdi, [rsp + FIN1_PAD]
    lea     rsi, [rbx + httpasm_sha1_ctx.buffer]
    mov     ecx, [rbx + httpasm_sha1_ctx.buffered]
    call    ha_copy_short                   ; keeps rcx
    mov     byte [rsp + FIN1_PAD + rcx], 0x80
    ; One block when the length fits after the 0x80 (55 octets buffered at most), else two.
    mov     edx, 1
    cmp     ecx, 56
    jb      .one_block
    mov     edx, 2
.one_block:
    mov     rax, [rbx + httpasm_sha1_ctx.length]
    shl     rax, 3                          ; bits
    bswap   rax
    mov     rcx, rdx
    shl     rcx, 6
    mov     [rsp + FIN1_PAD + rcx - 8], rax ; the last 8 octets of the last block
    lea     rdi, [rbx + httpasm_sha1_ctx.state]
    lea     rsi, [rsp + FIN1_PAD]
    call    ha_sha1_blocks
%assign i 0
%rep 5
    mov     eax, [rbx + httpasm_sha1_ctx.state + 4 * i]
    bswap   eax
    mov     [r12 + 4 * i], eax
  %assign i i + 1
%endrep
    pxor    xmm0, xmm0                      ; the wipes: h's 112 octets, the pad's 128
%assign i 0
%rep 7
    movdqu  [rbx + 16 * i], xmm0
  %assign i i + 1
%endrep
%assign i 0
%rep 8
    movdqa  [rsp + FIN1_PAD + 16 * i], xmm0
  %assign i i + 1
%endrep
    add     rsp, FIN1_FRAME + 8
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_sha1(const uint8_t *data, size_t n, uint8_t digest[20])
;   The digest of n octets at once: a running hash on the stack, fed once, finished (and so
;   wiped) before returning.
; -----------------------------------------------------------------------------
global httpasm_sha1:function (httpasm_sha1.end - httpasm_sha1)
align 16
httpasm_sha1:
    push    r12
    push    r13
    push    r14
    sub     rsp, httpasm_sha1_ctx_size      ; 112: three pushes + 112 keep rsp aligned
    mov     r12, rdi
    mov     r13, rsi
    mov     r14, rdx
    mov     rdi, rsp
    call    httpasm_sha1_init
    mov     rdi, rsp
    mov     rsi, r12
    mov     rdx, r13
    call    httpasm_sha1_update
    mov     rdi, rsp
    mov     rsi, r14
    call    httpasm_sha1_final
    add     rsp, httpasm_sha1_ctx_size
    pop     r14
    pop     r13
    pop     r12
    ret
.end:
