; =============================================================================
; crypto/md5.asm - MD5 (RFC 1321): the running hash of the C ABI (httpasm_md5_init, _update, _final), its one-shot
; form (httpasm_md5), and ha_md5_blocks, the compression of whole 64-octet blocks (M5's client, C5).
;
; What MD5 is for, here: HTTP Digest alone (RFC 7616 3.2: "to maintain backwards compatibility with [RFC2617], the MD5
; algorithm is still supported but NOT RECOMMENDED"), for the many servers that offer nothing else - and there only
; where no challenge names a SHA-2 (semantics/digest.asm). Two texts of one MD5 take a PC seconds to make, and two that
; begin as an attacker likes have forged a CA's certificate, so nothing that must tell two texts apart may rest on it:
; no signature, no certificate, no name for content. Digest asks something else of it, that a password not be read back
; out of a digest, and that holds as far as the password itself does: RFC 7616 5.13 calls the whole scheme weak "by
; modern cryptographic standards".
;
; One version for every CPU. An MD5 step needs the one before it, so nothing of one message runs beside itself; what
; decides the speed is how many instructions stand between a step's result and the next one's. There are five at
; least in rounds 1 and 4, and four in 2 and 3:
;   - G(b, c, d) = (b & d) | (c & ~d) has two halves that never share a bit, so they are added one after the other
;     instead of ORed, the half without b first: b, the newest value, then waits for one AND alone;
;   - H's c ^ d is kept from one step to the next (b ^ c ^ d, with d taken out again, is the next step's c ^ d).
; Measured (2026-12-24, a Platinum 8269CY, 41 paired rounds): 10% fewer cycles a block than with each function in its
; textbook form, and 5% fewer than libcrypto 3.5's MD5 in bulk. BMI1's andn, and lea for the constants, changed nothing.
; Neither a branch nor a memory address depends on the data: MD5 is constant time by construction, so hashing a
; password shows nothing but its length.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "generated/md5.inc"

section .rodata
align 16
; The initial state (RFC 1321 3.3: words A, B, C, D, low-order octets first), padded to 32 octets as the context keeps it.
md5_iv:
    dd 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0, 0, 0, 0

section .text

; -----------------------------------------------------------------------------
; MD5_STEP f, i, k, s, t: one step (RFC 1321 3.4), a = b + ((a + f(b, c, d) + X[k] + T[i]) <<< s), on the working words
; in the registers MD_A to MD_D, which are then renamed: the new a is the next step's b, and nothing moves. HA_MD5_STEPS
; (generated/md5.inc) expands it 64 times. What of a's sum does not need b goes first, as far from b's arrival as it can.
;   In: rsi = the block. eax holds c ^ d from step to step in round 3. Clobbers eax, ecx.
; -----------------------------------------------------------------------------
%macro MD5_STEP 5
  %ifidn %1, F                              ; (b & c) | (~b & d), written d ^ (b & (c ^ d))
    mov     eax, MD_C
    add     MD_A, [rsi + 4 * %3]
    xor     eax, MD_D
    add     MD_A, %5
    and     eax, MD_B
    xor     eax, MD_D
    add     MD_A, eax
  %elifidn %1, G                            ; (c & ~d) + (b & d)
    mov     eax, MD_D
    mov     ecx, MD_D
    add     MD_A, [rsi + 4 * %3]
    not     eax
    add     MD_A, %5
    and     eax, MD_C
    and     ecx, MD_B
    add     MD_A, eax
    add     MD_A, ecx
  %elifidn %1, H                            ; b ^ (c ^ d)
   %if %2 == 33                             ; the round's first step: no c ^ d is there yet
    mov     eax, MD_C
    xor     eax, MD_D
   %endif
    add     MD_A, [rsi + 4 * %3]
    add     MD_A, %5
    xor     eax, MD_B
    add     MD_A, eax
    xor     eax, MD_D                       ; b ^ c: the next step's c ^ d
  %else                                     ; I: c ^ (b | ~d)
    mov     eax, MD_D
    not     eax
    add     MD_A, [rsi + 4 * %3]
    or      eax, MD_B
    add     MD_A, %5
    xor     eax, MD_C
    add     MD_A, eax
  %endif
    rol     MD_A, %4
    add     MD_A, MD_B
  %xdefine MD_NEW MD_A
  %xdefine MD_A MD_D
  %xdefine MD_D MD_C
  %xdefine MD_C MD_B
  %xdefine MD_B MD_NEW
%endmacro

; -----------------------------------------------------------------------------
; ha_md5_blocks: MD5's compression of whole blocks into a state (RFC 1321 3.4).
;   In: rdi = the state (4 dwords, A to D), rsi = the blocks, rdx = how many (0 does nothing).
;   Out: the state updated. Keeps rbx, rbp, r12-r15 and rdi. Clobbers rax, rcx, rdx, rsi, r8-r11 and the flags; no
;   vector register and no stack: nothing of a block is copied anywhere.
;   Memory: reads rsi[0..64 * rdx); writes the state's 16 octets only.
; -----------------------------------------------------------------------------
global ha_md5_blocks:function hidden (ha_md5_blocks.end - ha_md5_blocks)
align 16
ha_md5_blocks:
    shl     rdx, 6
    jz      .nothing
    add     rdx, rsi                        ; the data's end
    mov     r8d, [rdi]
    mov     r9d, [rdi + 4]
    mov     r10d, [rdi + 8]
    mov     r11d, [rdi + 12]
align 16
.block:
%xdefine MD_A r8d
%xdefine MD_B r9d
%xdefine MD_C r10d
%xdefine MD_D r11d
    HA_MD5_STEPS MD5_STEP
    ; 64 renamings are 16 full turns: a to d are in r8d to r11d again, and each is added to what it was before the block.
    add     r8d, [rdi]
    mov     [rdi], r8d
    add     r9d, [rdi + 4]
    mov     [rdi + 4], r9d
    add     r10d, [rdi + 8]
    mov     [rdi + 8], r10d
    add     r11d, [rdi + 12]
    mov     [rdi + 12], r11d
    add     rsi, 64
    cmp     rsi, rdx
    jb      .block
.nothing:
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_md5_init(httpasm_md5_ctx *h)
;   A new hash: the initial state, nothing fed. Writes the state (A to D, then four zero dwords that give the context
;   SHA-256's layout), the length and the count; the buffer is left as it was, since only its first .buffered octets are
;   ever read.
; -----------------------------------------------------------------------------
global httpasm_md5_init:function (httpasm_md5_init.end - httpasm_md5_init)
align 16
httpasm_md5_init:
    movdqa  xmm0, [rel md5_iv]
    movdqa  xmm1, [rel md5_iv + 16]
    movdqu  [rdi + httpasm_md5_ctx.state], xmm0
    movdqu  [rdi + httpasm_md5_ctx.state + 16], xmm1
    xor     eax, eax
    mov     [rdi + httpasm_md5_ctx.length], rax
    mov     [rdi + httpasm_md5_ctx.buffered], rax           ; .buffered and .reserved
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_md5_update(httpasm_md5_ctx *h, const uint8_t *data, size_t n)
;   Feeds n octets (0 is allowed, data may then be anything). Whole blocks are compressed straight from data; only a
;   partial block's octets are copied into h. RFC 1321 3.2 counts a message's bits modulo 2^64, and so does this:
;   a message may have any length.
; -----------------------------------------------------------------------------
global httpasm_md5_update:function (httpasm_md5_update.end - httpasm_md5_update)
align 16
httpasm_md5_update:
    push    rbx
    push    r12
    push    r13                             ; three pushes: rsp 16-byte aligned for the calls
    mov     rbx, rdi                        ; h
    mov     r12, rsi                        ; the octets not taken yet
    mov     r13, rdx                        ; how many
    add     [rbx + httpasm_md5_ctx.length], rdx
    mov     eax, [rbx + httpasm_md5_ctx.buffered]
    test    eax, eax
    jz      .blocks
    ; A partial block waits: fill it, if the data can.
    mov     ecx, 64
    sub     ecx, eax                        ; the octets it lacks (1-63)
    cmp     r13, rcx
    jb      .keep                           ; still not a block (a full one could wait, too: the next call compresses it)
    lea     rdi, [rbx + httpasm_md5_ctx.buffer + rax]
    mov     rsi, r12
    call    ha_copy_short                   ; keeps rcx
    add     r12, rcx
    sub     r13, rcx
    lea     rdi, [rbx + httpasm_md5_ctx.state]
    lea     rsi, [rbx + httpasm_md5_ctx.buffer]
    mov     edx, 1
    call    ha_md5_blocks
    mov     dword [rbx + httpasm_md5_ctx.buffered], 0
.blocks:
    mov     rdx, r13
    shr     rdx, 6
    jz      .tail
    lea     rdi, [rbx + httpasm_md5_ctx.state]
    mov     rsi, r12
    call    ha_md5_blocks
    mov     rax, r13
    and     rax, -64
    add     r12, rax
    and     r13, 63
.tail:
    xor     eax, eax                        ; the buffer is empty here
.keep:                                      ; eax = octets buffered, r13 (< 64 - eax) to add
    lea     rdi, [rbx + httpasm_md5_ctx.buffer + rax]
    mov     rsi, r12
    mov     rcx, r13
    call    ha_copy_short
    add     [rbx + httpasm_md5_ctx.buffered], r13d
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_md5_final(httpasm_md5_ctx *h, uint8_t digest[16])
;   The padding of RFC 1321 3.1 and 3.2 (0x80, zeros, the length in bits as 64 bits, low-order octet first), its last one
;   or two blocks, and the digest: A to D, low-order octets first, which is how the state lies in memory. The padded
;   blocks are built in a zeroed pad on the stack and compressed from there. Then h and the pad are wiped to zeros: they
;   held the message's last octets (in Digest, a password's); another hash starts with httpasm_md5_init.
; -----------------------------------------------------------------------------
FINM_PAD    equ 0           ; two blocks: the padding needs the second past 55 octets
FINM_FRAME  equ 128         ; the pad; the frame takes 8 more, so rsp stays 16-byte aligned

global httpasm_md5_final:function (httpasm_md5_final.end - httpasm_md5_final)
align 16
httpasm_md5_final:
    push    rbx
    push    r12
    sub     rsp, FINM_FRAME + 8             ; two pushes + 136: aligned for the calls
    mov     rbx, rdi
    mov     r12, rsi
    pxor    xmm0, xmm0
%assign i 0
%rep 8
    movdqa  [rsp + FINM_PAD + 16 * i], xmm0
  %assign i i + 1
%endrep
    lea     rdi, [rsp + FINM_PAD]
    lea     rsi, [rbx + httpasm_md5_ctx.buffer]
    mov     ecx, [rbx + httpasm_md5_ctx.buffered]
    call    ha_copy_short                   ; keeps rcx
    mov     byte [rsp + FINM_PAD + rcx], 0x80
    ; One block when the length fits after the 0x80 (55 octets buffered at most), else two.
    mov     edx, 1
    cmp     ecx, 56
    jb      .one_block
    mov     edx, 2
.one_block:
    mov     rax, [rbx + httpasm_md5_ctx.length]
    shl     rax, 3                          ; bits, modulo 2^64
    mov     rcx, rdx
    shl     rcx, 6
    mov     [rsp + FINM_PAD + rcx - 8], rax ; the last 8 octets of the last block
    lea     rdi, [rbx + httpasm_md5_ctx.state]
    lea     rsi, [rsp + FINM_PAD]
    call    ha_md5_blocks
    movdqu  xmm1, [rbx + httpasm_md5_ctx.state]
    movdqu  [r12], xmm1
    pxor    xmm0, xmm0                      ; the wipes: h's 112 octets, the pad's 128
%assign i 0
%rep 7
    movdqu  [rbx + 16 * i], xmm0
  %assign i i + 1
%endrep
%assign i 0
%rep 8
    movdqa  [rsp + FINM_PAD + 16 * i], xmm0
  %assign i i + 1
%endrep
    add     rsp, FINM_FRAME + 8
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_md5(const uint8_t *data, size_t n, uint8_t digest[16])
;   The digest of n octets at once: a running hash on the stack, fed once, finished (and so wiped) before returning.
; -----------------------------------------------------------------------------
global httpasm_md5:function (httpasm_md5.end - httpasm_md5)
align 16
httpasm_md5:
    push    r12
    push    r13
    push    r14
    sub     rsp, httpasm_md5_ctx_size       ; 112: three pushes + 112 keep rsp aligned
    mov     r12, rdi
    mov     r13, rsi
    mov     r14, rdx
    mov     rdi, rsp
    call    httpasm_md5_init
    mov     rdi, rsp
    mov     rsi, r12
    mov     rdx, r13
    call    httpasm_md5_update
    mov     rdi, rsp
    mov     rsi, r14
    call    httpasm_md5_final
    add     rsp, httpasm_md5_ctx_size
    pop     r14
    pop     r13
    pop     r12
    ret
.end:
