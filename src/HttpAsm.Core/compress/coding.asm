; =============================================================================
; compress/coding.asm - the content codings' decoder (RFC 9110 8.4), one for all of them: a body that comes as
; gzip, deflate, br or zstd goes in piece by piece, as it arrives, and its octets come out into whatever room the
; caller has. M5's client, C5. This file is the C ABI, httpasm_decoder_*, and what the codings share; each
; coding has a file of its own (coding_deflate.asm for gzip and deflate, coding_brotli.asm, coding_zstd.asm).
;
; The core allocates nothing: a decoder lives in one block of the caller's memory, and whatever it needs more of
; it asks for (HTTPASM_DECODER_ROOM, httpasm_decoder_move). So the caller decides how much a stranger's body may
; make it hold.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "compress/coding.inc"

extern ha_coding_deflate                    ; (compress/coding_deflate.asm)
extern ha_coding_deflate_room
extern ha_coding_deflate_init
extern ha_coding_brotli                     ; (compress/coding_brotli.asm)
extern ha_coding_brotli_room
extern ha_coding_brotli_init
extern ha_coding_brotli_move
extern ha_coding_zstd                       ; (compress/coding_zstd.asm)
extern ha_coding_zstd_room
extern ha_coding_zstd_init
extern ha_coding_zstd_move

CD_EINVAL       equ 22

section .rodata
; The names of the codings (RFC 9110 8.4.1 and the registry it speaks of), 8 octets each, padded with zeros, in lower
; case; their ids beside them
align 8
cd_names:
    db "gzip", 0, 0, 0, 0
    db "x-gzip", 0, 0                       ; "should be considered equivalent" to gzip (8.4.1.3)
    db "deflate", 0
    db "br", 0, 0, 0, 0, 0, 0
    db "zstd", 0, 0, 0, 0
CD_NAMES        equ ($ - cd_names) / 8
cd_name_ids:
    db HTTPASM_CODING_GZIP, HTTPASM_CODING_GZIP, HTTPASM_CODING_DEFLATE, HTTPASM_CODING_BR, HTTPASM_CODING_ZSTD

section .text

; -----------------------------------------------------------------------------
; ha_coding_copy: rdx octets from rsi to rdi, none read or written past either end. The two places may overlap
;   where the octets go down, by 64 or more. A leaf: clobbers rax, rcx, rdx, rsi, rdi, ymm0-ymm3; keeps r8-r11.
;
;   32 octets a step, the last step ending with the last octet; from CD_COPY_WIDE octets on processors of v3 go 64 a
;   step, to whole cache lines. (rep movsb, its rival there, was 15 to 18% slower on stored data, 16 to 64 KiB at a
;   time, and no faster on any other.)
; -----------------------------------------------------------------------------
CD_COPY_WIDE    equ 512
global ha_coding_copy:function hidden (ha_coding_copy.end - ha_coding_copy)
align 16
ha_coding_copy:
    cmp     rdx, 32
    jb      .few
    cmp     rdx, CD_COPY_WIDE
    jb      .steps
    HA_CPU_PICK1 HTTPASM_CPU_V3, .wide
.steps:
    lea     rax, [rsi + rdx - 32]
    lea     rcx, [rdi + rdx - 32]
.step:
    movdqu  xmm0, [rsi]
    movdqu  xmm1, [rsi + 16]
    movdqu  [rdi], xmm0
    movdqu  [rdi + 16], xmm1
    add     rsi, 32
    add     rdi, 32
    cmp     rsi, rax
    jb      .step
    movdqu  xmm0, [rax]
    movdqu  xmm1, [rax + 16]
    movdqu  [rcx], xmm0
    movdqu  [rcx + 16], xmm1
    ret
.wide:
    ; the first 64 octets and the last 64 as they lie, all others from the first whole cache line of the place on (32 octets
    ; would do for the stores; a whole line spares every other one a second line). The last are read before anything is written,
    ; as the places may overlap: today's callers have none so near to each other that it would show
    vmovdqu ymm0, [rsi + rdx - 64]
    vmovdqu ymm1, [rsi + rdx - 32]
    lea     rcx, [rdi + rdx - 64]
    vmovdqu ymm2, [rsi]
    vmovdqu ymm3, [rsi + 32]
    mov     eax, edi
    neg     eax
    and     eax, 63
    vmovdqu [rdi], ymm2
    vmovdqu [rdi + 32], ymm3
    add     rsi, rax
    add     rdi, rax
.line:
    vmovdqu ymm2, [rsi]
    vmovdqu ymm3, [rsi + 32]
    vmovdqa [rdi], ymm2
    vmovdqa [rdi + 32], ymm3
    add     rsi, 64
    add     rdi, 64
    cmp     rdi, rcx
    jb      .line
    vmovdqu [rcx], ymm0
    vmovdqu [rcx + 32], ymm1
    vzeroupper
    ret
.few:
    ; two of the largest size that fits, overlapping
    cmp     edx, 16
    jae     .sixteen
    cmp     edx, 8
    jae     .eight
    cmp     edx, 4
    jae     .four
    test    edx, edx
    jz      .none
    movzx   eax, byte [rsi]
    movzx   ecx, byte [rsi + rdx - 1]
    mov     [rdi], al
    mov     [rdi + rdx - 1], cl
    shr     edx, 1
    movzx   eax, byte [rsi + rdx]           ; (the middle one of three)
    mov     [rdi + rdx], al
.none:
    ret
.sixteen:
    movdqu  xmm0, [rsi]
    movdqu  xmm1, [rsi + rdx - 16]
    movdqu  [rdi], xmm0
    movdqu  [rdi + rdx - 16], xmm1
    ret
.eight:
    mov     rax, [rsi]
    mov     rcx, [rsi + rdx - 8]
    mov     [rdi], rax
    mov     [rdi + rdx - 8], rcx
    ret
.four:
    mov     eax, [rsi]
    mov     ecx, [rsi + rdx - 4]
    mov     [rdi], eax
    mov     [rdi + rdx - 4], ecx
    ret
.end:

; -----------------------------------------------------------------------------
; uint32_t httpasm_coding(const uint8_t *name, size_t length)
;   The coding that name[0..length), a content-coding token, stands for (HTTPASM_CODING_*), its letters in either case
;   (RFC 9110 8.4.1), "x-gzip" as "gzip" (RFC9110-8.4.1.3-1); 0 for every other name, "identity" among them, and
;   "compress" and "x-compress", which are one coding (RFC9110-8.4.1.1-1) that the library does not undo. Reads the
;   length given and no octet more. A leaf: clobbers rax, rcx, rdx, rsi, r8.
; -----------------------------------------------------------------------------
global httpasm_coding:function (httpasm_coding.end - httpasm_coding)
align 16
httpasm_coding:
    lea     rax, [rsi - 1]
    cmp     rax, 8
    jae     .unknown                        ; none has 0 octets, or 8 and more
    xor     eax, eax
.octet:
    ; the name as one number, its first octet the lowest, letters in lower case
    movzx   edx, byte [rdi + rsi - 1]
    lea     ecx, [rdx - 'A']
    cmp     ecx, 'Z' - 'A'
    ja      .folded
    or      edx, 0x20
.folded:
    test    edx, edx
    jz      .unknown                        ; (a zero would read as the end of a shorter name)
    shl     rax, 8
    or      rax, rdx
    dec     rsi
    jnz     .octet
    lea     r8, [rel cd_names]
    xor     ecx, ecx
.name:
    cmp     rax, [r8 + rcx * 8]
    je      .found
    inc     ecx
    cmp     ecx, CD_NAMES
    jb      .name
.unknown:
    xor     eax, eax
    ret
.found:
    movzx   eax, byte [r8 + rcx + cd_name_ids - cd_names]
    ret
.end:

; -----------------------------------------------------------------------------
; size_t httpasm_decoder_room(uint32_t coding)
;   The octets of memory a decoder of a coding begins with, the least that httpasm_decoder_init takes; 0 for a coding
;   there is not. gzip and deflate never ask for more. Clobbers nothing but rax.
; -----------------------------------------------------------------------------
global httpasm_decoder_room:function (httpasm_decoder_room.end - httpasm_decoder_room)
align 16
httpasm_decoder_room:
    lea     eax, [rdi - 1]
    cmp     eax, HTTPASM_CODING_DEFLATE
    jb      ha_coding_deflate_room          ; (gzip, deflate)
    cmp     edi, HTTPASM_CODING_BR
    je      ha_coding_brotli_room
    cmp     edi, HTTPASM_CODING_ZSTD
    je      ha_coding_zstd_room
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_decoder_init(httpasm_decoder *d, size_t room, uint32_t coding)
;   Begins a stream of a coding in the room octets at d, whatever they held; br and zstd use what there is beyond
;   httpasm_decoder_room, gzip and deflate do not. -> 0, or -EINVAL for a coding there is not or too little memory, which
;   leave the memory as it was. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_decoder_init:function (httpasm_decoder_init.end - httpasm_decoder_init)
align 16
httpasm_decoder_init:
    push    rbx
    push    r12
    push    r13
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13d, edx
    mov     edi, edx
    call    httpasm_decoder_room
    test    rax, rax
    jz      .refused
    cmp     r12, rax
    jb      .refused
    mov     rdx, rax
    mov     rdi, rbx
    xor     eax, eax
    mov     ecx, cd_size / 8
    rep     stosq
    mov     [rbx + cd.coding], r13d
    mov     [rbx + cd.room], r12
    mov     [rbx + cd.wanted], rdx          ; (br and zstd say more, where there is more)
    mov     rdi, rbx
    cmp     r13d, HTTPASM_CODING_BR
    je      .brotli
    ja      .zstd
    call    ha_coding_deflate_init
    jmp     .begun
.zstd:
    call    ha_coding_zstd_init
    jmp     .begun
.brotli:
    call    ha_coding_brotli_init
.begun:
    xor     eax, eax
    jmp     .done
.refused:
    mov     eax, -CD_EINVAL
.done:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_decoder_decode(httpasm_decoder *d, httpasm_decoder_io *io)
;   Decodes what io->in has into io->out's room, moves both on, and says why it stopped:
;     HTTPASM_DECODER_INPUT   every octet of the input is used, and the stream goes on
;     HTTPASM_DECODER_OUTPUT  the room is full, and there is more: call again, with more input or without
;     HTTPASM_DECODER_DONE    the stream is whole. What is left of the input is not part of it
;     HTTPASM_DECODER_ROOM    the decoder needs httpasm_decoder_wanted octets of memory to go on (br, zstd): carry it
;                             into as many with httpasm_decoder_move, or give the stream up
;     -HTTPASM_ERROR_CODING_* the stream is broken. Every octet before the fault was given out first (of zstd, every
;                             block before the broken one), and the same answer comes at every call after this one
;   However the input and the room are cut into pieces, the octets are the same, and so is the end. Reads no octet past
;   the input and writes none past the room. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_decoder_decode:function (httpasm_decoder_decode.end - httpasm_decoder_decode)
align 16
httpasm_decoder_decode:
    cmp     dword [rdi + cd.coding], HTTPASM_CODING_BR
    jb      ha_coding_deflate
    je      ha_coding_brotli
    jmp     ha_coding_zstd
.end:

; -----------------------------------------------------------------------------
; size_t httpasm_decoder_wanted(const httpasm_decoder *d)
;   The octets of memory the decoder needs, all in all, which are the least it can be carried into: after
;   HTTPASM_DECODER_ROOM more than it has, else what it has or less. Clobbers nothing but rax.
; -----------------------------------------------------------------------------
global httpasm_decoder_wanted:function (httpasm_decoder_wanted.end - httpasm_decoder_wanted)
align 16
httpasm_decoder_wanted:
    mov     rax, [rdi + cd.wanted]
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_decoder_move(httpasm_decoder *to, size_t room, httpasm_decoder *from)
;   Carries a decoder into the room octets at to, which do not overlap its own: at any time, and after
;   HTTPASM_DECODER_ROOM to let it go on. What is at from is of no use after it, and is the caller's to free. -> 0, or
;   -EINVAL when room is less than httpasm_decoder_wanted says: nothing is done then, and from is a decoder still.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_decoder_move:function (httpasm_decoder_move.end - httpasm_decoder_move)
align 16
httpasm_decoder_move:
    cmp     rsi, [rdx + cd.wanted]
    jb      .refused
    sub     rsp, 8
    cmp     dword [rdx + cd.coding], HTTPASM_CODING_BR
    je      .brotli
    ja      .zstd
    ; gzip and deflate: as it is, cd.room too, which neither looks at
    mov     rsi, rdx
    mov     rdx, [rdx + cd.wanted]
    call    ha_coding_copy
    jmp     .moved
.zstd:
    call    ha_coding_zstd_move
    jmp     .moved
.brotli:
    call    ha_coding_brotli_move
.moved:
    add     rsp, 8
    xor     eax, eax
    ret
.refused:
    mov     eax, -CD_EINVAL
    ret
.end:
