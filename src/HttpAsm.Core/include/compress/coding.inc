; =============================================================================
; compress/coding.inc - what the content codings' decoder (compress/coding.asm: httpasm_decoder_*) and its
; parts (coding_deflate.asm, coding_brotli.asm, coding_zstd.asm) share: the head of a decoder's memory, the
; frame of a call with its beginning and end, the reading of bits where every bound is looked at, and what
; keeps a hot loop fast on Intel's processors. M5's client, C5.
; =============================================================================
%ifndef HTTPASM_CODING_INC
%define HTTPASM_CODING_INC

; -----------------------------------------------------------------------------
; The head of a decoder's memory, the same for every coding. A place in the memory is kept as an offset from its
; start, so that httpasm_decoder_move can carry a decoder elsewhere by copying it. (The one exception is
; cdb.contexts, for speed; br's move makes those addresses anew.)
;
; The output is decoded into a buffer of the decoder's own, "the window", and handed on from there: a distance
; reaches back into it whatever becomes of the caller's room, and a decoding loop always has room past the
; octet it was told to stop at. [.from, .pos) is what was decoded and not handed on yet.
; -----------------------------------------------------------------------------
struc cd
    .coding:        resd 1      ; HTTPASM_CODING_*
    .state:         resd 1      ; where the stream stands: the coding's own states, or CD_FAILED
    .error:         resd 1      ; with CD_FAILED: the answer, given once all before the fault was handed on
    .members:       resd 1      ; gzip's members, Zstandard's frames: 1 once one was read whole
    .room:          resq 1      ; the memory's octets
    .wanted:        resq 1      ; what httpasm_decoder_wanted answers
    .window:        resq 1      ; the window's place in the memory
    .window_size:   resq 1      ; its octets, the slack past them (CD_SLACK) not counted
    .base:          resq 1      ; (gzip, deflate) the first octet of the window a distance may reach
    .pos:           resq 1      ; offsets into the window
    .from:          resq 1
    .total:         resq 1      ; the octets this member (frame, stream) gave so far, handed on
    .bits:          resq 1      ; the bit buffer between calls: bits read and not used, the next in bit 0,
    .count:         resd 1      ;  how many they are (above them zeros)
    .check:         resd 1      ; the member's check so far
    .gather:        resb 16     ; a header's or a trailer's octets, when the input ended inside it,
    .gathered:      resd 1      ;  how many are there
    .pad:           resd 1
endstruc

CD_FAILED       equ 0x100       ; (past every coding's own states)

; What a decoding loop may write past the place it was told to stop at: DEFLATE's longest match (258) and the
; octet before it, and what a copy of 64 octets, then of 32 a step, writes past a match's end.
CD_SLACK        equ 384

; -----------------------------------------------------------------------------
; The frame of a call of httpasm_decoder_decode, in every coding's part; what a part needs besides comes after it
; -----------------------------------------------------------------------------
struc cf
    .io:            resq 1      ; httpasm_decoder_io *
    .in_start:      resq 1      ; the input as it came
    .in_end:        resq 1
    .out_start:     resq 1      ; the caller's room as it came,
    .out:           resq 1      ;  where the next octet goes in it,
    .out_end:       resq 1      ;  its end
    .starved:       resd 1      ; 1: the input ended inside something
    .pad:           resd 1
endstruc

; -----------------------------------------------------------------------------
; CD_ENTER frame: a part's beginning. rdi = the decoder, rsi = httpasm_decoder_io -> the registers a call keeps
; saved, a frame of so many octets (a multiple of 16 and 8 more: the stack stays 16-aligned) with cf filled in,
; and the registers all parts use alike:
;   rbx   the bits read ahead, the next in bit 0
;   ebp   how many of them count
;   r13   the decoder
;   r14   the next octet of input
; Clobbers rax, rcx.
; -----------------------------------------------------------------------------
%macro CD_ENTER 1
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, %1
    mov     r13, rdi
    mov     [rsp + cf.io], rsi
    mov     r14, [rsi + httpasm_decoder_io.in]
    mov     rax, [rsi + httpasm_decoder_io.in_left]
    mov     [rsp + cf.in_start], r14
    add     rax, r14
    mov     [rsp + cf.in_end], rax
    mov     rax, [rsi + httpasm_decoder_io.out]
    mov     rcx, [rsi + httpasm_decoder_io.out_left]
    mov     [rsp + cf.out_start], rax
    mov     [rsp + cf.out], rax
    add     rcx, rax
    mov     [rsp + cf.out_end], rcx
    mov     dword [rsp + cf.starved], 0
    mov     rbx, [r13 + cd.bits]
    mov     ebp, [r13 + cd.count]
%endmacro

; -----------------------------------------------------------------------------
; CD_TURN: (br, zstd) the label .turn of a part's body, where every piece of work ends: what stands decoded in the window
; goes to the caller, as far as its room does; with more than that it leaves by .full, and by .hungry when the input
; ended inside something. Else it goes on behind the macro, all of the window handed on.
; -----------------------------------------------------------------------------
%macro CD_TURN 0
.turn:
    mov     rdx, [r13 + cd.pos]
    mov     rsi, [r13 + cd.from]
    sub     rdx, rsi
    jz      .handed
    mov     rax, [rsp + cf.out_end]
    mov     rdi, [rsp + cf.out]
    sub     rax, rdi
    jz      .full
    cmp     rdx, rax
    cmova   rdx, rax
    add     [r13 + cd.from], rdx
    add     [r13 + cd.total], rdx
    add     [rsp + cf.out], rdx
    add     rsi, [r13 + cd.window]
    add     rsi, r13
    call    ha_coding_copy
    jmp     .turn
.handed:
    cmp     dword [rsp + cf.starved], 0
    jne     .hungry
%endmacro

; -----------------------------------------------------------------------------
; CD_LEAVE frame: a part's end. eax = the answer -> the bit buffer kept for the next call, the io moved on, return.
; -----------------------------------------------------------------------------
%macro CD_LEAVE 1
    mov     rdx, -1                         ; the bits past the count off: they are given again, or were given back
    mov     ecx, ebp
    shl     rdx, cl
    not     rdx
    and     rbx, rdx
    mov     [r13 + cd.bits], rbx
    mov     [r13 + cd.count], ebp
    mov     rsi, [rsp + cf.io]
    mov     rcx, [rsp + cf.in_end]
    mov     [rsi + httpasm_decoder_io.in], r14
    sub     rcx, r14
    mov     [rsi + httpasm_decoder_io.in_left], rcx
    mov     rcx, [rsp + cf.out]
    mov     rdx, [rsp + cf.out_end]
    mov     [rsi + httpasm_decoder_io.out], rcx
    sub     rdx, rcx
    mov     [rsi + httpasm_decoder_io.out_left], rdx
    add     rsp, %1
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
%endmacro

; -----------------------------------------------------------------------------
; CD_GIVE_BACK: a call that ends before its input does: whole octets in the bit buffer that came with this call go
; back to the input. So what a stream's last call used is exact: what the buffer holds between two calls is always
; the beginning of one thing that is not whole yet, and what is read past that thing's end came with the call that
; ends it. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
%macro CD_GIVE_BACK 0
    mov     eax, ebp
    shr     eax, 3
    mov     rcx, r14
    sub     rcx, [rsp + cf.in_start]
    cmp     rax, rcx
    cmova   rax, rcx
    sub     r14, rax
    shl     eax, 3
    sub     ebp, eax
%endmacro

; -----------------------------------------------------------------------------
; CD_NEED: the routine .need of a part: ecx = bits wanted (56 at most) -> CF clear with that many counted in rbx, or
; CF set when the input ends first, with all there are: rbx then has zeros above them. Called from the part's body,
; whose frame is at rsp + 8. Clobbers rax, rdx, rdi; keeps ecx.
; -----------------------------------------------------------------------------
%macro CD_NEED 0
.need:
    cmp     ebp, ecx
    jae     .need_have
    mov     edi, ecx
    mov     rax, [rsp + 8 + cf.in_end]
    sub     rax, r14
    cmp     rax, 8
    jb      .need_octet
    mov     rax, [r14]
    mov     ecx, ebp
    shl     rax, cl
    or      rbx, rax
    mov     eax, 63
    sub     eax, ebp
    shr     eax, 3                          ; the whole octets that fit
    add     r14, rax
    lea     ebp, [rbp + rax * 8]
    mov     ecx, edi
.need_have:
    clc
    ret
.need_octet:
    ; the input's last octets, one by one, as long as they fit
    dec     rax
    js      .need_all
    cmp     ebp, 56
    ja      .need_all
    movzx   edx, byte [r14]
    mov     ecx, ebp
    shl     rdx, cl
    or      rbx, rdx
    inc     r14
    add     ebp, 8
    jmp     .need_octet
.need_all:
    mov     ecx, edi
    cmp     ebp, ecx
    ret
%endmacro

; -----------------------------------------------------------------------------
; CD_GATHER: the routine .gather of a part: ecx = the octets of a small field wanted (16 at most) -> CF clear with them
; at cd.gather, or CF set when the input ends first; cd.gathered says how many are there, and is the caller's to put
; back to 0. Called from the part's body, whose frame is at rsp + 8. Clobbers rax, rdx.
; -----------------------------------------------------------------------------
%macro CD_GATHER 0
.gather:
    mov     eax, [r13 + cd.gathered]
.gather_octet:
    cmp     eax, ecx
    jae     .gather_whole
    cmp     r14, [rsp + 8 + cf.in_end]
    jae     .gather_cut
    mov     dl, [r14]
    inc     r14
    mov     [r13 + cd.gather + rax], dl
    inc     eax
    mov     [r13 + cd.gathered], eax
    jmp     .gather_octet
.gather_whole:
    clc
    ret
.gather_cut:
    stc
    ret
%endmacro

; -----------------------------------------------------------------------------
; CD_BRANCH octets: stands before a jump of a hot loop, or before a compare and the jump it fuses with, that
; take so many octets (12 at most), and moves them past the next 32-octet boundary where they would touch it.
; Intel's processors from Skylake to Comet Lake keep no decoded form of a 32-octet block that a jump crosses
; or ends (the "JCC erratum", as their microcode cures it); a loop with such jumps runs at its decoders'
; speed. Measured here on a Cascade Lake: DEFLATE's loop 8% slower, with 70% of its micro-operations from the
; decoders. It costs one instruction that does nothing, on every processor.
; -----------------------------------------------------------------------------
%macro CD_BRANCH 1
%%left      equ 32 - (($ - $$) & 31)
%%pad       equ (%%left <= (%1)) * %%left
    times (%%pad == 1)  db 0x90
    times (%%pad == 2)  db 0x66, 0x90
    times (%%pad == 3)  db 0x0F, 0x1F, 0x00
    times (%%pad == 4)  db 0x0F, 0x1F, 0x40, 0x00
    times (%%pad == 5)  db 0x0F, 0x1F, 0x44, 0x00, 0x00
    times (%%pad == 6)  db 0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00
    times (%%pad == 7)  db 0x0F, 0x1F, 0x80, 0x00, 0x00, 0x00, 0x00
    times (%%pad == 8)  db 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00
    times (%%pad == 9)  db 0x66, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00
    times (%%pad == 10) db 0x66, 0x2E, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00
    times (%%pad == 11) db 0x66, 0x66, 0x2E, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00
    times (%%pad == 12) db 0x66, 0x66, 0x66, 0x2E, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00
%endmacro

%endif
