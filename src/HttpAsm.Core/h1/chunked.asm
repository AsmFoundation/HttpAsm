; =============================================================================
; h1/chunked.asm - the chunked transfer coding (RFC 9112 section 7.1):
; httpasm_h1_chunked_decode, httpasm_h1_parse_trailers, and ha_h1_head_end, the search for a
; head's end that the trailer and response parsers share.
;
; Rules, by registry row (specs/requirements.tsv):
;   - chunk-size = 1*HEXDIG, at most 16 digits and below 2^63: a larger numeral is refused,
;     never wrapped (RFC9112-7.1-3).
;   - (M5's client, C5) whitespace after a chunk-size leads to a chunk-ext (its BWS), and to the line's end only where the
;     state's flags say HTTPASM_CHUNKED_PADDED: an answer's, some servers padding their sizes, and no request's.
;   - chunk-ext is skipped (RFC9112-7.1.1-3: unrecognized extensions are ignored), up to
;     HA_CHUNK_MAX_EXTENSION octets per line (RFC9112-7.1.1-4 asks for a limit). It must not
;     hold a control character other than HTAB, so a CR or LF in it cannot split the line
;     differently for two parsers.
;   - Every line ends in CRLF; chunk-data is followed by CRLF.
;   - The trailer section is parsed like a head, every field flagged TRAILER and never merged
;     into the header section (RFC 9110 6.5.1).
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "h1/h1.inc"

; -----------------------------------------------------------------------------
; CH_MOVE_DOWN: rdi[0..rax) = rsi[0..rax), with rdi <= rsi; the two may overlap (chunk data
; moving down over the framing removed before it). rax >= 1, kept.
;   The result is memmove's, exactly what the forward rep movsb it replaces gave: every piece is
;   loaded before it is stored and the copy runs forward, so a destination below the source
;   never overwrites a source octet still to be read. Below 16 octets: two loads of the size
;   class (the second ending at the end), then two stores. 16 to 255: 16-octet steps forward,
;   the last 16 loaded first and stored last. 256 and up: ch_move_long.
;   Clobbers rcx, rdx, rsi, rdi, xmm0-xmm8 and the flags.
; -----------------------------------------------------------------------------
%macro CH_MOVE_DOWN 0
    cmp     rax, 256
    jae     %%long
    cmp     rax, 16
    jae     %%steps
    cmp     eax, 8
    jae     %%eight
    cmp     eax, 4
    jae     %%four
    cmp     eax, 2
    jae     %%two
    movzx   ecx, byte [rsi]                 ; one octet
    mov     [rdi], cl
    jmp     %%done
%%two:                                      ; 2-3 octets
    movzx   ecx, word [rsi]
    movzx   edx, word [rsi + rax - 2]
    mov     [rdi], cx
    mov     [rdi + rax - 2], dx
    jmp     %%done
%%four:                                     ; 4-7 octets
    mov     ecx, [rsi]
    mov     edx, [rsi + rax - 4]
    mov     [rdi], ecx
    mov     [rdi + rax - 4], edx
    jmp     %%done
%%eight:                                    ; 8-15 octets
    mov     rcx, [rsi]
    mov     rdx, [rsi + rax - 8]
    mov     [rdi], rcx
    mov     [rdi + rax - 8], rdx
    jmp     %%done
%%steps:                                    ; 16-255 octets
    movdqu  xmm0, [rsi + rax - 16]          ; the last 16, before any store
    xor     ecx, ecx
%%step:
    movdqu  xmm1, [rsi + rcx]
    movdqu  [rdi + rcx], xmm1
    add     rcx, 16
    lea     rdx, [rcx + 16]
    cmp     rdx, rax
    jbe     %%step
    movdqu  [rdi + rax - 16], xmm0          ; overlaps the last whole step when needed
    jmp     %%done
%%long:
    call    ch_move_long
%%done:
%endmacro

section .text

; -----------------------------------------------------------------------------
; ch_move_long: CH_MOVE_DOWN's 256 octets and more: four registers a step, forward, the destination aligned. The first register's
; octets and the last step's are loaded before any store and stored last: a step's stores may lie on both at the source.
;   Until 2026-12-26 this was a rep movsb. On Intel's processors its long copies are fast only where the two are 64 octets apart or more: nearer
;   than that they go an octet at a time. And a chunk's data is never far from its place, which is as many octets below it as
;   there was framing before it in the input: six for the first chunk of 16 KiB, eight more for each one behind it. That move cost a long chunked
;   answer more there than everything else together (docs/DESIGN.md, "C5, a turn for a read"). AMD's have no such trouble, and there the
;   rep movsb was faster than steps of 16 octets, not than those of 32.
;   Two versions, the same octets for every input (HA_CPU_PICK1 at the entry): 16 octets a register, and at v3 32.
;   In: rdi, rsi, rax as CH_MOVE_DOWN has them, rax >= 256. Clobbers rcx, rdx, xmm0-xmm8 and the flags. Keeps the rest.
; -----------------------------------------------------------------------------
align 16
ch_move_long:
    HA_CPU_PICK1 HTTPASM_CPU_V3, .v3
    movdqu  xmm8, [rsi]                     ; the first 16
    movdqu  xmm4, [rsi + rax - 64]          ; the last 64
    movdqu  xmm5, [rsi + rax - 48]
    movdqu  xmm6, [rsi + rax - 32]
    movdqu  xmm7, [rsi + rax - 16]
    mov     ecx, edi
    neg     ecx
    and     ecx, 15                         ; the destination's first aligned octet: no further than the first 16 reach
    lea     rdx, [rax - 64]                 ; the steps end where the last 64 begin, or past it
.step:
    movdqu  xmm0, [rsi + rcx]
    movdqu  xmm1, [rsi + rcx + 16]
    movdqu  xmm2, [rsi + rcx + 32]
    movdqu  xmm3, [rsi + rcx + 48]
    movdqa  [rdi + rcx], xmm0
    movdqa  [rdi + rcx + 16], xmm1
    movdqa  [rdi + rcx + 32], xmm2
    movdqa  [rdi + rcx + 48], xmm3
    add     rcx, 64
    cmp     rcx, rdx
    jb      .step
    movdqu  [rdi + rax - 64], xmm4
    movdqu  [rdi + rax - 48], xmm5
    movdqu  [rdi + rax - 32], xmm6
    movdqu  [rdi + rax - 16], xmm7
    movdqu  [rdi], xmm8
    ret
.v3:
    vmovdqu ymm8, [rsi]                     ; the first 32
    vmovdqu ymm4, [rsi + rax - 128]         ; the last 128
    vmovdqu ymm5, [rsi + rax - 96]
    vmovdqu ymm6, [rsi + rax - 64]
    vmovdqu ymm7, [rsi + rax - 32]
    mov     ecx, edi
    neg     ecx
    and     ecx, 31
    lea     rdx, [rax - 128]
.v3_step:
    vmovdqu ymm0, [rsi + rcx]
    vmovdqu ymm1, [rsi + rcx + 32]
    vmovdqu ymm2, [rsi + rcx + 64]
    vmovdqu ymm3, [rsi + rcx + 96]
    vmovdqa [rdi + rcx], ymm0
    vmovdqa [rdi + rcx + 32], ymm1
    vmovdqa [rdi + rcx + 64], ymm2
    vmovdqa [rdi + rcx + 96], ymm3
    add     rcx, 128
    cmp     rcx, rdx
    jb      .v3_step
    vmovdqu [rdi + rax - 128], ymm4
    vmovdqu [rdi + rax - 96], ymm5
    vmovdqu [rdi + rax - 64], ymm6
    vmovdqu [rdi + rax - 32], ymm7
    vmovdqu [rdi], ymm8
    vzeroupper                              ; the callers' code is SSE's
    ret

; -----------------------------------------------------------------------------
; ha_h1_head_end: the end of a head (or trailer section): just past its first empty line.
;   In:  rdi = buf, rsi = len, rdx = start (the offset of the head's first line),
;        rcx = size_t *scan_from (the resume point; see httpasm_h1_parse_request), r8 = max
;        (the offset no head may end past).
;   Out: rax > 0 the end; 0 incomplete (*scan_from = len); -1 a bare LF; -2 over max. On
;        anything but 0, *scan_from is reset to 0.
;   An empty first line ends the head at once (an empty trailer section is just CRLF).
;   Keeps rbx, rbp, r12-r15. Clobbers the other general registers, xmm0, xmm1 and the flags.
; -----------------------------------------------------------------------------
global ha_h1_head_end:function hidden (ha_h1_head_end.end - ha_h1_head_end)
align 16
ha_h1_head_end:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; 5 pushes: rsp is 16-byte aligned for the calls
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, rdx
    mov     r14, rcx
    mov     r15, r8
    mov     rax, [r14]
    cmp     rax, r12
    cmova   rax, r13                        ; a stale resume point past the data
    cmp     rax, r13
    cmovb   rax, r13
.find:
    mov     r8, rax                         ; ha_find_lf keeps r8
    lea     rdi, [rbx + rax]
    mov     rsi, r12
    sub     rsi, rax
    call    ha_find_lf
    add     rax, r8
    cmp     rax, r12
    jae     .incomplete
    cmp     rax, r13
    jbe     .bare                           ; an LF that starts the first line
    cmp     byte [rbx + rax - 1], 0x0D
    jne     .bare
    lea     rdx, [r13 + 1]
    cmp     rax, rdx
    je      .found                          ; the first line is empty
    lea     rdx, [r13 + 3]
    cmp     rax, rdx
    jb      .next
    cmp     word [rbx + rax - 3], 0x0A0D
    je      .found                          ; CRLF CRLF
.next:
    inc     rax
    cmp     rax, r15
    ja      .large
    jmp     .find
.found:
    inc     rax
    cmp     rax, r15
    ja      .large
    mov     qword [r14], 0
    jmp     .out
.incomplete:
    cmp     r12, r15
    ja      .large
    mov     [r14], r12
    xor     eax, eax
    jmp     .out
.bare:
    mov     qword [r14], 0
    mov     rax, -1
    jmp     .out
.large:
    mov     qword [r14], 0
    mov     rax, -2
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_h1_chunked_decode(httpasm_h1_chunked *state, uint8_t *in, size_t len,
;                                   size_t *produced)
;   Decodes chunked framing in place. in[0..len) are body octets as received. The data octets
;   are moved to in[0..*produced) and the framing removed, so a buffer that keeps receiving can
;   be decoded call after call.
;   Returns the octets consumed (>= 0), or -400 when the framing is malformed (the state becomes
;   HTTPASM_CHUNKED_ERROR and stays so). The decoder stops right after the last chunk's line
;   (state HTTPASM_CHUNKED_TRAILERS): the trailer section starts at in[consumed], for
;   httpasm_h1_parse_trailers. state->total counts the data octets of the whole body.
;   In: rdi, rsi, rdx, rcx. Keeps rbx, rbp, r12-r15 (and, as any C function may, clobbers the
;   other general registers and xmm0-xmm8: the data's moves).
;   Two ways through, the same outcome for every input and every split into calls: a whole
;   chunk at once from its first octet when it is plain and all here (.size_start: 2.6x faster
;   on 16-octet chunks), and otherwise the state machine, octet by octet, which keeps its state
;   between calls (the chunked fuzzer checks both against an oracle, whole, in reads and one
;   octet at a time).
; -----------------------------------------------------------------------------
global httpasm_h1_chunked_decode:function (httpasm_h1_chunked_decode.end - httpasm_h1_chunked_decode)
align 16
httpasm_h1_chunked_decode:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    mov     rbx, rdi                        ; state
    mov     r12, rsi                        ; in
    mov     r13, rdx                        ; len
    mov     r14, rcx                        ; produced
    xor     r15d, r15d                      ; consumed
    xor     ebp, ebp                        ; produced so far
    cmp     dword [rbx + httpasm_h1_chunked.state], HTTPASM_CHUNKED_ERROR
    je      .malformed
    lea     r8, [rel ha_hex_value]

.next:
    cmp     r15, r13
    jae     .done
    mov     eax, [rbx + httpasm_h1_chunked.state]
    movzx   ecx, byte [r12 + r15]
    cmp     eax, HTTPASM_CHUNKED_SIZE
    je      .size_start
    cmp     eax, HTTPASM_CHUNKED_DATA
    je      .data
    cmp     eax, HTTPASM_CHUNKED_EXTENSION
    je      .extension
    cmp     eax, HTTPASM_CHUNKED_SIZE_LF
    je      .size_lf
    cmp     eax, HTTPASM_CHUNKED_DATA_CR
    je      .data_cr
    cmp     eax, HTTPASM_CHUNKED_DATA_LF
    je      .data_lf
    cmp     eax, HTTPASM_CHUNKED_EXTENSION_BWS
    je      .extension_bws
    jmp     .done                           ; TRAILERS: the trailer section is not ours

; ---- A whole chunk at once. At a chunk's first octet (state SIZE, no digit read yet), when its
; size line is plain (1-16 HEXDIG, a value below 2^63, CRLF at once) and, for data, the data and
; its CRLF are all here: the size is read in registers, the data moved down with moves sized to
; it, and the decoder stands at the next chunk's start, as the state machine would leave it.
; Everything is checked before anything is written. Anything else - an extension, whitespace,
; a numeral the state machine refuses, a line or a chunk not all here - goes to .size at the
; chunk's first octet with nothing changed, and the state machine reads it octet by octet, so
; the outcome (the octets, the counts, the state, an error) is the state machine's. A size line
; that is whole while the data is not is taken here too: state DATA, as .size_lf leaves it.
; Why: the state machine costs ~20 instructions an octet of framing (the state reloaded and
; compared each octet), most of a small chunk's cost (benchmarks/README.md).
.size_start:
    cmp     dword [rbx + httpasm_h1_chunked.size_digits], 0
    jne     .size                           ; inside a size line already: octet by octet
    xor     eax, eax                        ; the chunk-size
    xor     edx, edx                        ; its digits
    mov     rsi, r15
.whole_digit:
    cmp     rsi, r13
    jae     .whole_bail                     ; the line goes on past the input
    movzx   ecx, byte [r12 + rsi]
    movzx   ecx, byte [r8 + rcx]            ; ha_hex_value
    cmp     ecx, 0xFF
    je      .whole_digits
    cmp     edx, 16
    jae     .whole_bail                     ; past 64 bits of numeral: .size refuses it
    mov     r9, rax
    shr     r9, 59
    jnz     .whole_bail                     ; one more digit would pass 2^63: .size refuses it
    shl     rax, 4
    or      rax, rcx
    inc     edx
    inc     rsi
    jmp     .whole_digit
.whole_digits:
    test    edx, edx
    jz      .whole_bail                     ; no digit: .size refuses it
    lea     rcx, [rsi + 2]
    cmp     rcx, r13
    ja      .whole_bail                     ; the line's end not all here
    cmp     word [r12 + rsi], 0x0A0D
    jne     .whole_bail                     ; an extension, whitespace, or not CRLF
    add     rsi, 2                          ; past the chunk-size line
    test    rax, rax
    jz      .whole_last                     ; last-chunk
    mov     rcx, r13
    sub     rcx, rsi                        ; the octets after the line
    cmp     rcx, 2
    jb      .whole_partial
    sub     rcx, 2
    cmp     rax, rcx
    ja      .whole_partial                  ; the data or its CRLF still to come
    lea     rcx, [rsi + rax]                ; the data's end
    cmp     word [r12 + rcx], 0x0A0D
    jne     .whole_bail                     ; the data's CRLF is wrong: the state machine refuses
                                            ; it after moving the data, as it always has
    ; The data, rax octets, down to the output's end (rbp is below the source: framing was
    ; removed before it).
    lea     r15, [rsi + rax + 2]            ; past the data's CRLF: the next chunk's start
    lea     rdi, [r12 + rbp]
    lea     rsi, [r12 + rsi]
    add     [rbx + httpasm_h1_chunked.total], rax
    add     rbp, rax
    CH_MOVE_DOWN                            ; rdi, rsi, rax
    jmp     .next
.whole_partial:                             ; the size line is whole, the data is not
    mov     [rbx + httpasm_h1_chunked.remaining], rax
    mov     dword [rbx + httpasm_h1_chunked.state], HTTPASM_CHUNKED_DATA
    mov     r15, rsi
    jmp     .next
.whole_last:                                ; as .size_lf after a zero size
    mov     r15, rsi
    mov     dword [rbx + httpasm_h1_chunked.state], HTTPASM_CHUNKED_TRAILERS
    jmp     .done
.whole_bail:
    movzx   ecx, byte [r12 + r15]           ; .size's octet
.size:                                      ; chunk-size = 1*HEXDIG
    movzx   edx, byte [r8 + rcx]
    cmp     edx, 0xFF
    je      .size_end
    cmp     dword [rbx + httpasm_h1_chunked.size_digits], 16
    jae     .malformed                      ; more than 64 bits of numeral
    mov     rax, [rbx + httpasm_h1_chunked.remaining]
    shr     rax, 59
    jnz     .malformed                      ; one more digit would pass 2^63: refused, not wrapped
    mov     rax, [rbx + httpasm_h1_chunked.remaining]
    shl     rax, 4
    or      rax, rdx
    mov     [rbx + httpasm_h1_chunked.remaining], rax
    inc     dword [rbx + httpasm_h1_chunked.size_digits]
    inc     r15
    jmp     .next
.size_end:
    cmp     dword [rbx + httpasm_h1_chunked.size_digits], 0
    je      .malformed                      ; no digit at all
    cmp     cl, 0x0D
    je      .to_size_lf
    cmp     cl, ';'
    je      .to_extension
    cmp     cl, ' '                         ; BWS, which only a ";" may follow
    je      .to_extension_bws
    cmp     cl, 9
    je      .to_extension_bws
    jmp     .malformed
.to_extension:
    mov     dword [rbx + httpasm_h1_chunked.state], HTTPASM_CHUNKED_EXTENSION
    mov     dword [rbx + httpasm_h1_chunked.extension_length], 1
    inc     r15
    jmp     .next
.to_extension_bws:
    mov     dword [rbx + httpasm_h1_chunked.state], HTTPASM_CHUNKED_EXTENSION_BWS
    mov     dword [rbx + httpasm_h1_chunked.extension_length], 1
    inc     r15
    jmp     .next

.extension_bws:                             ; chunk-ext = *( BWS ";" ... ): whitespace, then ";" - or a padded size's CR
    cmp     cl, ';'
    jne     .extension_bws_space
    mov     dword [rbx + httpasm_h1_chunked.state], HTTPASM_CHUNKED_EXTENSION
    jmp     .extension_octet
.extension_bws_space:
    cmp     cl, ' '
    je      .extension_octet
    cmp     cl, 9
    je      .extension_octet
    cmp     cl, 0x0D
    jne     .malformed                      ; "5 x": not chunk-ext's grammar
    test    dword [rbx + httpasm_h1_chunked.flags], HTTPASM_CHUNKED_PADDED
    jz      .malformed                      ; "5 " CRLF: nor that, but a server's padding
.to_size_lf:
    mov     dword [rbx + httpasm_h1_chunked.state], HTTPASM_CHUNKED_SIZE_LF
    inc     r15
    jmp     .next

.extension:                                 ; skipped up to CR; no CTL but HTAB inside
    cmp     cl, 0x0D
    je      .to_size_lf
    cmp     cl, 9
    je      .extension_octet
    cmp     cl, 0x20
    jb      .malformed                      ; LF, NUL and the other CTLs
    cmp     cl, 0x7F
    je      .malformed
.extension_octet:
    inc     dword [rbx + httpasm_h1_chunked.extension_length]
    cmp     dword [rbx + httpasm_h1_chunked.extension_length], HA_CHUNK_MAX_EXTENSION
    ja      .malformed
    inc     r15
    jmp     .next

.size_lf:
    cmp     cl, 0x0A
    jne     .malformed
    inc     r15
    mov     dword [rbx + httpasm_h1_chunked.size_digits], 0
    mov     dword [rbx + httpasm_h1_chunked.extension_length], 0
    cmp     qword [rbx + httpasm_h1_chunked.remaining], 0
    jne     .to_data
    mov     dword [rbx + httpasm_h1_chunked.state], HTTPASM_CHUNKED_TRAILERS
    jmp     .done                           ; last-chunk: the trailer section follows
.to_data:
    mov     dword [rbx + httpasm_h1_chunked.state], HTTPASM_CHUNKED_DATA
    jmp     .next

.data:                                      ; move min(remaining, available) octets down
    mov     rcx, r13
    sub     rcx, r15
    mov     rax, [rbx + httpasm_h1_chunked.remaining]
    cmp     rcx, rax
    cmova   rcx, rax                        ; the octets to take
    sub     [rbx + httpasm_h1_chunked.remaining], rcx
    add     [rbx + httpasm_h1_chunked.total], rcx
    cmp     rbp, r15
    je      .data_in_place                  ; nothing removed yet: the data already sits there
    lea     rsi, [r12 + r15]
    lea     rdi, [r12 + rbp]
    mov     rax, rcx                        ; (at least one: there is an octet here, and one that remains)
    CH_MOVE_DOWN                            ; rdi, rsi, rax
    mov     rcx, rax
.data_in_place:
    add     r15, rcx
    add     rbp, rcx
    cmp     qword [rbx + httpasm_h1_chunked.remaining], 0
    jne     .next
    mov     dword [rbx + httpasm_h1_chunked.state], HTTPASM_CHUNKED_DATA_CR
    jmp     .next

.data_cr:
    cmp     cl, 0x0D
    jne     .malformed
    mov     dword [rbx + httpasm_h1_chunked.state], HTTPASM_CHUNKED_DATA_LF
    inc     r15
    jmp     .next
.data_lf:
    cmp     cl, 0x0A
    jne     .malformed
    mov     dword [rbx + httpasm_h1_chunked.state], HTTPASM_CHUNKED_SIZE
    inc     r15
    jmp     .next

.done:
    mov     [r14], rbp
    mov     rax, r15
    jmp     .out
.malformed:
    mov     dword [rbx + httpasm_h1_chunked.state], HTTPASM_CHUNKED_ERROR
    mov     [r14], rbp
    mov     rax, -400
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_h1_parse_trailers(uint8_t *buf, size_t len, size_t *scan_from,
;                                   const httpasm_h1_limits *limits, httpasm_field *fields,
;                                   uint32_t *count)
;   The trailer section of a chunked body (trailer-section CRLF, RFC 9112 7.1.2), from buf[0]:
;   the octets after the last chunk's line. The fields go to fields[0..*count), each flagged
;   HTTPASM_FIELD_FLAG_TRAILER.
;   Returns the section's length (>= 2: an empty section is just CRLF), 0 when incomplete
;   (*scan_from as in httpasm_h1_parse_request), or -400 (malformed, a bare LF, obs-fold) /
;   -431 (over limits->max_head octets, or more than limits->max_fields fields).
;   (M5's client, C5) limits->flags may say HTTPASM_H1_JOIN_FOLDS, for an answer's section: each fold is made SP SP in buf and its
;   field read whole, which a user agent MUST (RFC9112-5.2-6); a request's stays refused (RFC9112-5.2-4).
;   On a refusal edx also holds the rule (HTTPASM_ERROR_*: BARE_LF, HEAD_TOO_LARGE, or the one
;   ha_h1_fields named), which the C signature has no place for: httpasm_client_send returns it,
;   as its contract promises -HTTPASM_ERROR_* for an invalid response (it returned -400 and -431
;   themselves until 2026-11-27). C callers see only the status.
;   In: rdi, rsi, rdx, rcx, r8, r9 (System V). Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
TR_FRAME_COUNT      equ h1ctx_size              ; uint32_t *count
TR_FRAME_SIZE       equ h1ctx_size + 8          ; the frame: rsp stays 16-byte aligned

global httpasm_h1_parse_trailers:function (httpasm_h1_parse_trailers.end - httpasm_h1_parse_trailers)
align 16
httpasm_h1_parse_trailers:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, TR_FRAME_SIZE
    mov     rbx, rdi
    mov     r12, rcx                        ; limits
    mov     [rsp + TR_FRAME_COUNT], r9
    mov     dword [r9], 0
    mov     [rsp + h1ctx.fields], r8
    mov     r8d, HA_H1_DEFAULT_MAX_HEAD
    mov     r13d, HA_H1_DEFAULT_MAX_FIELDS
    mov     r15d, HA_H1_TRAILER
    test    r12, r12
    jz      .limits_set
    mov     eax, [r12 + httpasm_h1_limits.max_head]
    test    eax, eax
    cmovnz  r8d, eax
    mov     eax, [r12 + httpasm_h1_limits.max_fields]
    test    eax, eax
    cmovnz  r13d, eax
    test    dword [r12 + httpasm_h1_limits.flags], HTTPASM_H1_JOIN_FOLDS
    mov     eax, HA_H1_ANSWER_TRAILER
    cmovnz  r15d, eax
.limits_set:
    mov     rdi, rbx
    mov     rcx, rdx                        ; scan_from
    xor     edx, edx                        ; the section starts at the buffer's start
    call    ha_h1_head_end
    test    rax, rax
    jz      .return                         ; incomplete
    cmp     rax, -1
    je      .malformed
    cmp     rax, -2
    je      .too_large
    mov     r14, rax                        ; the section's length
    mov     [rsp + h1ctx.buf], rbx
    mov     [rsp + h1ctx.head_end], rax
    mov     [rsp + h1ctx.max_fields], r13d
    mov     dword [rsp + h1ctx.count], 0
    mov     [rsp + h1ctx.mode], r15d
    mov     dword [rsp + h1ctx.seen], 0
    mov     dword [rsp + h1ctx.error], 0
    mov     dword [rsp + h1ctx.status], 0
    mov     dword [rsp + h1ctx.field_flags], HTTPASM_FIELD_FLAG_TRAILER
    mov     qword [rsp + h1ctx.request], 0
    mov     rdi, rsp
    xor     esi, esi
    call    ha_h1_fields
    mov     rcx, [rsp + TR_FRAME_COUNT]
    mov     edx, [rsp + h1ctx.count]
    mov     [rcx], edx
    test    eax, eax
    jnz     .fields_failed
    mov     rax, r14
    jmp     .return
.fields_failed:
    mov     eax, [rsp + h1ctx.status]
    neg     rax
    mov     edx, [rsp + h1ctx.error]        ; the rule, for asm callers (the header above)
    jmp     .return
.malformed:
    mov     rax, -400
    mov     edx, HTTPASM_ERROR_BARE_LF      ; ha_h1_head_end's only refusal but the size
    jmp     .return
.too_large:
    mov     rax, -431
    mov     edx, HTTPASM_ERROR_HEAD_TOO_LARGE
.return:
    add     rsp, TR_FRAME_SIZE
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:
