; =============================================================================
; asn1/pem.asm - PEM, the textual encoding of certificates and keys (RFC 7468): the next
; "-----BEGIN <label>-----" ... "-----END <label>-----" block of a text, its base64 (RFC 4648
; section 4) decoded into the caller's buffer.
;
; What is accepted, and why:
;   - The pre-encapsulation boundary (RFC 7468 2, 3): "-----BEGIN ", a label, "-----", at the
;     start of the text or of a line (after CR or LF), so that explanatory text before it
;     (5.2) is skipped and a boundary quoted inside a line is not taken for one. Exactly five
;     hyphen-minuses on either side, no more (2). The label: printable characters but "-",
;     with single hyphen-minuses or spaces between them, never at its ends (2, the ABNF's label).
;   - The base64 text: RFC 7468's lax form (Figure 2): whitespace (SP, HT, CR, LF, VT, FF)
;     anywhere in it, then up to two "=" pads with whitespace between and after. Any other
;     character refuses the block. RFC 7468 2 says parsers SHOULD ignore "other non-base64
;     characters" too; this one does not, as OpenSSL, BoringSSL, Go and .NET do not: a text
;     whose characters a parser drops is ambiguous (its section 14), and a key file with stray
;     characters is a damaged one.
;   - The post-encapsulation boundary: "-----END ", the same label (2 lets a parser disregard
;     a mismatch; this one refuses it, as some extant parsers do), "-----", directly after the
;     base64 text and its whitespace (Figure 2: no line break is required before it).
;   - The decoding: four characters to three octets; a final quantum of two or three
;     characters with or without its pads (both of RFC 7468's figures allow the pads to be
;     absent), but with them, the right number; one character alone is no quantum; the final
;     quantum's pad bits must be zero (RFC 4648 3.5 lets a decoder require it: an encoding
;     that changes without changing the octets is malleable).
;
; Constant time: a private key's PEM text is its secret. Each character's class (a base64
; character, whitespace, a pad, the hyphen-minus that starts the END line, or another) steers
; the decoder, and is public by design: the positions of whitespace are the file's layout and
; where the base64 text ends is its length. The character's value, its six bits, never steers
; anything: it is computed with masks and shifted into the output. The ConstantTime build marks
; each class public at its computation (HA_DECLASSIFY), so tests/ct/run.sh checks the rest.
;
; Two versions of the base64 text's two passes, picked once per call (HA_CPU_PICK1
; HTTPASM_CPU_V2):
;   v1  a character at a time: PEM_CLASS's masks, its six bits shifted into the octets;
;   v2  (SSSE3, POPCNT) sixteen characters a step while they are all base64 or whitespace:
;       their classes by signed compares of the ranges (PEM_V2_CLASSES: two masks of sixteen
;       bits, public by design); pass 1 counts the base64 ones (popcnt) and keeps the last one's
;       offset (its six bits, the pad bits' check's, are taken once, by PEM_CLASS); pass 2 takes
;       every character's six bits at once (Wojciech Mula and Daniel Lemire's offsets by the
;       high nibble, '/' moved to its own index), moves each half's base64 values to its start
;       by pshufb with pem_r_keep's indexes for the half's mask (a table read at the public
;       mask, never at a value), stages them in order in the frame, and makes every sixteen
;       staged values twelve octets (pmaddubsw, pmaddwd, pshufb). A step holding a pad, the END
;       line's "-" or another character, and the last fifteen characters, are v1's code from the
;       step's start: the counts, the pads' rules and the final quantum stay in one place. The
;       stage and the vector registers are wiped before the function returns.
; =============================================================================
default rel
%include "httpasm_core.inc"

; The classes of a character of the base64 text (pem_class).
PC_OTHER        equ 0                       ; refuses the block
PC_BASE64       equ 1
PC_SPACE        equ 2                       ; RFC 7468's W
PC_PAD          equ 3                       ; "="
PC_DASH         equ 4                       ; "-": where the END line starts

; PEM_CLASS c, value: ecx = the class of the character in c (a 32-bit register holding an octet,
; kept), edx = its six bits when it is a base64 character (0 otherwise), computed with masks
; only: no branch and no address depends on c. Clobbers eax and the flags.
%macro PEM_CLASS 1
    ; A-Z: c - 65; a-z: c - 71; 0-9: c + 4; "+": 62; "/": 63 (RFC 4648's Table 1)
    lea     eax, [%1 - 'A']
    cmp     eax, 26
    sbb     ecx, ecx                        ; all ones for A-Z
    and     eax, ecx
    mov     edx, eax                        ; the value so far
    mov     r11d, ecx                       ; the base64 mask so far
    lea     eax, [%1 - 'a']
    cmp     eax, 26
    sbb     ecx, ecx
    add     eax, 26                         ; c - 71
    and     eax, ecx
    or      edx, eax
    or      r11d, ecx
    lea     eax, [%1 - '0']
    cmp     eax, 10
    sbb     ecx, ecx
    add     eax, 52                         ; c + 4
    and     eax, ecx
    or      edx, eax
    or      r11d, ecx
    mov     eax, %1
    xor     eax, '+'
    sub     eax, 1
    sbb     ecx, ecx                        ; all ones for "+"
    mov     eax, ecx
    and     eax, 62
    or      edx, eax
    or      r11d, ecx
    mov     eax, %1
    xor     eax, '/'
    sub     eax, 1
    sbb     ecx, ecx                        ; all ones for "/"
    mov     eax, ecx
    and     eax, 63
    or      edx, eax
    or      r11d, ecx
    and     r11d, PC_BASE64                 ; the class: the masks are exclusive, so ORed
    ; whitespace: SP, or HT LF VT FF CR (0x09-0x0D)
    mov     eax, %1
    xor     eax, ' '
    sub     eax, 1
    sbb     ecx, ecx
    and     ecx, PC_SPACE
    or      r11d, ecx
    lea     eax, [%1 - 9]
    cmp     eax, 5
    sbb     ecx, ecx
    and     ecx, PC_SPACE
    or      r11d, ecx
    mov     eax, %1
    xor     eax, '='
    sub     eax, 1
    sbb     ecx, ecx
    and     ecx, PC_PAD
    or      r11d, ecx
    mov     eax, %1
    xor     eax, '-'
    sub     eax, 1
    sbb     ecx, ecx
    and     ecx, PC_DASH
    or      ecx, r11d
%endmacro

section .rodata
pem_begin:      db "-----BEGIN "                ; 11 octets
pem_end:        db "-----END "                  ; 9 octets

; v2's constants: the ranges' bounds for signed compares, the high nibble's offsets, the
; multipliers and the octets' order, and the compaction's indexes
align 16
pem_r_40:       times 16 db 0x40                ; 'A' - 1
pem_r_5b:       times 16 db 0x5B                ; 'Z' + 1
pem_r_60:       times 16 db 0x60                ; 'a' - 1
pem_r_7b:       times 16 db 0x7B                ; 'z' + 1
pem_r_2f:       times 16 db 0x2F                ; '0' - 1, and '/'
pem_r_3a:       times 16 db 0x3A                ; '9' + 1
pem_r_2b:       times 16 db 0x2B                ; '+'
pem_r_20:       times 16 db 0x20                ; SP
pem_r_08:       times 16 db 0x08                ; HT - 1
pem_r_0e:       times 16 db 0x0E                ; CR + 1
pem_r_0f:       times 16 db 0x0F                ; a nibble
pem_r_8s:       times 16 db 8                   ; the high half's first index
; a character plus pem_r_roll[its high nibble] is its six bits ('/', high nibble 2, moved to 1):
; 1: '/' 0x2F + 16 = 63; 2: '+' 0x2B + 19 = 62; 3: '0'-'9' + 4 = 52-61; 4-5: 'A'-'Z' - 65 = 0-25;
; 6-7: 'a'-'z' - 71 = 26-51
pem_r_roll:     db 0, 16, 19, 4, -65, -65, -71, -71, 0, 0, 0, 0, 0, 0, 0, 0
pem_r_madd1:    times 8 dw 0x0140               ; pmaddubsw: (a << 6) + b of each pair
pem_r_madd2:    times 4 dd 0x00011000           ; pmaddwd: (A << 12) + B of each pair
pem_r_pack:     db 2, 1, 0, 6, 5, 4, 10, 9, 8, 14, 13, 12, -1, -1, -1, -1   ; each dword's octets, big-endian
; pem_r_keep[m] (8 octets): the indexes 0-7 of m's set bits, in order, then zeros - the
; characters of an 8-character half that are base64, moved to its start by pshufb
pem_r_keep:
%assign pem_m 0
%rep 256
    %assign pem_i 0
    %assign pem_n 0
    %rep 8
        %if (pem_m >> pem_i) & 1
            db pem_i
            %assign pem_n pem_n + 1
        %endif
        %assign pem_i pem_i + 1
    %endrep
    %rep 8 - pem_n
        db 0
    %endrep
    %assign pem_m pem_m + 1
%endrep

section .text

; PEM_V2_CLASSES x (an xmm holding sixteen characters, kept): eax = the mask of its base64
; characters (bit i for character i), ecx = the mask of its whitespace (SP, HT LF VT FF CR) - by
; signed compares of the ranges, a character from 0x80 negative and so in none. No branch, no
; address: the masks are the classes, public by design (the caller declassifies them).
; Clobbers xmm1-xmm4.
%macro PEM_V2_CLASSES 1
    movdqa  xmm1, %1
    pcmpgtb xmm1, [rel pem_r_40]            ; above 'A' - 1
    movdqa  xmm2, [rel pem_r_5b]
    pcmpgtb xmm2, %1                        ; below 'Z' + 1
    pand    xmm1, xmm2                      ; A-Z
    movdqa  xmm2, %1
    pcmpgtb xmm2, [rel pem_r_60]
    movdqa  xmm3, [rel pem_r_7b]
    pcmpgtb xmm3, %1
    pand    xmm2, xmm3                      ; a-z
    por     xmm1, xmm2
    movdqa  xmm2, %1
    pcmpgtb xmm2, [rel pem_r_2f]
    movdqa  xmm3, [rel pem_r_3a]
    pcmpgtb xmm3, %1
    pand    xmm2, xmm3                      ; 0-9
    por     xmm1, xmm2
    movdqa  xmm2, %1
    pcmpeqb xmm2, [rel pem_r_2b]            ; +
    por     xmm1, xmm2
    movdqa  xmm2, %1
    pcmpeqb xmm2, [rel pem_r_2f]            ; /
    por     xmm1, xmm2
    pmovmskb eax, xmm1
    movdqa  xmm2, %1
    pcmpeqb xmm2, [rel pem_r_20]            ; SP
    movdqa  xmm3, %1
    pcmpgtb xmm3, [rel pem_r_08]
    movdqa  xmm4, [rel pem_r_0e]
    pcmpgtb xmm4, %1
    pand    xmm3, xmm4                      ; HT LF VT FF CR
    por     xmm2, xmm3
    pmovmskb ecx, xmm2
%endmacro

; -----------------------------------------------------------------------------
; int httpasm_pem_read(httpasm_pem *block, const uint8_t *text, size_t length, uint8_t *der,
;                      size_t capacity)
;   The first PEM block of text[0..length) whose BEGIN line starts the text or a line: see the
;   header above for the rules. On 0, block holds the label (a pointer into text), the octets
;   decoded into der and the text's offset just past the END boundary (where the next block's
;   search starts). Returns 0; 1 when the text holds no BEGIN line at a line's start (the end of
;   a file of blocks); -1 when the block found is malformed; -2 when its octets do not fit
;   capacity (block->der_length is then the room it needs, its label and end are set as on 0,
;   and der is untouched: a capacity of 0 measures a block without decoding it). Nothing past
;   text + length is read, nothing past der + capacity written, and der is written only once
;   the whole block has been checked.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
PF_CAPACITY     equ 0
PF_LABEL        equ 8                       ; the label's offset in the text
PF_LABEL_LENGTH equ 16
PF_BODY         equ 24                      ; the base64 text's offset
PF_STAGE        equ 40                      ; v2's pass 2: the base64 values staged (48 octets)
PF_SIZE         equ 88                      ; (6 pushes + 88: rsp 16-aligned)

global httpasm_pem_read:function (httpasm_pem_read.end - httpasm_pem_read)
align 16
httpasm_pem_read:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, PF_SIZE
    mov     r12, rdi                        ; block
    mov     r13, rsi                        ; text
    mov     r14, rdx                        ; length
    mov     r15, rcx                        ; der
    mov     [rsp + PF_CAPACITY], r8

    ; ---- the BEGIN line, at the text's start or a line's
    xor     ebx, ebx                        ; the offset tried
.find:
    lea     rax, [rbx + 11]
    cmp     rax, r14
    ja      .none
    test    rbx, rbx
    jz      .find_here
    movzx   eax, byte [r13 + rbx - 1]
    cmp     eax, 10                         ; LF
    je      .find_here
    cmp     eax, 13                         ; CR
    jne     .find_next
.find_here:
    mov     rax, [r13 + rbx]                ; "-----BEGIN ": eight octets, then three
    cmp     rax, [rel pem_begin]
    jne     .find_next
    movzx   eax, word [r13 + rbx + 8]
    cmp     ax, [rel pem_begin + 8]
    jne     .find_next
    cmp     byte [r13 + rbx + 10], ' '
    je      .label
.find_next:
    inc     rbx
    jmp     .find

    ; ---- the label: labelchar *( ["-" / SP] labelchar ), then exactly five "-"
.label:
    add     rbx, 11
    mov     [rsp + PF_LABEL], rbx
    mov     rbp, rbx                        ; the cursor
.label_char:
    cmp     rbp, r14
    jae     .bad
    movzx   eax, byte [r13 + rbp]
    cmp     eax, '-'
    je      .label_hyphen
    cmp     eax, ' '
    je      .label_separator
    cmp     eax, 0x21                       ; labelchar: %x21-2C / %x2E-7E ("-" handled above)
    jb      .bad
    cmp     eax, 0x7E
    ja      .bad
    inc     rbp
    jmp     .label_char
.label_hyphen:
    lea     rax, [rbp + 5]                  ; the closing "-----"?
    cmp     rax, r14
    ja      .label_separator
    cmp     dword [r13 + rbp], '----'
    jne     .label_separator
    cmp     byte [r13 + rbp + 4], '-'
    je      .label_done
.label_separator:                           ; a single "-" or SP: a labelchar on either side
    cmp     rbp, rbx
    je      .bad                            ; at the label's start
    ; (the octet before is a labelchar: a separator there would have refused this octet, which
    ; is no labelchar, as the one after it)
    lea     rax, [rbp + 1]
    cmp     rax, r14
    jae     .bad
    movzx   eax, byte [r13 + rbp + 1]
    cmp     eax, '-'
    je      .bad                            ; (two hyphen-minuses that are not the closing five)
    cmp     eax, ' '
    je      .bad
    cmp     eax, 0x21
    jb      .bad
    cmp     eax, 0x7E
    ja      .bad
    inc     rbp
    jmp     .label_char
.label_done:
    mov     rax, rbp
    sub     rax, rbx
    mov     [rsp + PF_LABEL_LENGTH], rax
    add     rbp, 5
    cmp     rbp, r14
    jae     .bad                            ; nothing after the BEGIN line: no END
    cmp     byte [r13 + rbp], '-'
    jne     .body
    ; A "-" right after the five: a sixth one (exactly five, RFC 7468 2), unless it starts the
    ; END line of an empty base64 text, which Figure 2 allows without a line break between.
    lea     rax, [rbp + 9]
    cmp     rax, r14
    ja      .bad
    mov     rax, [r13 + rbp]
    cmp     rax, [rel pem_end]
    jne     .bad
    cmp     byte [r13 + rbp + 8], ' '
    jne     .bad
.body:
    mov     [rsp + PF_BODY], rbp

    ; ---- pass 1: the base64 text's classes, to its END line; counts, pads, the pad bits
    xor     r8d, r8d                        ; base64 characters
    xor     r9d, r9d                        ; pads
    xor     r10d, r10d                      ; the last base64 character's value
    HA_CPU_PICK1 HTTPASM_CPU_V2, .scan_v2
.scan:
    cmp     rbp, r14
    jae     .bad                            ; no END line
    movzx   esi, byte [r13 + rbp]
    PEM_CLASS esi
    HA_DECLASSIFY rcx                       ; (public by design: the text's layout and length)
    inc     rbp
    cmp     ecx, PC_BASE64
    jne     .scan_other
    test    r9d, r9d
    jnz     .bad                            ; a base64 character after a pad
    inc     r8
    mov     r10d, edx
    jmp     .scan
.scan_other:
    cmp     ecx, PC_SPACE
    je      .scan
    cmp     ecx, PC_PAD
    jne     .scan_end
    inc     r9d
    cmp     r9d, 2
    ja      .bad                            ; two pads at most
    jmp     .scan
.scan_end:
    cmp     ecx, PC_DASH
    jne     .bad                            ; another character
    dec     rbp                             ; the END line starts at the "-"

    ; ---- the END line: "-----END ", the same label, exactly five "-"
    mov     rax, [rsp + PF_LABEL_LENGTH]
    lea     rax, [rbp + rax + 14]           ; "-----END " (9), the label, "-----" (5)
    cmp     rax, r14
    ja      .bad
    mov     rax, [r13 + rbp]                ; "-----END": eight octets, then the space
    cmp     rax, [rel pem_end]
    jne     .bad
    cmp     byte [r13 + rbp + 8], ' '
    jne     .bad
    mov     rcx, [rsp + PF_LABEL_LENGTH]
    mov     rsi, [rsp + PF_LABEL]
    add     rsi, r13
    lea     rdi, [r13 + rbp + 9]
    test    rcx, rcx                        ; an empty label: nothing to compare (and repe with
    jz      .labels_equal                   ; rcx 0 would leave the add's flags for jne to read)
    repe    cmpsb                           ; (public: the labels)
    jne     .bad
.labels_equal:
    cmp     dword [rdi], '----'
    jne     .bad
    cmp     byte [rdi + 4], '-'
    jne     .bad
    lea     rax, [rdi + 5]
    sub     rax, r13                        ; the offset past the END boundary
    cmp     rax, r14
    jae     .end_found
    cmp     byte [r13 + rax], '-'
    jne     .end_found
    ; A "-" right after the five: a sixth one, unless the next block's BEGIN follows at once
    ; (which the next call, starting at this block's end, finds at its text's start).
    lea     rcx, [rax + 11]
    cmp     rcx, r14
    ja      .bad
    mov     rcx, [r13 + rax]
    cmp     rcx, [rel pem_begin]
    jne     .bad
    movzx   ecx, word [r13 + rax + 8]
    cmp     cx, [rel pem_begin + 8]
    jne     .bad
    cmp     byte [r13 + rax + 10], ' '
    jne     .bad
.end_found:
    mov     [r12 + httpasm_pem.end], rax

    ; ---- the counts: whole quanta, then 2 or 3 characters; the pads, if any, make it 4
    mov     eax, r8d
    and     eax, 3
    cmp     eax, 1
    je      .bad                            ; one character is no quantum
    test    r9d, r9d
    jz      .counted
    lea     ecx, [rax + r9]
    cmp     ecx, 4
    jne     .bad                            ; the wrong number of pads
.counted:
    ; the final quantum's pad bits zero (2 characters: 4 bits, 3: 2 bits); the value is a
    ; secret, so the verdict is computed without a branch on it
    xor     ecx, ecx
    cmp     eax, 2
    jne     .pad_three
    mov     ecx, r10d
    and     ecx, 0x0F
    jmp     .pad_verdict
.pad_three:
    cmp     eax, 3
    jne     .pad_verdict
    mov     ecx, r10d
    and     ecx, 0x03
.pad_verdict:
    neg     ecx
    sbb     ecx, ecx
    HA_DECLASSIFY rcx                       ; (public by design: a malformed text is refused)
    test    ecx, ecx
    jnz     .bad
    ; the octets: 3 per quantum, and 1 or 2 for a final 2 or 3 characters
    mov     rcx, r8
    shr     rcx, 2
    lea     rcx, [rcx + rcx * 2]
    lea     edx, [rax - 1]
    test    eax, eax
    cmovz   edx, eax                        ; 0 -> 0, 2 -> 1, 3 -> 2
    add     rcx, rdx
    mov     [r12 + httpasm_pem.der_length], rcx
    ; the label too, before the room is judged: a caller measuring first (httpasm_pem_certificates)
    ; learns which block it is without having it decoded - a key's octets never land in its buffer
    mov     rax, [rsp + PF_LABEL]
    add     rax, r13
    mov     [r12 + httpasm_pem.label], rax
    mov     rax, [rsp + PF_LABEL_LENGTH]
    mov     [r12 + httpasm_pem.label_length], rax
    cmp     rcx, [rsp + PF_CAPACITY]
    ja      .small

    ; ---- pass 2: the six bits of each base64 character, shifted into the octets
    mov     rsi, [rsp + PF_BODY]            ; the cursor (rbp: the END line)
    xor     r8d, r8d                        ; the bits so far
    xor     r9d, r9d                        ; characters so far in the quantum
    mov     rdi, r15                        ; out
    HA_CPU_PICK1 HTTPASM_CPU_V2, .decode_v2
.decode:
    cmp     rsi, rbp
    jae     .decoded
    movzx   r10d, byte [r13 + rsi]
    inc     rsi
    PEM_CLASS r10d
    HA_DECLASSIFY rcx                       ; (public by design: the text's layout and length)
    cmp     ecx, PC_BASE64
    jne     .decode                         ; whitespace or a pad (pass 1 allowed nothing else)
    shl     r8d, 6
    or      r8d, edx
    inc     r9d
    cmp     r9d, 4
    jne     .decode
    mov     eax, r8d
    shr     eax, 16
    mov     [rdi], al
    mov     eax, r8d
    shr     eax, 8
    mov     [rdi + 1], al
    mov     [rdi + 2], r8b
    add     rdi, 3
    xor     r8d, r8d
    xor     r9d, r9d
    jmp     .decode
.decoded:
    cmp     r9d, 2
    jb      .filled
    je      .two
    mov     eax, r8d                        ; three characters: 18 bits, 2 octets
    shr     eax, 10
    mov     [rdi], al
    mov     eax, r8d
    shr     eax, 2
    mov     [rdi + 1], al
    jmp     .filled
.two:
    shr     r8d, 4                          ; two characters: 12 bits, 1 octet
    mov     [rdi], r8b
.filled:
    xor     r8d, r8d                        ; no secret bits left in a register
    xor     r10d, r10d
    xor     eax, eax
.done:
    ; no secret left behind on any way out: v2's stage (a key's six-bit values) and the vector
    ; registers (its characters, and their values); v1 leaves them as they were, wiped all the same
    pxor    xmm0, xmm0
    pxor    xmm1, xmm1
    pxor    xmm2, xmm2
    pxor    xmm3, xmm3
    pxor    xmm4, xmm4
    movdqu  [rsp + PF_STAGE], xmm0
    movdqu  [rsp + PF_STAGE + 16], xmm0
    movdqu  [rsp + PF_STAGE + 32], xmm0
    add     rsp, PF_SIZE
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.none:
    mov     eax, 1
    jmp     .done
.small:
    mov     eax, -2
    jmp     .done
.bad:
    xor     r10d, r10d
    mov     eax, -1
    jmp     .done

    ; ---- v2's pass 1: sixteen characters a step while every one is base64 or whitespace - the
    ; base64 ones counted, the last one's offset kept; a step holding anything else (a pad, the
    ; END line's "-", another character) and the last fifteen characters are v1's scan's, from the
    ; step's start (rbp), with r10 the last base64 character's six bits so far
.scan_v2:
    mov     rbx, -1                         ; the last base64 character's offset (none yet)
.scan_v2_step:
    lea     rax, [rbp + 16]
    cmp     rax, r14
    ja      .scan_v2_done
    movdqu  xmm0, [r13 + rbp]
    PEM_V2_CLASSES xmm0
    HA_DECLASSIFY rax                       ; (public by design: the text's layout)
    HA_DECLASSIFY rcx
    mov     edx, eax
    or      edx, ecx
    cmp     edx, 0xFFFF
    jne     .scan_v2_done                   ; something but base64 and whitespace: v1 judges it
    popcnt  edx, eax
    add     r8, rdx
    test    eax, eax
    jz      .scan_v2_next                   ; whitespace alone
    bsr     edx, eax
    lea     rbx, [rbp + rdx]
.scan_v2_next:
    add     rbp, 16
    jmp     .scan_v2_step
.scan_v2_done:
    test    rbx, rbx
    js      .scan                           ; no base64 character yet: r10 stays 0
    movzx   esi, byte [r13 + rbx]
    PEM_CLASS esi                           ; edx: the last one's six bits
    mov     r10d, edx
    jmp     .scan

    ; ---- v2's pass 2: sixteen characters a step while the step ends before the END line - each
    ; character's six bits at once, each half's base64 values moved to its start (pem_r_keep at
    ; the half's mask: the layout, public) and staged in order; every sixteen staged values make
    ; twelve octets. Then the staged rest feeds v1's state (whole quanta were written: it starts a
    ; quantum, r8 and r9 empty) and v1's decode goes on from rsi: the last characters, the pads.
.decode_v2:
    xor     ebx, ebx                        ; the values staged
    lea     r11, [rel pem_r_keep]
.dv2_step:
    lea     rax, [rsi + 16]
    cmp     rax, rbp
    ja      .dv2_tail
    movdqu  xmm0, [r13 + rsi]
    add     rsi, 16
    PEM_V2_CLASSES xmm0
    HA_DECLASSIFY rax                       ; (public by design: the text's layout)
    movdqa  xmm1, xmm0
    psrld   xmm1, 4
    pand    xmm1, [rel pem_r_0f]            ; each character's high nibble
    movdqa  xmm2, xmm0
    pcmpeqb xmm2, [rel pem_r_2f]
    paddb   xmm1, xmm2                      ; '/' to index 1
    movdqa  xmm2, [rel pem_r_roll]
    pshufb  xmm2, xmm1
    paddb   xmm0, xmm2                      ; the six bits (whitespace and pads: garbage, left out)
    movzx   ecx, al
    movzx   edx, ah
    movq    xmm1, [r11 + rcx * 8]           ; the low half's base64 indexes
    movq    xmm2, [r11 + rdx * 8]
    paddb   xmm2, [rel pem_r_8s]            ; the high half's, past the low half's eight
    punpcklqdq xmm1, xmm2
    pshufb  xmm0, xmm1
    movq    [rsp + PF_STAGE + rbx], xmm0    ; the low half's values, then the high half's after them
    popcnt  ecx, ecx
    add     ebx, ecx
    psrldq  xmm0, 8
    movq    [rsp + PF_STAGE + rbx], xmm0
    popcnt  edx, edx
    add     ebx, edx
    cmp     ebx, 16
    jb      .dv2_step
    movdqu  xmm0, [rsp + PF_STAGE]          ; sixteen values: twelve octets
    pmaddubsw xmm0, [rel pem_r_madd1]
    pmaddwd xmm0, [rel pem_r_madd2]
    pshufb  xmm0, [rel pem_r_pack]
    movq    [rdi], xmm0
    psrldq  xmm0, 8
    movd    [rdi + 8], xmm0
    add     rdi, 12
    movdqu  xmm0, [rsp + PF_STAGE + 16]     ; the rest (fewer than sixteen) to the stage's start
    movdqu  [rsp + PF_STAGE], xmm0
    sub     ebx, 16
    jmp     .dv2_step
.dv2_tail:
    xor     ecx, ecx
.dv2_feed:
    cmp     ecx, ebx
    jae     .decode
    movzx   edx, byte [rsp + PF_STAGE + rcx]
    inc     ecx
    shl     r8d, 6
    or      r8d, edx
    inc     r9d
    cmp     r9d, 4
    jne     .dv2_feed
    mov     eax, r8d
    shr     eax, 16
    mov     [rdi], al
    mov     eax, r8d
    shr     eax, 8
    mov     [rdi + 1], al
    mov     [rdi + 2], r8b
    add     rdi, 3
    xor     r8d, r8d
    xor     r9d, r9d
    jmp     .dv2_feed
.end:

; -----------------------------------------------------------------------------
; int httpasm_pem_certificates(const uint8_t *text, size_t length, uint8_t *der,
;                              size_t *capacity, const uint8_t **certificates, size_t *lengths,
;                              size_t *count)
;   (M2 step 5: the C ABI's certificates) Every "CERTIFICATE" block of text[0..length) decoded
;   into der, one after another: certificates[i] (a pointer into der) and lengths[i] name each
;   block's DER in the text's order - a chain as fullchain.pem holds it, the leaf first, ready
;   for httpasm_tls13_server_config_init (or the client's). Other blocks (a private key,
;   parameters, "TRUSTED CERTIFICATE") are skipped without being decoded: each block is
;   measured first (httpasm_pem_read with no room), so a key's octets never land in der.
;   *capacity: in, der's octets; out, the octets the certificates take (on -2: need). *count:
;   in, the entries certificates and lengths hold; out, the certificates found (on -2: the
;   entries needed). Returns 0 (a text without a certificate too: *count 0); -1 when any block
;   is malformed (a damaged file is refused whole, as a key file's is); -2 when der or the
;   arrays are too small - the outs then say how much to give, and what was written is not to
;   be used (call with der NULL and *capacity and *count 0 to measure).
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
PC_BLOCK        equ 0                       ; httpasm_pem (32): the block read
PC_OFFSET       equ 32                      ; the text's offset where the next search starts
PC_USED         equ 40                      ; der's octets the certificates take (or need)
PC_FOUND        equ 48                      ; the certificates found
PC_SHORT        equ 56                      ; 1 once der or the arrays proved too small
PC_LIST         equ 64                      ; certificates
PC_LENGTHS      equ 72                      ; lengths
PC_COUNT        equ 80                      ; count (in/out)
PC_SIZE         equ 88                      ; six pushes + 88 + the return address: aligned

global httpasm_pem_certificates:function (httpasm_pem_certificates.end - httpasm_pem_certificates)
align 16
httpasm_pem_certificates:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, PC_SIZE
    mov     r12, rdi                        ; text
    mov     r13, rsi                        ; length
    mov     r14, rdx                        ; der
    mov     r15, rcx                        ; capacity (in/out)
    mov     [rsp + PC_LIST], r8
    mov     [rsp + PC_LENGTHS], r9
    mov     rax, [rsp + PC_SIZE + 6 * 8 + 8] ; the seventh argument, past the pushes and the return
    mov     [rsp + PC_COUNT], rax
    xor     eax, eax
    mov     [rsp + PC_OFFSET], rax
    mov     [rsp + PC_USED], rax
    mov     [rsp + PC_FOUND], rax
    mov     [rsp + PC_SHORT], rax
.next:
    ; the next block, measured (no room: nothing decoded, its label and end reported)
    lea     rdi, [rsp + PC_BLOCK]
    mov     rsi, r12
    add     rsi, [rsp + PC_OFFSET]
    mov     rdx, r13
    sub     rdx, [rsp + PC_OFFSET]
    xor     ecx, ecx
    xor     r8d, r8d
    call    httpasm_pem_read
    cmp     eax, 1
    je      .finished                       ; no more blocks
    cmp     eax, -1
    je      .malformed
    ; 0 (a block of no octets fits no room) or -2: measured
    mov     rbx, [rsp + PC_BLOCK + httpasm_pem.end]
    add     rbx, [rsp + PC_OFFSET]          ; where the search goes on, in the whole text
    cmp     qword [rsp + PC_BLOCK + httpasm_pem.label_length], 11
    jne     .skip
    mov     rsi, [rsp + PC_BLOCK + httpasm_pem.label]
    mov     rax, 'CERTIFIC'
    cmp     [rsi], rax
    jne     .skip
    cmp     word [rsi + 8], 'AT'
    jne     .skip
    cmp     byte [rsi + 10], 'E'
    jne     .skip
    mov     rbp, [rsp + PC_BLOCK + httpasm_pem.der_length]
    cmp     qword [rsp + PC_SHORT], 0
    jne     .counted                        ; too small already: only counted from here on
    mov     rax, [rsp + PC_FOUND]
    mov     rcx, [rsp + PC_COUNT]
    cmp     rax, [rcx]
    jae     .short                          ; no entry left for it
    mov     rax, [rsp + PC_USED]
    add     rax, rbp
    cmp     rax, [r15]
    ja      .short                          ; no room left for it
    ; decoded into its place (the same block and text as measured, with its room: answers 0)
    lea     rdi, [rsp + PC_BLOCK]
    mov     rsi, r12
    add     rsi, [rsp + PC_OFFSET]
    mov     rdx, r13
    sub     rdx, [rsp + PC_OFFSET]
    mov     rcx, r14
    add     rcx, [rsp + PC_USED]
    mov     r8, rbp
    call    httpasm_pem_read
    mov     rax, [rsp + PC_FOUND]
    mov     rdx, r14
    add     rdx, [rsp + PC_USED]
    mov     rcx, [rsp + PC_LIST]
    mov     [rcx + rax * 8], rdx
    mov     rcx, [rsp + PC_LENGTHS]
    mov     [rcx + rax * 8], rbp
    jmp     .counted
.short:
    mov     qword [rsp + PC_SHORT], 1
.counted:
    add     [rsp + PC_USED], rbp
    inc     qword [rsp + PC_FOUND]
.skip:
    mov     [rsp + PC_OFFSET], rbx
    jmp     .next
.finished:
    mov     rax, [rsp + PC_USED]
    mov     [r15], rax
    mov     rcx, [rsp + PC_COUNT]
    mov     rax, [rsp + PC_FOUND]
    mov     [rcx], rax
    xor     eax, eax
    cmp     qword [rsp + PC_SHORT], 0
    je      .done
    mov     eax, -2
    jmp     .done
.malformed:
    mov     eax, -1
.done:
    add     rsp, PC_SIZE
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; =============================================================================
; The writer (M3 step 3): RFC 7468's strict form (its stricttextualmsg, section 3) - what
; generators MUST write (2): "-----BEGIN <label>-----", the base64 (RFC 4648 4) in lines of
; exactly 64 characters but the last, "-----END <label>-----" with the same label, each line
; ended by a line feed (one eol form throughout), no whitespace in the base64, no explanatory
; text. The label is held to section 3's ABNF (printable characters but "-", single "-" or SP
; between them), as the reader holds it.
;
; Constant time in the DER octets (a private key's PEM is its secret): each 6-bit value becomes
; its character by masks (PEM_B64_SWAR and PEM_B64_CHAR, v1) or by pshufb on registers (v2), never by a table in
; memory. Two versions, picked once per call (HA_CPU_PICK1 HTTPASM_CPU_V2):
;   v1  three octets to four characters at a time, the four mapped together in one register's
;       octets (PEM_B64_SWAR); a padded last group by PEM_B64_CHAR;
;   v2  (SSSE3) twelve octets to sixteen characters a step (Wojciech Mula and Daniel Lemire's
;       method: pshufb puts each three octets into a dword's four positions, two multiplies
;       move the four 6-bit fields into octets, a 16-entry pshufb table adds each range's
;       offset), four steps a 64-character line; the last line (and any input under 52 octets,
;       whose loads would pass its end) is v1's.
; =============================================================================

section .rodata
align 16
pem_w_shuffle:  db 1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10   ; (b1 b0 b2 b1) a dword
pem_w_mask_hi:  times 4 dd 0x0FC0FC00                                   ; the fields for mulhi
pem_w_mul_hi:   times 4 dd 0x04000040
pem_w_mask_lo:  times 4 dd 0x003F03F0                                   ; the fields for mullo
pem_w_mul_lo:   times 4 dd 0x01000010
pem_w_51:       times 16 db 51
pem_w_26:       times 16 db 26
pem_w_13:       times 16 db 13
pem_w_offsets:  db 'a' - 26, '0' - 52, '0' - 52, '0' - 52, '0' - 52, '0' - 52, '0' - 52, '0' - 52
                db '0' - 52, '0' - 52, '0' - 52, '+' - 62, '/' - 63, 'A', 0, 0
pem_w_begin:    db "-----BEGIN "                ; 11
pem_w_end:      db "-----END "                  ; 9
pem_w_dashes:   db "-----", 10                  ; 6
pem_w_x509:     db "X509 CERTIFICATE"           ; 16: labels RFC 7468 5.1 forbids generators
pem_w_x_509:    db "X.509 CERTIFICATE"          ; 17

section .text

; PEM_B64_CHAR v: v (a 32-bit register holding a 6-bit value) becomes its base64 character (RFC
; 4648's Table 1) with masks only: 'A' + v, plus 6 from 26 on ('a'), minus 75 from 52 on ('0'),
; minus 15 at 62 ('+'), plus 3 at 63 ('/'). Clobbers ecx, edx.
%macro PEM_B64_CHAR 1
    lea     edx, [%1 + 'A']
    mov     ecx, 25
    sub     ecx, %1
    sar     ecx, 31                         ; all ones from 26 on
    and     ecx, 'a' - 'A' - 26
    add     edx, ecx
    mov     ecx, 51
    sub     ecx, %1
    sar     ecx, 31
    and     ecx, '0' - 'a' - 26
    add     edx, ecx
    mov     ecx, 61
    sub     ecx, %1
    sar     ecx, 31
    and     ecx, '+' - '0' - 10
    add     edx, ecx
    mov     ecx, 62
    sub     ecx, %1
    sar     ecx, 31
    and     ecx, '/' - '+' - 1
    add     edx, ecx
    mov     %1, edx
%endmacro

; PEM_W_V2_STEP: xmm0 = 16 octets loaded (the first 12 used) -> xmm0 = their 16 base64
; characters (SSSE3). pshufb puts each 3 octets b0 b1 b2 into a dword as b1 b0 b2 b1; the
; masks keep the four 6-bit fields where pmulhuw (the two high ones, shifted down) and pmullw
; (the two low ones, shifted up) leave each in its own octet; then each value's range picks its
; offset from a 16-entry table by pshufb: 52-63 by saturating subtraction of 51 (1-12), 0-25
; marked 13, 26-51 left at 0. Clobbers xmm1, xmm2.
%macro PEM_W_V2_STEP 0
    pshufb  xmm0, [rel pem_w_shuffle]
    movdqa  xmm1, xmm0
    pand    xmm1, [rel pem_w_mask_hi]
    pmulhuw xmm1, [rel pem_w_mul_hi]
    pand    xmm0, [rel pem_w_mask_lo]
    pmullw  xmm0, [rel pem_w_mul_lo]
    por     xmm0, xmm1                      ; the 16 six-bit values, in order
    movdqa  xmm1, xmm0
    psubusb xmm1, [rel pem_w_51]
    movdqa  xmm2, [rel pem_w_26]
    pcmpgtb xmm2, xmm0                      ; 0-25: all ones
    pand    xmm2, [rel pem_w_13]
    por     xmm1, xmm2
    movdqa  xmm2, [rel pem_w_offsets]
    pshufb  xmm2, xmm1
    paddb   xmm0, xmm2
%endmacro

; PEM_B64_SWAR r: the four octets of r (a 32-bit register, each a 6-bit value) become their four
; base64 characters at once, PEM_B64_CHAR's arithmetic on every octet together: each "from 26 on"
; is bit 8 of v + 102 (no octet's sum passes 255, so no carry crosses into the next), shifted
; down to a 1 and multiplied by the octet's correction; 'A' added first, then +6, -75, -15, +3 -
; every partial octet stays within 0-255 on the way (v >= 52 is 123 at least before its -75).
; No branch, no table. Clobbers ecx, edx.
%macro PEM_B64_SWAR 1
    lea     edx, [%1 + 0x41414141]          ; v + 'A'
    lea     ecx, [%1 + 0x66666666]          ; v + 102: the top bit from 26 on
    and     ecx, 0x80808080
    shr     ecx, 7
    imul    ecx, ecx, 'a' - 'A' - 26
    add     edx, ecx
    lea     ecx, [%1 + 0x4C4C4C4C]          ; v + 76: from 52 on
    and     ecx, 0x80808080
    shr     ecx, 7
    imul    ecx, ecx, 'a' + 26 - '0'
    sub     edx, ecx
    lea     ecx, [%1 + 0x42424242]          ; v + 66: from 62 on
    and     ecx, 0x80808080
    shr     ecx, 7
    imul    ecx, ecx, '0' + 10 - '+'
    sub     edx, ecx
    lea     ecx, [%1 + 0x41414141]          ; v + 65: 63
    and     ecx, 0x80808080
    shr     ecx, 7
    lea     ecx, [rcx + rcx * 2]            ; '/' - '+' - 1 = 3
    add     edx, ecx
    mov     %1, edx
%endmacro

; -----------------------------------------------------------------------------
; size_t httpasm_pem_text_length(size_t label_length, size_t der_length)
;   The octets httpasm_pem_write writes: the boundaries ("-----BEGIN " label "-----" LF and
;   "-----END " label "-----" LF: 32 + 2 label_length), the base64 characters (4 for every 3
;   octets, the last group padded), and a line feed after each line of 64 characters and after
;   a shorter last one. SIZE_MAX when der_length passes 2^62 (no buffer is that large: the count
;   would overflow).
; -----------------------------------------------------------------------------
global httpasm_pem_text_length:function (httpasm_pem_text_length.end - httpasm_pem_text_length)
align 16
httpasm_pem_text_length:
    mov     rax, -1
    mov     rcx, rsi
    shr     rcx, 62
    jnz     .out
    lea     rax, [rsi + 2]
    xor     edx, edx
    mov     ecx, 3
    div     rcx
    shl     rax, 2                          ; the characters: 4 ceil(n / 3)
    lea     rcx, [rax + 63]
    shr     rcx, 6                          ; their lines
    add     rax, rcx
    lea     rax, [rax + 2 * rdi + 32]
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; pem_w_label: rsi = a label, rdx = its length -> CF clear when RFC 7468 3's ABNF takes it:
; labelchar = %x21-2C / %x2E-7E, and between two labelchars one "-" or one SP at most (none at
; either end; the empty label is the ABNF's too) - and it is not one of the two certificate
; labels RFC 7468 5.1 forbids generators to write ("X509 CERTIFICATE", "X.509 CERTIFICATE":
; "CERTIFICATE" is the one). Clobbers rax, rcx, r8.
; -----------------------------------------------------------------------------
align 16
pem_w_label:
    cmp     rdx, 16
    jne     .not_x509
    mov     rax, [rsi]
    cmp     rax, [rel pem_w_x509]
    jne     .not_x509
    mov     rax, [rsi + 8]
    cmp     rax, [rel pem_w_x509 + 8]
    je      .bad                            ; "X509 CERTIFICATE"
.not_x509:
    cmp     rdx, 17
    jne     .syntax
    mov     rax, [rsi]
    cmp     rax, [rel pem_w_x_509]
    jne     .syntax
    mov     rax, [rsi + 8]
    cmp     rax, [rel pem_w_x_509 + 8]
    jne     .syntax
    cmp     byte [rsi + 16], 'E'
    je      .bad                            ; "X.509 CERTIFICATE"
.syntax:
    xor     ecx, ecx                        ; the position
    mov     r8d, 1                          ; the last character was a separator (or the start)
.char:
    cmp     rcx, rdx
    jae     .end_of_label
    movzx   eax, byte [rsi + rcx]
    inc     rcx
    cmp     eax, '-'
    je      .separator
    cmp     eax, ' '
    je      .separator
    sub     eax, 0x21
    cmp     eax, 0x7E - 0x21
    ja      .bad                            ; not printable
    xor     r8d, r8d
    jmp     .char
.separator:
    test    r8d, r8d
    jnz     .bad                            ; at the start, or after another
    mov     r8d, 1
    jmp     .char
.end_of_label:
    test    rdx, rdx
    jz      .good                           ; empty: allowed
    test    r8d, r8d
    jnz     .bad                            ; a separator last
.good:
    clc
    ret
.bad:
    stc
    ret

; -----------------------------------------------------------------------------
; int64_t httpasm_pem_write(uint8_t *text, size_t capacity, const uint8_t *label,
;                           size_t label_length, const uint8_t *der, size_t der_length)
;   der[0 .. der_length) as one PEM block (RFC 7468's strict form, above) in text[0 ..
;   capacity). Returns the octets written (httpasm_pem_text_length's count); -1 for a label the ABNF
;   refuses; -2 when capacity is short of httpasm_pem_text_length's count (nothing written). text must
;   not overlap the label or der. A private key's base64 in text is the caller's to wipe.
;   Frame: none; six pushes + 8: rsp aligned for the call to httpasm_pem_text_length.
; -----------------------------------------------------------------------------
global httpasm_pem_write:function (httpasm_pem_write.end - httpasm_pem_write)
align 16
httpasm_pem_write:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 8
    mov     rbx, rdi                        ; text: the next octet
    mov     rbp, rsi                        ; capacity
    mov     r12, rdx                        ; label
    mov     r13, rcx                        ; its length
    mov     r14, r8                         ; der: the next octet
    mov     r15, r9                         ; octets left
    mov     rsi, r12
    mov     rdx, r13
    call    pem_w_label
    mov     rax, -1
    jc      .out
    mov     rdi, r13
    mov     rsi, r15
    call    httpasm_pem_text_length
    cmp     rax, rbp
    ja      .short
    mov     [rsp], rax                      ; the count, the answer
    ; "-----BEGIN " label "-----" LF
    mov     rdi, rbx
    lea     rsi, [rel pem_w_begin]
    mov     ecx, 11
    rep     movsb
    mov     rsi, r12
    mov     rcx, r13
    rep     movsb
    lea     rsi, [rel pem_w_dashes]
    mov     ecx, 6
    rep     movsb
    mov     rbx, rdi
    ; the base64, 48 octets a line
    HA_CPU_PICK1 HTTPASM_CPU_V2, .v2
.v1_lines:
    cmp     r15, 48
    jb      .last_line
    mov     ecx, 16
    call    pem_w_v1                        ; 16 groups: 48 octets, 64 characters
    mov     byte [rbx], 10
    inc     rbx
    sub     r15, 48
    jmp     .v1_lines
.v2:
.v2_lines:
    cmp     r15, 52
    jb      .v1_lines                       ; (the fourth load of a line reads 4 octets past it)
%assign s 0
%rep 4
    movdqu  xmm0, [r14 + 12 * s]
    PEM_W_V2_STEP
    movdqu  [rbx + 16 * s], xmm0
  %assign s s + 1
%endrep
    add     r14, 48
    add     rbx, 64
    mov     byte [rbx], 10
    inc     rbx
    sub     r15, 48
    jmp     .v2_lines
.last_line:
    ; 0 to 47 octets left: whole groups, then one padded group, then the line's end
    test    r15, r15
    jz      .end_line                       ; (nothing: no line at all)
    mov     rcx, r15
    mov     eax, 0xAAAB                     ; rcx / 3 for rcx < 48: (rcx * 0xAAAB) >> 17
    imul    ecx, eax
    shr     ecx, 17
    lea     eax, [rcx + rcx * 2]
    sub     r15, rax                        ; 0, 1 or 2 octets after the whole groups
    call    pem_w_v1                        ; ecx groups (may be 0)
    test    r15, r15
    jz      .line_feed
    ; the final group: 1 octet -> 2 characters and "==", 2 octets -> 3 characters and "="
    movzx   r8d, byte [r14]
    shl     r8d, 16
    cmp     r15, 2
    jb      .one
    movzx   eax, byte [r14 + 1]
    shl     eax, 8
    or      r8d, eax
.one:
    mov     r9d, r8d
    shr     r9d, 18
    PEM_B64_CHAR r9d
    mov     [rbx], r9b
    mov     r9d, r8d
    shr     r9d, 12
    and     r9d, 63
    PEM_B64_CHAR r9d
    mov     [rbx + 1], r9b
    mov     r9d, r8d
    shr     r9d, 6
    and     r9d, 63
    PEM_B64_CHAR r9d
    mov     byte [rbx + 2], '='
    cmp     r15, 2
    jb      .padded
    mov     [rbx + 2], r9b                  ; two octets: a third character
.padded:
    mov     byte [rbx + 3], '='
    add     rbx, 4
.line_feed:
    mov     byte [rbx], 10
    inc     rbx
.end_line:
    ; "-----END " label "-----" LF
    mov     rdi, rbx
    lea     rsi, [rel pem_w_end]
    mov     ecx, 9
    rep     movsb
    mov     rsi, r12
    mov     rcx, r13
    rep     movsb
    lea     rsi, [rel pem_w_dashes]
    mov     ecx, 6
    rep     movsb
    mov     rax, [rsp]
    jmp     .out
.short:
    mov     rax, -2
.out:
    add     rsp, 8
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; pem_w_v1: ecx = groups -> that many 3-octet groups of [r14] as 4 characters each at [rbx]; r14
; and rbx advanced. A group's four 6-bit values go into the four octets of one register, and
; PEM_B64_SWAR maps all four at once: measured 2.1x mapping each by PEM_B64_CHAR (20.1 us for
; 16 KiB, was 41.7; benchmarks/README.md).
; Constant time in the octets. Clobbers rax, rcx, rdx, r8-r11.
;   (M5's client, C5) A group is read before its characters are written, so octets that lie one or
;   more ahead of their characters are encoded where they are (ha_base64_groups).
; -----------------------------------------------------------------------------
align 16
pem_w_v1:
    mov     r11d, ecx
.group:
    test    r11d, r11d
    jz      .done
    movzx   r8d, byte [r14]
    shl     r8d, 16
    movzx   eax, byte [r14 + 1]
    shl     eax, 8
    or      r8d, eax
    movzx   eax, byte [r14 + 2]
    or      r8d, eax                        ; the group's 24 bits, x
    mov     r9d, r8d
    shr     r9d, 18                         ; octet 0: x >> 18
    mov     eax, r8d
    shr     eax, 4
    and     eax, 0x3F00                     ; octet 1: (x >> 12) & 63
    or      r9d, eax
    mov     eax, r8d
    shl     eax, 10
    and     eax, 0x3F0000                   ; octet 2: (x >> 6) & 63
    or      r9d, eax
    mov     eax, r8d
    shl     eax, 24
    and     eax, 0x3F000000                 ; octet 3: x & 63
    or      r9d, eax
    PEM_B64_SWAR r9d
    mov     [rbx], r9d                      ; the four characters, in order
    add     r14, 3
    add     rbx, 4
    dec     r11d
    jmp     .group
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_base64_groups: (M5's client, C5) pem_w_v1 for octets that are encoded where they lie, HTTP's
;   credentials (semantics/basic.asm's ha_base64_in_place): with SSSE3 four groups a step.
;   In: ecx = groups; r14 = the octets, rbx = their characters, both advanced. The octets lie at
;   least as many ahead of their characters as there are groups left, and nothing but them behind.
;   So with four groups or more the four octets before r14 are the caller's too, and a step loads
;   from there: never past the last octet, where the room may end at a page nobody may read. Its
;   sixteen characters end before the next step's octets.
;   Constant time in the octets. Clobbers rax, rcx, rdx, r8-r11, xmm0-xmm2, and leaves octets in them.
; -----------------------------------------------------------------------------
global ha_base64_groups:function hidden (ha_base64_groups.end - ha_base64_groups)
align 16
ha_base64_groups:
    HA_CPU_PICK1 HTTPASM_CPU_V2, .v2
    jmp     pem_w_v1
.v2_step:
    movdqu  xmm0, [r14 - 4]
    psrldq  xmm0, 4
    PEM_W_V2_STEP
    movdqu  [rbx], xmm0
    add     r14, 12
    add     rbx, 16
    sub     ecx, 4
.v2:
    cmp     ecx, 4
    jae     .v2_step
    jmp     pem_w_v1                        ; (0 to 3 groups: a tail call)
.end:
