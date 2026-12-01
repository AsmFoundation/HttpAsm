; =============================================================================
; asn1/x500.asm - X.500 names compared as RFC 5280 7.1 has certificates' names compared (M3 step
; 4a): what chains a certificate's issuer to its CA's subject, a CRL's issuer to its
; certificates', and what M3's trust store indexes subjects by.
;
; RFC 5280 7.1 has the attribute values of type DirectoryString compared by RFC 4518's LDAP
; StringPrep - caseIgnoreMatch, the values "stored" (unassigned code points prohibited) - and
; domainComponent by 7.3 (7.2's case-insensitive exact match). Here:
;   - httpasm_x500_prepare: RFC 4518 2's six steps for one value. Transcode (2.1: PrintableString
;     and IA5String as ASCII, UTF8String, BMPString as UCS-2, UniversalString as UCS-4,
;     TeletexString as ISO 8859-1 - the RFC leaves its mapping a local matter; OpenSSL reads it so),
;     Map (2.2, with RFC 3454 B.2's case folding), Normalize (NFKC over Unicode 3.2), Prohibit
;     (2.4: A.1, C.3, C.4, C.5, C.8, U+FFFD), Check bidi (2.5: nothing), and 2.6.1's insignificant
;     spaces: one SPACE first, one last, every inner run of spaces two SPACEs, two SPACEs for a
;     value of nothing else (a "space" is U+0020 followed by no combining mark). The output is the
;     prepared string's UTF-8: two values match exactly when their outputs are equal.
;   - httpasm_name_equal: two Names (DER RDNSequences, as httpasm_certificate_read checks them)
;     compared RDN by RDN, an RDN's attributes as a set; an attribute matches when its type is the
;     same OID and its value the same encoding, or both values prepare to the same string - or,
;     for domainComponent, both are IA5Strings equal ignoring ASCII case (a domainComponent in
;     another encoding, which RFC 4519 does not allow, matches only its own octets).
;   - httpasm_name_canonical: one Name rewritten so that equal names have equal octets - each
;     prepared value as a UTF8String of its prepared string less the first and last SPACE (so it
;     prepares again to that same string: the six steps are not idempotent), domainComponent in
;     lower case, each RDN's attributes in DER's SET OF order - a DER Name itself, equal to the
;     original by httpasm_name_equal (for indexing and hashing).
;
; The tables (generated/ldapprep.inc) are specs/ldapprep.cs's, proven there against the pinned
; Unicode 3.2 data and RFC 3454's text; the tests hold the whole to an independent RFC 4518 in
; Python (Unicode 3.2's own normalization and stringprep tables), code point by code point.
;
; How NFKC is done: each code point becomes its Map-then-decomposition sequence (ldp_map/ldp_pool,
; Hangul by arithmetic), appended to a segment; a segment ends before a starter that is no pair's
; second (nothing before such a starter composes with it or past it: UAX #15), and is then put in
; canonical order (a stable insertion sort of the non-starters by class), composed (UAX #15's
; algorithm, Hangul by arithmetic), checked for prohibited code points and written. A value that
; is all ASCII skips everything but Map: NFKC leaves ASCII as it is and nothing in it is
; prohibited (proven by the generator), so it is mapped octet by octet (ldp_ascii).
;
; Bounds, documented in the header: a segment of more than PP_SEG_MAX code points (a base
; followed by over 255 combining marks) fails with -2, as does an output past its capacity; the
; name functions prepare each value into HTTPASM_NAME_VALUE_MAX octets, and a value whose
; preparation fails (-1: prohibited or not a value of its type; -2: longer) compares octet for
; octet, its encoding as it is - in both functions alike, so name_equal(a, b) holds exactly when
; the canonical forms are equal. Not constant time: names are public.
; =============================================================================
default rel
%include "httpasm_core.inc"

extern httpasm_asn1_read                    ; asn1/asn1.asm
extern httpasm_asn1_check_set_of
extern httpasm_der_init                     ; asn1/der.asm: the canonical form is written by it
extern httpasm_der_mark
extern httpasm_der_raw
extern httpasm_der_wrap
extern httpasm_der_sort
extern httpasm_der_result

; NM_CALL target: target called with rsp 16-aligned whatever the local helpers' depth (x509.asm's
; KC_CALL). Keeps the ABI's callee-saved registers.
%macro NM_CALL 1
    push    rbx
    mov     rbx, rsp
    and     rsp, -16
    call    %1
    mov     rsp, rbx
    pop     rbx
%endmacro

; The universal string types httpasm_x500_prepare takes, as a bit mask of their numbers.
NM_PREPARED     equ (1 << HTTPASM_ASN1_UTF8_STRING) | (1 << HTTPASM_ASN1_PRINTABLE_STRING) | (1 << HTTPASM_ASN1_T61_STRING) | (1 << HTTPASM_ASN1_IA5_STRING) | (1 << HTTPASM_ASN1_UNIVERSAL_STRING) | (1 << HTTPASM_ASN1_BMP_STRING)

section .rodata
%include "generated/ldapprep.inc"

; domainComponent, 0.9.2342.19200300.100.1.25 (RFC 4519 2.4): its OBJECT IDENTIFIER's encoding
nm_dc:          db 0x06, 0x0A, 0x09, 0x92, 0x26, 0x89, 0x93, 0xF2, 0x2C, 0x64, 0x01, 0x19
NM_DC_LENGTH    equ 12

section .text

; -----------------------------------------------------------------------------
; int64_t httpasm_x500_prepare(uint8_t *out, size_t capacity, uint32_t type,
;                              const uint8_t *value, size_t length)
;   RFC 4518 2's preparation (caseIgnoreMatch, an attribute value) of value[0 .. length), the
;   contents of a string of universal type `type` (12, 19, 20, 22, 28, 30), as UTF-8 into
;   out[0 .. capacity). Returns the octets written; -1 when the type is none of the six, the
;   octets are not a value of it, or a prohibited code point remains after normalization (the
;   RFC's Undefined); -2 when out is too small or a segment exceeds PP_SEG_MAX code points. On
;   -1 or -2, out[0 .. capacity) holds whatever was written. Clobbers the caller-saved
;   registers. Frame: the segment (PP_SEG_MAX entries) and the state, 2.1 KiB.
; -----------------------------------------------------------------------------
PP_SEG          equ 0                       ; the segment: (code point, properties) dword pairs
PP_SEG_MAX      equ 256
PP_OUT          equ PP_SEG + 8 * PP_SEG_MAX ; the output's first octet
PP_OUT_END      equ PP_OUT + 8              ; one past its last
PP_AT           equ PP_OUT_END + 8          ; the pool's next entry while a mapped sequence is pushed
PP_LEFT         equ PP_AT + 8               ; its entries left (Hangul: the T index)
PP_EMIT         equ PP_LEFT + 8             ; the segment's next entry to write
PP_HOLD         equ PP_EMIT + 8             ; .push: the entry kept across the flush it starts
PP_MARK         equ PP_HOLD + 8             ; .emit: a mark kept across its SPACE's write (inside that
                                            ; flush: a slot of its own, or the held entry is lost)
PP_STATE        equ PP_MARK + 8             ; PS_* (a dword)
PP_FRAME        equ PP_STATE + 8 + 8        ; 2120: six pushes + 2120 keep rsp 16-aligned

PS_STARTED      equ 1                       ; a non-space character written (the first SPACE before it)
PS_PENDING      equ 2                       ; spaces since the last non-space character, after the first
PS_DEFERRED     equ 4                       ; a U+0020 waits: a space unless a combining mark follows

global httpasm_x500_prepare:function (httpasm_x500_prepare.end - httpasm_x500_prepare)
align 16
httpasm_x500_prepare:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, PP_FRAME
    mov     rbp, rsp
    mov     rbx, rdi                        ; the output's cursor
    mov     [rbp + PP_OUT], rdi
    add     rsi, rdi
    jnc     .end_set
    mov     rsi, -1                         ; (a capacity past the address space: the address space)
.end_set:
    mov     [rbp + PP_OUT_END], rsi
    mov     r14d, edx                       ; the type
    mov     r12, rcx                        ; the value's cursor
    lea     r13, [rcx + r8]                 ; its end
    cmp     r13, rcx
    jb      .undefined                      ; (a length past the address space)
    xor     r15d, r15d                      ; the segment's entries
    mov     dword [rbp + PP_STATE], 0
    ; Octet types take the all-ASCII path when no octet is 0x80 or above; the others (and a
    ; TeletexString's Latin-1, a UTF8String's other code points) the general one.
    cmp     r14d, HTTPASM_ASN1_UTF8_STRING
    je      .octets
    cmp     r14d, HTTPASM_ASN1_PRINTABLE_STRING
    je      .octets
    cmp     r14d, HTTPASM_ASN1_T61_STRING
    je      .octets
    cmp     r14d, HTTPASM_ASN1_IA5_STRING
    je      .octets
    cmp     r14d, HTTPASM_ASN1_BMP_STRING
    je      .general
    cmp     r14d, HTTPASM_ASN1_UNIVERSAL_STRING
    je      .general
    jmp     .undefined                      ; a type RFC 4518 does not prepare

.octets:
    ; Any octet at 0x80 or above: sixteen at a time, the rest one by one.
    mov     rsi, r12
.scan16:
    mov     rax, r13
    sub     rax, rsi
    cmp     rax, 16
    jb      .scan1
    movdqu  xmm0, [rsi]
    pmovmskb eax, xmm0
    test    eax, eax
    jnz     .not_ascii
    add     rsi, 16
    jmp     .scan16
.scan1:
    cmp     rsi, r13
    jae     .ascii
    test    byte [rsi], 0x80
    jnz     .not_ascii
    inc     rsi
    jmp     .scan1
.not_ascii:
    ; PrintableString and IA5String are ASCII: such an octet is no character of theirs
    cmp     r14d, HTTPASM_ASN1_PRINTABLE_STRING
    je      .undefined
    cmp     r14d, HTTPASM_ASN1_IA5_STRING
    je      .undefined
    jmp     .general

    ; ---- All ASCII: Map octet by octet (ldp_ascii), then 2.6.1's spaces as the octets go.
.ascii:
    lea     r8, [rel ldp_ascii]
    mov     r9, [rbp + PP_OUT_END]
    xor     ecx, ecx                        ; PS_STARTED, PS_PENDING
    xor     r10d, r10d                      ; 0x80: a PrintableString's characters are checked
    cmp     r14d, HTTPASM_ASN1_PRINTABLE_STRING
    jne     .a_loop
    mov     r10d, 0x80
.a_loop:
    cmp     r12, r13
    jae     .a_end
    movzx   eax, byte [r12]
    inc     r12
    movzx   eax, byte [r8 + rax]
    test    eax, r10d
    jnz     .undefined                      ; not one of PrintableString's characters
    and     eax, 0x7F
    jz      .a_loop                         ; mapped to nothing (a control)
    cmp     eax, ' '
    je      .a_space
    test    ecx, PS_STARTED
    jz      .a_first
    test    ecx, PS_PENDING
    jz      .a_char
    lea     rdx, [rbx + 2]                  ; an inner run of spaces: two SPACEs
    cmp     rdx, r9
    ja      .short
    mov     word [rbx], 0x2020
    mov     rbx, rdx
    mov     ecx, PS_STARTED
    jmp     .a_char
.a_first:
    cmp     rbx, r9                         ; the first non-space character: one SPACE before it
    jae     .short
    mov     byte [rbx], ' '
    inc     rbx
    mov     ecx, PS_STARTED
.a_char:
    cmp     rbx, r9
    jae     .short
    mov     [rbx], al
    inc     rbx
    jmp     .a_loop
.a_space:
    ; a space counts only after the first non-space character (leading ones are dropped)
    test    ecx, PS_STARTED
    jz      .a_loop
    or      ecx, PS_PENDING
    jmp     .a_loop
.a_end:
    mov     [rbp + PP_STATE], ecx
    jmp     .close

    ; ---- The general path: code point by code point into segments.
.general:
.g_loop:
    cmp     r12, r13
    jae     .g_end
    call    .decode
    jc      .undefined
    cmp     eax, LDP_LIMIT
    jae     .g_high
    call    .props
    test    edx, LDP_HANGUL | LDP_MAPPED
    jnz     .g_expand
    call    .push
    jc      .fail
    jmp     .g_loop
.g_high:
    ; Past the tables: the tagging characters map to nothing; every other code point there is
    ; prohibited, has no decomposition and is in no pair (specs/ldapprep.cs proves both), so it
    ; would reach Prohibit as itself: the string fails now.
    cmp     eax, 0xE0001
    je      .g_loop
    sub     eax, 0xE0020
    cmp     eax, 0xE007F - 0xE0020
    jbe     .g_loop
    jmp     .undefined
.g_expand:
    test    edx, LDP_HANGUL
    jnz     .g_hangul
    ; the mapped sequence: ldp_map holds offset << 5 | count into ldp_pool
    mov     edx, eax
    shr     edx, LDP_MAP_SHIFT
    lea     rsi, [rel ldp_map_index]
    movzx   edx, word [rsi + 2 * rdx]
    shl     edx, LDP_MAP_SHIFT
    and     eax, (1 << LDP_MAP_SHIFT) - 1
    or      eax, edx
    lea     rsi, [rel ldp_map]
    mov     eax, [rsi + 4 * rax]
    mov     ecx, eax
    and     ecx, 31
    shr     eax, 5
    mov     [rbp + PP_AT], rax              ; (in the frame: a push may flush, which clobbers)
    mov     [rbp + PP_LEFT], rcx
.g_pool:
    cmp     qword [rbp + PP_LEFT], 0
    je      .g_loop                         ; (a count of 0: mapped to nothing)
    mov     rax, [rbp + PP_AT]
    lea     rsi, [rel ldp_pool]
    mov     eax, [rsi + 4 * rax]
    inc     qword [rbp + PP_AT]
    dec     qword [rbp + PP_LEFT]
    call    .props
    call    .push
    jc      .fail
    jmp     .g_pool
.g_hangul:
    ; S = SBase + (L * VCount + V) * TCount + T (UAX #15): L, V, and T when it is not 0
    sub     eax, 0xAC00
    xor     edx, edx
    mov     ecx, 28
    div     ecx                             ; eax = L * 21 + V, edx = T
    mov     [rbp + PP_LEFT], rdx
    xor     edx, edx
    mov     ecx, 21
    div     ecx                             ; eax = L, edx = V
    mov     [rbp + PP_AT], rdx
    add     eax, 0x1100
    call    .props
    call    .push
    jc      .fail
    mov     rax, [rbp + PP_AT]
    add     eax, 0x1161
    call    .props
    call    .push
    jc      .fail
    mov     rax, [rbp + PP_LEFT]
    test    eax, eax
    jz      .g_loop
    add     eax, 0x11A7
    call    .props
    call    .push
    jc      .fail
    jmp     .g_loop
.g_end:
    test    r15, r15
    jz      .close
    call    .flush
    jc      .fail
    ; (a SPACE still deferred is followed by nothing: a space, and trailing spaces become the one
    ; SPACE .close writes)
.close:
    ; Two SPACEs when no non-space character came, else the one SPACE last.
    mov     r9, [rbp + PP_OUT_END]
    test    dword [rbp + PP_STATE], PS_STARTED
    jz      .close_empty
    cmp     rbx, r9
    jae     .short
    mov     byte [rbx], ' '
    inc     rbx
    jmp     .done
.close_empty:
    lea     rdx, [rbx + 2]
    cmp     rdx, r9
    ja      .short
    mov     word [rbx], 0x2020
    mov     rbx, rdx
.done:
    mov     rax, rbx
    sub     rax, [rbp + PP_OUT]
.out:
    add     rsp, PP_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.fail:
    movsxd  rax, eax                        ; a helper's -1 or -2
    jmp     .out
.undefined:
    mov     rax, -1
    jmp     .out
.short:
    mov     rax, -2
    jmp     .out

; ---- the helpers (local calls: rbp's frame; rbx, r12-r15 as above; each clobbers rax, rcx,
; rdx, rsi, rdi, r8-r11 unless it says otherwise) -------------------------------------------

; .decode: r12 < r13 -> eax = the value's next code point in its type (r14d: UTF8String,
; TeletexString, BMPString or UniversalString here), r12 past it; CF set when the octets are no
; value of the type (UTF-8 malformed, overlong, a surrogate or past U+10FFFF; a BMPString's or
; UniversalString's unit cut short; a UniversalString past U+10FFFF).
.decode:
    cmp     r14d, HTTPASM_ASN1_UTF8_STRING
    je      .d_utf8
    cmp     r14d, HTTPASM_ASN1_BMP_STRING
    je      .d_bmp
    cmp     r14d, HTTPASM_ASN1_UNIVERSAL_STRING
    je      .d_universal
    movzx   eax, byte [r12]                 ; TeletexString: ISO 8859-1, an octet a code point
    inc     r12
    clc
    ret
.d_bmp:
    mov     rax, r13
    sub     rax, r12
    cmp     rax, 2
    jb      .d_bad
    movzx   eax, word [r12]
    rol     ax, 8                           ; big-endian
    add     r12, 2
    clc
    ret
.d_universal:
    mov     rax, r13
    sub     rax, r12
    cmp     rax, 4
    jb      .d_bad
    mov     eax, [r12]
    bswap   eax
    add     r12, 4
    cmp     eax, 0x10FFFF
    ja      .d_bad
    clc
    ret
.d_utf8:
    movzx   eax, byte [r12]
    cmp     eax, 0x80
    jb      .d_one
    mov     rdx, r13
    sub     rdx, r12                        ; the octets left, the lead's included
    cmp     eax, 0xC2
    jb      .d_bad                          ; a continuation octet, or C0/C1 (always overlong)
    cmp     eax, 0xE0
    jb      .d_two
    cmp     eax, 0xF0
    jb      .d_three
    cmp     eax, 0xF4
    ja      .d_bad                          ; F5-FF: past U+10FFFF
    cmp     rdx, 4
    jb      .d_bad
    and     eax, 0x07
    mov     ecx, 3
    call    .d_tail
    jc      .d_bad
    cmp     eax, 0x10000
    jb      .d_bad                          ; overlong
    cmp     eax, 0x10FFFF
    ja      .d_bad
    clc
    ret
.d_three:
    cmp     rdx, 3
    jb      .d_bad
    and     eax, 0x0F
    mov     ecx, 2
    call    .d_tail
    jc      .d_bad
    cmp     eax, 0x800
    jb      .d_bad                          ; overlong
    mov     edx, eax
    and     edx, 0xFFFFF800
    cmp     edx, 0xD800
    je      .d_bad                          ; a surrogate
    clc
    ret
.d_two:
    cmp     rdx, 2
    jb      .d_bad
    and     eax, 0x1F
    mov     ecx, 1
    call    .d_tail
    jc      .d_bad
    clc
    ret
.d_one:
    inc     r12
    clc
    ret
.d_bad:
    stc
    ret
; .d_tail: eax = the lead octet's bits, ecx = the continuation octets after r12's lead -> eax
; with each one's six bits appended, r12 past them; CF set when one is not 10xxxxxx.
.d_tail:
    inc     r12
.d_tail_loop:
    movzx   edx, byte [r12]
    mov     esi, edx
    and     esi, 0xC0
    cmp     esi, 0x80
    jne     .d_bad
    shl     eax, 6
    and     edx, 0x3F
    or      eax, edx
    inc     r12
    dec     ecx
    jnz     .d_tail_loop
    clc
    ret

; .props: eax = a code point below LDP_LIMIT -> edx = its properties (ldp_props). Keeps rax,
; r8-r11; clobbers rcx, rsi.
.props:
    mov     edx, eax
    shr     edx, LDP_SHIFT
    lea     rsi, [rel ldp_props_index]
    movzx   edx, word [rsi + 2 * rdx]
    shl     edx, LDP_SHIFT
    mov     ecx, eax
    and     ecx, (1 << LDP_SHIFT) - 1
    or      edx, ecx
    lea     rsi, [rel ldp_props]
    mov     edx, [rsi + 4 * rdx]
    ret

; .push: eax = a code point, edx = its properties -> appended to the segment; a starter that is
; no pair's second first has the segment flushed (it begins the next). CF set with eax = -1 or
; -2 (the flush's failure), or -2 when the segment is full.
.push:
    test    edx, LDP_CCC_MASK | LDP_SECOND
    jnz     .push_add
    test    r15, r15
    jz      .push_add
    mov     [rbp + PP_HOLD], eax
    mov     [rbp + PP_HOLD + 4], edx
    call    .flush
    jc      .push_out
    mov     eax, [rbp + PP_HOLD]
    mov     edx, [rbp + PP_HOLD + 4]
.push_add:
    cmp     r15, PP_SEG_MAX
    jae     .push_full
    mov     [rbp + PP_SEG + 8 * r15], eax
    mov     [rbp + PP_SEG + 8 * r15 + 4], edx
    inc     r15
    clc
.push_out:
    ret
.push_full:
    mov     eax, -2
    stc
    ret

; .flush: the segment's r15 entries normalized and written - canonical ordering, composition,
; then each code point through .emit; r15 = 0 after. CF set with eax = -1 (a prohibited code
; point) or -2 (out is full).
.flush:
    ; ---- Canonical ordering: a stable insertion sort of each run of non-starters by class
    ; (a starter, class 0, stops every shift).
    mov     ecx, 1
.order:
    cmp     rcx, r15
    jae     .compose
    mov     rax, [rbp + PP_SEG + 8 * rcx]
    mov     rdx, rax
    shr     rdx, 32
    and     edx, LDP_CCC_MASK
    jz      .order_next
    mov     rdi, rcx
.order_shift:
    test    rdi, rdi
    jz      .order_put
    mov     rsi, [rbp + PP_SEG + 8 * rdi - 8]
    mov     r8, rsi
    shr     r8, 32
    and     r8d, LDP_CCC_MASK
    cmp     r8d, edx
    jbe     .order_put
    mov     [rbp + PP_SEG + 8 * rdi], rsi
    dec     rdi
    jmp     .order_shift
.order_put:
    mov     [rbp + PP_SEG + 8 * rdi], rax
.order_next:
    inc     rcx
    jmp     .order

.compose:
    ; ---- Composition (UAX #15): each entry after the first joins the last starter when it is
    ; not blocked from it (nothing between of class 0, or of a class at least its own) and the
    ; two compose; otherwise it is kept. A segment that starts with a non-starter (only a
    ; string's first can) composes nothing until a starter comes (r9d = 256).
    xor     r8d, r8d                        ; the last starter's index
    mov     r9d, [rbp + PP_SEG + 4]
    and     r9d, LDP_CCC_MASK               ; the last kept entry's class
    jz      .c_start
    mov     r9d, 256
.c_start:
    mov     r10d, 1                         ; where the next kept entry goes
    mov     r11d, 1                         ; the entry read
.c_loop:
    cmp     r11, r15
    jae     .c_done
    mov     rax, [rbp + PP_SEG + 8 * r11]
    mov     rcx, rax
    shr     rcx, 32
    and     ecx, LDP_CCC_MASK               ; its class
    test    r9d, r9d
    jz      .c_try
    cmp     r9d, ecx
    jae     .c_keep                         ; blocked (or no starter yet: 256)
.c_try:
    mov     rdi, [rbp + PP_SEG + 8 * r8]
    call    .pair
    jc      .c_keep
    mov     eax, esi                        ; the starter becomes the composite
    push    rcx
    call    .props
    pop     rcx
    mov     [rbp + PP_SEG + 8 * r8], eax
    mov     [rbp + PP_SEG + 8 * r8 + 4], edx
    inc     r11
    jmp     .c_loop
.c_keep:
    test    ecx, ecx
    jnz     .c_class
    mov     r8, r10                         ; a starter: the last one now
.c_class:
    mov     r9d, ecx
    mov     [rbp + PP_SEG + 8 * r10], rax
    inc     r10
    inc     r11
    jmp     .c_loop
.c_done:
    mov     r15, r10

    ; ---- Each code point written, in order.
    mov     qword [rbp + PP_EMIT], 0
.e_loop:
    mov     rcx, [rbp + PP_EMIT]
    cmp     rcx, r15
    jae     .e_done
    mov     eax, [rbp + PP_SEG + 8 * rcx]
    mov     edx, [rbp + PP_SEG + 8 * rcx + 4]
    inc     qword [rbp + PP_EMIT]
    call    .emit
    jc      .flush_out
    jmp     .e_loop
.e_done:
    xor     r15d, r15d
    clc
.flush_out:
    ret

; .pair: rdi = the starter's entry, rax = the candidate's (code point low, properties high) ->
; CF clear and esi = their composite, or CF set when they do not compose. Hangul by arithmetic
; (L + V; LV + T), the rest through ldp_first and ldp_pairs. Keeps rax, rcx, r8-r11; clobbers
; rdx, rsi, rdi.
.pair:
    mov     esi, edi
    sub     esi, 0x1100                     ; L + V
    cmp     esi, 19
    jae     .p_lv
    mov     edx, eax
    sub     edx, 0x1161
    cmp     edx, 21
    jae     .p_none
    imul    esi, esi, 21
    add     esi, edx
    imul    esi, esi, 28
    add     esi, 0xAC00
    clc
    ret
.p_lv:
    mov     esi, edi
    sub     esi, 0xAC00                     ; LV + T: a syllable without T, a T of 1 to 27
    cmp     esi, 11172
    jae     .p_table
    mov     edx, eax
    sub     edx, 0x11A8
    cmp     edx, 27 - 1
    ja      .p_none
    push    rax
    push    rcx
    push    rdx
    mov     eax, esi
    xor     edx, edx
    mov     ecx, 28
    div     ecx                             ; edx = the syllable's T
    mov     ecx, edx
    pop     rdx
    test    ecx, ecx
    pop     rcx
    pop     rax
    jnz     .p_none
    lea     esi, [rdi + rdx + 1]            ; the syllable with T = t
    clc
    ret
.p_table:
    mov     rdx, rax
    shr     rdx, 32
    test    edx, LDP_SECOND
    jz      .p_none
    mov     rsi, rdi
    shr     rsi, 32 + LDP_FIRST_SHIFT
    and     esi, LDP_FIRST_MASK             ; the starter's first index
    jz      .p_none
    lea     rdx, [rel ldp_first]
    mov     edx, [rdx + 4 * rsi]            ; offset << 8 | count
    movzx   esi, dl
    shr     edx, 8
    lea     rdi, [rel ldp_pairs]
    lea     rdi, [rdi + 8 * rdx]
.p_scan:
    test    esi, esi
    jz      .p_none
    cmp     [rdi], eax                      ; the second: the candidate's code point?
    je      .p_found
    add     rdi, 8
    dec     esi
    jmp     .p_scan
.p_found:
    mov     esi, [rdi + 4]
    clc
    ret
.p_none:
    stc
    ret

; .emit: eax = a code point of the normalized string, edx = its properties -> Prohibit (2.4: CF
; set, eax = -1) and 2.6.1's spaces: a U+0020 waits for the next code point (a space unless a
; combining mark follows it); a non-space character goes through .nonspace. CF set with eax = -2
; when out is full.
.emit:
    test    edx, LDP_PROHIBITED
    jnz     .emit_prohibited
    mov     ecx, [rbp + PP_STATE]
    test    ecx, PS_DEFERRED
    jz      .emit_now
    and     ecx, ~PS_DEFERRED
    test    edx, LDP_MARK
    jnz     .emit_space_char
    test    ecx, PS_STARTED                 ; it was a space: it counts after the first character
    jz      .emit_state
    or      ecx, PS_PENDING
.emit_state:
    mov     [rbp + PP_STATE], ecx
.emit_now:
    cmp     eax, ' '
    jne     .nonspace
    or      dword [rbp + PP_STATE], PS_DEFERRED
    clc
    ret
.emit_space_char:
    ; SPACE then a combining mark: the SPACE is an ordinary character, written before the mark
    mov     [rbp + PP_STATE], ecx
    mov     [rbp + PP_MARK], eax
    mov     eax, ' '
    call    .nonspace
    jc      .emit_out
    mov     eax, [rbp + PP_MARK]
    jmp     .nonspace
.emit_prohibited:
    mov     eax, -1
    stc
.emit_out:
    ret

; .nonspace: eax = a non-space character -> one SPACE before the first, two for the spaces since
; the last, then its UTF-8. CF set with eax = -2 when out is full.
.nonspace:
    mov     ecx, [rbp + PP_STATE]
    mov     rsi, [rbp + PP_OUT_END]
    test    ecx, PS_STARTED
    jnz     .ns_inner
    cmp     rbx, rsi
    jae     .ns_short
    mov     byte [rbx], ' '
    inc     rbx
    mov     ecx, PS_STARTED
    jmp     .ns_put
.ns_inner:
    test    ecx, PS_PENDING
    jz      .ns_put
    lea     rdx, [rbx + 2]
    cmp     rdx, rsi
    ja      .ns_short
    mov     word [rbx], 0x2020
    mov     rbx, rdx
    and     ecx, ~PS_PENDING
.ns_put:
    mov     [rbp + PP_STATE], ecx
    cmp     eax, 0x80
    jb      .u1
    cmp     eax, 0x800
    jb      .u2
    cmp     eax, 0x10000
    jb      .u3
    lea     rdx, [rbx + 4]                  ; four octets: 11110xxx and three 10xxxxxx
    cmp     rdx, rsi
    ja      .ns_short
    mov     ecx, eax
    shr     ecx, 18
    or      ecx, 0xF0
    mov     [rbx], cl
    mov     ecx, eax
    shr     ecx, 12
    and     ecx, 0x3F
    or      ecx, 0x80
    mov     [rbx + 1], cl
    jmp     .u_last2
.u3:
    lea     rdx, [rbx + 3]
    cmp     rdx, rsi
    ja      .ns_short
    mov     ecx, eax
    shr     ecx, 12
    or      ecx, 0xE0
    mov     [rbx], cl
    dec     rbx                             ; (the last two octets go at rbx + 2 and rbx + 3)
.u_last2:
    mov     ecx, eax
    shr     ecx, 6
    and     ecx, 0x3F
    or      ecx, 0x80
    mov     [rbx + 2], cl
    and     eax, 0x3F
    or      eax, 0x80
    mov     [rbx + 3], al
    mov     rbx, rdx
    clc
    ret
.u2:
    lea     rdx, [rbx + 2]
    cmp     rdx, rsi
    ja      .ns_short
    mov     ecx, eax
    shr     ecx, 6
    or      ecx, 0xC0
    mov     [rbx], cl
    and     eax, 0x3F
    or      eax, 0x80
    mov     [rbx + 1], al
    mov     rbx, rdx
    clc
    ret
.u1:
    cmp     rbx, rsi
    jae     .ns_short
    mov     [rbx], al
    inc     rbx
    clc
    ret
.ns_short:
    mov     eax, -2
    stc
    ret
.end:

; -----------------------------------------------------------------------------
; nm_memeq: rdi, rsi = two octet strings of rdx octets -> eax = 1 when equal, else 0. Sixteen
; octets a compare (SSE2), the last sixteen overlapping; shorter ones octet by octet. Clobbers
; rcx, rdx, rsi, rdi, r8, r9, xmm0, xmm1.
; -----------------------------------------------------------------------------
align 16
nm_memeq:
    cmp     rdx, 16
    jb      .small
    lea     r8, [rdi + rdx - 16]
    lea     r9, [rsi + rdx - 16]
.wide:
    movdqu  xmm0, [rdi]
    movdqu  xmm1, [rsi]
    pcmpeqb xmm0, xmm1
    pmovmskb ecx, xmm0
    cmp     ecx, 0xFFFF
    jne     .differ
    add     rdi, 16
    add     rsi, 16
    cmp     rdi, r8
    jb      .wide
    movdqu  xmm0, [r8]
    movdqu  xmm1, [r9]
    pcmpeqb xmm0, xmm1
    pmovmskb ecx, xmm0
    cmp     ecx, 0xFFFF
    jne     .differ
    mov     eax, 1
    ret
.small:
    test    rdx, rdx
    jz      .same
    movzx   ecx, byte [rdi]
    cmp     cl, [rsi]
    jne     .differ
    inc     rdi
    inc     rsi
    dec     rdx
    jmp     .small
.same:
    mov     eax, 1
    ret
.differ:
    xor     eax, eax
    ret

; -----------------------------------------------------------------------------
; nm_check: rdi = a Name's DER, rsi = its length -> eax = 0 when it is one RDNSequence exactly,
; under DER: SEQUENCE OF RelativeDistinguishedName, each a non-empty SET OF in DER's order
; (httpasm_asn1_check_set_of) of AttributeTypeAndValue SEQUENCE { OBJECT IDENTIFIER, one value
; of any type }, nothing after - httpasm_certificate_read's rules for a name. Else -1.
; Frame: three elements (96) + the attribute's end (8) + 8; five pushes: rsp 16-aligned.
; ha_name_check is the same function for the library's other files (asn1/x509ext.asm: a
; GeneralName's directoryName, M3 step 4b): hidden, so no caller outside the library binds to
; it; the System V ABI's registers (rbx, r12-r15 kept), called with rsp 16-aligned.
; -----------------------------------------------------------------------------
NC_E1       equ 0
NC_E2       equ 32
NC_E3       equ 64
NC_END      equ 96
NC_FRAME    equ 112

global ha_name_check:function hidden
align 16
ha_name_check:
nm_check:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, NC_FRAME
    mov     r12, rdi
    mov     r13, rsi
    lea     rdi, [rsp + NC_E1]
    mov     rsi, r12
    mov     rdx, r13
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    test    eax, eax
    jnz     .bad
    cmp     [rsp + NC_E1 + httpasm_asn1.length], r13
    jne     .bad                            ; one element, the whole input
    cmp     dword [rsp + NC_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    mov     r12, [rsp + NC_E1 + httpasm_asn1.content]
    mov     r13, [rsp + NC_E1 + httpasm_asn1.content_length]
    add     r13, r12                        ; the RDNs' end
.rdn:
    cmp     r12, r13
    jae     .good
    lea     rdi, [rsp + NC_E1]
    mov     rsi, r12
    mov     rdx, r13
    sub     rdx, r12
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    test    eax, eax
    jnz     .bad
    cmp     dword [rsp + NC_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SET
    jne     .bad
    cmp     qword [rsp + NC_E1 + httpasm_asn1.content_length], 0
    je      .bad                            ; SET SIZE (1..MAX)
    lea     rdi, [rsp + NC_E1]
    mov     esi, HTTPASM_ASN1_DER
    call    httpasm_asn1_check_set_of
    test    eax, eax
    jnz     .bad
    add     r12, [rsp + NC_E1 + httpasm_asn1.length]
    mov     r14, [rsp + NC_E1 + httpasm_asn1.content]
    mov     r15, [rsp + NC_E1 + httpasm_asn1.content_length]
    add     r15, r14                        ; the attributes' end
.attribute:
    cmp     r14, r15
    jae     .rdn
    lea     rdi, [rsp + NC_E2]
    mov     rsi, r14
    mov     rdx, r15
    sub     rdx, r14
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    test    eax, eax
    jnz     .bad
    cmp     dword [rsp + NC_E2 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    add     r14, [rsp + NC_E2 + httpasm_asn1.length]
    mov     rbx, [rsp + NC_E2 + httpasm_asn1.content]
    mov     rax, [rsp + NC_E2 + httpasm_asn1.content_length]
    add     rax, rbx
    mov     [rsp + NC_END], rax
    lea     rdi, [rsp + NC_E3]              ; the type
    mov     rsi, rbx
    mov     rdx, rax
    sub     rdx, rbx
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    test    eax, eax
    jnz     .bad
    cmp     dword [rsp + NC_E3 + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    add     rbx, [rsp + NC_E3 + httpasm_asn1.length]
    lea     rdi, [rsp + NC_E3]              ; the value: one element of any type
    mov     rsi, rbx
    mov     rdx, [rsp + NC_END]
    sub     rdx, rbx
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    test    eax, eax
    jnz     .bad
    add     rbx, [rsp + NC_E3 + httpasm_asn1.length]
    cmp     rbx, [rsp + NC_END]
    jne     .bad                            ; nothing after the value
    jmp     .attribute
.good:
    xor     eax, eax
.out:
    add     rsp, NC_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.bad:
    mov     eax, -1
    jmp     .out

; -----------------------------------------------------------------------------
; nm_attribute: rdi = a view (NA_*) to fill, rsi = an AttributeTypeAndValue's first octet in a
; Name nm_check accepted, rdx = its RDN's end -> the view: the type's and the value's whole
; encodings, the value's contents and tag, where the attribute ends. Reads the three elements
; again (the Name was checked, so they read). Frame: an element (32) + 8; four pushes.
; -----------------------------------------------------------------------------
NA_TYPE         equ 0                       ; the OBJECT IDENTIFIER's whole encoding
NA_TYPE_LENGTH  equ 8
NA_VALUE        equ 16                      ; the value's whole encoding
NA_VALUE_LENGTH equ 24
NA_CONTENT      equ 32                      ; its contents
NA_CONTENT_LENGTH equ 40
NA_TAG          equ 48                      ; its tag (httpasm_asn1's form)
NA_NEXT         equ 56                      ; the attribute's end: the next one's first octet
NA_SIZE         equ 64
NT_FRAME        equ 40

align 16
nm_attribute:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, NT_FRAME
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, rdx
    mov     rdi, rsp
    mov     rsi, r12
    mov     rdx, r13
    sub     rdx, r12
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    mov     rax, [rsp + httpasm_asn1.length]
    add     rax, r12
    mov     [rbx + NA_NEXT], rax
    mov     r12, [rsp + httpasm_asn1.content]
    mov     r13, [rsp + httpasm_asn1.content_length]
    add     r13, r12
    mov     rdi, rsp                        ; the type
    mov     rsi, r12
    mov     rdx, r13
    sub     rdx, r12
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    mov     [rbx + NA_TYPE], r12
    mov     rax, [rsp + httpasm_asn1.length]
    mov     [rbx + NA_TYPE_LENGTH], rax
    add     r12, rax
    mov     rdi, rsp                        ; the value
    mov     rsi, r12
    mov     rdx, r13
    sub     rdx, r12
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    mov     [rbx + NA_VALUE], r12
    mov     rax, [rsp + httpasm_asn1.length]
    mov     [rbx + NA_VALUE_LENGTH], rax
    mov     rax, [rsp + httpasm_asn1.content]
    mov     [rbx + NA_CONTENT], rax
    mov     rax, [rsp + httpasm_asn1.content_length]
    mov     [rbx + NA_CONTENT_LENGTH], rax
    mov     eax, [rsp + httpasm_asn1.tag]
    mov     [rbx + NA_TAG], rax
    add     rsp, NT_FRAME
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; nm_is_dc: rdi = a view -> ZF set when its type is domainComponent: 7.3's case, compared by 7.2's
; case-insensitive exact match when both values are IA5String (the type's only syntax, RFC 4519
; 2.4), and octet for octet otherwise - in httpasm_name_equal and httpasm_name_canonical alike,
; so the two agree whatever encoding a broken dc value has. Clobbers rax, rcx, rdx, rsi, rdi, r8,
; r9, xmm0, xmm1.
; -----------------------------------------------------------------------------
align 16
nm_is_dc:
    cmp     qword [rdi + NA_TYPE_LENGTH], NM_DC_LENGTH
    jne     .out
    mov     rdi, [rdi + NA_TYPE]
    lea     rsi, [rel nm_dc]
    mov     edx, NM_DC_LENGTH
    call    nm_memeq
    cmp     eax, 1
.out:
    ret

; -----------------------------------------------------------------------------
; nm_prepared: rdi = a view -> ZF clear (nz) when its value's tag is one of the six types
; httpasm_x500_prepare takes (NM_PREPARED). Clobbers rax.
; -----------------------------------------------------------------------------
align 16
nm_prepared:
    mov     rax, [rdi + NA_TAG]
    cmp     rax, 31
    ja      .no                             ; a class or constructed bit: not a universal string
    bt      dword [rel nm_prepared_mask], eax
    jnc     .no
    or      eax, 1                          ; (ZF clear)
    ret
.no:
    xor     eax, eax                        ; (ZF set)
    ret

section .rodata
align 4
nm_prepared_mask: dd NM_PREPARED
section .text

; -----------------------------------------------------------------------------
; int httpasm_name_equal(const uint8_t *a, size_t a_length, const uint8_t *b, size_t b_length)
;   RFC 5280 7.1: 1 when the Names match, 0 when they do not, -1 when either is not a Name
;   (nm_check). Identical encodings match at once; otherwise the RDNs are taken in order - the
;   same count, each pair the same count of attributes, matched as sets (each of a's to an unused
;   one of b's; an RDN of more than 64 attributes must be the same octets). Attributes match by
;   .attribute_equal. Frame: two value buffers (HTTPASM_NAME_VALUE_MAX each), two views, the
;   walk's state; taken a page at a time.
; -----------------------------------------------------------------------------
NE_BUF_A    equ 0
NE_BUF_B    equ NE_BUF_A + HTTPASM_NAME_VALUE_MAX
NE_VIEW_A   equ NE_BUF_B + HTTPASM_NAME_VALUE_MAX
NE_VIEW_B   equ NE_VIEW_A + NA_SIZE
NE_ELEMENT  equ NE_VIEW_B + NA_SIZE         ; an httpasm_asn1
NE_RA       equ NE_ELEMENT + 32             ; a's RDN: its attributes' first octet, their end
NE_RA_END   equ NE_RA + 8
NE_RB       equ NE_RA_END + 8
NE_RB_END   equ NE_RB + 8
NE_COUNT    equ NE_RB_END + 8               ; the RDN's attributes
NE_USED     equ NE_COUNT + 8                ; which of b's attributes are matched (a bit each)
NE_X        equ NE_USED + 8                 ; a's attribute in the set matching
NE_Y        equ NE_X + 8                    ; b's
NE_J        equ NE_Y + 8                    ; b's attribute's number
NE_LA       equ NE_J + 8                    ; a's RDN's whole length (to step past it)
NE_LB       equ NE_LA + 8                   ; b's
NE_FRAME    equ NE_LB + 8                   ; 8440 (six pushes + 8440: rsp 16-aligned)

global httpasm_name_equal:function (httpasm_name_equal.end - httpasm_name_equal)
align 16
httpasm_name_equal:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    HA_STACK_DOWN NE_FRAME, eax             ; (8 KiB: a page at a time, so a stack clash faults on its guard)
    mov     rbp, rsp
    mov     r12, rdi                        ; a
    mov     r13, rsi
    mov     r14, rdx                        ; b
    mov     r15, rcx
    mov     rdi, r12
    mov     rsi, r13
    call    nm_check
    test    eax, eax
    jnz     .malformed
    ; The same octets: the same name (the common case: a CA writes its subject as its children's
    ; issuer) - and b, the same octets as a checked Name, needs no check of its own.
    cmp     r13, r15
    jne     .check_b
    mov     rdi, r12
    mov     rsi, r14
    mov     rdx, r13
    call    nm_memeq
    test    eax, eax
    jnz     .equal
.check_b:
    mov     rdi, r14
    mov     rsi, r15
    call    nm_check
    test    eax, eax
    jnz     .malformed
.walk:
    ; the RDNs' ranges: r12..r13 for a, r14..r15 for b
    lea     rdi, [rbp + NE_ELEMENT]
    mov     rsi, r12
    mov     rdx, r13
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    mov     r12, [rbp + NE_ELEMENT + httpasm_asn1.content]
    mov     r13, [rbp + NE_ELEMENT + httpasm_asn1.content_length]
    add     r13, r12
    lea     rdi, [rbp + NE_ELEMENT]
    mov     rsi, r14
    mov     rdx, r15
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    mov     r14, [rbp + NE_ELEMENT + httpasm_asn1.content]
    mov     r15, [rbp + NE_ELEMENT + httpasm_asn1.content_length]
    add     r15, r14
.rdn:
    cmp     r12, r13
    jae     .a_done
    cmp     r14, r15
    jae     .unequal                        ; b has fewer RDNs
    ; a's RDN and b's: their attributes' ranges
    lea     rdi, [rbp + NE_ELEMENT]
    mov     rsi, r12
    mov     rdx, r13
    sub     rdx, r12
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    mov     rax, [rbp + NE_ELEMENT + httpasm_asn1.content]
    mov     [rbp + NE_RA], rax
    add     rax, [rbp + NE_ELEMENT + httpasm_asn1.content_length]
    mov     [rbp + NE_RA_END], rax
    mov     rax, [rbp + NE_ELEMENT + httpasm_asn1.length]
    mov     [rbp + NE_LA], rax              ; (a's RDN's whole length: .count reuses the element)
    lea     rdi, [rbp + NE_ELEMENT]
    mov     rsi, r14
    mov     rdx, r15
    sub     rdx, r14
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    mov     rax, [rbp + NE_ELEMENT + httpasm_asn1.content]
    mov     [rbp + NE_RB], rax
    add     rax, [rbp + NE_ELEMENT + httpasm_asn1.content_length]
    mov     [rbp + NE_RB_END], rax
    mov     rax, [rbp + NE_ELEMENT + httpasm_asn1.length]
    mov     [rbp + NE_LB], rax              ; (b's)
    ; the counts: equal, or the RDNs differ
    mov     rdi, [rbp + NE_RA]
    mov     rsi, [rbp + NE_RA_END]
    call    .count
    mov     [rbp + NE_COUNT], rax
    mov     rdi, [rbp + NE_RB]
    mov     rsi, [rbp + NE_RB_END]
    call    .count
    cmp     rax, [rbp + NE_COUNT]
    jne     .unequal
    cmp     rax, 1
    je      .single
    cmp     rax, 64
    ja      .wide
    ; ---- several attributes: each of a's matches an unused one of b's
    mov     qword [rbp + NE_USED], 0
    mov     rax, [rbp + NE_RA]
    mov     [rbp + NE_X], rax
.set_x:
    mov     rax, [rbp + NE_X]
    cmp     rax, [rbp + NE_RA_END]
    jae     .rdn_matched
    lea     rdi, [rbp + NE_VIEW_A]
    mov     rsi, rax
    mov     rdx, [rbp + NE_RA_END]
    call    nm_attribute
    mov     rax, [rbp + NE_VIEW_A + NA_NEXT]
    mov     [rbp + NE_X], rax
    mov     rax, [rbp + NE_RB]
    mov     [rbp + NE_Y], rax
    mov     qword [rbp + NE_J], 0
.set_y:
    mov     rax, [rbp + NE_Y]
    cmp     rax, [rbp + NE_RB_END]
    jae     .unequal                        ; no unused attribute of b matches this one of a
    lea     rdi, [rbp + NE_VIEW_B]
    mov     rsi, rax
    mov     rdx, [rbp + NE_RB_END]
    call    nm_attribute
    mov     rax, [rbp + NE_VIEW_B + NA_NEXT]
    mov     [rbp + NE_Y], rax
    mov     rcx, [rbp + NE_J]
    inc     qword [rbp + NE_J]
    bt      qword [rbp + NE_USED], rcx
    jc      .set_y
    call    .attribute_equal
    test    eax, eax
    jz      .set_y
    mov     rcx, [rbp + NE_J]
    dec     rcx
    bts     qword [rbp + NE_USED], rcx
    jmp     .set_x
.single:
    ; ---- one attribute each (nearly every RDN)
    lea     rdi, [rbp + NE_VIEW_A]
    mov     rsi, [rbp + NE_RA]
    mov     rdx, [rbp + NE_RA_END]
    call    nm_attribute
    lea     rdi, [rbp + NE_VIEW_B]
    mov     rsi, [rbp + NE_RB]
    mov     rdx, [rbp + NE_RB_END]
    call    nm_attribute
    call    .attribute_equal
    test    eax, eax
    jz      .unequal
    jmp     .rdn_matched
.wide:
    ; ---- more than 64 attributes: the RDNs' octets must be the same
    mov     rdx, [rbp + NE_LA]
    cmp     rdx, [rbp + NE_LB]
    jne     .unequal
    mov     rdi, r12
    mov     rsi, r14
    call    nm_memeq
    test    eax, eax
    jz      .unequal
.rdn_matched:
    ; the next RDN of each: past the one compared
    add     r12, [rbp + NE_LA]
    add     r14, [rbp + NE_LB]
    jmp     .rdn
.a_done:
    cmp     r14, r15
    jne     .unequal                        ; b has more RDNs
.equal:
    mov     eax, 1
    jmp     .out
.unequal:
    xor     eax, eax
    jmp     .out
.malformed:
    mov     eax, -1
.out:
    lea     rsp, [rbp + NE_FRAME]           ; (the frame's top: HA_STACK_DOWN took exactly NE_FRAME)
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; .count: rdi = an RDN's attributes' first octet, rsi = their end -> rax = how many (each a
; whole element: the Name was checked). Clobbers the caller-saved registers.
.count:
    push    r12
    push    r13
    push    r14
    mov     r12, rdi
    mov     r13, rsi
    xor     r14d, r14d
.count_next:
    cmp     r12, r13
    jae     .count_done
    lea     rdi, [rbp + NE_ELEMENT]
    mov     rsi, r12
    mov     rdx, r13
    sub     rdx, r12
    mov     ecx, HTTPASM_ASN1_DER
    NM_CALL httpasm_asn1_read
    add     r12, [rbp + NE_ELEMENT + httpasm_asn1.length]
    inc     r14
    jmp     .count_next
.count_done:
    mov     rax, r14
    pop     r14
    pop     r13
    pop     r12
    ret

; .attribute_equal: the views at NE_VIEW_A and NE_VIEW_B -> eax = 1 when the attributes match:
; the same type (the OBJECT IDENTIFIER's octets), and the same value octets - or both
; domainComponent IA5Strings equal ignoring ASCII case (7.3), or both values of the prepared
; types preparing (into the frame's two buffers) to the same string. A value whose preparation
; fails matches only its own octets. Clobbers the caller-saved registers.
.attribute_equal:
    mov     rdx, [rbp + NE_VIEW_A + NA_TYPE_LENGTH]
    cmp     rdx, [rbp + NE_VIEW_B + NA_TYPE_LENGTH]
    jne     .ae_no
    mov     rdi, [rbp + NE_VIEW_A + NA_TYPE]
    mov     rsi, [rbp + NE_VIEW_B + NA_TYPE]
    call    nm_memeq
    test    eax, eax
    jz      .ae_no
    mov     rdx, [rbp + NE_VIEW_A + NA_VALUE_LENGTH]
    cmp     rdx, [rbp + NE_VIEW_B + NA_VALUE_LENGTH]
    jne     .ae_values
    mov     rdi, [rbp + NE_VIEW_A + NA_VALUE]
    mov     rsi, [rbp + NE_VIEW_B + NA_VALUE]
    call    nm_memeq
    test    eax, eax
    jnz     .ae_yes
.ae_values:
    lea     rdi, [rbp + NE_VIEW_A]
    call    nm_is_dc
    jne     .ae_prepare
    ; domainComponent (b's type too: the types are the same): two IA5Strings compare ignoring
    ; ASCII case; any other encoding of either only by its octets, which differed
    cmp     qword [rbp + NE_VIEW_A + NA_TAG], HTTPASM_ASN1_IA5_STRING
    jne     .ae_no
    cmp     qword [rbp + NE_VIEW_B + NA_TAG], HTTPASM_ASN1_IA5_STRING
    jne     .ae_no
    ; the same length, equal octets once A-Z are folded
    mov     rcx, [rbp + NE_VIEW_A + NA_CONTENT_LENGTH]
    cmp     rcx, [rbp + NE_VIEW_B + NA_CONTENT_LENGTH]
    jne     .ae_no
    mov     rsi, [rbp + NE_VIEW_A + NA_CONTENT]
    mov     rdi, [rbp + NE_VIEW_B + NA_CONTENT]
.ae_dc:
    test    rcx, rcx
    jz      .ae_yes
    movzx   eax, byte [rsi]
    movzx   edx, byte [rdi]
    lea     r8d, [rax - 'A']
    cmp     r8d, 'Z' - 'A'
    ja      .ae_dc_a
    or      eax, 0x20
.ae_dc_a:
    lea     r8d, [rdx - 'A']
    cmp     r8d, 'Z' - 'A'
    ja      .ae_dc_b
    or      edx, 0x20
.ae_dc_b:
    cmp     eax, edx
    jne     .ae_no
    inc     rsi
    inc     rdi
    dec     rcx
    jmp     .ae_dc
.ae_prepare:
    lea     rdi, [rbp + NE_VIEW_A]
    call    nm_prepared
    jz      .ae_no
    lea     rdi, [rbp + NE_VIEW_B]
    call    nm_prepared
    jz      .ae_no
    lea     rdi, [rbp + NE_BUF_A]
    mov     esi, HTTPASM_NAME_VALUE_MAX
    mov     rdx, [rbp + NE_VIEW_A + NA_TAG]
    mov     rcx, [rbp + NE_VIEW_A + NA_CONTENT]
    mov     r8, [rbp + NE_VIEW_A + NA_CONTENT_LENGTH]
    NM_CALL httpasm_x500_prepare
    test    rax, rax
    js      .ae_no                          ; (Undefined, or past the bound: the octets decided)
    push    rax                             ; (a's prepared length, across b's preparation)
    lea     rdi, [rbp + NE_BUF_B]
    mov     esi, HTTPASM_NAME_VALUE_MAX
    mov     rdx, [rbp + NE_VIEW_B + NA_TAG]
    mov     rcx, [rbp + NE_VIEW_B + NA_CONTENT]
    mov     r8, [rbp + NE_VIEW_B + NA_CONTENT_LENGTH]
    NM_CALL httpasm_x500_prepare
    pop     rdx
    test    rax, rax
    js      .ae_no
    cmp     rax, rdx
    jne     .ae_no
    lea     rdi, [rbp + NE_BUF_A]
    lea     rsi, [rbp + NE_BUF_B]
    call    nm_memeq
    ret
.ae_yes:
    mov     eax, 1
    ret
.ae_no:
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_name_canonical(uint8_t *out, size_t capacity, const uint8_t *name, size_t length)
;   The Name's canonical form, a DER Name in out[0 .. capacity): each value of the prepared
;   types replaced by a UTF8String of its prepared string (httpasm_x500_prepare, at most
;   HTTPASM_NAME_VALUE_MAX octets: a value that does not prepare stays as it is) without that
;   string's first and last SPACE, domainComponent's IA5String in lower case, every other value
;   as it is; each RDN's attributes in DER's SET OF order. Two names match (httpasm_name_equal)
;   exactly when their canonical forms are the same octets, and the form matches the original
;   (each stored value prepares again to its original's preparation; the whole preparation
;   would not: a value starting with a combining mark gains a SPACE each time it is prepared).
;   Returns the octets; -1 when name is not a Name; -2 when out is too
;   small or the name has more than 64 RDNs or an RDN more than 64 attributes. Written back to
;   front by the DER writer (asn1/der.asm), then moved to out's start. Frame: the value buffer,
;   the writer, the RDNs' first octets, a view; taken a page at a time.
; -----------------------------------------------------------------------------
NK_BUF      equ 0
NK_WRITER   equ NK_BUF + HTTPASM_NAME_VALUE_MAX
NK_RDNS     equ NK_WRITER + 32              ; up to 64 RDNs: each's first octet
NK_VIEW     equ NK_RDNS + 8 * 64
NK_ELEMENT  equ NK_VIEW + NA_SIZE
NK_ENCODING equ NK_ELEMENT + 32             ; httpasm_der_result's pointer
NK_NAME_MARK equ NK_ENCODING + 8
NK_RDN_MARK equ NK_NAME_MARK + 8
NK_ATTR_MARK equ NK_RDN_MARK + 8
NK_AT       equ NK_ATTR_MARK + 8            ; the attribute walked
NK_END      equ NK_AT + 8                   ; its RDN's end
NK_COUNT    equ NK_END + 8                  ; its RDN's attributes so far
NK_FRAME    equ NK_COUNT + 8                ; (six pushes: rsp 16-aligned)

global httpasm_name_canonical:function (httpasm_name_canonical.end - httpasm_name_canonical)
align 16
httpasm_name_canonical:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    HA_STACK_DOWN NK_FRAME, eax             ; (4.7 KiB: a page at a time)
    mov     rbp, rsp
    mov     r12, rdi                        ; out
    mov     r13, rsi                        ; capacity
    mov     r14, rdx                        ; the name
    mov     r15, rcx
    mov     rdi, r14
    mov     rsi, r15
    call    nm_check
    test    eax, eax
    jnz     .malformed
    lea     rdi, [rbp + NK_WRITER]
    mov     rsi, r12
    mov     rdx, r13
    call    httpasm_der_init
    ; the RDNs' first octets, in order (the writer goes back to front, so they are taken last first)
    lea     rdi, [rbp + NK_ELEMENT]
    mov     rsi, r14
    mov     rdx, r15
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    mov     r14, [rbp + NK_ELEMENT + httpasm_asn1.content]
    mov     r15, [rbp + NK_ELEMENT + httpasm_asn1.content_length]
    add     r15, r14                        ; the RDNs' end
    xor     ebx, ebx                        ; the RDNs found
.rdns:
    cmp     r14, r15
    jae     .write
    cmp     ebx, 64
    jae     .too_large
    mov     [rbp + NK_RDNS + 8 * rbx], r14
    inc     ebx
    lea     rdi, [rbp + NK_ELEMENT]
    mov     rsi, r14
    mov     rdx, r15
    sub     rdx, r14
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    add     r14, [rbp + NK_ELEMENT + httpasm_asn1.length]
    jmp     .rdns
.write:
    lea     rdi, [rbp + NK_WRITER]
    call    httpasm_der_mark
    mov     [rbp + NK_NAME_MARK], rax
.rdn:
    test    ebx, ebx
    jz      .name_done
    dec     ebx
    ; this RDN's attributes: its contents
    lea     rdi, [rbp + NK_ELEMENT]
    mov     rsi, [rbp + NK_RDNS + 8 * rbx]
    mov     rdx, r15
    sub     rdx, rsi
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    mov     rax, [rbp + NK_ELEMENT + httpasm_asn1.content]
    mov     [rbp + NK_AT], rax
    add     rax, [rbp + NK_ELEMENT + httpasm_asn1.content_length]
    mov     [rbp + NK_END], rax
    mov     qword [rbp + NK_COUNT], 0
    lea     rdi, [rbp + NK_WRITER]
    call    httpasm_der_mark
    mov     [rbp + NK_RDN_MARK], rax
.attribute:
    mov     rsi, [rbp + NK_AT]
    cmp     rsi, [rbp + NK_END]
    jae     .rdn_done
    inc     qword [rbp + NK_COUNT]
    cmp     qword [rbp + NK_COUNT], 64
    ja      .too_large
    lea     rdi, [rbp + NK_VIEW]
    mov     rdx, [rbp + NK_END]
    call    nm_attribute
    mov     rax, [rbp + NK_VIEW + NA_NEXT]
    mov     [rbp + NK_AT], rax
    lea     rdi, [rbp + NK_WRITER]
    call    httpasm_der_mark
    mov     [rbp + NK_ATTR_MARK], rax
    ; the value, canonical: domainComponent's IA5String in lower case (any other encoding of it as
    ; it is); a prepared type's preparation; anything else as it is
    lea     rdi, [rbp + NK_VIEW]
    call    nm_is_dc
    jne     .not_dc
    cmp     qword [rbp + NK_VIEW + NA_TAG], HTTPASM_ASN1_IA5_STRING
    je      .dc
    jmp     .as_is
.not_dc:
    lea     rdi, [rbp + NK_VIEW]
    call    nm_prepared
    jz      .as_is
    lea     rdi, [rbp + NK_BUF]
    mov     esi, HTTPASM_NAME_VALUE_MAX
    mov     rdx, [rbp + NK_VIEW + NA_TAG]
    mov     rcx, [rbp + NK_VIEW + NA_CONTENT]
    mov     r8, [rbp + NK_VIEW + NA_CONTENT_LENGTH]
    call    httpasm_x500_prepare
    test    rax, rax
    js      .as_is                          ; (Undefined, or past the bound: the value as it is)
    ; The preparation without its first and last SPACE (it always has both): stored so, the value
    ; prepares again to exactly this preparation. The whole would not - RFC 4518's six steps are
    ; not idempotent: U+0301 u prepares to " " U+0301 "u ", whose first SPACE, followed by a
    ; mark, is no space the second time, so one more SPACE goes in front (tests/fuzz/x500.c found
    ; it) - and the canonical form must be a name equal to the original.
    lea     rdx, [rax - 2]
    lea     rdi, [rbp + NK_WRITER]
    lea     rsi, [rbp + NK_BUF + 1]
    call    httpasm_der_raw
    lea     rdi, [rbp + NK_WRITER]
    mov     esi, HTTPASM_ASN1_UTF8_STRING
    mov     rdx, [rbp + NK_ATTR_MARK]
    call    httpasm_der_wrap
    jmp     .type
.dc:
    ; domainComponent: its IA5String's characters in lower case, in the writer's buffer
    lea     rdi, [rbp + NK_WRITER]
    mov     rsi, [rbp + NK_VIEW + NA_CONTENT]
    mov     rdx, [rbp + NK_VIEW + NA_CONTENT_LENGTH]
    call    httpasm_der_raw
    test    eax, eax
    jnz     .dc_wrap                        ; (failed: the wrap refuses, the result is -2)
    mov     rsi, [rbp + NK_WRITER + httpasm_der.buffer]
    add     rsi, [rbp + NK_WRITER + httpasm_der.start]
    mov     rcx, [rbp + NK_VIEW + NA_CONTENT_LENGTH]
.dc_lower:
    test    rcx, rcx
    jz      .dc_wrap
    movzx   eax, byte [rsi]
    lea     edx, [rax - 'A']
    cmp     edx, 'Z' - 'A'
    ja      .dc_next
    or      eax, 0x20
    mov     [rsi], al
.dc_next:
    inc     rsi
    dec     rcx
    jmp     .dc_lower
.dc_wrap:
    lea     rdi, [rbp + NK_WRITER]
    mov     esi, HTTPASM_ASN1_IA5_STRING
    mov     rdx, [rbp + NK_ATTR_MARK]
    call    httpasm_der_wrap
    jmp     .type
.as_is:
    lea     rdi, [rbp + NK_WRITER]
    mov     rsi, [rbp + NK_VIEW + NA_VALUE]
    mov     rdx, [rbp + NK_VIEW + NA_VALUE_LENGTH]
    call    httpasm_der_raw
.type:
    lea     rdi, [rbp + NK_WRITER]
    mov     rsi, [rbp + NK_VIEW + NA_TYPE]
    mov     rdx, [rbp + NK_VIEW + NA_TYPE_LENGTH]
    call    httpasm_der_raw
    lea     rdi, [rbp + NK_WRITER]
    mov     esi, HTTPASM_ASN1_SEQUENCE
    mov     rdx, [rbp + NK_ATTR_MARK]
    call    httpasm_der_wrap
    jmp     .attribute
.rdn_done:
    lea     rdi, [rbp + NK_WRITER]
    mov     rsi, [rbp + NK_RDN_MARK]
    call    httpasm_der_sort
    lea     rdi, [rbp + NK_WRITER]
    mov     esi, HTTPASM_ASN1_SET
    mov     rdx, [rbp + NK_RDN_MARK]
    call    httpasm_der_wrap
    jmp     .rdn
.name_done:
    lea     rdi, [rbp + NK_WRITER]
    mov     esi, HTTPASM_ASN1_SEQUENCE
    mov     rdx, [rbp + NK_NAME_MARK]
    call    httpasm_der_wrap
    lea     rdi, [rbp + NK_WRITER]
    lea     rsi, [rbp + NK_ENCODING]
    call    httpasm_der_result
    test    rax, rax
    js      .too_large                      ; (a write did not fit)
    ; move the encoding to out's start (it ends at out's end: memmove forward, octet order kept)
    mov     rcx, rax
    mov     rsi, [rbp + NK_ENCODING]
    mov     rdi, r12
    mov     rdx, rax
    cld
    rep     movsb
    mov     rax, rdx
    jmp     .out
.too_large:
    mov     rax, -2
    jmp     .out
.malformed:
    mov     rax, -1
.out:
    lea     rsp, [rbp + NK_FRAME]           ; (the frame's top: HA_STACK_DOWN took exactly NK_FRAME)
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:
