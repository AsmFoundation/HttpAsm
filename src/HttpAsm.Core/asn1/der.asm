; =============================================================================
; asn1/der.asm - DER's writer (ITU-T X.690 clauses 8, 10 and 11; M3 step 3): what the OCSP
; requests of M3 step 7 and the tests' certificate factory are made with.
;
; An encoding is built back to front in the caller's buffer: an element's contents first, then
; its length and identifier in front of them - so every length is known when it is written and
; nothing ever moves. The caller writes a structure's last element first: for SEQUENCE { a, b }
; it takes a mark (httpasm_der_mark), writes b, then a, then wraps everything since the mark
; (httpasm_der_wrap) under SEQUENCE's tag. The state is a struct (httpasm_der: the buffer, its
; capacity, where the encoding starts) with a sticky failure: once a write does not fit or would
; break DER's rules, it and every later write are refused and httpasm_der_result answers -1, so
; a caller may write a whole structure and check once at the end.
;
; DER's rules are held, not trusted to the caller: every element a wrap closes is read back with
; httpasm_asn1_read under DER before the wrap succeeds - the identifier's and the length's fewest
; octets (10.1, 8.1.2), and for a universal type its own rules: an INTEGER's fewest octets (8.3),
; BOOLEAN's 0x00 or 0xFF (11.1), a BIT STRING's unused bits zero (11.2), an OBJECT IDENTIFIER's
; subidentifiers (8.19), the restricted strings' characters (8.23), the times' DER forms (11.7,
; 11.8), SEQUENCE and SET constructed, primitive strings (10.2). The typed writers produce those
; forms themselves (an INTEGER from any magnitude, a time from seconds, an OID from its arcs), so
; the read-back is the proof, never the repair. A SET OF's components are put in DER's order by
; httpasm_der_sort (11.6: as octet strings, the shorter padded with zero octets), in place.
;
; Nothing is allocated; nothing is written outside buffer[0 .. capacity). Not constant time:
; the writer is for public structures (requests, certificates' fields), and its INTEGER skips a
; magnitude's leading zeros by looking at them.
; =============================================================================
default rel
%include "httpasm_core.inc"

extern httpasm_asn1_read                    ; asn1/asn1.asm: the reader every wrap is checked by

section .text

; -----------------------------------------------------------------------------
; void httpasm_der_init(httpasm_der *w, uint8_t *buffer, size_t capacity)
;   An empty encoding at the end of buffer[0 .. capacity).
; -----------------------------------------------------------------------------
global httpasm_der_init:function (httpasm_der_init.end - httpasm_der_init)
align 16
httpasm_der_init:
    mov     [rdi + httpasm_der.buffer], rsi
    mov     [rdi + httpasm_der.capacity], rdx
    mov     [rdi + httpasm_der.start], rdx
    mov     qword [rdi + httpasm_der.failed], 0     ; failed and reserved
    ret
.end:

; -----------------------------------------------------------------------------
; size_t httpasm_der_mark(const httpasm_der *w)
;   Where the encoding starts now: what a later wrap or sort takes as the end of its elements.
; -----------------------------------------------------------------------------
global httpasm_der_mark:function (httpasm_der_mark.end - httpasm_der_mark)
align 16
httpasm_der_mark:
    mov     rax, [rdi + httpasm_der.start]
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_der_result(const httpasm_der *w, const uint8_t **encoding)
;   The encoding's octets: *encoding = its first (when encoding is not NULL), the count
;   returned; or -1 once any write failed (*encoding untouched).
; -----------------------------------------------------------------------------
global httpasm_der_result:function (httpasm_der_result.end - httpasm_der_result)
align 16
httpasm_der_result:
    mov     rax, -1
    cmp     dword [rdi + httpasm_der.failed], 0
    jne     .out
    mov     rax, [rdi + httpasm_der.capacity]
    mov     rcx, [rdi + httpasm_der.start]
    sub     rax, rcx
    test    rsi, rsi
    jz      .out
    add     rcx, [rdi + httpasm_der.buffer]
    mov     [rsi], rcx
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; der_take: rdi = w, rsi = n -> rax = where n octets go, in front of the encoding (start moved
; down by n), or 0 when w has failed or they do not fit (w then failed). Clobbers rcx.
; -----------------------------------------------------------------------------
align 16
der_take:
    xor     eax, eax
    cmp     dword [rdi + httpasm_der.failed], 0
    jne     .none
    mov     rcx, [rdi + httpasm_der.start]
    cmp     rsi, rcx
    ja      .full
    sub     rcx, rsi
    mov     [rdi + httpasm_der.start], rcx
    mov     rax, [rdi + httpasm_der.buffer]
    add     rax, rcx
    ret
.full:
    mov     dword [rdi + httpasm_der.failed], 1
.none:
    ret

; -----------------------------------------------------------------------------
; int httpasm_der_raw(httpasm_der *w, const uint8_t *octets, size_t length)
;   octets[0 .. length) in front of the encoding as they are: an element encoded elsewhere, or an
;   element's contents (a wrap then gives them their header and checks the whole). octets must
;   not lie in w's buffer. Returns 0, or -1 (w failed: did not fit, or failed before).
; -----------------------------------------------------------------------------
global httpasm_der_raw:function (httpasm_der_raw.end - httpasm_der_raw)
align 16
httpasm_der_raw:
    mov     r8, rsi                         ; octets
    mov     rsi, rdx
    call    der_take
    test    rax, rax
    jz      .refused
    mov     rdi, rax
    mov     rsi, r8
    mov     rcx, rdx
    rep     movsb
    xor     eax, eax
    ret
.refused:
    mov     eax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_der_wrap(httpasm_der *w, uint32_t tag, size_t mark)
;   The octets from the encoding's start to mark become one element's contents: its length and
;   identifier (tag in httpasm_asn1's form: class | constructed | number) are written in front,
;   in DER's fewest octets, and the element is read back under DER (httpasm_asn1_read): a
;   universal type's rules must hold (an INTEGER's contents minimal, a string's characters, ...)
;   or the wrap fails. mark is what httpasm_der_mark answered before the contents were written.
;   Refused (w failed, -1): mark below the start or past the capacity, a number past 2^28 - 1, a
;   universal tag the reader refuses (0, REAL, ...), contents breaking the type's rules, or no
;   room for the header. Returns 0, or -1.
;   Frame: the element read back (httpasm_asn1, 32 octets); three pushes + 40: rsp aligned.
; -----------------------------------------------------------------------------
WR_ELEMENT  equ 0
WR_FRAME    equ 40

global httpasm_der_wrap:function (httpasm_der_wrap.end - httpasm_der_wrap)
align 16
httpasm_der_wrap:
    push    rbx
    push    r12
    push    r13
    sub     rsp, WR_FRAME
    mov     rbx, rdi                        ; w
    mov     r12d, esi                       ; the tag
    mov     r13, rdx                        ; mark
    cmp     dword [rbx + httpasm_der.failed], 0
    jne     .refused
    mov     rax, [rbx + httpasm_der.start]
    cmp     r13, rax
    jb      .fail                           ; the mark is behind the encoding's start
    cmp     r13, [rbx + httpasm_der.capacity]
    ja      .fail
    ; (a number past 2^28 - 1 is written, then refused by the read-back: the reader takes four
    ; subsequent octets at most)
    ; ---- The length octets (8.1.3, 10.1): the short form under 128, else 0x80 | n and the n
    ; octets of the length, n the fewest. r10 = the header's octets so far.
    mov     r8, r13
    sub     r8, [rbx + httpasm_der.start]   ; the contents' length
    mov     r9, r8
    mov     r10d, 1
    cmp     r8, 128
    jb      .length_sized
.length_octets:
    inc     r10d                            ; one more length octet
    shr     r9, 8
    jnz     .length_octets
.length_sized:
    ; ---- The identifier octets (8.1.2): the low form for numbers under 31, else 0x1F and the
    ; number in base 128, the fewest octets.
    mov     eax, r12d
    and     eax, HTTPASM_ASN1_NUMBER
    inc     r10d                            ; the identifier's first octet
    cmp     eax, 31
    jb      .identifier_sized
.identifier_octets:
    inc     r10d
    shr     eax, 7
    jnz     .identifier_octets
.identifier_sized:
    mov     rdi, rbx
    mov     esi, r10d
    call    der_take
    test    rax, rax
    jz      .refused                        ; (der_take marked w failed)
    ; Write the header front to back at rax: the identifier, then the length.
    mov     rdi, rax
    mov     ecx, r12d
    shr     ecx, 24
    and     ecx, 0xE0                       ; the class and form bits
    mov     eax, r12d
    and     eax, HTTPASM_ASN1_NUMBER
    cmp     eax, 31
    jb      .low_form
    or      ecx, 0x1F
    mov     [rdi], cl
    inc     rdi
    ; the number's base-128 digits, most significant first, each but the last with bit 8 set
    xor     edx, edx                        ; digits counted
    mov     r9d, eax
.count_digits:
    inc     edx
    shr     r9d, 7
    jnz     .count_digits
.digit:
    dec     edx
    lea     ecx, [rdx * 8]
    sub     ecx, edx                        ; 7 * the digit's place
    mov     r9d, eax
    shr     r9d, cl
    and     r9d, 0x7F
    test    edx, edx
    jz      .last_digit
    or      r9d, 0x80
.last_digit:
    mov     [rdi], r9b
    inc     rdi
    test    edx, edx
    jnz     .digit
    jmp     .length
.low_form:
    or      ecx, eax
    mov     [rdi], cl
    inc     rdi
.length:
    cmp     r8, 128
    jae     .long_length
    mov     [rdi], r8b
    jmp     .check
.long_length:
    xor     edx, edx                        ; the length's octets
    mov     r9, r8
.count_octets:
    inc     edx
    shr     r9, 8
    jnz     .count_octets
    lea     ecx, [rdx + 0x80]
    mov     [rdi], cl
    inc     rdi
.length_octet:
    dec     edx
    lea     ecx, [rdx * 8]
    mov     r9, r8
    shr     r9, cl
    mov     [rdi], r9b
    inc     rdi
    test    edx, edx
    jnz     .length_octet
.check:
    ; ---- Read the element back under DER: it must be one element, exactly the octets written.
    lea     rdi, [rsp + WR_ELEMENT]
    mov     rsi, [rbx + httpasm_der.start]
    mov     rdx, r13
    sub     rdx, rsi                        ; the header and the contents
    add     rsi, [rbx + httpasm_der.buffer]
    mov     r13, rdx
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    test    eax, eax
    jnz     .fail
    cmp     [rsp + WR_ELEMENT + httpasm_asn1.length], r13
    jne     .fail                           ; (cannot differ: the length was written so; a check)
    cmp     [rsp + WR_ELEMENT + httpasm_asn1.tag], r12d
    jne     .fail                           ; a number the reader reads otherwise (past 2^28 - 1)
    xor     eax, eax
    jmp     .out
.fail:
    mov     dword [rbx + httpasm_der.failed], 1
.refused:
    mov     eax, -1
.out:
    add     rsp, WR_FRAME
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; der_contents: rdi = w, rsi = octets, rdx = length, ecx = tag -> the octets as the contents of
; one element of that tag: written as they are, then wrapped from the mark taken first (the wrap
; refuses at once when the write failed: w is failed then). Returns as httpasm_der_wrap.
; -----------------------------------------------------------------------------
align 16
der_contents:
    push    rbx
    push    r12
    push    r13
    mov     rbx, rdi
    mov     r12d, ecx
    mov     r13, [rdi + httpasm_der.start]  ; the mark
    call    httpasm_der_raw
    mov     rdi, rbx
    mov     esi, r12d
    mov     rdx, r13
    pop     r13
    pop     r12
    pop     rbx
    jmp     httpasm_der_wrap

; -----------------------------------------------------------------------------
; der_refuse: rdi = w -> w failed, eax = -1 (a typed writer's argument out of its type's range).
; -----------------------------------------------------------------------------
align 16
der_refuse:
    mov     dword [rdi + httpasm_der.failed], 1
    mov     eax, -1
    ret

; -----------------------------------------------------------------------------
; int httpasm_der_octet_string(httpasm_der *w, const uint8_t *octets, size_t length)
;   An OCTET STRING of octets[0 .. length) (8.7, primitive: 10.2). Returns 0, or -1.
; -----------------------------------------------------------------------------
global httpasm_der_octet_string:function (httpasm_der_octet_string.end - httpasm_der_octet_string)
align 16
httpasm_der_octet_string:
    mov     ecx, HTTPASM_ASN1_OCTET_STRING
    jmp     der_contents
.end:

; -----------------------------------------------------------------------------
; int httpasm_der_string(httpasm_der *w, uint32_t type, const uint8_t *text, size_t length)
;   A restricted character string of the universal type (HTTPASM_ASN1_UTF8_STRING,
;   _PRINTABLE_STRING, _IA5_STRING, _NUMERIC_STRING, _VISIBLE_STRING, _BMP_STRING,
;   _UNIVERSAL_STRING, _T61_STRING, _VIDEOTEX_STRING, _GRAPHIC_STRING, _GENERAL_STRING) holding
;   text[0 .. length) as it is encoded (UTF-8 for UTF8String, UCS-2 big-endian for BMPString,
;   UCS-4 for UniversalString): the read-back checks the characters (8.23, X.680's sets). Any
;   other type is refused. Returns 0, or -1.
; -----------------------------------------------------------------------------
DER_STRINGS equ (1 << 12) | (1 << 18) | (1 << 19) | (1 << 20) | (1 << 21) | (1 << 22) | (1 << 25) | (1 << 26) | (1 << 27) | (1 << 28) | (1 << 30)

global httpasm_der_string:function (httpasm_der_string.end - httpasm_der_string)
align 16
httpasm_der_string:
    cmp     esi, 31
    ja      der_refuse
    mov     eax, DER_STRINGS
    bt      eax, esi
    jnc     der_refuse                      ; not a restricted character string
    mov     r8d, esi
    mov     rsi, rdx
    mov     rdx, rcx
    mov     ecx, r8d
    jmp     der_contents
.end:

; -----------------------------------------------------------------------------
; int httpasm_der_null(httpasm_der *w)
;   NULL (8.8: no contents). Returns 0, or -1.
; -----------------------------------------------------------------------------
global httpasm_der_null:function (httpasm_der_null.end - httpasm_der_null)
align 16
httpasm_der_null:
    mov     rdx, [rdi + httpasm_der.start]
    mov     esi, HTTPASM_ASN1_NULL
    jmp     httpasm_der_wrap
.end:

; -----------------------------------------------------------------------------
; int httpasm_der_boolean(httpasm_der *w, int value)
;   A BOOLEAN: TRUE as 0xFF, FALSE as 0x00 (11.1), value nonzero or 0. Returns 0, or -1.
;   Two pushes + 8: rsp aligned for the call.
; -----------------------------------------------------------------------------
global httpasm_der_boolean:function (httpasm_der_boolean.end - httpasm_der_boolean)
align 16
httpasm_der_boolean:
    push    rbx
    push    r12
    sub     rsp, 8
    mov     rbx, rdi
    mov     r12, [rdi + httpasm_der.start]  ; the mark
    mov     r8d, esi
    mov     esi, 1
    call    der_take                        ; keeps r8
    test    rax, rax
    jz      .wrap                           ; (w failed: the wrap refuses)
    test    r8d, r8d
    setnz   cl
    neg     cl                              ; 0xFF or 0x00
    mov     [rax], cl
.wrap:
    mov     rdi, rbx
    mov     esi, HTTPASM_ASN1_BOOLEAN
    mov     rdx, r12
    add     rsp, 8
    pop     r12
    pop     rbx
    jmp     httpasm_der_wrap
.end:

; -----------------------------------------------------------------------------
; int httpasm_der_integer(httpasm_der *w, const uint8_t *magnitude, size_t length)
;   A non-negative INTEGER from its big-endian magnitude[0 .. length) (a serial number, a
;   modulus): the leading zero octets dropped and one zero put back when the top bit is set, so
;   the contents are the fewest octets of two's complement (8.3.2); length 0 is 0. Returns 0, or
;   -1. Not constant time: it looks at the leading octets (public numbers only).
; -----------------------------------------------------------------------------
global httpasm_der_integer:function (httpasm_der_integer.end - httpasm_der_integer)
align 16
httpasm_der_integer:
    push    rbx
    push    r12
    push    r13
    mov     rbx, rdi
    mov     r13, [rdi + httpasm_der.start]  ; the mark
.skip:
    test    rdx, rdx
    jz      .zero
    cmp     byte [rsi], 0
    jne     .digits
    inc     rsi
    dec     rdx
    jmp     .skip
.zero:
    mov     esi, 1
    call    der_take
    test    rax, rax
    jz      .wrap
    mov     byte [rax], 0                   ; the value 0: one zero octet
    jmp     .wrap
.digits:
    mov     r12, rsi                        ; the first nonzero octet
    call    httpasm_der_raw                 ; (rdi = w, rsi, rdx as they are)
    test    byte [r12], 0x80
    jz      .wrap
    mov     rdi, rbx
    mov     esi, 1
    call    der_take
    test    rax, rax
    jz      .wrap
    mov     byte [rax], 0                   ; a positive number whose top bit is set
.wrap:
    mov     rdi, rbx
    mov     esi, HTTPASM_ASN1_INTEGER
    mov     rdx, r13
    pop     r13
    pop     r12
    pop     rbx
    jmp     httpasm_der_wrap
.end:

; -----------------------------------------------------------------------------
; int httpasm_der_int64(httpasm_der *w, int64_t value)
;   An INTEGER of any 64-bit signed value (a version, a count): two's complement in the fewest
;   octets (8.3) - one more than the value's bits (with its sign's) need, eight at most.
;   Returns 0, or -1. Two pushes + 8: rsp aligned.
; -----------------------------------------------------------------------------
global httpasm_der_int64:function (httpasm_der_int64.end - httpasm_der_int64)
align 16
httpasm_der_int64:
    push    rbx
    push    r12
    sub     rsp, 8
    mov     rbx, rdi
    mov     r12, [rdi + httpasm_der.start]  ; the mark
    mov     r8, rsi                         ; the value
    mov     rax, rsi
    sar     rax, 63
    xor     rax, rsi                        ; its magnitude's bits: x, or ~x when negative
    mov     ecx, -1
    bsr     rax, rax                        ; (ZF on 0: rax undefined - replaced below)
    cmovz   eax, ecx
    add     eax, 1 + 8                      ; the bits, the sign bit, rounded up to octets
    shr     eax, 3
    mov     r9d, eax                        ; octets: 1 to 8
    mov     esi, eax
    call    der_take                        ; keeps r8, r9
    test    rax, rax
    jz      .wrap
.octet:
    dec     r9d
    mov     [rax + r9], r8b                 ; the low octets last: big-endian
    shr     r8, 8
    test    r9d, r9d
    jnz     .octet
.wrap:
    mov     rdi, rbx
    mov     esi, HTTPASM_ASN1_INTEGER
    mov     rdx, r12
    add     rsp, 8
    pop     r12
    pop     rbx
    jmp     httpasm_der_wrap
.end:

; -----------------------------------------------------------------------------
; int httpasm_der_bit_string(httpasm_der *w, const uint8_t *bits, size_t length, uint32_t unused)
;   A BIT STRING of bits[0 .. length) whose last octet's low `unused` bits are not part of it
;   (0 to 7; 0 when length is 0): those bits must be zero (DER, 11.2.1) - the read-back refuses
;   them otherwise. Returns 0, or -1.
; -----------------------------------------------------------------------------
global httpasm_der_bit_string:function (httpasm_der_bit_string.end - httpasm_der_bit_string)
align 16
httpasm_der_bit_string:
    cmp     ecx, 7
    ja      der_refuse
    push    rbx
    push    r12
    push    r13
    mov     rbx, rdi
    mov     r12d, ecx                       ; unused
    mov     r13, [rdi + httpasm_der.start]  ; the mark
    call    httpasm_der_raw
    mov     rdi, rbx
    mov     esi, 1
    call    der_take
    test    rax, rax
    jz      .wrap
    mov     [rax], r12b                     ; the initial octet (8.6.2.2)
.wrap:
    mov     rdi, rbx
    mov     esi, HTTPASM_ASN1_BIT_STRING
    mov     rdx, r13
    pop     r13
    pop     r12
    pop     rbx
    jmp     httpasm_der_wrap
.end:

; -----------------------------------------------------------------------------
; der_base128: rdi = w, rsi = a subidentifier (up to 2^64 - 1) -> its base-128 digits in front
; of the encoding (8.19.2: the fewest, every octet but the last with bit 8 set). Keeps rdi;
; clobbers rax, rcx, rdx, rsi, r8, r9 (w failed when they do not fit).
; -----------------------------------------------------------------------------
align 16
der_base128:
    mov     r8, rsi
    xor     r9d, r9d
    mov     rax, rsi
.count:
    inc     r9d
    shr     rax, 7
    jnz     .count
    mov     esi, r9d
    call    der_take                        ; keeps r8, r9
    test    rax, rax
    jz      .out
    mov     edx, 0                          ; the last digit has no continuation bit
.digit:
    dec     r9d
    mov     ecx, r8d
    and     ecx, 0x7F
    or      ecx, edx
    mov     [rax + r9], cl
    shr     r8, 7
    mov     edx, 0x80
    test    r9d, r9d
    jnz     .digit
.out:
    ret

; -----------------------------------------------------------------------------
; int httpasm_der_oid(httpasm_der *w, const uint32_t *arcs, size_t count)
;   An OBJECT IDENTIFIER from its arcs (2.5.4.3 is {2, 5, 4, 3}): two at least, the first 0, 1
;   or 2, the second under 40 unless the first is 2; the first two are one subidentifier,
;   40 x + y (8.19.4). Refused otherwise. Returns 0, or -1.
;   Four pushes + 8: rsp aligned for the calls.
; -----------------------------------------------------------------------------
global httpasm_der_oid:function (httpasm_der_oid.end - httpasm_der_oid)
align 16
httpasm_der_oid:
    cmp     rdx, 2
    jb      der_refuse
    mov     eax, [rsi]
    cmp     eax, 2
    ja      der_refuse
    je      .arcs_valid
    cmp     dword [rsi + 4], 40
    jae     der_refuse
.arcs_valid:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, 8
    mov     rbx, rdi
    mov     r12, rsi                        ; the arcs
    mov     r13, rdx                        ; the arc written next, from the last
    mov     r14, [rdi + httpasm_der.start]  ; the mark
.arc:
    cmp     r13, 2
    jbe     .first
    dec     r13
    mov     esi, [r12 + 4 * r13]            ; arcs[count - 1] down to arcs[2]
    mov     rdi, rbx
    call    der_base128
    jmp     .arc
.first:
    mov     eax, [r12]
    imul    rax, rax, 40
    mov     esi, [r12 + 4]
    add     rsi, rax                        ; 40 x + y (64-bit: under 2 the second is small)
    mov     rdi, rbx
    call    der_base128
    mov     rdi, rbx
    mov     esi, HTTPASM_ASN1_OID
    mov     rdx, r14
    add     rsp, 8
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    jmp     httpasm_der_wrap
.end:

; -----------------------------------------------------------------------------
; int httpasm_der_time(httpasm_der *w, int64_t seconds)
;   A time as RFC 5280 4.1.2.5 has a certificate's validity written: UTCTime (YYMMDDHHMMSSZ,
;   11.8) for the years 1950 to 2049, GeneralizedTime (YYYYMMDDHHMMSSZ, 11.7) before and after.
;   seconds since 1970-01-01T00:00:00Z without leap seconds (POSIX's count), within the years
;   0000 to 9999 (-62,167,219,200 to 253,402,300,799); refused outside. Returns 0, or -1.
; int httpasm_der_generalized_time(httpasm_der *w, int64_t seconds)
;   The same instant always as GeneralizedTime: what OCSP's times are (RFC 6960 4.2.1).
; -----------------------------------------------------------------------------
global httpasm_der_time:function (httpasm_der_time.end - httpasm_der_time)
align 16
httpasm_der_time:
    xor     edx, edx
    jmp     der_time
.end:

global httpasm_der_generalized_time:function (httpasm_der_generalized_time.end - httpasm_der_generalized_time)
align 16
httpasm_der_generalized_time:
    mov     edx, 1
    jmp     der_time
.end:

; DER_TWO_DIGITS value, at: the two decimal digits of value (0-99, a 64-bit register) at [rsp + at].
; Clobbers rax, rdx, r10.
%macro DER_TWO_DIGITS 2
    mov     rax, %1
    xor     edx, edx
    mov     r10d, 10
    div     r10
    add     eax, '0'
    add     edx, '0'
    mov     [rsp + %2], al
    mov     [rsp + %2 + 1], dl
%endmacro

; -----------------------------------------------------------------------------
; der_time: rdi = w, rsi = seconds, edx = 1 for GeneralizedTime always. The instant's date by
; Howard Hinnant's civil_from_days (days from 0000-03-01 in eras of 400 years: every division
; exact and nonnegative but the era's own, a floor), its time of day from the remainder, the
; characters made on the stack and written as one element's contents. Returns as
; httpasm_der_wrap. Frame: the 15 characters; three pushes + 16: rsp aligned for the call.
; -----------------------------------------------------------------------------
TM_FIRST    equ -62167219200                ; 0000-01-01T00:00:00Z
TM_LAST     equ 253402300799                ; 9999-12-31T23:59:59Z

align 16
der_time:
    mov     rax, TM_FIRST
    cmp     rsi, rax
    jl      der_refuse
    mov     rax, TM_LAST
    cmp     rsi, rax
    jg      der_refuse
    push    rbx
    push    r12
    push    r13
    sub     rsp, 16
    mov     rbx, rdi
    mov     r12d, edx
    mov     rax, rsi
    cqo
    mov     ecx, 86400
    idiv    rcx                             ; (truncates toward zero)
    test    rdx, rdx
    jns     .day
    add     rdx, 86400                      ; before 1970: the day before, seconds from its midnight
    dec     rax
.day:
    mov     r13, rdx                        ; the second of the day
    add     rax, 719468                     ; z: days from 0000-03-01
    mov     rcx, rax
    test    rax, rax
    jns     .era
    sub     rax, 146096                     ; (z under 0: January and February of year 0)
.era:
    cqo
    mov     r8d, 146097
    idiv    r8
    mov     r8, rax                         ; era: floor(z / 146097)
    imul    rax, rax, 146097
    sub     rcx, rax                        ; doe: the day of the era, 0 to 146096
    mov     r9, rcx                         ; yoe = (doe - doe/1460 + doe/36524 - doe/146096) / 365
    mov     rax, rcx
    xor     edx, edx
    mov     r10d, 1460
    div     r10
    sub     r9, rax
    mov     rax, rcx
    xor     edx, edx
    mov     r10d, 36524
    div     r10
    add     r9, rax
    mov     rax, rcx
    xor     edx, edx
    mov     r10d, 146096
    div     r10
    sub     r9, rax
    mov     rax, r9
    xor     edx, edx
    mov     r10d, 365
    div     r10
    mov     r9, rax                         ; yoe: 0 to 399
    imul    r10, r9, 365                    ; doy = doe - (365 yoe + yoe/4 - yoe/100)
    mov     rax, r9
    shr     rax, 2
    add     r10, rax
    mov     rax, r9
    xor     edx, edx
    mov     r11d, 100
    div     r11
    sub     r10, rax
    sub     rcx, r10                        ; doy: 0 (March 1) to 365
    lea     rax, [rcx * 4 + rcx + 2]        ; mp = (5 doy + 2) / 153: March is 0
    xor     edx, edx
    mov     r10d, 153
    div     r10
    mov     r10, rax                        ; mp
    imul    rax, rax, 153
    add     rax, 2
    xor     edx, edx
    mov     r11d, 5
    div     r11
    sub     rcx, rax
    inc     rcx                             ; d = doy - (153 mp + 2) / 5 + 1: 1 to 31
    lea     r11, [r10 + 3]
    sub     r10, 9
    cmp     r11, 12
    cmova   r11, r10                        ; m: mp + 3, or mp - 9 for January and February
    imul    r8, r8, 400
    add     r8, r9                          ; y = 400 era + yoe ...
    cmp     r11, 2
    setbe   al
    movzx   eax, al
    add     r8, rax                         ; ... + 1 in January and February: 0 to 9999
    ; ---- The characters: [YY]YY MM DD HH MM SS Z
    xor     r9d, r9d                        ; where the month goes: after the year's digits
    test    r12d, r12d
    jnz     .generalized
    cmp     r8, 1950
    jb      .generalized
    cmp     r8, 2049
    ja      .generalized
    mov     rax, r8
    xor     edx, edx
    mov     r10d, 100
    div     r10
    DER_TWO_DIGITS rdx, 0                   ; UTCTime: the year's last two digits
    mov     r9d, 2
    mov     r12d, HTTPASM_ASN1_UTC_TIME
    jmp     .rest
.generalized:
    mov     rax, r8
    xor     edx, edx
    mov     r10d, 100
    div     r10
    mov     r8, rdx                         ; (r8: the year's last two digits; rax its century)
    DER_TWO_DIGITS rax, 0
    DER_TWO_DIGITS r8, 2
    mov     r9d, 4
    mov     r12d, HTTPASM_ASN1_GENERALIZED_TIME
.rest:
    DER_TWO_DIGITS r11, r9                  ; the month
    DER_TWO_DIGITS rcx, r9 + 2              ; the day
    mov     rax, r13
    xor     edx, edx
    mov     r10d, 3600
    div     r10
    mov     r13, rdx                        ; the second of the hour
    DER_TWO_DIGITS rax, r9 + 4              ; the hour
    mov     rax, r13
    xor     edx, edx
    mov     r10d, 60
    div     r10
    mov     r13, rdx
    DER_TWO_DIGITS rax, r9 + 6              ; the minute
    DER_TWO_DIGITS r13, r9 + 8              ; the second
    mov     byte [rsp + r9 + 10], 'Z'
    lea     rdx, [r9 + 11]                  ; 13 or 15 characters
    mov     rdi, rbx
    mov     rsi, rsp
    mov     ecx, r12d
    call    der_contents
    add     rsp, 16
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; der_reverse: rdi = p, rsi = n -> p[0 .. n) reversed in place. Clobbers rax, rcx, rdi, rsi.
; -----------------------------------------------------------------------------
align 16
der_reverse:
    lea     rsi, [rdi + rsi - 1]
.swap:
    cmp     rdi, rsi
    jae     .done
    movzx   eax, byte [rdi]
    movzx   ecx, byte [rsi]
    mov     [rdi], cl
    mov     [rsi], al
    inc     rdi
    dec     rsi
    jmp     .swap
.done:
    ret

; -----------------------------------------------------------------------------
; int httpasm_der_sort(httpasm_der *w, size_t mark)
;   The whole elements between the encoding's start and mark put in DER's SET OF order (11.6),
;   in place: ascending as octet strings, the shorter padded at its end with zero octets for
;   the comparison (equal ones keep their order). For a SET OF's components before their wrap:
;   httpasm_der_sort(w, mark), then httpasm_der_wrap(w, HTTPASM_ASN1_SET, mark). Each must be one
;   DER element (httpasm_asn1_read), tiling the octets exactly, or the sort fails. Bubble sort,
;   adjacent elements out of order swapped by rotating their octets in place (three reversals):
;   nothing is copied out, and the time is quadratic in the count - a handful in what the
;   library writes (an RDN's attributes, a bag's). Returns 0, or -1 (w failed).
;   Frame: an element read (32 octets) + 8; six pushes: rsp aligned for the calls.
; -----------------------------------------------------------------------------
SO_ELEMENT  equ 0
SO_FRAME    equ 40

global httpasm_der_sort:function (httpasm_der_sort.end - httpasm_der_sort)
align 16
httpasm_der_sort:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, SO_FRAME
    mov     rbx, rdi                        ; w
    cmp     dword [rbx + httpasm_der.failed], 0
    jne     .refused
    cmp     rsi, [rbx + httpasm_der.start]
    jb      .fail
    cmp     rsi, [rbx + httpasm_der.capacity]
    ja      .fail
    mov     r12, [rbx + httpasm_der.buffer]
    lea     r13, [r12 + rsi]                ; the end
    add     r12, [rbx + httpasm_der.start]  ; the first element
    ; The elements must tile the octets: read each in turn.
    mov     r14, r12
.tile:
    cmp     r14, r13
    jae     .pass
    mov     rsi, r14
    call    .length                         ; rax = the element's octets
    add     r14, rax
    jmp     .tile
.pass:
    xor     ebp, ebp                        ; swapped in this pass
    mov     r14, r12                        ; a: the pair's first element
.pair:
    cmp     r14, r13
    jae     .pass_done                      ; no element left (none at all: an empty SET OF)
    mov     rsi, r14
    call    .length
    mov     r15, rax                        ; |a|
    lea     rsi, [r14 + rax]                ; b
    cmp     rsi, r13
    jae     .pass_done
    call    .length                         ; |b|
    ; compare a and b as octet strings, the shorter padded with zeros
    mov     rdi, r14
    lea     rsi, [r14 + r15]
    mov     rdx, r15
    mov     rcx, rax
    cmp     rdx, rcx
    cmova   rdx, rcx                        ; the common length
    xor     r8d, r8d
.compare:
    cmp     r8, rdx
    jae     .tails
    movzx   r9d, byte [rdi + r8]
    movzx   r10d, byte [rsi + r8]
    cmp     r9d, r10d
    ja      .swap                           ; a after b
    jb      .in_order
    inc     r8
    jmp     .compare
.tails:
    ; Equal over the common length: the two are equal, so in order (equal ones keep it). 11.6's
    ; zero padding of the shorter never decides between whole DER elements: a TLV encoding is
    ; prefix-free - if a's first |b| octets are b, then a's identifier and length octets are b's
    ; (they lie within them and read the same), so a's length is b's - and the tiling above read
    ; every element whole.
    jmp     .in_order
.swap:
    ; b a = rotate a b left by |a|: reverse a, reverse b, reverse both
    mov     rbp, rax                        ; |b| (keeps the flag below nonzero: |b| > 0)
    mov     rdi, r14
    mov     rsi, r15
    call    der_reverse
    lea     rdi, [r14 + r15]
    mov     rsi, rbp
    call    der_reverse
    mov     rdi, r14
    lea     rsi, [r15 + rbp]
    call    der_reverse
    add     r14, rbp                        ; a, now second: the next pair starts with it
    jmp     .pair
.in_order:
    add     r14, r15
    jmp     .pair
.pass_done:
    test    ebp, ebp
    jnz     .pass                           ; something moved: another pass
    xor     eax, eax
    jmp     .out
.fail:
    mov     dword [rbx + httpasm_der.failed], 1
.refused:
    mov     eax, -1
.out:
    add     rsp, SO_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
; .length: rsi = an element's first octet (before r13) -> rax = its encoding's octets, read under
; DER; a malformed one fails the sort (out through .fail, the return address dropped).
; Clobbers rdi, rsi, rdx, rcx, r8-r11.
.length:
    sub     rsp, 8                          ; with the return address: rsp aligned for the call
    lea     rdi, [rsp + 16 + SO_ELEMENT]    ; (+ 16: this call's return address and the 8)
    mov     rdx, r13
    sub     rdx, rsi
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    add     rsp, 8
    test    eax, eax
    jnz     .malformed
    mov     rax, [rsp + 8 + SO_ELEMENT + httpasm_asn1.length]
    ret
.malformed:
    add     rsp, 8                          ; the .length call's return address
    jmp     .fail
.end:
