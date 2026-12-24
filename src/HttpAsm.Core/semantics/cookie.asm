; =============================================================================
; cookie.asm - (M5's client, C5) the grammar of cookies as RFC 6265 has user agents read it (section 5, whose lenient algorithms are the
; specification here; section 4's grammar is what servers should send): a Set-Cookie value into its parts (httpasm_cookie_read,
; 5.2), a cookie-date (httpasm_cookie_date, 5.1.1), and the three questions a store asks of names and paths - domain-match
; (5.1.3), path-match and default-path (5.1.4). The store itself, which allocates and is shared by threads, is the library's
; (src/HttpAsm/cookies.asm).
;
; Beyond RFC 6265, from its successor's draft (draft-ietf-httpbis-rfc6265bis): a value with a control character other than HTAB is
; no cookie, for a cookie goes back out in a field; "-" alone is no Max-Age. Not from there: a value without "=" is ignored, as
; RFC 6265 has it, where the draft makes it a cookie without a name.
;
; A cookie is a secret of its site, but no secret here: what is compared are names, domains and paths, never two values.
; =============================================================================
default rel
%include "httpasm_core.inc"

extern httpasm_field_value_scan             ; semantics/fields.asm: (p, n) -> rax = the first octet no field value holds, or n

section .rodata

; cookie_delimiter: 256 octets, 1 for a cookie-date's delimiter = %x09 / %x20-2F / %x3B-40 / %x5B-60 / %x7B-7E (5.1.1), computed
; from that line.
align 64
cookie_delimiter:
%assign c 0
%rep 256
    db      (c == 0x09) || (c >= 0x20 && c <= 0x2F) || (c >= 0x3B && c <= 0x40) || (c >= 0x5B && c <= 0x60) || (c >= 0x7B && c <= 0x7E)
    %assign c c + 1
%endrep

; The month production's names, in order, as the dwords a token's first three octets make once lowered.
align 4
cookie_months:
    dd      'jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'

section .text

; CK_TRIM first, end, t8: WSP (SP / HTAB) at either end of [first, end) left out (5.2's steps 4 and 5). t8 is an octet of scratch.
; Reads inside the range only.
%macro CK_TRIM 3
%%lead:
    cmp     %1, %2
    jae     %%done
    mov     %3, [%1]
    cmp     %3, ' '
    je      %%passed
    cmp     %3, 9
    jne     %%trail
%%passed:
    inc     %1
    jmp     %%lead
%%trail:
    mov     %3, [%2 - 1]                    ; (it stops at the octet the first loop stopped at, at the latest)
    cmp     %3, ' '
    je      %%dropped
    cmp     %3, 9
    jne     %%done
%%dropped:
    dec     %2
    jmp     %%trail
%%done:
%endmacro

; -----------------------------------------------------------------------------
; int httpasm_cookie_read(httpasm_cookie *cookie, const uint8_t *value, size_t length, int64_t now)
;   value[0..length), a Set-Cookie field's, read as 5.2 says into cookie, written whole (httpasm.h). Returns HTTPASM_SET_COOKIE_KEPT (0),
;   _MALFORMED or _CONTROL (cookie is scratch then).
;   In: rdi, rsi, rdx, rcx. Clobbers the caller-saved registers. Reads value[0..length), and what httpasm_field_value_scan may
;   read around a short one. Calls it and httpasm_cookie_date.
; -----------------------------------------------------------------------------
CR_NOW      equ 0
CR_MAX_AGE  equ 8                           ; what the last Max-Age came to, with CR_SEEN's bit 0
CR_EXPIRES  equ 16                          ; what the last Expires that is a date came to, with bit 1
CR_DATE     equ 24
CR_FRAME    equ 40                          ; (six pushes and it: rsp 16-aligned at the calls)
global httpasm_cookie_read:function (httpasm_cookie_read.end - httpasm_cookie_read)
align 16
httpasm_cookie_read:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, CR_FRAME
    mov     rbx, rdi
    mov     r12, rsi
    lea     r13, [rsi + rdx]                ; r13: the value's end
    mov     rbp, rdx
    mov     [rsp + CR_NOW], rcx
    pxor    xmm0, xmm0
    movdqu  [rbx], xmm0
    movdqu  [rbx + 16], xmm0
    movdqu  [rbx + 32], xmm0
    movdqu  [rbx + 48], xmm0
    movdqu  [rbx + 64], xmm0
    times -(httpasm_cookie_size != 80) db 0
    mov     [rbx + httpasm_cookie.created], rcx
    mov     [rbx + httpasm_cookie.accessed], rcx
    mov     rdi, rsi
    mov     rsi, rdx
    call    httpasm_field_value_scan
    cmp     rax, rbp
    mov     eax, HTTPASM_SET_COOKIE_CONTROL
    jne     .out
    xor     r15d, r15d                      ; r15d: 1 a Max-Age was read, 2 an Expires
    ; ---- name-value-pair: to the first ";", split at its first "="
    call    .piece
    mov     eax, HTTPASM_SET_COOKIE_MALFORMED
    cmp     r9, r8
    je      .out                            ; no "=": ignored entirely
    mov     rdx, r9
    CK_TRIM r12, rdx, cl
    sub     rdx, r12
    jz      .out                            ; no name
    mov     [rbx + httpasm_cookie.name], r12
    mov     [rbx + httpasm_cookie.name_length], edx
    inc     r9
    mov     rdx, r8
    CK_TRIM r9, rdx, cl
    sub     rdx, r9
    mov     [rbx + httpasm_cookie.value], r9
    mov     [rbx + httpasm_cookie.value_length], edx
.attribute:
    ; ---- each cookie-av behind a ";": attribute-name, "=", attribute-value, or a name alone
    cmp     r8, r13
    jae     .whole
    lea     r12, [r8 + 1]
    call    .piece
    mov     rsi, r9
    CK_TRIM r12, rsi, cl
    sub     rsi, r12                        ; rsi: the name's octets, at r12
    cmp     r9, r8
    adc     r9, 0                           ; (past the "=", where there is one)
    mov     r14, r8
    CK_TRIM r9, r14, cl
    sub     r14, r9                         ; r14: the value's, at r9
    ; Which attribute, whatever its letters' case: by its length, then its octets. (0x20 set turns no octet a value may hold into a
    ; letter of these but the letter's other case; "-" has it.)
    cmp     rsi, 4
    je      .four
    cmp     rsi, 6
    je      .six
    cmp     rsi, 7
    je      .seven
    cmp     rsi, 8
    jne     .attribute                      ; none that is known: ignored
    mov     rax, [r12]
    mov     rcx, 0x2020202020202020
    or      rax, rcx
    mov     rcx, 'httponly'
    cmp     rax, rcx
    je      .http_only
    mov     rcx, 'samesite'
    cmp     rax, rcx
    je      .same_site
    jmp     .attribute
.four:
    mov     eax, [r12]
    or      eax, 0x20202020
    cmp     eax, 'path'
    je      .path
    jmp     .attribute
.six:
    mov     eax, [r12]
    movzx   ecx, word [r12 + 4]
    or      eax, 0x20202020
    or      ecx, 0x2020
    cmp     eax, 'secu'
    je      .six_secure
    cmp     eax, 'doma'
    jne     .attribute
    cmp     ecx, 'in'
    je      .domain
    jmp     .attribute
.six_secure:
    cmp     ecx, 're'
    jne     .attribute
    or      dword [rbx + httpasm_cookie.flags], HTTPASM_COOKIE_SECURE   ; (5.2.5: whatever its value)
    jmp     .attribute
.seven:
    mov     eax, [r12]
    mov     ecx, [r12 + 3]
    or      eax, 0x20202020
    or      ecx, 0x20202020
    cmp     eax, 'expi'
    je      .seven_expires
    cmp     eax, 'max-'
    jne     .attribute
    cmp     ecx, '-age'
    je      .max_age
    jmp     .attribute
.seven_expires:
    cmp     ecx, 'ires'
    je      .expires
    jmp     .attribute
.http_only:
    or      dword [rbx + httpasm_cookie.flags], HTTPASM_COOKIE_HTTP_ONLY
    jmp     .attribute
.same_site:
    ; The draft's 5.6.7: None, Lax or Strict in any case; anything else is as if nothing was said. The last one counts.
    and     dword [rbx + httpasm_cookie.flags], ~HTTPASM_COOKIE_SAME_SITE
    cmp     r14, 3
    je      .lax
    cmp     r14, 4
    je      .none
    cmp     r14, 6
    jne     .attribute
    mov     eax, [r9]
    movzx   ecx, word [r9 + 4]
    or      eax, 0x20202020
    or      ecx, 0x2020
    cmp     eax, 'stri'
    jne     .attribute
    cmp     ecx, 'ct'
    jne     .attribute
    or      dword [rbx + httpasm_cookie.flags], HTTPASM_COOKIE_SAME_SITE_STRICT
    jmp     .attribute
.lax:
    movzx   eax, word [r9]
    movzx   ecx, byte [r9 + 2]
    or      eax, 0x2020
    or      ecx, 0x20
    cmp     eax, 'la'
    jne     .attribute
    cmp     ecx, 'x'
    jne     .attribute
    or      dword [rbx + httpasm_cookie.flags], HTTPASM_COOKIE_SAME_SITE_LAX
    jmp     .attribute
.none:
    mov     eax, [r9]
    or      eax, 0x20202020
    cmp     eax, 'none'
    jne     .attribute
    or      dword [rbx + httpasm_cookie.flags], HTTPASM_COOKIE_SAME_SITE_NONE
    jmp     .attribute
.domain:
    ; 5.2.3: an empty value is ignored, a "." before the name dropped. "." alone leaves an empty cookie-domain, and 5.3's step 6 then
    ; has none at all - the last Domain counts, so whatever an earlier one said is gone.
    test    r14, r14
    jz      .attribute
    cmp     byte [r9], '.'
    jne     .domain_name
    inc     r9
    dec     r14
.domain_name:
    mov     [rbx + httpasm_cookie.domain], r9
    mov     [rbx + httpasm_cookie.domain_length], r14d
    jmp     .attribute
.path:
    ; 5.2.4: what does not begin with "/" stands for the default-path, over an earlier Path too.
    xor     eax, eax
    test    r14, r14
    jz      .path_default
    cmp     byte [r9], '/'
    jne     .path_default
    mov     [rbx + httpasm_cookie.path], r9
    mov     [rbx + httpasm_cookie.path_length], r14d
    jmp     .attribute
.path_default:
    mov     [rbx + httpasm_cookie.path], rax
    mov     [rbx + httpasm_cookie.path_length], eax
    jmp     .attribute
.expires:
    ; 5.2.1: what is no date is ignored, and an earlier Expires stands.
    mov     rdi, r9
    mov     rsi, r14
    lea     rdx, [rsp + CR_DATE]
    mov     r14, r8                         ; (the value's end, kept over the call)
    call    httpasm_cookie_date
    mov     r8, r14
    test    eax, eax
    jnz     .attribute
    mov     rax, [rsp + CR_DATE]
    mov     [rsp + CR_EXPIRES], rax
    or      r15d, 2
    jmp     .attribute
.max_age:
    ; 5.2.2: "-" or a digit, then digits; anything else is ignored. 0 and less: the earliest time there is.
    test    r14, r14
    jz      .attribute
    lea     rdx, [r9 + r14]
    xor     ecx, ecx                        ; 1: a "-" came
    cmp     byte [r9], '-'
    jne     .digits
    mov     ecx, 1
    inc     r9
    cmp     r9, rdx
    je      .attribute                      ; "-" and no digit: no integer
.digits:
    xor     eax, eax
    mov     r10, 1 << 50                    ; no more seconds are counted: they reach the last date there is from any now
.digit:
    movzx   esi, byte [r9]
    sub     esi, '0'
    cmp     esi, 9
    ja      .attribute
    lea     rax, [rax + rax * 4]
    lea     rax, [rsi + rax * 2]
    cmp     rax, r10
    cmova   rax, r10
    inc     r9
    cmp     r9, rdx
    jb      .digit
    or      r15d, 1
    mov     rdx, 1 << 63                    ; (the earliest: INT64_MIN)
    test    ecx, ecx
    jnz     .age
    test    rax, rax
    jz      .age
    imul    rax, rax, 1000
    add     rax, [rsp + CR_NOW]
    mov     rdx, HTTPASM_COOKIE_NEVER
    cmp     rax, rdx
    cmovl   rdx, rax
.age:
    mov     [rsp + CR_MAX_AGE], rdx
    jmp     .attribute
.whole:
    ; 5.3's step 3: Max-Age over Expires, wherever each stood; with neither, until the session ends.
    mov     rax, HTTPASM_COOKIE_NEVER
    test    r15d, r15d
    jz      .lifetime
    or      dword [rbx + httpasm_cookie.flags], HTTPASM_COOKIE_PERSISTENT
    mov     rax, [rsp + CR_MAX_AGE]
    test    r15d, 1
    jnz     .lifetime
    mov     rax, [rsp + CR_EXPIRES]
.lifetime:
    mov     [rbx + httpasm_cookie.expires], rax
    xor     eax, eax
.out:
    add     rsp, CR_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; .piece: from r12 to the next ";", or to r13. Out: r8 = its end, r9 = the first "=" in it, or r8. Clobbers eax.
.piece:
    mov     r8, r12
    xor     r9d, r9d
.octet:
    cmp     r8, r13
    jae     .ended
    movzx   eax, byte [r8]
    cmp     al, ';'
    je      .ended
    cmp     al, '='
    jne     .next
    test    r9, r9
    cmovz   r9, r8
.next:
    inc     r8
    jmp     .octet
.ended:
    test    r9, r9
    cmovz   r9, r8
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_cookie_date(const uint8_t *text, size_t length, int64_t *time)
;   text[0..length) read as a cookie-date by 5.1.1's algorithm, which takes tokens in any order and most of what surrounds them.
;   Returns 0 and the date in ms since 1970, or -1: no date (*time stays).
;   (The RFC prints its productions' tails in parentheses, "1*2DIGIT ( non-digit *OCTET )", which would refuse "06"; erratum 4148,
;   verified, has them optional.)
;   In: rdi, rsi, rdx. Clobbers the caller-saved registers. Reads text[0..length) only; calls nobody.
; -----------------------------------------------------------------------------
global httpasm_cookie_date:function (httpasm_cookie_date.end - httpasm_cookie_date)
align 16
httpasm_cookie_date:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    push    rdx
    mov     r8, rdi                         ; the cursor
    lea     r9, [rdi + rsi]                 ; the end
    lea     r10, [rel cookie_delimiter]
    xor     ebx, ebx                        ; found: 1 the time, 2 the day-of-month, 4 the month, 8 the year
    ; r11d the hour, r12d the minute, r13d the second, r14d the day, r15d the month (1-12), ebp the year
.between:
    cmp     r8, r9
    jae     .judge
    movzx   eax, byte [r8]
    cmp     byte [r10 + rax], 0
    je      .token
    inc     r8
    jmp     .between
.token:
    mov     rsi, r8                         ; date-token = [rsi, r8)
.octet:
    inc     r8
    cmp     r8, r9
    jae     .tried
    movzx   eax, byte [r8]
    cmp     byte [r10 + rax], 0
    je      .octet
.tried:
    ; Each token is the first of these that is not found yet and that it matches: "10:20:30" is the time, and a day once a time was
    ; found (its digits before the ":").
    test    ebx, 1
    jnz     .day
    mov     rdi, rsi
    call    .field
    jc      .day
    cmp     rdi, r8
    jae     .day
    cmp     byte [rdi], ':'
    jne     .day
    mov     r11d, eax
    inc     rdi
    call    .field
    jc      .day
    cmp     rdi, r8
    jae     .day
    cmp     byte [rdi], ':'
    jne     .day
    mov     r12d, eax
    inc     rdi
    call    .field
    jc      .day
    mov     r13d, eax
    or      ebx, 1
    jmp     .between
.day:
    test    ebx, 2
    jnz     .month
    mov     rdi, rsi
    call    .field
    jc      .month
    mov     r14d, eax
    or      ebx, 2
    jmp     .between
.month:
    test    ebx, 4
    jnz     .year
    lea     rax, [rsi + 3]
    cmp     rax, r8
    ja      .year
    movzx   eax, word [rsi]
    movzx   ecx, byte [rsi + 2]
    shl     ecx, 16
    or      eax, ecx
    or      eax, 0x202020                   ; (no octet but a letter's other case becomes one)
    lea     rdi, [rel cookie_months]
    xor     ecx, ecx
.name:
    inc     ecx
    cmp     eax, [rdi + rcx * 4 - 4]
    je      .month_found
    cmp     ecx, 12
    jb      .name
    jmp     .year
.month_found:
    mov     r15d, ecx
    or      ebx, 4
    jmp     .between
.year:
    test    ebx, 8
    jnz     .between
    mov     rdi, rsi
    call    .number
    sub     ecx, 2
    cmp     ecx, 2
    ja      .between                        ; year = 2*4DIGIT
    mov     ebp, eax
    or      ebx, 8
    jmp     .between
.judge:
    cmp     ebx, 15
    jne     .none
    ; 70 to 99 are 19xx, 0 to 69 are 20xx (steps 3 and 4: of the year's value, so "070" too)
    cmp     ebp, 99
    ja      .full_year
    mov     eax, 1900
    mov     ecx, 2000
    cmp     ebp, 70
    cmovb   eax, ecx
    add     ebp, eax
.full_year:
    ; step 5's bounds, and step 6's: a date that exists
    cmp     ebp, 1601
    jb      .none
    cmp     r11d, 23
    ja      .none
    cmp     r12d, 59
    ja      .none
    cmp     r13d, 59
    ja      .none
    test    r14d, r14d
    jz      .none
    ; January and February are the last two months of the year before: a leap day is a year's last one then.
    mov     ecx, r15d
    cmp     ecx, 3
    jae     .counted
    add     ecx, 12
    dec     ebp
.counted:
    ; the years before it: 365 days each, one more every 4th, but every 100th, but every 400th
    mov     eax, ebp
    xor     edx, edx
    mov     edi, 100
    div     edi
    imul    esi, ebp, 365
    mov     edi, ebp
    shr     edi, 2
    add     esi, edi
    sub     esi, eax
    mov     edx, eax                        ; the centuries
    shr     eax, 2
    add     esi, eax
    ; the days a month has: 28 or 29 in February (14 here), else 31 in months 3, 5, 7, 8, 10, 12 and 1 (13), 30 in the others
    cmp     ecx, 14
    jne     .long_month
    lea     edi, [rbp + 1]                  ; February's own year: leap when a 4th, unless a 100th that is no 400th
    mov     eax, 28
    test    edi, 3
    jnz     .month_length
    imul    edx, edx, 100
    lea     edx, [rdx + 99]                 ; (the last year of a century: its next one is a 100th)
    cmp     edx, ebp
    jne     .leap
    test    edi, 15                         ; a 100th that 16 divides is a 400th
    jnz     .month_length
.leap:
    inc     eax
    jmp     .month_length
.long_month:
    mov     eax, 1 << 3 | 1 << 5 | 1 << 7 | 1 << 8 | 1 << 10 | 1 << 12 | 1 << 13
    shr     eax, cl
    and     eax, 1
    add     eax, 30
.month_length:
    cmp     r14d, eax
    ja      .none                           ; (30 February, and 31 and more in any)
    ; the days before the month, counted from March: (153 * (month - 3) + 2) / 5
    lea     eax, [rcx - 3]
    imul    eax, eax, 153
    add     eax, 2
    xor     edx, edx
    mov     edi, 5
    div     edi
    add     eax, esi
    lea     eax, [rax + r14 - 1]
    movsxd  rax, eax
    sub     rax, 719468                     ; 1970-01-01, counted so
    imul    rax, rax, 24
    add     rax, r11
    imul    rax, rax, 60
    add     rax, r12
    imul    rax, rax, 60
    add     rax, r13
    imul    rax, rax, 1000
    pop     rdx
    mov     [rdx], rax
    xor     eax, eax
    jmp     .out
.none:
    pop     rdx
    mov     eax, -1
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; .field: 1*2DIGIT and no digit behind them (time-field, day-of-month) at rdi, before the token's end r8. Out: eax = its value, rdi past
; it; CF set: it is none. Clobbers ecx, edx.
.field:
    call    .number
    dec     ecx
    cmp     ecx, 2                          ; CF: 0 or 1 left, one or two digits
    cmc
    ret
; .number: the digits at rdi, before r8. Out: eax = their value, ecx = how many (5: five or more, of which the value says nothing),
; rdi past them. Clobbers edx.
.number:
    xor     eax, eax
    xor     ecx, ecx
.digit:
    cmp     rdi, r8
    jae     .number_out
    movzx   edx, byte [rdi]
    sub     edx, '0'
    cmp     edx, 9
    ja      .number_out
    lea     eax, [rax + rax * 4]
    lea     eax, [rdx + rax * 2]
    inc     rdi
    inc     ecx
    cmp     ecx, 5
    jb      .digit
.number_out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_host_is_address: whether a host is an address rather than a name, to which alone a Domain of fewer labels can match (5.1.3).
;   An IP-literal is one ("["), and so is every host whose last label is a number - decimal, or hexadecimal behind "0x" -, a "."
;   after it passed over: "127.0.0.1", and the shorter forms resolvers take ("127.1", "2130706433", "0x7f.1"). No top-level
;   domain is a number, so no name is lost.
;   In: rdi = the host, rsi = its octets (1 or more). Out: eax = 1 or 0. Clobbers rcx, rdx, r8.
; -----------------------------------------------------------------------------
global ha_host_is_address:function hidden (ha_host_is_address.end - ha_host_is_address)
align 16
ha_host_is_address:
    cmp     byte [rdi], '['
    je      .yes
    lea     rcx, [rdi + rsi]                ; the last label's end
    cmp     byte [rcx - 1], '.'
    jne     .label
    dec     rcx
.label:
    mov     rdx, rcx
.back:
    cmp     rdx, rdi
    je      .start
    cmp     byte [rdx - 1], '.'
    je      .start
    dec     rdx
    jmp     .back
.start:
    cmp     rdx, rcx
    je      .no                             ; an empty label
    movzx   eax, byte [rdx]
    cmp     al, '0'
    je      .zero
    sub     eax, '0'
    cmp     eax, 9
    ja      .no
    jmp     .digits
.zero:
    ; "0", "0x", "0x7f": hexadecimal from the third octet on
    lea     r8, [rdx + 1]
    cmp     r8, rcx
    je      .yes
    movzx   eax, byte [r8]
    or      eax, 0x20
    cmp     eax, 'x'
    jne     .digits
    lea     r8, [rel ha_hex_value]
    inc     rdx
.hexadecimal:
    inc     rdx
    cmp     rdx, rcx
    jae     .yes
    movzx   eax, byte [rdx]
    cmp     byte [r8 + rax], 0xFF
    jne     .hexadecimal
    jmp     .no
.digits:
    inc     rdx
    cmp     rdx, rcx
    jae     .yes
    movzx   eax, byte [rdx]
    sub     eax, '0'
    cmp     eax, 9
    jbe     .digits
.no:
    xor     eax, eax
    ret
.yes:
    mov     eax, 1
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_cookie_domain_match(const uint8_t *host, size_t host_length, const uint8_t *domain, size_t domain_length)
;   1 when host domain-matches domain (5.1.3), letters compared without regard to ASCII case (both would be canonicalized to the
;   lower one): the same, or domain behind a "." at the end of a host that is a name. 0 otherwise, and for an empty domain.
;   In: rdi, rsi, rdx, rcx. Clobbers the caller-saved registers. Reads the two only.
; -----------------------------------------------------------------------------
global httpasm_cookie_domain_match:function (httpasm_cookie_domain_match.end - httpasm_cookie_domain_match)
align 16
httpasm_cookie_domain_match:
    test    rcx, rcx
    jz      .no
    mov     r9, rsi
    sub     r9, rcx                         ; the octets of the host before it
    jb      .no
    lea     r10, [rdi + r9]
.octet:
    movzx   eax, byte [r10 + rcx - 1]
    movzx   r8d, byte [rdx + rcx - 1]
    lea     r11d, [rax - 'A']
    cmp     r11d, 'Z' - 'A'
    ja      .host_folded
    or      eax, 0x20
.host_folded:
    lea     r11d, [r8 - 'A']
    cmp     r11d, 'Z' - 'A'
    ja      .domain_folded
    or      r8d, 0x20
.domain_folded:
    cmp     eax, r8d
    jne     .no
    dec     rcx
    jnz     .octet
    test    r9, r9
    jz      .yes
    cmp     byte [r10 - 1], '.'
    jne     .no
    call    ha_host_is_address              ; (rdi, rsi: the host still)
    xor     eax, 1
    ret
.yes:
    mov     eax, 1
    ret
.no:
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_cookie_path_match(const uint8_t *path, size_t path_length, const uint8_t *cookie_path, size_t cookie_path_length)
;   1 when a request's path path-matches a cookie's (5.1.4): the same, or the cookie's a prefix that ends in "/", or that a "/"
;   follows; else 0. Octets as they are: "%2F" is no "/", and "/a" not "/A".
;   In: rdi, rsi, rdx, rcx. Clobbers rax, rcx, r8. Reads the two only.
; -----------------------------------------------------------------------------
global httpasm_cookie_path_match:function (httpasm_cookie_path_match.end - httpasm_cookie_path_match)
align 16
httpasm_cookie_path_match:
    cmp     rcx, rsi
    ja      .no
    mov     r8, rcx
.octet:
    test    r8, r8
    jz      .prefix
    movzx   eax, byte [rdi + r8 - 1]
    cmp     al, [rdx + r8 - 1]
    jne     .no
    dec     r8
    jmp     .octet
.prefix:
    cmp     rcx, rsi
    je      .yes
    cmp     byte [rdi + rcx], '/'
    je      .yes
    test    rcx, rcx
    jz      .no
    cmp     byte [rdx + rcx - 1], '/'
    je      .yes
.no:
    xor     eax, eax
    ret
.yes:
    mov     eax, 1
    ret
.end:

; -----------------------------------------------------------------------------
; size_t httpasm_cookie_default_path(const uint8_t *target, size_t length)
;   The default-path of a cookie that names none (5.1.4), as a count of target's first octets: those before its path's last "/", or 0
;   when that leaves nothing (or the target does not begin with "/"): the default-path is "/" then. The path ends at the target's
;   "?", if there is one.
;   In: rdi, rsi. Out: rax. Clobbers rcx. Reads target[0..length) only.
; -----------------------------------------------------------------------------
global httpasm_cookie_default_path:function (httpasm_cookie_default_path.end - httpasm_cookie_default_path)
align 16
httpasm_cookie_default_path:
    xor     eax, eax
    test    rsi, rsi
    jz      .out
    cmp     byte [rdi], '/'
    jne     .out
    xor     ecx, ecx
.octet:
    inc     rcx
    cmp     rcx, rsi
    jae     .out
    cmp     byte [rdi + rcx], '?'
    je      .out
    cmp     byte [rdi + rcx], '/'
    cmove   rax, rcx
    jmp     .octet
.out:
    ret
.end:
