; =============================================================================
; semantics/basic.asm - (M5's client, C5) HTTP's 'Basic' authentication (RFC 7617): the credentials a request carries
; (httpasm_basic_write, httpasm_basic_text_length), and which requests may carry them unasked (httpasm_basic_covers).
;
;   credentials = "Basic" SP token68              ; the token68: Base64 (RFC 4648 4) of user-id ":" password
;
; Two things a user name or a password may not hold are refused here, though many clients send them (.NET's and curl's do): a
; colon in the user name, for the server would take what follows it for a part of the password (2: "User-ids containing colons
; cannot be encoded in user-pass strings"), and a control character in either (2: "MUST NOT").
;
; Secrets: the user name and the password. No branch and no address depends on an octet of either, but for the one verdict
; above; only their lengths show, as they do in the text's. The octets are put together at the end of the text's own room and
; encoded there, so that no copy of them is ever anywhere else: once the text is whole it has written over all of them.
; Both loops take many octets a step: a client that sends its credentials unasked writes this field for every request.
; =============================================================================
default rel
%include "httpasm_core.inc"

section .text

; -----------------------------------------------------------------------------
; size_t httpasm_basic_text_length(size_t user_length, size_t password_length)
;   The octets of httpasm_basic_write's text: "Basic " and four characters for each three octets of user ":" password, begun
;   ones included. SIZE_MAX where either has 1 GiB or more: no field holds that, and no capacity does.
;   In: rdi, rsi. Out: rax. Clobbers rcx, rdi and the flags.
; -----------------------------------------------------------------------------
global httpasm_basic_text_length:function (httpasm_basic_text_length.end - httpasm_basic_text_length)
align 16
httpasm_basic_text_length:
    mov     rcx, rdi
    or      rcx, rsi
    shr     rcx, 30
    jnz     .too_long
    lea     eax, [rdi + rsi + 3]            ; n + 2 for the n octets of user ":" password
    mov     ecx, 0xAAAAAAAB
    imul    rax, rcx
    shr     rax, 33                         ; / 3, exact for every 32-bit number: the groups
    lea     rax, [rax * 4 + 6]
    ret
.too_long:
    mov     rax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; ha_base64_in_place: the Base64 text (RFC 4648 4, padded) of octets that lie at the end of its own room.
;   In: rdi = the text's first octet, rsi = n, the octets (fewer than 2^31): they lie in the last n of the 4 * ceil(n / 3)
;   octets from rdi on. Out: rax = the text's length; the text over them. Keeps rbx, rbp, r12-r15.
;   Clobbers rcx, rdx, rdi, rsi, r8-r11, xmm0-xmm2 and the flags, and leaves octets in some of them: the caller clears them.
;   Constant time in the octets. Memory: that room alone.
;   Group k is read at 4 * ceil(n / 3) - n + 3k and written at 4k: at least one ahead for the last whole group, further
;   for those before it (n mod 3 = 0; four and three ahead for the others). What is left behind the whole groups, one octet
;   or two, is moved to where a group of its own with zeros behind it is still inside the room.
; -----------------------------------------------------------------------------
global ha_base64_in_place:function hidden (ha_base64_in_place.end - ha_base64_in_place)
align 16
ha_base64_in_place:
    push    rbx
    push    r12
    push    r14                             ; three pushes: rsp 16-aligned for the calls
    mov     eax, 0xAAAAAAAB
    mov     ecx, esi
    imul    rcx, rax
    shr     rcx, 33                         ; the whole groups: floor(n / 3)
    lea     eax, [rcx + rcx * 2]
    mov     r12d, esi
    sub     r12d, eax                       ; what is behind them: 0, 1 or 2
    lea     rax, [rdi + rcx * 4]
    lea     rdx, [rax + 4]
    test    r12d, r12d
    cmovnz  rax, rdx                        ; the text's end: one group more for those
    mov     rbx, rdi
    mov     r14, rax
    mov     esi, esi
    sub     r14, rsi                        ; where the octets lie
    sub     rax, rdi
    push    rax                             ; the text's length
    push    rax                             ; (twice: rsp stays aligned)
    call    ha_base64_groups                ; rbx, r14 moved past the whole groups; none is allowed
    test    r12d, r12d
    jz      .whole
    movzx   eax, byte [r14]                 ; the last octets: r14 = rbx + 4 - r12
    cmp     r12d, 2
    jb      .one
    movzx   edx, byte [r14 + 1]
    shl     edx, 8
    or      eax, edx
.one:
    mov     [rbx + 1], ax                   ; one octet, with a zero behind it, or two
    mov     byte [rbx + 3], 0
    lea     r14, [rbx + 1]
    mov     ecx, 1
    call    ha_base64_groups
    mov     byte [rbx - 1], '='
    cmp     r12d, 2
    jae     .whole
    mov     byte [rbx - 2], '='
.whole:
    pop     rax
    pop     rax
    pop     r14
    pop     r12
    pop     rbx
    ret
.end:

; BA_JUDGE: of xmm0's sixteen octets those that are refused marked in xmm4 (0xFF): a control character, or the octet that fills xmm3.
; Clobbers xmm0, xmm1.
%macro BA_JUDGE 0
    movdqa  xmm1, xmm0
    pminub  xmm1, [rel ha_x16_1f]
    pcmpeqb xmm1, xmm0                      ; at most 0x1F: unchanged
    por     xmm4, xmm1
    movdqa  xmm1, xmm0
    pcmpeqb xmm1, [rel ha_x16_7f]
    por     xmm4, xmm1
    pcmpeqb xmm0, xmm3
    por     xmm4, xmm0
%endmacro

; -----------------------------------------------------------------------------
; ha_auth_refused: whether octets hold a control character (RFC 5234 B.1's CTL: 0x00 to 0x1F, 0x7F) or one octet more, without
; a branch or an address that says which, or where: a user name's and a password's, here and for Digest. Sixteen at a time from the
; last to the first. Fewer than sixteen are loaded in two or three pieces that may hold an octet twice, which changes no verdict.
;   In: rsi = the octets, rcx = how many, r8d = the one octet more. Out: eax = 1 or 0. Clobbers rcx, rdx, the flags, xmm0, xmm1,
;   xmm3, xmm4, and leaves octets' traces in rdx and those: the caller clears them. Memory: reads rsi[0..rcx) only.
; -----------------------------------------------------------------------------
global ha_auth_refused:function hidden (ha_auth_refused.end - ha_auth_refused)
align 16
ha_auth_refused:
    pxor    xmm4, xmm4
    movd    xmm3, r8d
    punpcklbw xmm3, xmm3
    pshuflw xmm3, xmm3, 0
    punpcklqdq xmm3, xmm3
    cmp     rcx, 16
    jb      .few
.sixteen:
    movdqu  xmm0, [rsi + rcx - 16]
    BA_JUDGE
    sub     rcx, 16
    cmp     rcx, 16
    jae     .sixteen
    test    rcx, rcx
    jz      .verdict
    movdqu  xmm0, [rsi]                     ; the first ones, with some of those behind them again
    jmp     .judge
.few:
    cmp     ecx, 8
    jb      .fewer
    movq    xmm0, [rsi]
    movhps  xmm0, [rsi + rcx - 8]
    jmp     .judge
.fewer:
    cmp     ecx, 4
    jb      .fewest
    movd    xmm0, [rsi]
    movd    xmm1, [rsi + rcx - 4]
    punpckldq xmm0, xmm1
    punpcklqdq xmm0, xmm0                   ; (all sixteen are judged: none may be a zero of ours)
    jmp     .judge
.fewest:
    test    ecx, ecx
    jz      .verdict
    movzx   eax, byte [rsi]                 ; the first, the last, and the one between them, or one of them again
    movzx   edx, byte [rsi + rcx - 1]
    shl     edx, 8
    or      edx, eax
    shr     ecx, 1
    movzx   eax, byte [rsi + rcx]
    imul    eax, eax, 0x01010000
    or      eax, edx
    movd    xmm0, eax
    pshufd  xmm0, xmm0, 0
.judge:
    BA_JUDGE
.verdict:
    pmovmskb ecx, xmm4
    xor     eax, eax
    test    ecx, ecx
    setnz   al
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_basic_write(uint8_t *out, size_t capacity, const uint8_t *user, size_t user_length,
;                             const uint8_t *password, size_t password_length)
;   The value of an Authorization or Proxy-Authorization field for a user and a password (httpasm.h).
;   Out: rax = its octets, or 0 (capacity too small: nothing written), or -HTTPASM_ERROR_AUTH_USER or _PASSWORD (what they hold
;   is refused: nothing written). The user name and the password may not overlap out.
;   rbx = out, r12 = the user, r13 = its octets, r14 = the password, r15 = its octets; rbp = the text's length.
; -----------------------------------------------------------------------------
global httpasm_basic_write:function (httpasm_basic_write.end - httpasm_basic_write)
align 16
httpasm_basic_write:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 8                          ; rsp 16-aligned for the calls
    mov     rbx, rdi
    mov     r12, rdx
    mov     r13, rcx
    mov     r14, r8
    mov     r15, r9
    mov     rdx, -2
    cmp     rsi, rdx
    cmova   rsi, rdx                        ; a capacity below SIZE_MAX, which text_length says of a text there is not
    mov     rbp, rsi
    mov     rdi, rcx
    mov     rsi, r9
    call    httpasm_basic_text_length
    cmp     rax, rbp
    ja      .short
    mov     rbp, rax
    mov     rsi, r12
    mov     rcx, r13
    mov     r8d, ':'
    call    ha_auth_refused
    HA_DECLASSIFY rax                       ; a user name that cannot be sent: its owner is told so
    test    eax, eax
    jnz     .user
    mov     rsi, r14
    mov     rcx, r15
    mov     r8d, 0x7F                       ; (no octet more: DEL is refused as it is)
    call    ha_auth_refused
    HA_DECLASSIFY rax                       ; and a password
    test    eax, eax
    jnz     .password
    mov     dword [rbx], 'Basi'
    mov     word [rbx + 4], 'c '
    lea     rdi, [rbx + rbp]
    sub     rdi, r15
    mov     rsi, r14
    mov     rcx, r15
    call    ha_copy_short                   ; the password, last (keeps every register but rax, rdx)
    dec     rdi
    mov     byte [rdi], ':'
    sub     rdi, r13
    mov     rsi, r12
    mov     rcx, r13
    call    ha_copy_short                   ; the user name before it
    lea     rdi, [rbx + 6]
    lea     rsi, [r13 + r15 + 1]
    call    ha_base64_in_place
    mov     rax, rbp
    jmp     .clean
.user:
    mov     rax, -HTTPASM_ERROR_AUTH_USER
    jmp     .clean
.password:
    mov     rax, -HTTPASM_ERROR_AUTH_PASSWORD
.clean:
    ; What the look at the octets, the copies and the encoder left of them in registers (tests/native/residue.c).
    pxor    xmm0, xmm0
    pxor    xmm1, xmm1
    pxor    xmm2, xmm2
    pxor    xmm4, xmm4
    xor     ecx, ecx
    xor     edx, edx
    xor     r8d, r8d
    xor     r9d, r9d
    jmp     .out
.short:
    xor     eax, eax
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
; int httpasm_basic_covers(const uint8_t *authenticated, size_t authenticated_length, const uint8_t *target,
;                          size_t target_length)
;   Whether a request may carry the Basic credentials of an earlier one at the same origin (RFC 7617 2.2): whether its target
;   begins with the earlier one's authentication scope, "obtained by removing all characters after the last slash ("/")
;   character of the path component" (httpasm.h).
;   Out: eax = 1 or 0. Clobbers rcx, rsi, r8, r9 and the flags. Reads each target's octets only.
; -----------------------------------------------------------------------------
global httpasm_basic_covers:function (httpasm_basic_covers.end - httpasm_basic_covers)
align 16
httpasm_basic_covers:
    ; The scope: up to the path's last "/". The path ends at a "?".
    xor     r8d, r8d                        ; the scope's octets
    xor     eax, eax
    test    rsi, rsi
    jz      .no
    cmp     byte [rdi], '/'
    jne     .no                             ; no path: "*", an authority, or a whole URI, whose "//" is no path's
.octet:
    movzx   r9d, byte [rdi + rax]
    inc     rax
    cmp     r9b, '?'
    je      .scope
    cmp     r9b, '/'
    cmove   r8, rax                         ; past this "/", the last so far
    cmp     rax, rsi
    jb      .octet
.scope:
    cmp     rcx, r8
    jb      .no
    ; The target begins with it.
.same:
    movzx   r9d, byte [rdi + r8 - 1]
    cmp     r9b, [rdx + r8 - 1]
    jne     .no
    dec     r8
    jnz     .same                           ; (a scope has one octet at least, its first "/")
    mov     eax, 1
    ret
.no:
    xor     eax, eax
    ret
.end:
