; =============================================================================
; alt_svc.asm - (M5's client, C4c) an Alt-Svc field value read (RFC 7838 3), one alternative service at a time:
; httpasm_alt_svc_next, for a client that learns from an answer where else its origin is served. An ALTSVC frame's
; Alt-Svc-Field-Value (4) is the same text.
;
;   Alt-Svc       = clear / 1#alt-value
;   clear         = %s"clear"                       ; case-sensitive
;   alt-value     = alternative *( OWS ";" OWS parameter )
;   alternative   = protocol-id "=" alt-authority
;   protocol-id   = token                           ; percent-encoded ALPN protocol name
;   alt-authority = quoted-string                   ; containing [ uri-host ] ":" port
;   parameter     = token "=" ( token / quoted-string )
;
; Three kinds of trouble, told apart:
;   - syntax that hides where a member ends (no "=", an authority without its quotes, a quoted-string that never closes,
;     octets behind a value): malformed, the walk stops at that member;
;   - a member whose text is whole but names nothing a client could reach (a port of 0, or past 65535, or none; a host
;     that is no uri-host, or longer than 255 octets; a protocol name past ALPN's 255 octets, or with a "%" that starts no
;     escape), or whose lifetime cannot be read ("ma" that is no delta-seconds: a guess would outlive what the origin
;     meant): passed over, the next one read;
;   - what the recipient is told to ignore: unknown parameters (3-p25), "persist" with another value than 1 (3.1-p17),
;     empty list members (RFC 9110 5.6.1.2).
; Both cases of HEXDIG are taken in an escape, though a sender must use upper case, and parameter names without regard to
; case (RFC 9110 5.6.6). "clear" is reported wherever it stands: the origin wants every alternative gone, "including those
; specified in the same response, in case of an invalid reply containing both" (3).
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "semantics/authority.inc"

AS_FRESH        equ 86400               ; "considered fresh for 24 hours" without an ma (3.1)
AS_FRESH_MOST   equ 0x80000000          ; a delta-seconds past 2^31 is 2^31 (RFC 9111 1.2.2)
AS_ROOM         equ 272                 ; a quoted-string's octets kept: a host of 255, ":", and a port with some leading
                                        ; zeros
AS_HOST_MOST    equ 255                 ; a DNS name's most, and what .host_length holds

section .text

; -----------------------------------------------------------------------------
; as_quoted: the rest of a quoted-string (RFC 9110 5.6.4), its quoted-pairs undone (3-p27 asks for exactly that).
;   In: rsi = past its opening DQUOTE, r13 = the value's end, rdi = where its octets go, edx = the room there, r14 =
;   ha_char_class. Out: rsi = past the closing DQUOTE, ecx = its octets, the first edx of them kept; CF set: it is no
;   quoted-string (an octet it may not hold, or no end). Clobbers rax.
; -----------------------------------------------------------------------------
align 16
as_quoted:
    xor     ecx, ecx
.octet:
    cmp     rsi, r13
    jae     .bad
    movzx   eax, byte [rsi]
    inc     rsi
    cmp     al, '"'
    je      .out                            ; (equal: CF is clear)
    cmp     al, '\'
    jne     .plain
    cmp     rsi, r13                        ; quoted-pair = "\" ( HTAB / SP / VCHAR / obs-text )
    jae     .bad
    movzx   eax, byte [rsi]
    inc     rsi
.plain:
    test    byte [r14 + rax], HA_CC_VALUE   ; qdtext holds the same octets, but the two met above
    jz      .bad
    cmp     ecx, edx
    jae     .counted
    mov     [rdi + rcx], al
.counted:
    inc     ecx
    jmp     .octet
.bad:
    stc
.out:
    ret

; AS_OWS: past the whitespace at rsi (OWS = *( SP / HTAB )), r13 the end. Clobbers eax.
%macro AS_OWS 0
%%each:
    cmp     rsi, r13
    jae     %%out
    movzx   eax, byte [rsi]
    test    byte [r14 + rax], HA_CC_WS
    jz      %%out
    inc     rsi
    jmp     %%each
%%out:
%endmacro

; AS_TOKEN: past the tchars at rsi, r13 the end. Clobbers eax.
%macro AS_TOKEN 0
%%each:
    cmp     rsi, r13
    jae     %%out
    movzx   eax, byte [rsi]
    test    byte [r14 + rax], HA_CC_TCHAR
    jz      %%out
    inc     rsi
    jmp     %%each
%%out:
%endmacro

; -----------------------------------------------------------------------------
; int httpasm_alt_svc_next(const uint8_t *value, size_t length, size_t *offset, httpasm_alt_svc *alternative)
;   The next alternative of value[0..length) from *offset on (0 for the first), *offset moved past it (httpasm.h).
;   Out: eax = 1 (one read into *alternative), 2 ("clear"), 0 (the value's end), -1 (malformed: *offset stays at the member,
;   so every later call answers -1 too). *alternative is scratch for every answer but 1.
;   Reads value[0..length) only. No call but as_quoted and HA_URI_HOST's to ha_ipv6_literal, which keeps every register.
; -----------------------------------------------------------------------------
AS_BUFFER   equ 0                       ; AS_ROOM octets
AS_MEMBER   equ AS_ROOM                 ; the member's first octet: where a malformed one keeps the walk
AS_VALUE    equ AS_ROOM + 8             ; the value's first octet
AS_FRAME    equ AS_ROOM + 24            ; six pushes + 296: rsp stays 16-aligned (as_quoted needs no alignment)
global httpasm_alt_svc_next:function (httpasm_alt_svc_next.end - httpasm_alt_svc_next)
align 16
httpasm_alt_svc_next:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, AS_FRAME
    mov     rbx, rcx                        ; the alternative
    mov     rbp, rdx                        ; the offset's place
    lea     r13, [rdi + rsi]                ; the value's end
    mov     [rsp + AS_VALUE], rdi
    lea     r14, [rel ha_char_class]
    lea     r15, [rel ha_hex_value]
    mov     rsi, [rdx]
    add     rsi, rdi                        ; the cursor
.list:
    ; #element: OWS, commas, and the empty members between them.
    cmp     rsi, r13
    jae     .end_of_list
    movzx   eax, byte [rsi]
    cmp     al, ','
    je      .list_next
    test    byte [r14 + rax], HA_CC_WS
    jz      .member
.list_next:
    inc     rsi
    jmp     .list
.member:
    mov     [rsp + AS_MEMBER], rsi
    xor     r12d, r12d                      ; 1: whole, but of no use: passed over
    ; protocol-id = token, its escapes undone into .protocol.
    xor     ecx, ecx
.protocol:
    cmp     rsi, r13
    jae     .protocol_end
    movzx   eax, byte [rsi]
    test    byte [r14 + rax], HA_CC_TCHAR
    jz      .protocol_end
    inc     rsi
    cmp     al, '%'
    jne     .protocol_octet
    lea     rdx, [rsi + 2]
    cmp     rdx, r13
    ja      .no_escape
    movzx   edx, byte [rsi]
    movzx   edx, byte [r15 + rdx]
    movzx   edi, byte [rsi + 1]
    movzx   edi, byte [r15 + rdi]
    mov     r8d, edx
    or      r8d, edi
    test    r8d, 0xF0                       ; 0xFF for either that is no HEXDIG
    jnz     .no_escape
    shl     edx, 4
    lea     eax, [rdx + rdi]
    add     rsi, 2
.protocol_octet:
    cmp     ecx, 255
    jae     .no_escape                      ; longer than ALPN's names (RFC 7301 3.1)
    mov     [rbx + httpasm_alt_svc.protocol + rcx], al
    inc     ecx
    jmp     .protocol
.no_escape:
    mov     r12d, 1
    jmp     .protocol
.protocol_end:
    mov     [rbx + httpasm_alt_svc.protocol_length], cl
    cmp     rsi, [rsp + AS_MEMBER]
    je      .malformed                      ; no token at all
    cmp     rsi, r13
    jae     .keyword
    cmp     byte [rsi], '='
    jne     .keyword
    ; alt-authority = quoted-string: [ uri-host ] ":" port
    inc     rsi
    cmp     rsi, r13
    jae     .malformed
    cmp     byte [rsi], '"'
    jne     .malformed
    inc     rsi
    lea     rdi, [rsp + AS_BUFFER]
    mov     edx, AS_ROOM
    call    as_quoted
    jc      .malformed
    cmp     ecx, AS_ROOM
    ja      .unusable
    ; The port: the digits back from the end to a ":".
    lea     r9, [rdi + rcx]                 ; the authority's end
    mov     rdx, r9
    xor     r10d, r10d                      ; its value
    mov     r11d, 1                         ; the next digit's place
.digit:
    cmp     rdx, rdi
    jbe     .unusable                       ; no ":" (mutation testing: the octet below the buffer is the last one of as_quoted's
                                            ; return address, 0, so the walk would end there too - by luck)
    dec     rdx
    movzx   eax, byte [rdx]
    cmp     al, ':'
    je      .colon
    sub     eax, '0'
    cmp     eax, 9
    ja      .unusable
    cmp     r11d, 100000
    jae     .leading
    imul    eax, r11d
    add     r10d, eax
    imul    r11d, r11d, 10
    jmp     .digit
.leading:
    test    eax, eax
    jz      .digit                          ; a leading zero
    jmp     .unusable                       ; past 65535
.colon:
    lea     eax, [r10 - 1]
    cmp     eax, 65534
    ja      .unusable                       ; 0, or no digit at all; past 65535
    mov     [rbx + httpasm_alt_svc.port], r10w
    ; The host before it, or none: the origin's own.
    mov     rcx, rdx
    sub     rcx, rdi
    cmp     rcx, AS_HOST_MOST
    ja      .unusable
    mov     [rbx + httpasm_alt_svc.host_length], cl
    xor     edx, edx
.host:
    cmp     edx, ecx
    jae     .host_copied
    mov     al, [rdi + rdx]
    mov     [rbx + httpasm_alt_svc.host + rdx], al
    inc     edx
    jmp     .host
.host_copied:
    ; ... by Host's own grammar, over the authority whole: a ":" more, or an octet no host holds, and it is none.
    HA_URI_HOST rdi, r9, r14, r15, rax, eax, al, rcx, ecx, .unusable
    jmp     .parameters
.unusable:
    mov     r12d, 1
.parameters:
    mov     dword [rbx + httpasm_alt_svc.max_age], AS_FRESH
    mov     byte [rbx + httpasm_alt_svc.persist], 0
.parameter:
    AS_OWS
    cmp     rsi, r13
    jae     .whole
    movzx   eax, byte [rsi]
    cmp     al, ','
    je      .whole
    cmp     al, ';'
    jne     .malformed
    inc     rsi
    AS_OWS
    mov     rdi, rsi                        ; the parameter's name
    AS_TOKEN
    mov     rcx, rsi
    sub     rcx, rdi
    jz      .parameter                      ; ";" and nothing, which RFC 9110 5.6.6 lets pass: what follows is judged above
    cmp     rsi, r13
    jae     .malformed
    cmp     byte [rsi], '='
    jne     .malformed
    inc     rsi
    ; Which it is, whatever its letters' case: ma, persist, or one to ignore.
    xor     r10d, r10d
    cmp     rcx, 2
    jne     .longer_name
    movzx   eax, word [rdi]
    or      eax, 0x2020
    cmp     eax, 'ma'
    jne     .value
    mov     r10d, 1
    jmp     .value
.longer_name:
    cmp     rcx, 7
    jne     .value
    mov     eax, [rdi]
    or      eax, 0x20202020
    cmp     eax, 'pers'
    jne     .value
    mov     eax, [rdi + 3]
    or      eax, 0x20202020
    cmp     eax, 'sist'
    jne     .value
    mov     r10d, 2
.value:
    cmp     rsi, r13
    jae     .malformed
    cmp     byte [rsi], '"'
    jne     .token_value
    inc     rsi
    lea     rdi, [rsp + AS_BUFFER]
    mov     edx, AS_ROOM
    call    as_quoted
    jc      .malformed
    xor     eax, eax
    cmp     ecx, edx
    cmova   ecx, eax                        ; longer than was kept: no value either parameter here can have
    jmp     .known
.token_value:
    mov     rdi, rsi
    AS_TOKEN
    mov     rcx, rsi
    sub     rcx, rdi
    jz      .malformed
.known:
    cmp     r10d, 1
    jb      .parameter                      ; unknown: ignored
    je      .ma
    ; persist = "1"; any other value is as if it were not there (3.1-p17).
    cmp     rcx, 1
    jne     .parameter
    cmp     byte [rdi], '1'
    jne     .parameter
    mov     byte [rbx + httpasm_alt_svc.persist], 1
    jmp     .parameter
.ma:
    ; delta-seconds = 1*DIGIT, 2^31 at most. (Mutation testing: without this look at the count, an empty one would read what the
    ; buffer held before - and end at the first octet of that which is no digit, as unreadable as it is.)
    test    rcx, rcx
    jz      .no_age
    xor     eax, eax
    mov     r9d, AS_FRESH_MOST
.ma_digit:
    movzx   edx, byte [rdi]
    inc     rdi
    sub     edx, '0'
    cmp     edx, 9
    ja      .no_age
    lea     rax, [rax + rax * 4]
    lea     rax, [rdx + rax * 2]
    cmp     rax, r9
    cmova   rax, r9
    dec     rcx
    jnz     .ma_digit
    mov     [rbx + httpasm_alt_svc.max_age], eax
    jmp     .parameter
.no_age:
    mov     r12d, 1
    jmp     .parameter
.whole:
    test    r12d, r12d
    jnz     .list                           ; of no use: the next member
    mov     eax, 1
    jmp     .moved
.keyword:
    ; A token without "=": "clear", as it is written, and nothing behind it in its member.
    mov     rdi, [rsp + AS_MEMBER]
    mov     rax, rsi
    sub     rax, rdi
    cmp     rax, 5
    jne     .malformed
    cmp     dword [rdi], 'clea'
    jne     .malformed
    cmp     byte [rdi + 4], 'r'
    jne     .malformed
    AS_OWS
    cmp     rsi, r13
    jae     .clear
    cmp     byte [rsi], ','
    jne     .malformed
.clear:
    mov     eax, 2
    jmp     .moved
.end_of_list:
    xor     eax, eax
    jmp     .moved
.malformed:
    mov     rsi, [rsp + AS_MEMBER]
    mov     eax, -1
.moved:
    sub     rsi, [rsp + AS_VALUE]
    mov     [rbp], rsi
    add     rsp, AS_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:
