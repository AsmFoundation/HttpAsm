; =============================================================================
; url.asm - an http URI read (M3 step 7d): httpasm_url_read, for what a certificate's CRL
; distribution point or authority information access names (RFC 5280 4.2.1.13, 4.2.2.1) - read
; so that the library's own client can fetch it. RFC 3986's generic syntax for the "http" scheme
; (RFC 9110 4.2.1): scheme "://" authority path-abempty [ "?" query ] [ "#" fragment ].
;   - the scheme "http", case-insensitively (RFC 3986 3.1); another valid scheme (https, ldap,
;     ...) names a resource this library does not fetch: -2 with the rest unread, which a caller
;     passes over (an https fetch would need a validation of its own - the chicken and egg RFC
;     5280 4.2.1.13's http avoids);
;   - the authority not empty (RFC 9110 4.2.1: an http URI's host is never empty) and
;     uri-host [ ":" port ] by semantics/authority.inc's HA_URI_HOST - Host's own grammar: no
;     userinfo (RFC 9110 4.2.4), each pct-encoding whole - with a port of 1 to 65535, or empty, or
;     none: 80 (RFC 3986 3.2.3);
;   - a host that is an IPv4address by RFC 3986 3.2.2's grammar (four dec-octets, each 0 to 255
;     without a leading zero) is flagged HTTPASM_URL_IPV4 with its address (network order); any
;     other host is a reg-name, for a resolver;
;   - the path and the query: each octet one a request-target may hold (HA_CC_TARGET) but "[" and
;     "]" (RFC 3986 3.3: an authority's IP-literal alone holds them), each "%" two HEXDIG after it;
;     the fragment checked so (no second "#") and left out - it is never sent. An empty path is
;     flagged HTTPASM_URL_SLASH: the request's target is "/" then .target (RFC 9112 3.2.1).
; An http URI read whole whose host the library cannot reach is -2 as well: an IP-literal (IPv6,
; IPvFuture: the client connects over IPv4), or a reg-name with a pct-encoding (a resolver takes
; names, and a non-ASCII one needs IDNA's conversion first). Its every part is checked before
; that answer, so -1 always means malformed, whatever the host.
; Nothing is decoded: the host and the target are the URI's own octets (a target goes out as the
; URI writes it). No frame beyond the pushes; the one call is HA_URI_HOST's, to ha_ipv6_literal.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "semantics/authority.inc"

section .text

; -----------------------------------------------------------------------------
; int httpasm_url_read(httpasm_url *url, const uint8_t *uri, size_t length)
;   uri[0..length) read as an http URI into url (written whole first: zeros) -> eax = 0; -1 when
;   it is no http URI (no scheme, no "//", an empty host, a userinfo, a port of 0 or past 65535,
;   an octet a target may not hold, a broken pct-encoding, a second "#", a URI past 4 GiB); -2
;   when it is a URI this library does not fetch: another scheme (the rest unread), or an http
;   URI valid whole whose host is an IP-literal or holds a pct-encoding. On -1 and -2 url is all
;   zeros again. Reads uri[0..length) only.
; -----------------------------------------------------------------------------
global httpasm_url_read:function (httpasm_url_read.end - httpasm_url_read)
align 16
httpasm_url_read:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 8                          ; (HA_URI_HOST's IPv6 branch pushes below rsp: owned)
    mov     rbx, rdi                        ; url
    mov     r12, rsi                        ; the URI
    lea     r13, [rsi + rdx]                ; its end
    times -(httpasm_url_size != 32) db 0
    xor     eax, eax
    mov     [rbx], rax
    mov     [rbx + 8], rax
    mov     [rbx + 16], rax
    mov     [rbx + 24], rax
    mov     rax, rdx
    shr     rax, 32
    jnz     .malformed                      ; (its lengths are uint32s)
    lea     r9, [rel ha_char_class]
    lea     r10, [rel ha_hex_value]
    ; ---- the scheme: ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ), then ":"
    mov     rsi, r12
    cmp     rsi, r13
    jae     .malformed
    movzx   eax, byte [rsi]
    test    byte [r9 + rax], HA_CC_ALPHA
    jz      .malformed
.scheme:
    inc     rsi
    cmp     rsi, r13
    jae     .malformed                      ; no ":": no scheme
    movzx   eax, byte [rsi]
    cmp     al, ':'
    je      .scheme_end
    test    byte [r9 + rax], HA_CC_ALPHA | HA_CC_DIGIT
    jnz     .scheme
    cmp     al, '+'
    je      .scheme
    cmp     al, '-'
    je      .scheme
    cmp     al, '.'
    je      .scheme
    jmp     .malformed
.scheme_end:
    ; "http", case-insensitively: its four octets with 0x20 set (a letter lowered; a digit or one
    ; of "+-." keeps a value none of "http"'s letters has). Four octets before the ":" were read
    ; above, so the load stays inside the URI.
    mov     rax, rsi
    sub     rax, r12
    cmp     rax, 4
    jne     .other
    mov     eax, [r12]
    or      eax, 0x20202020
    cmp     eax, 'http'
    jne     .other
    ; "//", then the authority up to "/", "?", "#" or the end
    lea     rsi, [r12 + 5]
    lea     rax, [rsi + 2]
    cmp     rax, r13
    ja      .malformed
    cmp     word [rsi], '//'
    jne     .malformed
    add     rsi, 2
    mov     r14, rsi                        ; the authority's start
.authority:
    cmp     rsi, r13
    jae     .authority_end
    movzx   eax, byte [rsi]
    cmp     al, '/'
    je      .authority_end
    cmp     al, '?'
    je      .authority_end
    cmp     al, '#'
    je      .authority_end
    inc     rsi
    jmp     .authority
.authority_end:
    mov     r15, rsi                        ; its end: the path's start
    cmp     r15, r14
    je      .malformed                      ; an empty host (RFC 9110 4.2.1)
    mov     rdi, r14
    HA_URI_HOST rdi, r15, r9, r10, rax, eax, al, rcx, ecx, .malformed
    ; ---- the host's end and the port. ebp: 1 once the host is one the library cannot reach,
    ; answered -2 only after the rest is checked (a malformed URI is -1 whatever its host).
    xor     ebp, ebp
    mov     rsi, r14
    cmp     byte [r14], '['
    jne     .colon
    ; An IP-literal, its "]" included (HA_URI_HOST checked it, and that nothing but ":" port
    ; follows it): neither an IPv6address nor an IPvFuture holds a "]" before its last, so the
    ; first "]" ends the host. Valid, and not fetched: the client connects over IPv4.
    mov     ebp, 1
.bracket:
    inc     rsi
    cmp     byte [rsi], ']'
    jne     .bracket
    inc     rsi                             ; past the "]": the host's end
    cmp     rsi, r15
    je      .no_port
    jmp     .port
.colon:
    ; A reg-name or IPv4address up to its ":" (neither holds one). The walk passes the host's
    ; octets, so it also notes a pct-encoding: valid (RFC 3986 3.2.2 encodes a non-ASCII name
    ; so), and not fetched - a resolver takes names, not encodings, and a non-ASCII name needs
    ; IDNA's conversion first, which the library does not make. Decoding it here would hand the
    ; resolver an octet ("%00", "%2F") the URI's own grammar kept out of the host.
    cmp     rsi, r15
    je      .no_port
    movzx   eax, byte [rsi]
    cmp     al, ':'
    je      .port
    cmp     al, '%'
    jne     .colon_next
    mov     ebp, 1
.colon_next:
    inc     rsi
    jmp     .colon
.no_port:
    mov     rdx, r15                        ; the host's end
    jmp     .default_port
.port:
    mov     rdx, rsi                        ; the host's end: the ":"
    inc     rsi
    cmp     rsi, r15
    je      .default_port                   ; ":" alone (RFC 3986 3.2.3: the default)
    xor     eax, eax
.port_digit:
    movzx   ecx, byte [rsi]                 ; (HA_URI_HOST took *DIGIT after the ":")
    sub     ecx, '0'
    imul    eax, eax, 10
    add     eax, ecx
    cmp     eax, 65535
    ja      .malformed                      ; (each digit: no wrap; leading zeros pass)
    inc     rsi
    cmp     rsi, r15
    jb      .port_digit
    test    eax, eax
    jz      .malformed                      ; port 0: nothing is reached there
    mov     [rbx + httpasm_url.port], ax
    jmp     .host
.default_port:
    mov     word [rbx + httpasm_url.port], 80
.host:
    cmp     rdx, r14
    je      .malformed                      ; a port without a host
    mov     [rbx + httpasm_url.host], r14
    mov     rax, rdx
    sub     rax, r14
    mov     [rbx + httpasm_url.host_length], eax
    test    ebp, ebp
    jnz     .target_start                   ; (a host not fetched: no address to find)
    ; ---- an IPv4address? four dec-octets, each "0" or a non-zero digit and up to two more, 255
    ; at most, three "." between them, nothing else
    mov     rsi, r14
    xor     r8d, r8d                        ; the address, its first octet lowest (network order)
    xor     edi, edi                        ; the octets read
.dec_octet:
    cmp     rsi, rdx
    jae     .target_start                   ; (a reg-name)
    movzx   r11d, byte [rsi]
    sub     r11d, '0'
    cmp     r11d, 9
    ja      .target_start
    inc     rsi
    test    r11d, r11d
    jz      .dec_octet_read                 ; "0": nothing more of it (no leading zero)
.dec_digit:
    cmp     rsi, rdx
    jae     .dec_octet_read
    movzx   eax, byte [rsi]
    sub     eax, '0'
    cmp     eax, 9
    ja      .dec_octet_read
    imul    r11d, r11d, 10
    add     r11d, eax
    cmp     r11d, 255
    ja      .target_start                   ; (a fourth digit passes 255 too)
    inc     rsi
    jmp     .dec_digit
.dec_octet_read:
    lea     ecx, [rdi * 8]
    shl     r11d, cl
    or      r8d, r11d
    inc     edi
    cmp     edi, 4
    je      .dec_last
    cmp     rsi, rdx
    jae     .target_start
    cmp     byte [rsi], '.'
    jne     .target_start
    inc     rsi
    jmp     .dec_octet
.dec_last:
    cmp     rsi, rdx
    jne     .target_start                   ; more after the fourth: a reg-name
    mov     [rbx + httpasm_url.address], r8d
    or      word [rbx + httpasm_url.flags], HTTPASM_URL_IPV4
.target_start:
    ; ---- the path and the query (the request's target), then the fragment, checked and left out
    mov     rsi, r15
    mov     [rbx + httpasm_url.target], rsi
    mov     rdx, r13                        ; the target's end (the fragment's "#", when one comes)
    xor     r8d, r8d                        ; 1 once in the fragment
    cmp     rsi, r13
    je      .slash
    cmp     byte [rsi], '/'
    je      .target
.slash:
    or      word [rbx + httpasm_url.flags], HTTPASM_URL_SLASH
.target:
    cmp     rsi, r13
    jae     .target_end
    movzx   eax, byte [rsi]
    cmp     al, '#'
    je      .fragment
    test    byte [r9 + rax], HA_CC_TARGET
    jz      .malformed
    cmp     al, '['
    je      .malformed
    cmp     al, ']'
    je      .malformed
    cmp     al, '%'
    jne     .target_next
    lea     rax, [rsi + 3]
    cmp     rax, r13
    ja      .malformed                      ; "%" short of its two HEXDIG
    movzx   eax, byte [rsi + 1]
    cmp     byte [r10 + rax], 0xFF
    je      .malformed
    movzx   eax, byte [rsi + 2]
    cmp     byte [r10 + rax], 0xFF
    je      .malformed
    add     rsi, 2
.target_next:
    inc     rsi
    jmp     .target
.fragment:
    test    r8d, r8d
    jnz     .malformed                      ; a second "#"
    mov     r8d, 1
    mov     rdx, rsi
    inc     rsi
    jmp     .target
.target_end:
    test    ebp, ebp
    jnz     .other                          ; valid whole, and its host not one to reach
    sub     rdx, [rbx + httpasm_url.target]
    mov     [rbx + httpasm_url.target_length], edx
    xor     eax, eax
    jmp     .out
.other:
    mov     eax, -2
    jmp     .clear
.malformed:
    mov     eax, -1
.clear:
    xor     ecx, ecx
    mov     [rbx], rcx
    mov     [rbx + 8], rcx
    mov     [rbx + 16], rcx
    mov     [rbx + 24], rcx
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
