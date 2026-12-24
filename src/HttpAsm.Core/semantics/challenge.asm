; =============================================================================
; semantics/challenge.asm - (M5's client, C5) HTTP authentication as an answer's fields say it (RFC 9110 11): the challenges of
; WWW-Authenticate and Proxy-Authenticate one at a time (httpasm_challenge_next), the parameters of one challenge or of
; Authentication-Info one at a time (httpasm_auth_param_next, httpasm_auth_param_value), and the strongest challenge that a
; client can answer, of all its fields (httpasm_auth_choose).
;
;   WWW-Authenticate    = #challenge
;   challenge           = auth-scheme [ 1*SP ( token68 / #auth-param ) ]
;   auth-scheme         = token
;   token68             = 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"="
;   auth-param          = token BWS "=" BWS ( token / quoted-string )
;   Authentication-Info = #auth-param
;
; A comma ends a parameter and a challenge alike, and what follows it says which: a token with an "=" behind it is one more
; parameter, any other token the next challenge's scheme (11.6.1: "take special care in parsing the field value").
;
; What a client meets is not always this grammar, and to refuse a challenge is to fail the request, so the reader takes what
; .NET's and curl's readers take: a value without its quotes that is no token ("realm=NETGEAR DG834G", "nonce=ab/c=="), a value
; that is not there ("opaque="), octets that begin nothing (";"), a parameter behind a space where a comma was due, and a "\"
; before the DQUOTE that ends it all ("realm="DOMAIN\"": it quotes nothing, or the string would never close). Nobody else
; reads a challenge for us, so nothing can hide in what is passed over. Three things end the walk, for past them nothing can be
; told: a quoted-string that never closes, an octet no field value may hold, and a member that begins with no scheme. What came
; before stands.
;
; Nothing here is secret: a challenge comes from the server.
; =============================================================================
default rel
%include "httpasm_core.inc"

extern httpasm_digest_strength          ; int (const httpasm_challenge *): 0 it cannot be answered, 1 MD5, 2 a SHA-2
                                        ; (semantics/digest.asm)

section .rodata

; -----------------------------------------------------------------------------
; AU_NAME "name", id: a row of 16 octets for au_name: the name's first eight octets (zeros behind a shorter one), its length,
; its last octet, its id. Two names of one length and the same first eight octets differ in the last: the longest has nine.
; -----------------------------------------------------------------------------
%macro AU_NAME 2
  %strlen %%n %1
  %if %%n > 9
    %error a name of more than nine octets does not fit a row
  %endif
  %substr %%first %1 1,8
  %substr %%last %1 %%n
    dq      %%first
    db      %%n, %%last, %2, 0, 0, 0, 0, 0
%endmacro

align 16
au_schemes:                             ; the schemes that have an id (RFC 7617, RFC 7616, [MS-NTHT], RFC 4559)
    AU_NAME "basic", HTTPASM_AUTH_BASIC
    AU_NAME "digest", HTTPASM_AUTH_DIGEST
    AU_NAME "negotiate", HTTPASM_AUTH_NEGOTIATE
    AU_NAME "ntlm", HTTPASM_AUTH_NTLM
au_params:                              ; and the parameters' names (RFC 9110 11.5; RFC 7616 3.3, 3.4, 3.5; RFC 7617 2)
    AU_NAME "realm", HTTPASM_AUTH_PARAM_REALM
    AU_NAME "nonce", HTTPASM_AUTH_PARAM_NONCE
    AU_NAME "qop", HTTPASM_AUTH_PARAM_QOP
    AU_NAME "algorithm", HTTPASM_AUTH_PARAM_ALGORITHM
    AU_NAME "opaque", HTTPASM_AUTH_PARAM_OPAQUE
    AU_NAME "stale", HTTPASM_AUTH_PARAM_STALE
    AU_NAME "charset", HTTPASM_AUTH_PARAM_CHARSET
    AU_NAME "userhash", HTTPASM_AUTH_PARAM_USERHASH
    AU_NAME "domain", HTTPASM_AUTH_PARAM_DOMAIN
    AU_NAME "nextnonce", HTTPASM_AUTH_PARAM_NEXTNONCE
    AU_NAME "rspauth", HTTPASM_AUTH_PARAM_RSPAUTH
    AU_NAME "cnonce", HTTPASM_AUTH_PARAM_CNONCE
    AU_NAME "nc", HTTPASM_AUTH_PARAM_NC
au_names_end:

section .text

; AU_WS: past the whitespace at rsi (OWS, BWS: SP and HTAB), r13 the end, r14 = ha_char_class. Clobbers eax.
%macro AU_WS 0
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

; AU_TOKEN: past the tchars at rsi, r13 the end, r14 = ha_char_class. Clobbers eax.
%macro AU_TOKEN 0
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
; au_name: the id of a token, whatever its letters' case, by a table of AU_NAME's rows.
;   In: rdi = the token, ecx = its octets (1 or more, fewer than 2^31), rdx = the rows, r10 = their end.
;   Out: eax = its id, or 0. Clobbers rcx, rdx, r11. Reads rdi[0..rcx).
;   Each octet is taken with 0x20 set. That puts a capital letter onto its small one, and no other octet of a token onto a
;   letter: the three that could go there (0x40, 0x5B to 0x5D) are none, and "^" and "_" become "~" and DEL.
; -----------------------------------------------------------------------------
align 16
au_name:
    cmp     ecx, 9
    ja      .none                           ; longer than any name there is (a row's one octet of length could not tell 9 from 265)
    mov     r11d, 8
    cmp     ecx, r11d
    cmovb   r11d, ecx                       ; the octets that a row's first eight hold
    xor     eax, eax
.octet:
    shl     rax, 8
    or      al, [rdi + r11 - 1]
    or      al, 0x20
    dec     r11d
    jnz     .octet                          ; from the last to the first: the first is the lowest, as in the row
    movzx   r11d, byte [rdi + rcx - 1]
    or      r11d, 0x20
.row:
    cmp     rax, [rdx]
    jne     .next
    cmp     cl, [rdx + 8]
    jne     .next
    cmp     r11b, [rdx + 9]
    je      .found
.next:
    add     rdx, 16
    cmp     rdx, r10
    jb      .row
.none:
    xor     eax, eax
    ret
.found:
    movzx   eax, byte [rdx + 10]
    ret

; -----------------------------------------------------------------------------
; au_quoted: past the rest of a quoted-string (RFC 9110 5.6.4: qdtext and quoted-pairs up to the closing DQUOTE).
;   In: rsi = past the opening DQUOTE, r13 = the end, r14 = ha_char_class.
;   Out: rsi = past the closing DQUOTE; edx = HTTPASM_AUTH_PARAM_QUOTED, with _ESCAPED where a quoted-pair was met. CF set: it is
;   none, for it never closes or holds an octet it may not. Clobbers rax.
;   A DQUOTE that is the last octet of all closes the string whatever stands before it.
; -----------------------------------------------------------------------------
align 16
au_quoted:
    mov     edx, HTTPASM_AUTH_PARAM_QUOTED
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
    cmp     rsi, r13
    jb      .pair
    cmp     al, '"'
    je      .out                            ; (equal: CF is clear)
.pair:
    or      edx, HTTPASM_AUTH_PARAM_ESCAPED
.plain:
    test    byte [r14 + rax], HA_CC_VALUE   ; qdtext holds the same octets, but the two met above
    jnz     .octet
.bad:
    stc
.out:
    ret

; -----------------------------------------------------------------------------
; au_value: a parameter's value, BWS before it: a quoted-string, or everything up to whitespace, a comma or a DQUOTE - a token
; where the server keeps to the grammar, and what .NET and curl take for one where it does not. It may be nothing.
;   In: rsi = past the "=", r13 = the end, r14 = ha_char_class.
;   Out: r10 = its first octet (a quoted-string's behind the DQUOTE), r11 = past its last; edx = HTTPASM_AUTH_PARAM_* flags;
;   rsi = past it all. CF set: a quoted-string that is none (au_quoted). Clobbers rax.
; -----------------------------------------------------------------------------
align 16
au_value:
    AU_WS
    xor     edx, edx
    mov     r10, rsi
.octet:
    cmp     rsi, r13
    jae     .ends
    movzx   eax, byte [rsi]
    cmp     al, '"'
    je      .quote
    cmp     al, ','
    je      .ends
    test    byte [r14 + rax], HA_CC_VCHAR | HA_CC_OBS
    jz      .ends                           ; whitespace; or what no value holds, which the caller's walk meets next
    inc     rsi
    jmp     .octet
.quote:
    cmp     rsi, r10
    jne     .ends                           ; not at the value's start: something else begins here
    inc     rsi
    mov     r10, rsi
    call    au_quoted
    lea     r11, [rsi - 1]                  ; (lea keeps CF, au_quoted's answer)
    ret
.ends:
    mov     r11, rsi                        ; (every way here leaves CF clear)
    ret

; -----------------------------------------------------------------------------
; int httpasm_challenge_next(const uint8_t *value, size_t length, size_t *offset, httpasm_challenge *challenge)
;   The next challenge of value[0..length) from *offset on (0 for the first), *offset moved past it (httpasm.h).
;   Out: eax = 1 (one read into *challenge), 0 (the value's end), -1 (no challenge can be read there: *offset stays at the
;   member, so every later call answers -1 too). *challenge is scratch for every answer but 1.
;   Reads value[0..length) only.
;   rbx = the challenge, rbp = the offset's place, r12 = the value, r13 = its end, r14 = ha_char_class; rsi = the cursor.
;   Among the parameters: r15 = past the last octet that belongs to the challenge, r9d = 1 behind a comma.
; -----------------------------------------------------------------------------
CH_MEMBER   equ 0                           ; the member's first octet: where one that cannot be read keeps the walk
CH_FRAME    equ 8                           ; six pushes + 8: rsp 16-aligned for the calls (none needs it)
global httpasm_challenge_next:function (httpasm_challenge_next.end - httpasm_challenge_next)
align 16
httpasm_challenge_next:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, CH_FRAME
    mov     rbx, rcx
    mov     rbp, rdx
    mov     r12, rdi
    lea     r13, [rdi + rsi]
    lea     r14, [rel ha_char_class]
    mov     rax, rsi
    mov     rsi, [rdx]
    add     rsi, rdi
    mov     [rsp + CH_MEMBER], rsi
    shr     rax, 31
    jnz     .malformed                      ; 2 GiB or more: no field's value, and no length its structure could hold
.between:
    ; #element: OWS, commas, and the empty members between them (RFC 9110 5.6.1.2).
    cmp     rsi, r13
    jae     .end_of_value
    movzx   eax, byte [rsi]
    cmp     al, ','
    je      .between_next
    test    byte [r14 + rax], HA_CC_WS
    jz      .member
.between_next:
    inc     rsi
    jmp     .between
.member:
    ; auth-scheme = token
    mov     [rsp + CH_MEMBER], rsi
    mov     rdi, rsi
    AU_TOKEN
    mov     rcx, rsi
    sub     rcx, rdi
    jz      .malformed                      ; what stands there begins no challenge
    mov     [rbx + httpasm_challenge.scheme], rdi
    mov     [rbx + httpasm_challenge.scheme_length], ecx
    lea     rdx, [rel au_schemes]
    lea     r10, [rel au_params]            ; (the schemes' rows end where the parameters' begin)
    call    au_name
    mov     [rbx + httpasm_challenge.id], eax
    xor     eax, eax
    mov     [rbx + httpasm_challenge.text], rax
    mov     [rbx + httpasm_challenge.text_length], eax
    mov     [rbx + httpasm_challenge.flags], eax
    cmp     rsi, r13
    jae     .read                           ; the scheme alone, as NTLM's and Negotiate's first challenges are
    movzx   eax, byte [rsi]
    cmp     al, ','
    je      .read
    test    byte [r14 + rax], HA_CC_WS
    jz      .malformed                      ; a parameter without a scheme (realm="x"), or no list of challenges at all
    AU_WS
    cmp     rsi, r13
    jae     .read
    cmp     byte [rsi], ','
    je      .read
    mov     [rbx + httpasm_challenge.text], rsi
    ; token68, if a comma or the end follows it. Most parameters fail here at their "=": a value follows that.
    mov     r8, rsi
.token68:
    movzx   eax, byte [rsi]
    test    byte [r14 + rax], HA_CC_ALPHA | HA_CC_DIGIT
    jnz     .token68_next
    cmp     al, '/'
    je      .token68_next
    cmp     al, '+'
    je      .token68_next
    cmp     al, '-'
    je      .token68_next
    cmp     al, '.'
    je      .token68_next
    cmp     al, '_'
    je      .token68_next
    cmp     al, '~'
    jne     .token68_ends
.token68_next:
    inc     rsi
    cmp     rsi, r13
    jb      .token68
.token68_ends:
    cmp     rsi, r8
    je      .parameters                     ; no octet of one
.pad:
    cmp     rsi, r13
    jae     .is_token68
    cmp     byte [rsi], '='
    jne     .behind_token68
    inc     rsi
    jmp     .pad
.behind_token68:
    mov     r15, rsi
    AU_WS
    cmp     rsi, r13
    jae     .token68_read
    cmp     byte [rsi], ','
    jne     .parameters
    ; A parameter behind the comma makes it one too, whose value is missing ("Digest realm=, nonce=..."): no scheme has both, and
    ; .NET's reader keeps the two together.
    mov     r11, rsi
.look:
    inc     rsi
    cmp     rsi, r13
    jae     .no_parameter
    movzx   eax, byte [rsi]
    cmp     al, ','
    je      .look
    test    byte [r14 + rax], HA_CC_WS
    jnz     .look
    mov     rdi, rsi
    AU_TOKEN
    cmp     rsi, rdi
    je      .no_parameter
    AU_WS
    cmp     rsi, r13
    jae     .no_parameter
    cmp     byte [rsi], '='
    je      .parameters
.no_parameter:
    mov     rsi, r11
    jmp     .token68_read
.is_token68:
    mov     r15, rsi
.token68_read:
    or      dword [rbx + httpasm_challenge.flags], HTTPASM_CHALLENGE_TOKEN68
    jmp     .text_read
.parameters:
    mov     rsi, r8
    mov     r15, r8
    xor     r9d, r9d
.item:
    cmp     rsi, r13
    jae     .text_read
    movzx   eax, byte [rsi]
    test    byte [r14 + rax], HA_CC_TCHAR
    jnz     .name
    cmp     al, ','
    je      .comma
    test    byte [r14 + rax], HA_CC_WS
    jnz     .space
    cmp     al, '"'
    je      .loose_string
    ; An octet that begins nothing (";", "="): passed over, unless no field value may hold it.
    test    byte [r14 + rax], HA_CC_VALUE
    jz      .malformed
    inc     rsi
.passed:
    mov     r15, rsi                        ; it is the challenge's all the same, and so what follows it before a comma
    xor     r9d, r9d
    jmp     .item
.comma:
    mov     r9d, 1
.space:
    inc     rsi
    jmp     .item
.loose_string:
    inc     rsi
    call    au_quoted                       ; a quoted-string where none is due: its commas are its own
    jnc     .passed
    jmp     .malformed
.name:
    mov     r8, rsi
    AU_TOKEN
    mov     r11, rsi
    AU_WS
    cmp     rsi, r13
    jae     .no_value
    cmp     byte [rsi], '='
    jne     .no_value
    inc     rsi
    mov     r15, rsi
    xor     r9d, r9d
    call    au_value
    jc      .malformed
    cmp     r10, rsi
    je      .item                           ; no value: the whitespace behind the "=" is not the challenge's
    mov     r15, rsi
    jmp     .item
.no_value:
    test    r9d, r9d
    jnz     .next_challenge                 ; behind a comma: the next one's scheme
    mov     r15, r11                        ; anywhere else a word that says nothing ("realm=NETGEAR DG834G")
    jmp     .item
.next_challenge:
    mov     rsi, r8
.text_read:
    sub     r15, [rbx + httpasm_challenge.text]
    mov     [rbx + httpasm_challenge.text_length], r15d
.read:
    mov     eax, 1
    jmp     .moved
.end_of_value:
    xor     eax, eax
    jmp     .moved
.malformed:
    mov     rsi, [rsp + CH_MEMBER]
    mov     eax, -1
.moved:
    sub     rsi, r12
    mov     [rbp], rsi
    add     rsp, CH_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_auth_param_next(const uint8_t *text, size_t length, size_t *offset, httpasm_auth_param *param)
;   The next parameter of text[0..length) from *offset on (0 for the first), *offset moved past it (httpasm.h): a challenge's
;   text, or an Authentication-Info value. What httpasm_challenge_next passes over within a challenge, this passes over too.
;   Out: eax = 1 (one read into *param), 0 (the end), -1 (a quoted-string that never closes, or an octet no field value may hold:
;   *offset stays before it, so every later call answers -1 too). *param is scratch for every answer but 1.
;   Reads text[0..length) only.
;   rbx = the parameter, rbp = the offset's place, r12 = the text, r13 = its end, r14 = ha_char_class; rsi = the cursor.
; -----------------------------------------------------------------------------
global httpasm_auth_param_next:function (httpasm_auth_param_next.end - httpasm_auth_param_next)
align 16
httpasm_auth_param_next:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14                             ; five pushes: rsp 16-aligned for the calls (none needs it)
    mov     rbx, rcx
    mov     rbp, rdx
    mov     r12, rdi
    lea     r13, [rdi + rsi]
    lea     r14, [rel ha_char_class]
    mov     rax, rsi
    mov     rsi, [rdx]
    add     rsi, rdi
    mov     r9, rsi
    shr     rax, 31
    jnz     .malformed                      ; (as a challenge's)
.item:
    mov     r9, rsi                         ; where what cannot be read keeps the walk
    cmp     rsi, r13
    jae     .end_of_text
    movzx   eax, byte [rsi]
    test    byte [r14 + rax], HA_CC_TCHAR
    jnz     .name
    cmp     al, '"'
    je      .loose_string
    test    byte [r14 + rax], HA_CC_VALUE   ; whitespace, a comma, or an octet that begins nothing
    jz      .malformed
    inc     rsi
    jmp     .item
.loose_string:
    inc     rsi
    call    au_quoted
    jnc     .item
    jmp     .malformed
.name:
    mov     rdi, rsi
    AU_TOKEN
    mov     rcx, rsi
    sub     rcx, rdi
    AU_WS
    cmp     rsi, r13
    jae     .end_of_text                    ; a word that says nothing, the last one
    cmp     byte [rsi], '='
    jne     .item
    inc     rsi
    mov     [rbx + httpasm_auth_param.name], rdi
    mov     [rbx + httpasm_auth_param.name_length], ecx
    call    au_value
    jc      .malformed
    mov     [rbx + httpasm_auth_param.value], r10
    sub     r11, r10
    mov     [rbx + httpasm_auth_param.value_length], r11d
    mov     [rbx + httpasm_auth_param.flags], edx
    lea     rdx, [rel au_params]
    lea     r10, [rel au_names_end]
    call    au_name                         ; (rdi and ecx are the name's still)
    mov     [rbx + httpasm_auth_param.id], eax
    mov     eax, 1
    jmp     .moved
.end_of_text:
    xor     eax, eax
    jmp     .moved
.malformed:
    mov     rsi, r9
    mov     eax, -1
.moved:
    sub     rsi, r12
    mov     [rbp], rsi
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; size_t httpasm_auth_param_value(const httpasm_auth_param *param, uint8_t *out, size_t capacity)
;   A parameter's value as it is meant (httpasm.h): RFC 7616 3.3's unq(X), "the value of the quoted-string X without the
;   surrounding quotes and with quoting slashes removed". A "\" that is its last octet quotes nothing, and stays (au_quoted).
;   Out: rax = its octets, the first `capacity` of them in out[0..). Clobbers rcx, rsi, rdi, r8, r9 and the flags.
;   Memory: reads the parameter's value only.
; -----------------------------------------------------------------------------
global httpasm_auth_param_value:function (httpasm_auth_param_value.end - httpasm_auth_param_value)
align 16
httpasm_auth_param_value:
    mov     r8, rdi
    mov     rdi, rsi                        ; out
    mov     rsi, [r8 + httpasm_auth_param.value]
    mov     ecx, [r8 + httpasm_auth_param.value_length]
    add     rcx, rsi                        ; the value's end
    mov     r9d, [r8 + httpasm_auth_param.flags]
    and     r9d, HTTPASM_AUTH_PARAM_ESCAPED
    xor     eax, eax
.octet:
    cmp     rsi, rcx
    jae     .out
    movzx   r8d, byte [rsi]
    inc     rsi
    cmp     r8b, '\'
    jne     .keep
    test    r9d, r9d
    jz      .keep                           ; a value without quotes has no quoted-pairs: "\" is an octet like others
    cmp     rsi, rcx
    jae     .keep
    movzx   r8d, byte [rsi]
    inc     rsi
.keep:
    cmp     rax, rdx
    jae     .counted
    mov     [rdi + rax], r8b
.counted:
    inc     rax
    jmp     .octet
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; uint32_t httpasm_auth_choose(const httpasm_field *fields, uint32_t count, uint32_t field, uint32_t schemes,
;                              httpasm_challenge *challenge)
;   The strongest challenge of an answer that a client with credentials for `schemes` can answer (httpasm.h), of every field
;   whose id is `field`: Negotiate before NTLM before Digest before Basic, .NET's order; among Digest's, SHA-2 before MD5; among
;   equals the first, which is the server's own preference (RFC 7616 3.7).
;   Out: eax = its HTTPASM_AUTH_*, *challenge it; 0: none, *challenge untouched.
;   rbx = the field, rbp = past the last, r12d = the field's id wanted, r13d = the schemes, r14 = the caller's challenge,
;   r15d = the best's rank so far: four times its scheme's bit, a Digest's strength added.
; -----------------------------------------------------------------------------
AC_ONE      equ 0                           ; the challenge at hand
AC_OFFSET   equ httpasm_challenge_size
AC_FRAME    equ httpasm_challenge_size + 8  ; six pushes + 40: rsp 16-aligned for the calls
global httpasm_auth_choose:function (httpasm_auth_choose.end - httpasm_auth_choose)
align 16
httpasm_auth_choose:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, AC_FRAME
    mov     rbx, rdi
    mov     ebp, esi
    shl     rbp, 5                          ; 32 octets a field
    add     rbp, rdi
    mov     r12d, edx
    mov     r13d, ecx
    mov     r14, r8
    xor     r15d, r15d
.field:
    cmp     rbx, rbp
    jae     .done
    movzx   eax, word [rbx + httpasm_field.id]
    cmp     eax, r12d
    jne     .next_field
    mov     qword [rsp + AC_OFFSET], 0
.challenge:
    mov     rdi, [rbx + httpasm_field.value]
    mov     esi, [rbx + httpasm_field.value_length]
    lea     rdx, [rsp + AC_OFFSET]
    lea     rcx, [rsp + AC_ONE]
    call    httpasm_challenge_next
    cmp     eax, 1
    jne     .next_field                     ; the value's end, or what cannot be read: the challenges before it stand
    mov     eax, [rsp + AC_ONE + httpasm_challenge.id]
    test    eax, r13d
    jz      .challenge
    cmp     eax, HTTPASM_AUTH_DIGEST
    jne     .other
    lea     rdi, [rsp + AC_ONE]
    call    httpasm_digest_strength
    test    eax, eax
    jz      .challenge                      ; an algorithm nobody here knows, or no nonce: ignored (RFC 7616 3.3)
    add     eax, 4 * HTTPASM_AUTH_DIGEST
    jmp     .ranked
.other:
    shl     eax, 2
.ranked:
    cmp     eax, r15d
    jbe     .challenge
    mov     r15d, eax
    movdqu  xmm0, [rsp + AC_ONE]
    movdqu  xmm1, [rsp + AC_ONE + 16]
    movdqu  [r14], xmm0
    movdqu  [r14 + 16], xmm1
    cmp     r12d, HA_FIELD_PROXY_AUTHENTICATE
    jne     .challenge
    or      dword [r14 + httpasm_challenge.flags], HTTPASM_CHALLENGE_PROXY
    jmp     .challenge
.next_field:
    add     rbx, httpasm_field_size
    jmp     .field
.done:
    mov     eax, r15d
    shr     eax, 2                          ; the scheme's bit again
    add     rsp, AC_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:
