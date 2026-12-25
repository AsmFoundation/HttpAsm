; =============================================================================
; redirect.asm - (M5's client, C5) what follows a 3xx answer (RFC 9110 15.4): httpasm_redirect_next says whether the request goes on
; to another place, to which, with which method and whether with its content; httpasm_redirect_keeps which of its fields go along.
; Both decide, neither sends: a program (the HttpClient handler first) makes the next request of what they say.
;
; Followed are 300, 301, 302, 303, 307 and 308 that name a place, as .NET's handler follows them; everything else is the caller's
; answer. The next request:
;   - its URI: the Location resolved against the request's (semantics/resolve.asm), with the request's fragment when it names none
;     (10.2.2), in http's normal form (4.2.3): scheme and host in lower case, no default port, "/" for an empty path;
;   - its method: GET after a 303 to anything but GET and HEAD (15.4.4) and after a 300, 301 or 302 to a POST (15.4.2, 15.4.3; the
;     RFC lets a client do so, every client does, and a GET is the safer guess for 300 too); the request's own otherwise, after
;     307 and 308 always (15.4.8, 15.4.9);
;   - its content: gone with a method that became GET, sent again otherwise - and when it cannot be, the answer is the caller's.
; Not followed, each with its own answer, so that a program can say why:
;   - from https to http (.NET's handler's rule too), and to any scheme but these two. .NET's handler would send HTTP to an "ftp"
;     or a "mailto" Location's host and port;
;   - a Location with a userinfo: "likely being used to obscure the authority" (4.2.4), an error to who receives it;
;   - no host, a host that is none (3.2.2 of RFC 3986) or that hides what none may hold behind percent-encodings, port 0 or one past
;     65535;
;   - more than so many for one request (15.4: "a client SHOULD detect and intervene in cyclical redirections").
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "semantics/authority.inc"
%include "semantics/resolve.inc"

extern ha_uri_split                         ; semantics/resolve.asm: (rdi = text, rsi = octets, rdx = struc uri_parts, ecx)
extern ha_uri_resolve                       ; its (rdi = room, rsi = the base's struc uri_parts, rcx, r8 = the reference, r9 = struc uri_written, eax = URI_*)
extern ha_octets_equal                      ; hpack/hpack.asm: (rsi, rdi, rcx = octets) -> ZF; clobbers these and rax

; The delimiters among a request-target's octets, by their distance from 0x20: what no host may hold.
HOST_DELIMITERS equ 1 << ('%' - 0x20) | 1 << ('/' - 0x20) | 1 << (':' - 0x20) | 1 << ('?' - 0x20) | 1 << ('@' - 0x20) | 1 << ('[' - 0x20) | 1 << (']' - 0x20)

section .text

; -----------------------------------------------------------------------------
; redirect_authority: the host and the port of an http or https URI's authority, its userinfo cut off before.
;   In: rsi = its first octet, rdx = its end, ecx = the scheme's port. Out: eax = the port, 1 to 65535, r8 = the host's end, and r9d = 0
;   when the host is known to hold no letter in upper case and no "%"; or eax = 0: no host, or no port, that a client could reach.
;   Clobbers rdi, r9-r11 and the flags; keeps rsi, rdx, rcx.
; -----------------------------------------------------------------------------
align 16
redirect_authority:
    lea     r9, [rel ha_char_class]
    ; Nearly every host is made of letters, digits, "-" and ".", which no rule has anything against: one look at each octet.
    mov     r8, rsi
    xor     r11d, r11d                      ; r11d: the classes of all of them
.octet:
    cmp     r8, rdx
    jae     .plain
    movzx   eax, byte [r8]
    movzx   r10d, byte [r9 + rax]
    test    r10d, HA_CC_ALPHA | HA_CC_DIGIT
    jz      .mark
.goes_on:
    or      r11d, r10d
    inc     r8
    jmp     .octet
.mark:
    cmp     al, '.'
    je      .goes_on
    cmp     al, '-'
    je      .goes_on
    cmp     al, ':'
    jne     .whole_rule
.plain:
    cmp     r8, rsi
    je      .none                           ; (RFC 9110 4.2.1, 4.2.2: an empty host is rejected)
    mov     r9d, r11d
    and     r9d, HA_CC_UPPER
    cmp     r8, rdx
    jae     .default
    jmp     .port
.whole_rule:
    ; Anything else is held to the rule that every HTTP version's authority is.
    lea     r10, [rel ha_hex_value]
    mov     rdi, rsi
    HA_URI_HOST rdi, rdx, r9, r10, rax, eax, al, r11, r11d, .none
    ; uri-host [ ":" port ] it is, and not empty. The host's end: past an IP-literal's "]" (no "]" stands before that one), else the
    ; first ":", which no name holds.
    mov     r8, rsi
    cmp     byte [rsi], '['
    jne     .name
.literal:
    inc     r8
    cmp     byte [r8], ']'
    jne     .literal                        ; (the "]" itself is passed over below, as a name's octet)
.name:
    cmp     r8, rdx
    jae     .named
    movzx   eax, byte [r8]
    cmp     al, ':'
    je      .named
    inc     r8
    cmp     al, '%'
    jne     .name
    ; What an escape stands for must be able to stand in a host: past 0x7F it is a name's, before IDNA. A space, a control or a delimiter
    ; is no host's, and would lead whoever decodes "a.example%2F.b.example" to another one. (No browser goes there either.)
    movzx   eax, byte [r8]
    movzx   eax, byte [r10 + rax]
    movzx   r11d, byte [r8 + 1]
    movzx   r11d, byte [r10 + r11]
    add     r8, 2
    shl     eax, 4
    or      eax, r11d
    cmp     eax, 0x80
    jae     .name
    test    byte [r9 + rax], HA_CC_TARGET
    jz      .none
    sub     eax, 0x20                       ; (its class begins above that)
    cmp     eax, 64
    jae     .name
    mov     r11, HOST_DELIMITERS
    bt      r11, rax
    jnc     .name
    jmp     .none
.named:
    mov     r9d, 1                          ; (what its letters are was not looked at)
    cmp     r8, rdx
    jae     .default
.port:
    lea     rdi, [r8 + 1]
    cmp     rdi, rdx
    jae     .default                        ; ":" alone (RFC 3986 3.2.3)
    xor     eax, eax
.digit:
    movzx   r11d, byte [rdi]
    sub     r11d, '0'
    cmp     r11d, 9
    ja      .none
    lea     eax, [rax + rax * 4]
    lea     eax, [r11 + rax * 2]
    cmp     eax, 65535
    ja      .none                           ; (looked at after each digit: no wrap, however many there are)
    inc     rdi
    cmp     rdi, rdx
    jb      .digit
    ret                                     ; (0: no service is there)
.default:
    mov     eax, ecx
    ret
.none:
    xor     eax, eax
    ret

; -----------------------------------------------------------------------------
; int httpasm_redirect_next(httpasm_redirect *redirect)
;   What follows an answer (httpasm.h). Returns HTTPASM_REDIRECT_FOLLOW with the next request in redirect, 0 or another of its
;   answers when the answer is the caller's; -1 when redirect->uri is no http or https URI with a host; -2 when the room is less
;   than HTTPASM_URI_ROOM of the two texts. In: rdi. Clobbers the caller-saved registers. Allocates nothing, calls nobody else.
; -----------------------------------------------------------------------------
RD_URI      equ 0                               ; struc uri_parts: the request's URI
RD_NEXT     equ RD_URI + uri_parts_size         ; struc uri_written: the next one
RD_HOST     equ RD_NEXT + uri_written_size      ; the request's host, its octets and its port
RD_HOST_LENGTH equ RD_HOST + 8
RD_PORT     equ RD_HOST_LENGTH + 8
RD_FOLD     equ RD_PORT + 4                     ; 0: its host is in lower case (redirect_authority's r9d)
RD_FRAME    equ RD_FOLD + 4                     ; (nothing called here needs rsp aligned)
global httpasm_redirect_next:function (httpasm_redirect_next.end - httpasm_redirect_next)
align 16
httpasm_redirect_next:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, RD_FRAME
    mov     rbx, rdi
    xor     eax, eax
    mov     [rbx + httpasm_redirect.next_length], eax
    mov     [rbx + httpasm_redirect.next_flags], rax        ; (and .next_method, .next_port)
    mov     [rbx + httpasm_redirect.authority], rax         ; (and .authority_length)
    mov     [rbx + httpasm_redirect.host_length], rax       ; (and .target)
    mov     [rbx + httpasm_redirect.target_length], rax     ; (and .reserved)
    ; ---- a redirect, to somewhere? The six of 15.4 whose Location is a place to go; 304 is none, 305 and 306 are history.
    movzx   ecx, word [rbx + httpasm_redirect.status]
    sub     ecx, 300
    cmp     ecx, 8
    ja      .none
    mov     eax, 1 << 0 | 1 << 1 | 1 << 2 | 1 << 3 | 1 << 7 | 1 << 8
    bt      eax, ecx
    jnc     .none
    ; (A CONNECT names no resource that could be elsewhere: only a 2xx opens its tunnel, 9.3.6.)
    cmp     word [rbx + httpasm_redirect.method], HTTPASM_METHOD_CONNECT
    je      .none
    mov     rsi, [rbx + httpasm_redirect.location]
    mov     ecx, [rbx + httpasm_redirect.location_length]
    lea     r9, [rel ha_char_class]
.blank:
    ; An empty Location is no Location: RFC 3986 would read "the same document", a request that asks itself again.
    test    ecx, ecx
    jz      .none
    dec     ecx
    movzx   eax, byte [rsi + rcx]
    test    byte [r9 + rax], HA_CC_WS
    jnz     .blank
    ; ---- the caller's part: the room, and a URI that was asked
    mov     eax, [rbx + httpasm_redirect.uri_length]
    mov     edx, [rbx + httpasm_redirect.location_length]
    add     rax, rdx
    lea     rax, [rax + rax * 2 + URI_ROOM_BASE]
    mov     ecx, [rbx + httpasm_redirect.next_capacity]
    cmp     rcx, rax
    jb      .no_room
    mov     rdi, [rbx + httpasm_redirect.uri]
    mov     esi, [rbx + httpasm_redirect.uri_length]
    lea     rdx, [rsp + RD_URI]
    xor     ecx, ecx
    call    ha_uri_split
    cmp     qword [rsp + RD_URI + uri_parts.http], 0
    je      .no_uri
    cmp     qword [rsp + RD_URI + uri_parts.authority], 0
    je      .no_uri
    ; (its own userinfo, if a caller's URI has one, is not part of what it names)
    mov     rsi, [rsp + RD_URI + uri_parts.host]
    mov     rdx, [rsp + RD_URI + uri_parts.authority_end]
    mov     ecx, 80
    mov     eax, 443
    xor     r12d, r12d                      ; r12d: 1 when the request went over https
    cmp     qword [rsp + RD_URI + uri_parts.scheme], 4
    cmovne  ecx, eax
    setne   r12b
    call    redirect_authority
    test    eax, eax
    jz      .no_uri
    mov     [rsp + RD_HOST], rsi
    sub     r8, rsi
    mov     [rsp + RD_HOST_LENGTH], r8
    mov     [rsp + RD_PORT], eax
    mov     [rsp + RD_FOLD], r9d
    ; ---- where it goes: the Location against the request's URI
    mov     rdi, [rbx + httpasm_redirect.next]
    mov     r13, rdi                        ; r13: the next URI
    lea     rsi, [rsp + RD_URI]
    mov     rcx, [rbx + httpasm_redirect.location]
    mov     r8d, [rbx + httpasm_redirect.location_length]
    lea     r9, [rsp + RD_NEXT]
    mov     eax, URI_FRAGMENT | URI_NO_USERINFO
    call    ha_uri_resolve                  ; (the request's URI has a scheme: always one)
    mov     [rbx + httpasm_redirect.next_length], eax
    ; Its scheme: http or https, whose names differ in their length (a shorter one has its ":" among the four octets).
    xor     r15d, r15d                      ; r15d: HTTPASM_NEXT_*
    mov     eax, HTTPASM_REDIRECT_SCHEME
    mov     rcx, [rsp + RD_NEXT + uri_written.scheme]
    cmp     dword [r13], 'http'
    jne     .out
    cmp     rcx, 4
    je      .scheme_done
    cmp     rcx, 5
    jne     .out
    cmp     byte [r13 + 4], 's'
    jne     .out
    mov     r15d, HTTPASM_NEXT_SECURE
.scheme_done:
    ; Its authority: there, without a userinfo - the one of the request's own URI was not taken -, a host, a port.
    mov     eax, HTTPASM_REDIRECT_MALFORMED
    mov     r14, [rsp + RD_NEXT + uri_written.authority]
    test    r14, r14
    jz      .out                            ; "https:x" from http: no authority at all
    add     r14, r13                        ; r14: the authority
    mov     ecx, 80
    mov     edx, 443
    test    r15d, r15d
    cmovnz  ecx, edx                        ; ecx: the port its scheme stands for
    cmp     qword [rsp + RD_NEXT + uri_written.of_base], 0
    jne     .same_place
    mov     eax, HTTPASM_REDIRECT_USERINFO
    cmp     qword [rsp + RD_NEXT + uri_written.user], 0
    jne     .out
    mov     rsi, r14
    mov     rdx, [rsp + RD_NEXT + uri_written.path]
    add     rdx, r13
    call    redirect_authority
    mov     ebp, eax                        ; ebp: the next port
    test    eax, eax
    mov     eax, HTTPASM_REDIRECT_MALFORMED
    jz      .out
    jmp     .judged
.same_place:
    ; The request's own host and port, copied octet for octet: judged already.
    mov     ebp, [rsp + RD_PORT]
    mov     r8, r14
    add     r8, [rsp + RD_HOST_LENGTH]
    mov     r9d, [rsp + RD_FOLD]
.judged:
    ; ---- its normal form: the host in lower case - but for a percent-encoding's digits, whose normal case is the upper one
    test    r9d, r9d
    jz      .port
    mov     rax, r14
.lower:
    cmp     rax, r8
    jae     .port
    movzx   edx, byte [rax]
    cmp     dl, '%'
    je      .encoded
    lea     edi, [rdx - 'A']
    cmp     edi, 'Z' - 'A'
    ja      .lower_next
    or      dl, 0x20
    mov     [rax], dl
.lower_next:
    inc     rax
    jmp     .lower
.encoded:
    or      r15d, HTTPASM_NEXT_ENCODED_HOST
    add     rax, 3
    jmp     .lower
.port:
    ; no port that is the scheme's, any other in as few digits as it takes: never more than were there (ecx is the scheme's still)
    mov     rdi, r8
    sub     r8, r14
    mov     [rbx + httpasm_redirect.host_length], r8d
    mov     [rbx + httpasm_redirect.next_port], bp
    cmp     ebp, ecx
    je      .port_done
    mov     byte [rdi], ':'
    inc     rdi
    mov     eax, ebp
    xor     ecx, ecx
    mov     r8d, 10
.divide:
    xor     edx, edx
    div     r8d
    add     edx, '0'
    push    rdx
    inc     ecx
    test    eax, eax
    jnz     .divide
.digit:
    pop     rax
    mov     [rdi], al
    inc     rdi
    dec     ecx
    jnz     .digit
.port_done:
    mov     rax, r14
    sub     rax, r13
    mov     [rbx + httpasm_redirect.authority], eax
    mov     rax, rdi
    sub     rax, r14
    mov     [rbx + httpasm_redirect.authority_length], eax
    ; a path, "/" at least, right behind it: what follows the authority moves back over what the port lost, or on by the "/"
    mov     rsi, [rsp + RD_NEXT + uri_written.path]
    add     rsi, r13
    mov     rcx, [rsp + RD_NEXT + uri_written.length]
    add     rcx, r13
    sub     rcx, rsi                        ; the octets from the path's place on
    mov     rax, rdi
    sub     rax, r13
    mov     [rbx + httpasm_redirect.target], eax
    test    rcx, rcx
    jz      .slash
    cmp     byte [rsi], '/'
    je      .move
.slash:
    mov     r8d, 1                          ; (kept until what it would overwrite has moved)
    jmp     .place
.move:
    xor     r8d, r8d
.place:
    lea     rax, [rdi + r8]                 ; where they go
    mov     rdx, rax
    sub     rdx, rsi                        ; and by how much: the query's and the fragment's offsets change by it
    jz      .moved
    jc      .back
    ; on, by one: from the last octet down, as they overlap
    mov     r9, rcx
.up:
    test    r9, r9
    jz      .moved
    dec     r9
    mov     r10b, [rsi + r9]
    mov     [rax + r9], r10b
    jmp     .up
.back:
    xor     r9d, r9d
.down:
    cmp     r9, rcx
    jae     .moved
    mov     r10b, [rsi + r9]
    mov     [rax + r9], r10b
    inc     r9
    jmp     .down
.moved:
    test    r8d, r8d
    jz      .rooted
    mov     byte [rdi], '/'
.rooted:
    add     rax, rcx
    sub     rax, r13                        ; its octets in all
    mov     [rbx + httpasm_redirect.next_length], eax
    mov     rcx, [rsp + RD_NEXT + uri_written.fragment]
    test    rcx, rcx
    jz      .whole
    lea     rax, [rcx + rdx - 1]            ; the target ends before the "#"
.whole:
    sub     eax, [rbx + httpasm_redirect.target]
    mov     [rbx + httpasm_redirect.target_length], eax
    ; ---- another origin (4.3.1, 4.3.2: scheme, host, port)?
    cmp     qword [rsp + RD_NEXT + uri_written.of_base], 0
    jne     .method
    mov     eax, r15d
    and     eax, HTTPASM_NEXT_SECURE
    cmp     eax, r12d
    jne     .crosses
    cmp     ebp, [rsp + RD_PORT]
    jne     .crosses
    mov     ecx, [rbx + httpasm_redirect.host_length]
    cmp     rcx, [rsp + RD_HOST_LENGTH]
    jne     .crosses
    mov     rsi, [rsp + RD_HOST]
    mov     rdi, r14
    call    ha_octets_equal                 ; the same octets, nearly always, when it is the same host
    je      .method
    mov     ecx, [rbx + httpasm_redirect.host_length]
    mov     rsi, [rsp + RD_HOST]
.same:
    ; (both sides folded: in the normal form a percent-encoding's digits are as they came)
    movzx   eax, byte [rsi + rcx - 1]
    movzx   edi, byte [r14 + rcx - 1]
    lea     edx, [rax - 'A']
    cmp     edx, 'Z' - 'A'
    ja      .folded
    or      eax, 0x20
.folded:
    lea     edx, [rdi - 'A']
    cmp     edx, 'Z' - 'A'
    ja      .next_folded
    or      edi, 0x20
.next_folded:
    cmp     eax, edi
    jne     .crosses
    dec     ecx
    jnz     .same
    jmp     .method
.crosses:
    or      r15d, HTTPASM_NEXT_CROSSES
.method:
    ; ---- the method, and with it the content
    movzx   eax, word [rbx + httpasm_redirect.method]
    movzx   ecx, word [rbx + httpasm_redirect.status]
    cmp     ecx, 303
    ja      .as_it_was                      ; 307, 308: MUST NOT change (15.4.8), does not (15.4.9)
    je      .see_other
    cmp     eax, HTTPASM_METHOD_POST
    jne     .as_it_was
    jmp     .get
.see_other:
    cmp     eax, HTTPASM_METHOD_GET
    je      .as_it_was
    cmp     eax, HTTPASM_METHOD_HEAD
    je      .as_it_was
.get:
    or      r15d, HTTPASM_NEXT_BARE
    mov     eax, HTTPASM_METHOD_GET
    jmp     .method_done
.as_it_was:
    test    dword [rbx + httpasm_redirect.flags], HTTPASM_REDIRECT_CONTENT
    jz      .method_done
    or      r15d, HTTPASM_NEXT_RESEND
.method_done:
    mov     [rbx + httpasm_redirect.next_method], ax
    mov     [rbx + httpasm_redirect.next_flags], r15d
    ; ---- and whether it is made at all
    mov     eax, HTTPASM_REDIRECT_DOWNGRADE
    mov     ecx, r15d
    and     ecx, HTTPASM_NEXT_SECURE
    cmp     ecx, r12d
    jb      .out
    mov     eax, HTTPASM_REDIRECT_SPENT
    test    r15d, HTTPASM_NEXT_RESEND
    jz      .count
    test    dword [rbx + httpasm_redirect.flags], HTTPASM_REDIRECT_CONTENT_ONCE
    jnz     .out
.count:
    mov     eax, HTTPASM_REDIRECT_LIMIT
    mov     ecx, [rbx + httpasm_redirect.most]
    test    ecx, ecx
    jnz     .most
    mov     ecx, HTTPASM_REDIRECT_MOST
.most:
    cmp     [rbx + httpasm_redirect.followed], ecx
    jae     .out
    mov     eax, HTTPASM_REDIRECT_FOLLOW
    jmp     .out
.none:
    xor     eax, eax
    jmp     .out
.no_uri:
    mov     eax, -1
    jmp     .out
.no_room:
    mov     eax, -2
.out:
    add     rsp, RD_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_redirect_keeps(const httpasm_redirect *redirect, const uint8_t *name, size_t length)
;   Whether a field of the answered request, its name given, goes with the next one: 1, or 0 (httpasm.h; RFC 9110 15.4's list).
;   redirect is one httpasm_redirect_next answered HTTPASM_REDIRECT_FOLLOW for.
;     - never: Authorization and Proxy-Authorization. They are for the resource that asked for them, or for the proxy: who holds
;       the credentials adds them again where they belong (.NET's handler's rule too);
;     - not to another origin: Host and Cookie - "origin-specific" the one, a secret of the first origin the other -, and Referer
;       and Origin, which would tell the second where the request came from in the first's name (10.1.3; the browsers send
;       "null" for such an Origin, for a page that a hostile server sends on would pass for one's own);
;     - not with a request that became a GET: what describes the content it no longer has.
;   In: rdi, rsi, rdx. Clobbers the caller-saved registers. Reads name[0..length) as ha_field_lookup does.
; -----------------------------------------------------------------------------
global httpasm_redirect_keeps:function (httpasm_redirect_keeps.end - httpasm_redirect_keeps)
align 16
httpasm_redirect_keeps:
    push    rbx
    mov     ebx, [rdi + httpasm_redirect.next_flags]
    mov     rdi, rsi
    mov     rsi, rdx
    call    ha_field_lookup                 ; eax: its id, 0 for a name it does not know (rdi and rsi stay)
    cmp     eax, HA_FIELD_AUTHORIZATION
    je      .goes
    cmp     eax, HA_FIELD_PROXY_AUTHORIZATION
    je      .goes
    test    ebx, HTTPASM_NEXT_CROSSES
    jz      .bare
    cmp     eax, HA_FIELD_HOST
    je      .goes
    cmp     eax, HA_FIELD_COOKIE
    je      .goes
    cmp     eax, HA_FIELD_REFERER
    je      .goes
    cmp     eax, HA_FIELD_ORIGIN
    je      .goes
.bare:
    test    ebx, HTTPASM_NEXT_BARE
    jz      .stays
    cmp     eax, HA_FIELD_LAST_MODIFIED
    je      .goes
    cmp     eax, HA_FIELD_TRANSFER_ENCODING
    je      .goes
    cmp     eax, HA_FIELD_TRAILER
    je      .goes
    cmp     eax, HA_FIELD_EXPECT            ; (100-continue asks before content: MUST NOT without any, 10.1.1)
    je      .goes
    ; "Content-" and anything, "Digest" and RFC 9530's "Repr-Digest": names no table of known ones has them all of.
    cmp     rsi, 6
    jb      .stays
    je      .digest
    cmp     rsi, 8
    jb      .stays
    ; (0x20 set makes a letter of its other case alone, but a "-" of a CR too, which is looked at by itself)
    mov     rax, 0x2020202020202020
    mov     rcx, [rdi]
    or      rcx, rax
    mov     rdx, 'content-'
    cmp     rcx, rdx
    jne     .repr
    cmp     byte [rdi + 7], '-'
    je      .goes
    jmp     .stays
.repr:
    cmp     rsi, 11
    jne     .stays
    mov     rdx, 'repr-dig'
    cmp     rcx, rdx
    jne     .stays
    cmp     byte [rdi + 4], '-'
    jne     .stays
    mov     ecx, [rdi + 7]
    or      ecx, eax
    cmp     ecx, 'gest'
    je      .goes
.stays:
    mov     eax, 1
    pop     rbx
    ret
.digest:
    mov     eax, [rdi]
    or      eax, 0x20202020
    cmp     eax, 'dige'
    jne     .stays
    movzx   eax, word [rdi + 4]
    or      eax, 0x2020
    cmp     eax, 'st'
    jne     .stays
.goes:
    xor     eax, eax
    pop     rbx
    ret
.end:
