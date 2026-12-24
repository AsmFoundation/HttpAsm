; =============================================================================
; resolve.asm - (M5's client, C5) a URI reference resolved against its base (RFC 3986 5.2): httpasm_uri_resolve, for what a
; Location field, a link or any text beside a URI says. The transform of 5.2.2, the merge of 5.2.3, the dot segments of 5.2.4
; and the recomposition of 5.3, written out in one pass from the two texts into the caller's room; every example of 5.4 comes
; out as the RFC has it.
;
; What reaches a client is not always a URI reference. Nothing is refused for its octets: what the grammar has no reading for
; gets the one that .NET's Uri and the browsers agree on where they do (docs/DESIGN.md, "C5, redirects and cookies", has each
; choice with what they do):
;   - an octet no URI may hold (RFC 3986 2: a control, a space, one of < > \ ^ ` { | } and DQUOTE, anything past 0x7E) and a "%"
;     that starts no escape are percent-encoded, each octet by itself: "/a b" is "/a%20b", a UTF-8 or a Latin-1 letter its own
;     octets' escapes, "%zz" is "%25zz" (2.4);
;   - reserved characters stay where they were written, even where the grammar has no place for them - "[" and "]" in a path or a
;     query, a "#" in a fragment -: encoding one would name another resource (2.2);
;   - before the query of an http or https URI a "\" is a "/";
;   - "http:g" on an http base is "g" (5.2.2's non-strict parser, 5.4.2's last example); for https alike. Of another scheme
;     what follows the ":" is the whole, as a strict parser has it;
;   - "%2e" is a "." where dot segments are looked for (6.2.2.2: an unreserved character, encoded or not, is the same one);
;   - whitespace around the reference is no part of it (appendix C).
; A scheme goes out in lower case (3.1: "should only produce lowercase scheme names"); nothing else is normalized.
;
; URIs are public: nothing here is constant time. Not a hot path (once a redirect): scalar code, no tiers.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "semantics/resolve.inc"

section .rodata
hexadecimal:    db "0123456789ABCDEF"           ; an escape's digits go out in upper case (RFC 3986 2.1)

section .text

; -----------------------------------------------------------------------------
; int64_t httpasm_uri_resolve(uint8_t *out, size_t capacity, const uint8_t *base, size_t base_length,
;                             const uint8_t *reference, size_t reference_length)
;   reference[0..reference_length) resolved against base[0..base_length) into out (httpasm.h). Returns the result's octets; -1
;   when the reference has no scheme and the base none either (nothing to resolve against), or a text passes 4 GiB; -2 when
;   the room is less than HTTPASM_URI_ROOM of the two lengths, whatever the result would have needed.
;   In: rdi, rsi, rdx, rcx, r8, r9. Clobbers the caller-saved registers. Reads the two texts only.
; -----------------------------------------------------------------------------
global httpasm_uri_resolve:function (httpasm_uri_resolve.end - httpasm_uri_resolve)
align 16
httpasm_uri_resolve:
    mov     rax, rcx
    or      rax, r9
    shr     rax, 32
    jnz     .no_uri                         ; (so that three times their sum cannot wrap)
    lea     rax, [rcx + r9]
    lea     rax, [rax + rax * 2 + URI_ROOM_BASE]
    cmp     rsi, rax
    jb      .no_room
    sub     rsp, uri_written_size + 8
    mov     rsi, rdx
    mov     rdx, rcx
    mov     rcx, r8
    mov     r8, r9
    mov     r9, rsp                         ; the parts it is made of, which this caller does not hear
    xor     eax, eax
    call    ha_uri_resolve
    add     rsp, uri_written_size + 8
    ret
.no_uri:
    mov     rax, -1
    ret
.no_room:
    mov     rax, -2
    ret
.end:

; -----------------------------------------------------------------------------
; ha_uri_split: where a URI reference's parts lie (RFC 3986 appendix B's expression, read left to right), whitespace at its ends
;   left out. Only delimiters are looked for: what stands between them is judged by who writes it or connects to it.
;   In: rdi = the text, rsi = its octets, rdx = struc uri_parts, ecx = .http for a reference without a scheme (its base's).
;   Out: the record. Clobbers rax, rcx, rdi, r8-r11.
; -----------------------------------------------------------------------------
global ha_uri_split:function hidden (ha_uri_split.end - ha_uri_split)
align 16
ha_uri_split:
    lea     r8, [rdi + rsi]                 ; its end
    lea     r9, [rel ha_char_class]
.lead:
    cmp     rdi, r8
    jae     .trimmed
    movzx   eax, byte [rdi]
    test    byte [r9 + rax], HA_CC_WS
    jz      .trail
    inc     rdi
    jmp     .lead
.trail:
    movzx   eax, byte [r8 - 1]
    test    byte [r9 + rax], HA_CC_WS
    jz      .trimmed
    dec     r8                              ; (it stops at the octet .lead stopped at, at the latest)
    jmp     .trail
.trimmed:
    xor     eax, eax
    mov     [rdx + uri_parts.text], rdi
    mov     [rdx + uri_parts.scheme], rax
    mov     [rdx + uri_parts.http], rcx
    mov     [rdx + uri_parts.authority], rax
    mov     [rdx + uri_parts.query], rax
    mov     [rdx + uri_parts.fragment], rax
    ; The fragment first: whatever else it holds, the first "#" ends all the other parts. Then the query, behind the first "?".
    mov     r10, rdi
.hash:
    cmp     r10, r8
    jae     .no_fragment
    cmp     byte [r10], '#'
    je      .fragment
    inc     r10
    jmp     .hash
.fragment:
    lea     rax, [r10 + 1]
    mov     [rdx + uri_parts.fragment], rax
    mov     [rdx + uri_parts.fragment_end], r8
    mov     r8, r10
.no_fragment:
    mov     r10, rdi
.question:
    cmp     r10, r8
    jae     .no_query
    cmp     byte [r10], '?'
    je      .query
    inc     r10
    jmp     .question
.query:
    lea     rax, [r10 + 1]
    mov     [rdx + uri_parts.query], rax
    mov     [rdx + uri_parts.query_end], r8
    mov     r8, r10
.no_query:
    mov     [rdx + uri_parts.path_end], r8
    ; scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ), and the ":" that makes it one: "1a:b" and ":x" are paths.
    cmp     rdi, r8
    jae     .hierarchy
    movzx   eax, byte [rdi]
    test    byte [r9 + rax], HA_CC_ALPHA
    jz      .hierarchy
    mov     r10, rdi
.scheme:
    inc     r10
    cmp     r10, r8
    jae     .hierarchy
    movzx   eax, byte [r10]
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
    jmp     .hierarchy
.scheme_end:
    mov     rax, r10
    sub     rax, rdi
    mov     [rdx + uri_parts.scheme], rax
    ; http or https, whatever its letters' case (0x20 set makes no other octet a letter of theirs).
    xor     ecx, ecx
    cmp     rax, 4
    jb      .known
    mov     r11d, [rdi]
    or      r11d, 0x20202020
    cmp     r11d, 'http'
    jne     .known
    cmp     rax, 4
    je      .http
    cmp     rax, 5
    jne     .known
    movzx   r11d, byte [rdi + 4]
    or      r11d, 0x20
    cmp     r11d, 's'
    jne     .known
.http:
    mov     ecx, 1
.known:
    mov     [rdx + uri_parts.http], rcx
    lea     rdi, [r10 + 1]
.hierarchy:
    ; "//" authority path-abempty, or a path alone.
    lea     rax, [rdi + 2]
    cmp     rax, r8
    ja      .path
    movzx   eax, byte [rdi]
    HA_URI_SLASH eax, rcx, .path
    movzx   eax, byte [rdi + 1]
    HA_URI_SLASH eax, rcx, .path
    add     rdi, 2
    mov     [rdx + uri_parts.authority], rdi
.authority:
    cmp     rdi, r8
    jae     .authority_end
    movzx   eax, byte [rdi]
    HA_URI_SLASH eax, rcx, .authority_next
.authority_end:
    mov     [rdx + uri_parts.authority_end], rdi
.path:
    mov     [rdx + uri_parts.path], rdi
    ret
.authority_next:
    inc     rdi
    jmp     .authority
.end:

; -----------------------------------------------------------------------------
; ha_uri_resolve: httpasm_uri_resolve's work, for a caller that wants to know what the result is made of.
;   In: rdi = out, with room for HTTPASM_URI_ROOM octets, rsi = the base, rdx = its octets, rcx = the reference, r8 = its octets
;   (each under 4 GiB), r9 = struc uri_written, eax = URI_FRAGMENT and URI_NO_USERINFO, or 0. The room overlaps neither text.
;   Out: rax = the result's octets and the record, or -1 (no scheme in either). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
UR_BASE     equ 0                           ; struc uri_parts, each
UR_REF      equ UR_BASE + uri_parts_size
UR_TEXT     equ UR_REF + uri_parts_size     ; the reference as it was given, over the base's split
UR_OCTETS   equ UR_TEXT + 8
UR_FLAGS    equ UR_OCTETS + 8
UR_FRAME    equ UR_FLAGS + 8                ; (8 mod 16 or not: nothing called here needs rsp aligned)
global ha_uri_resolve:function hidden (ha_uri_resolve.end - ha_uri_resolve)
align 16
ha_uri_resolve:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, UR_FRAME
    mov     rbx, rdi                        ; the result's first octet
    mov     rbp, r9
    mov     [rsp + UR_TEXT], rcx
    mov     [rsp + UR_OCTETS], r8
    mov     [rsp + UR_FLAGS], rax
    lea     r14, [rel ha_char_class]
    lea     r15, [rel ha_hex_value]
    mov     rdi, rsi
    mov     rsi, rdx
    lea     rdx, [rsp + UR_BASE]
    xor     ecx, ecx
    call    ha_uri_split
    mov     rdi, [rsp + UR_TEXT]
    mov     rsi, [rsp + UR_OCTETS]
    lea     rdx, [rsp + UR_REF]
    mov     rcx, [rsp + UR_BASE + uri_parts.http]
    call    ha_uri_split
    mov     rdi, rbx
    ; ---- T.scheme and where T.authority comes from: r12 the text with the scheme, r13 the one with the authority
    lea     r12, [rsp + UR_REF]
    mov     r13, r12
    mov     rcx, [r12 + uri_parts.scheme]
    test    rcx, rcx
    jz      .relative
    ; "http:g" on an http base is "g": the scheme passed over when it is the base's and names no authority. "http" and "https"
    ; differ in their length, so that two of http's with schemes of one length have the same one.
    cmp     qword [r12 + uri_parts.http], 0
    je      .scheme
    cmp     qword [r12 + uri_parts.authority], 0
    jne     .scheme
    cmp     qword [rsp + UR_BASE + uri_parts.http], 0
    je      .scheme
    cmp     rcx, [rsp + UR_BASE + uri_parts.scheme]
    jne     .scheme
    mov     qword [r12 + uri_parts.scheme], 0
.relative:
    lea     r12, [rsp + UR_BASE]
    cmp     qword [r12 + uri_parts.scheme], 0
    je      .no_scheme
    cmp     qword [r13 + uri_parts.authority], 0
    cmove   r13, r12
.scheme:
    mov     rsi, [r12 + uri_parts.text]
    mov     rcx, [r12 + uri_parts.scheme]
    mov     [rbp + uri_written.scheme], rcx
.scheme_octet:
    movzx   eax, byte [rsi]
    or      eax, 0x20                       ; (a digit, "+", "-" and "." have the bit)
    mov     [rdi], al
    inc     rsi
    inc     rdi
    dec     rcx
    jnz     .scheme_octet
    mov     byte [rdi], ':'
    inc     rdi
    ; ---- "//" and the authority, when the text it comes from has one
    xor     eax, eax
    mov     rsi, [r13 + uri_parts.authority]
    test    rsi, rsi
    jz      .authority_done
    mov     word [rdi], '//'
    add     rdi, 2
    mov     r10, [r13 + uri_parts.authority_end]
    ; A redirect takes the base's host and port, never its user: "MUST NOT generate the userinfo subcomponent" (RFC 9110 4.2.4).
    ; The last "@" ends it: an earlier one, which should have been encoded, is the user's (as httpasm_uri_equal reads it).
    lea     rcx, [rsp + UR_BASE]
    cmp     r13, rcx
    jne     .authority
    test    dword [rsp + UR_FLAGS], URI_NO_USERINFO
    jz      .authority
    mov     rcx, rsi
.user:
    cmp     rcx, r10
    jae     .authority
    cmp     byte [rcx], '@'
    lea     rcx, [rcx + 1]
    cmove   rsi, rcx
    jmp     .user
.authority:
    mov     rax, rdi
    sub     rax, rbx
    mov     [rbp + uri_written.authority], rax
    mov     r8d, 256                        ; (no octet more than the class)
    call    uri_copy
    jmp     .path
.authority_done:
    mov     [rbp + uri_written.authority], rax
    ; ---- the path (5.2.2's cases)
.path:
    mov     rax, rdi
    sub     rax, rbx
    mov     [rbp + uri_written.path], rax
    mov     r9, rdi                         ; the path's first octet, for the segments that ".." takes away
    lea     r12, [rsp + UR_REF]
    mov     rsi, [r12 + uri_parts.path]
    mov     rdx, [r12 + uri_parts.path_end]
    mov     r13, [r12 + uri_parts.query]    ; T.query: the reference's (its end beside it), or 0
    mov     rax, [r12 + uri_parts.query_end]
    mov     [rsp + UR_TEXT], rax
    xor     r11d, r11d                      ; dot segments go
    cmp     qword [r12 + uri_parts.scheme], 0
    jne     .segments
    cmp     qword [r12 + uri_parts.authority], 0
    jne     .segments
    cmp     rsi, rdx
    je      .same_document
    movzx   eax, byte [rsi]
    HA_URI_SLASH eax, qword [r12 + uri_parts.http], .merge
    jmp     .segments
.same_document:
    ; An empty path is the base's, taken as it is (5.2.2), and so is the query when the reference has none.
    lea     r12, [rsp + UR_BASE]
    mov     rsi, [r12 + uri_parts.path]
    mov     rdx, [r12 + uri_parts.path_end]
    mov     r11d, 1
    test    r13, r13
    jnz     .segments
    mov     r13, [r12 + uri_parts.query]
    mov     rax, [r12 + uri_parts.query_end]
    mov     [rsp + UR_TEXT], rax
    jmp     .segments
.merge:
    ; 5.2.3: all of the base's path but its last segment, then the reference's - or "/" and that, under an authority without a path.
    lea     r12, [rsp + UR_BASE]
    mov     rsi, [r12 + uri_parts.path]
    mov     rdx, [r12 + uri_parts.path_end]
    cmp     rsi, rdx
    jne     .last_slash
    cmp     qword [r12 + uri_parts.authority], 0
    je      .merged
    mov     byte [rdi], '/'
    inc     rdi
    jmp     .merged
.last_slash:
    movzx   eax, byte [rdx - 1]
    HA_URI_SLASH eax, qword [r12 + uri_parts.http], .not_yet
    call    uri_segments                    ; (it ends in a "/": the reference's first segment follows)
    jmp     .merged
.not_yet:
    dec     rdx
    cmp     rdx, rsi
    ja      .last_slash                     ; no "/" at all: nothing of the base's path stays
.merged:
    lea     r12, [rsp + UR_REF]
    mov     rsi, [r12 + uri_parts.path]
    mov     rdx, [r12 + uri_parts.path_end]
.segments:
    call    uri_segments
    ; Without an authority a path that begins with "//" would be read back as one (3.3 forbids it): "/." goes before it, a segment
    ; that says nothing, as the browsers write such a URI.
    cmp     qword [rbp + uri_written.authority], 0
    jne     .query
    lea     rax, [r9 + 2]
    cmp     rax, rdi
    ja      .query
    cmp     word [r9], '//'
    jne     .query
    mov     rsi, rdi
.make_room:
    dec     rsi
    mov     al, [rsi]
    mov     [rsi + 2], al
    cmp     rsi, r9
    ja      .make_room
    mov     word [r9], '/.'
    add     rdi, 2
.query:
    ; ---- "?" and "#" with what follows them, when they are there
    xor     eax, eax
    test    r13, r13
    jz      .query_done
    mov     byte [rdi], '?'
    inc     rdi
    mov     rsi, r13
    mov     r10, [rsp + UR_TEXT]
    mov     r8d, 256
    mov     r13, rdi
    call    uri_copy
    mov     rax, r13
    sub     rax, rbx
.query_done:
    mov     [rbp + uri_written.query], rax
    lea     r12, [rsp + UR_REF]
    mov     rsi, [r12 + uri_parts.fragment]
    test    rsi, rsi
    jnz     .fragment
    test    dword [rsp + UR_FLAGS], URI_FRAGMENT
    jz      .fragment_done
    lea     r12, [rsp + UR_BASE]
    mov     rsi, [r12 + uri_parts.fragment]
    test    rsi, rsi
    jz      .fragment_done
.fragment:
    mov     byte [rdi], '#'
    inc     rdi
    mov     r10, [r12 + uri_parts.fragment_end]
    mov     r8d, '#'                        ; one more "#" is the fragment's own
    mov     r13, rdi
    call    uri_copy
    sub     r13, rbx
    mov     rsi, r13
.fragment_done:
    mov     [rbp + uri_written.fragment], rsi
    mov     rax, rdi
    sub     rax, rbx
    mov     [rbp + uri_written.length], rax
    jmp     .out
.no_scheme:
    mov     rax, -1
.out:
    add     rsp, UR_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; uri_copy: [rsi, r10) to rdi, what no URI holds percent-encoded. An octet that stands goes as it is: unreserved, sub-delims, the
;   gen-delims - whether they delimit there or not -, and the one in r8d (256: none). "%" and two HEXDIG go as they are too, in
;   the case they came in.
;   In: r14 = ha_char_class, r15 = ha_hex_value. Out: rdi past what was written, rsi = r10. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
align 16
uri_copy:
.octet:
    cmp     rsi, r10
    jae     .out
    movzx   eax, byte [rsi]
    inc     rsi
    test    byte [r14 + rax], HA_CC_TARGET
    jz      .other
    cmp     al, '%'
    je      .percent
.plain:
    mov     [rdi], al
    inc     rdi
    jmp     .octet
.percent:
    lea     rcx, [rsi + 2]
    cmp     rcx, r10
    ja      .encode
    movzx   ecx, byte [rsi]
    cmp     byte [r15 + rcx], 0xFF
    je      .encode
    movzx   ecx, byte [rsi + 1]
    cmp     byte [r15 + rcx], 0xFF
    jne     .plain                          ; (its digits are the next two octets, plain ones)
    jmp     .encode
.other:
    cmp     eax, r8d
    je      .plain
.encode:
    mov     byte [rdi], '%'
    mov     ecx, eax
    shr     ecx, 4
    push    rdx
    lea     rdx, [rel hexadecimal]
    mov     cl, [rdx + rcx]
    mov     [rdi + 1], cl
    and     eax, 15
    mov     al, [rdx + rax]
    mov     [rdi + 2], al
    pop     rdx
    add     rdi, 3
    jmp     .octet
.out:
    ret

; -----------------------------------------------------------------------------
; uri_segments: the segments of [rsi, rdx) added to the path that starts at r9 and ends at rdi, its dot segments removed on the
;   way (RFC 3986 5.2.4) unless r11d is 1. The RFC's two buffers are one here: what is written ends in a "/" whenever a segment
;   begins (or is empty, before a path's first one), so that "." is a segment not written, and ".." takes back the one before it.
;   For 5.2.4's own corners that comes to the same: "/.." leaves "/"; "../g" and "./g" at a path's start leave "g" (its step
;   2A), "." and ".." alone nothing (2D); and "a/../g" leaves "/g", since the removed "a" has no "/" before it (2C).
;   In: r12 = struc uri_parts (its .http), r14, r15 as uri_copy. Out: rdi. Clobbers rax, rcx, rsi, r8, r10.
; -----------------------------------------------------------------------------
align 16
uri_segments:
.segment:
    mov     r10, rsi
.scan:
    cmp     r10, rdx
    jae     .found
    movzx   eax, byte [r10]
    HA_URI_SLASH eax, qword [r12 + uri_parts.http], .scan_next
    jmp     .found
.scan_next:
    inc     r10
    jmp     .scan
.found:
    ; [rsi, r10): how many dots, each "." or "%2e" (ecx), when it is nothing else
    xor     ecx, ecx
    test    r11d, r11d
    jnz     .name
    mov     r8, rsi
.dot:
    cmp     r8, r10
    jae     .counted
    cmp     byte [r8], '.'
    je      .one
    lea     rax, [r8 + 3]
    cmp     rax, r10
    ja      .name
    cmp     word [r8], '%2'
    jne     .name
    movzx   eax, byte [r8 + 2]
    or      eax, 0x20
    cmp     eax, 'e'
    jne     .name
    add     r8, 2
.one:
    inc     r8
    inc     ecx
    cmp     ecx, 2
    jbe     .dot                            ; (a third: "..." is a name)
    jmp     .name
.counted:
    dec     ecx
    js      .name                           ; none: an empty segment, which stays
    jz      .next                           ; ".": not written
    ; "..": back to the "/" before the last segment
    cmp     rdi, r9
    je      .next                           ; (nothing before it)
    lea     rax, [rdi - 1]                  ; the "/" that ends what is written
.back:
    cmp     rax, r9
    je      .root
    dec     rax
    cmp     byte [rax], '/'
    jne     .back
    lea     rdi, [rax + 1]
    jmp     .next
.root:
    mov     byte [r9], '/'
    lea     rdi, [r9 + 1]
    jmp     .next
.name:
    mov     r8d, 256
    call    uri_copy
    cmp     r10, rdx
    jae     .out
    mov     byte [rdi], '/'                 ; (a "\" that ended it goes as what it stands for)
    inc     rdi
    lea     rsi, [r10 + 1]
    jmp     .segment
.next:
    lea     rsi, [r10 + 1]
    cmp     r10, rdx
    jb      .segment
.out:
    ret
