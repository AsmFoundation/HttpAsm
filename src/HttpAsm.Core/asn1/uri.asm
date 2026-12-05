; =============================================================================
; asn1/uri.asm - two URIs compared as RFC 5280 7.4 has a certificate's URIs compared (M3 step
; 10a): what revocation meets a CRL's issuing distribution point by (asn1/revocation.asm's
; rv_gn_equal), and httpasm_uri_equal for callers that compare a certificate's URIs too.
;
; RFC 5280 7.4 has URIs prepared before they are compared, by "a combination of the syntax-based
; and scheme-based normalization techniques described in [RFC3987]": (1) an IRI's IDNs to ACE
; (7.2), (2) the scheme and the host in lower case (RFC 3987 5.3.2.1), (3) percent-encoding
; normalization (5.3.2.3), (4) path segment normalization (5.3.2.4), (5) scheme-based
; normalization (5.3.3) for the schemes 7.4 names - ldap, http, https and ftp. Before step 10a
; the comparison folded the scheme's and the host's case alone (steps 3 to 5 missing). Here every
; step is done, part by part, each URI read where it lies - nothing copied, nothing allocated, a
; frame of where each part starts and ends:
;   - the scheme: ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) before the first ':' (RFC 3986 3.1),
;     compared without regard to ASCII case. A URI without one is no URI this can prepare (a
;     relative reference, or text): it is compared octet for octet;
;   - the authority ("//" after the scheme, to '/', '?', '#' or the end): in both or in neither.
;     Its userinfo (to the last '@') exactly; its host (an IP literal "[...]" whole, else to the
;     port's ':') without regard to ASCII case, an IPv6 literal's hex digits too; its port, for
;     the four schemes, a number - the scheme's default (80, 443, 21, 389) when it is empty or
;     absent (RFC 3986 6.2.3), "080" the same as "80"; for another scheme, or a port of anything
;     but digits or past 2^32 - 1, its octets exactly, the ':' in both or in neither (6.2.3 keeps
;     an empty component's delimiter unless the scheme licenses its removal);
;   - the path: for the four schemes with an authority, an empty path is "/" (6.2.3). A path from
;     "/" is compared segment by segment from its end, its dot segments removed (RFC 3986 5.2.4,
;     read backwards: a ".." skips the next segment kept, a "." vanishes, and a final "." or ".."
;     leaves the path ending in "/" - the same path the RFC's stack makes, its pops this count's
;     skips); a path that is not from "/" (no authority, rootless) is compared whole. The two
;     paths must agree on which kind they are;
;   - the query and the fragment: in both or in neither, compared exactly.
; Every comparison is of percent-normalized characters (RFC 3986 2.3, 6.2.2.2): "%XX" of an
; unreserved character (ALPHA, DIGIT, "-", ".", "_", "~") is that character - so "%2E" is a "."
; and "%2E%2E" a ".." segment -, any other "%XX" stands for its octet whatever its hex digits'
; case (never for the character it encodes: "%2F" is no '/', it delimits nothing), and a '%'
; without two hex digits after it is a '%'. Step 1 has nothing to do here: a GeneralName's
; uniformResourceIdentifier is an IA5String, which the reader holds to ASCII, so no U-label can be
; in one (an IRI's mapping, RFC 3987 3.1, was its CA's).
;
; URIs are public: nothing here is constant time. Not a hot path (a CRL's scope is met once per
; distribution point it might serve): scalar code, a character at a time, no tiers.
; =============================================================================
default rel
%include "httpasm_core.inc"

; A URI's parts (uri_parse): offsets into it; -1 marks a part it does not have.
UP_PTR          equ 0                       ; the URI
UP_LEN          equ 8                       ; its octets
UP_SCHEME       equ 16                      ; the scheme's ':' (so its length), or -1: no scheme
UP_DEFAULT      equ 24                      ; the scheme's default port (7.4's four), or 0: another
UP_AUTH         equ 32                      ; the authority's start (after "//"), or -1: none
UP_USER         equ 40                      ; the userinfo's '@' (it ends there), or -1: none
UP_HOST         equ 48                      ; the host's start
UP_HOST_END     equ 56                      ; its end
UP_PORT         equ 64                      ; the port's start (after its ':'), or -1: no ':'; it
                                            ; ends at the authority's end, UP_PATH
UP_PATH         equ 72                      ; the path's start (the authority's end when there is one)
UP_PATH_END     equ 80                      ; its end
UP_QUERY        equ 88                      ; the query's start (after '?'), or -1: none
UP_QUERY_END    equ 96                      ; its end (the path's end when there is none)
UP_FRAG         equ 104                     ; the fragment's start (after '#'), or -1: none; it
                                            ; runs to the URI's end
UP_SIZE         equ 112

; A path's range as compared (uri_path_range): the empty path of the four schemes is uri_slash.
PR_BASE         equ 0                       ; the octets the offsets index (the URI, or uri_slash)
PR_START        equ 8
PR_END          equ 16
PR_SIZE         equ 24

; A rooted path's segments from its end (uri_segment).
SI_POS          equ 0                       ; where the next segment ends (the '/' before it taken)
SI_SKIP         equ 8                       ; segments the ".."s met so far still remove
SI_LAST         equ 16                      ; 1 until the path's last segment was taken
SI_SIZE         equ 24

; httpasm_uri_equal's frame (rbx): both URIs' parts, their paths' ranges and segment iterators.
UE_A            equ 0
UE_B            equ UE_A + UP_SIZE
UE_PATH_A       equ UE_B + UP_SIZE
UE_PATH_B       equ UE_PATH_A + PR_SIZE
UE_SEG_A        equ UE_PATH_B + PR_SIZE
UE_SEG_B        equ UE_SEG_A + SI_SIZE
UE_FRAME        equ UE_SEG_B + SI_SIZE + 8  ; (+ 8: with the six pushes and the return address,
                                            ; rsp is 16-aligned at the calls)

; URI_PCT2E reg: ZF set when the three octets at [reg] are "%2E" (its 'E' in either case: a '.'
; once percent-normalized), clear otherwise. The caller knows the three octets are there.
; Clobbers r11d.
%macro URI_PCT2E 1
    movzx   r11d, word [%1]
    cmp     r11d, '%2'
    jne     %%out
    movzx   r11d, byte [%1 + 2]
    or      r11d, 0x20
    cmp     r11d, 'e'
%%out:
%endmacro

section .rodata
uri_slash:      db '/'                      ; the path an empty one of 7.4's four schemes is

section .text

; -----------------------------------------------------------------------------
; int httpasm_uri_equal(const uint8_t *a, size_t a_length, const uint8_t *b, size_t b_length)
;   1 when a[0..a_length) and b[0..b_length) are the same URI once RFC 5280 7.4 prepared them
;   (this file's header), else 0. A pointer may be NULL with a length of 0: an empty URI, which
;   has no scheme and so equals an empty URI alone. Reads nothing past either URI. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_uri_equal:function (httpasm_uri_equal.end - httpasm_uri_equal)
align 16
httpasm_uri_equal:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, UE_FRAME
    mov     rbx, rsp
    mov     r12, rdx                        ; b, kept across a's parse
    mov     r13, rcx
    lea     rdx, [rbx + UE_A]
    call    uri_parse                       ; a: rdi, rsi as given
    mov     rdi, r12
    mov     rsi, r13
    lea     rdx, [rbx + UE_B]
    call    uri_parse
    ; a URI without a scheme is no URI 7.4 prepares: the two compared octet for octet
    mov     rax, [rbx + UE_A + UP_SCHEME]
    mov     rcx, [rbx + UE_B + UP_SCHEME]
    test    rax, rax
    js      .octets
    test    rcx, rcx
    js      .octets
    ; the scheme: the same length, without regard to case (its characters hold no '%')
    cmp     rax, rcx
    jne     .no
    mov     rdi, [rbx + UE_A + UP_PTR]
    xor     esi, esi
    mov     rdx, rax
    mov     rcx, [rbx + UE_B + UP_PTR]
    xor     r8d, r8d
    mov     r9, rax
    mov     r10d, 1
    call    uri_tokens
    test    eax, eax
    jz      .no
    ; the authority: in both or in neither (-1 against an offset: the sign bits differ)
    mov     rax, [rbx + UE_A + UP_AUTH]
    mov     rcx, [rbx + UE_B + UP_AUTH]
    mov     rdx, rax
    xor     rdx, rcx
    js      .no
    test    rax, rax
    js      .path                           ; neither has one
    ; the userinfo: in both or in neither, compared exactly (it names an account: its case counts)
    mov     rax, [rbx + UE_A + UP_USER]
    mov     r9, [rbx + UE_B + UP_USER]
    mov     rdx, rax
    xor     rdx, r9
    js      .no
    test    rax, rax
    js      .host
    mov     rdi, [rbx + UE_A + UP_PTR]
    mov     rsi, [rbx + UE_A + UP_AUTH]
    mov     rdx, rax                        ; to a's '@'
    mov     rcx, [rbx + UE_B + UP_PTR]
    mov     r8, [rbx + UE_B + UP_AUTH]      ; (r9: to b's '@')
    xor     r10d, r10d
    call    uri_tokens
    test    eax, eax
    jz      .no
.host:
    mov     rdi, [rbx + UE_A + UP_PTR]
    mov     rsi, [rbx + UE_A + UP_HOST]
    mov     rdx, [rbx + UE_A + UP_HOST_END]
    mov     rcx, [rbx + UE_B + UP_PTR]
    mov     r8, [rbx + UE_B + UP_HOST]
    mov     r9, [rbx + UE_B + UP_HOST_END]
    mov     r10d, 1                         ; without regard to case (RFC 3987 5.3.2.1)
    call    uri_tokens
    test    eax, eax
    jz      .no
    ; the port: a number for 7.4's four schemes (both URIs' scheme, which compared equal)
    cmp     qword [rbx + UE_A + UP_DEFAULT], 0
    je      .port_octets
    lea     rdi, [rbx + UE_A]
    call    uri_port
    mov     r14, rax
    lea     rdi, [rbx + UE_B]
    call    uri_port
    test    r14, r14
    js      .port_octets                    ; not a number: its octets, as another scheme's
    test    rax, rax
    js      .port_octets
    cmp     rax, r14
    jne     .no
    jmp     .path
.port_octets:
    mov     rsi, [rbx + UE_A + UP_PORT]
    mov     r8, [rbx + UE_B + UP_PORT]
    mov     rdx, rsi
    xor     rdx, r8
    js      .no                             ; a ':' in one alone
    test    rsi, rsi
    js      .path
    mov     rdi, [rbx + UE_A + UP_PTR]
    mov     rdx, [rbx + UE_A + UP_PATH]     ; (the port ends where the authority does)
    mov     rcx, [rbx + UE_B + UP_PTR]
    mov     r9, [rbx + UE_B + UP_PATH]
    xor     r10d, r10d
    call    uri_tokens
    test    eax, eax
    jz      .no
.path:
    lea     rdi, [rbx + UE_A]
    lea     rsi, [rbx + UE_PATH_A]
    call    uri_path_range
    lea     rdi, [rbx + UE_B]
    lea     rsi, [rbx + UE_PATH_B]
    call    uri_path_range
    ; from "/" in both, or in neither: a rooted path never equals a rootless one
    lea     rdi, [rbx + UE_PATH_A]
    call    uri_rooted
    mov     r14d, eax
    lea     rdi, [rbx + UE_PATH_B]
    call    uri_rooted
    cmp     eax, r14d
    jne     .no
    test    eax, eax
    jnz     .segments
    ; rootless or empty paths (no dot segment is removed from them): whole, exactly
    mov     rdi, [rbx + UE_PATH_A + PR_BASE]
    mov     rsi, [rbx + UE_PATH_A + PR_START]
    mov     rdx, [rbx + UE_PATH_A + PR_END]
    mov     rcx, [rbx + UE_PATH_B + PR_BASE]
    mov     r8, [rbx + UE_PATH_B + PR_START]
    mov     r9, [rbx + UE_PATH_B + PR_END]
    xor     r10d, r10d
    call    uri_tokens
    test    eax, eax
    jz      .no
    jmp     .query
.segments:
    ; segment against segment from the paths' ends, dot segments removed, each exactly
    mov     rax, [rbx + UE_PATH_A + PR_END]
    mov     [rbx + UE_SEG_A + SI_POS], rax
    mov     rax, [rbx + UE_PATH_B + PR_END]
    mov     [rbx + UE_SEG_B + SI_POS], rax
    xor     eax, eax
    mov     [rbx + UE_SEG_A + SI_SKIP], rax
    mov     [rbx + UE_SEG_B + SI_SKIP], rax
    inc     eax
    mov     [rbx + UE_SEG_A + SI_LAST], rax
    mov     [rbx + UE_SEG_B + SI_LAST], rax
.segment:
    lea     rdi, [rbx + UE_PATH_A]
    lea     rsi, [rbx + UE_SEG_A]
    call    uri_segment
    setc    r14b                            ; a's path ended
    mov     r12, rax                        ; a's segment
    mov     r13, rdx
    lea     rdi, [rbx + UE_PATH_B]
    lea     rsi, [rbx + UE_SEG_B]
    call    uri_segment
    setc    cl
    cmp     cl, r14b
    jne     .no                             ; one path has a segment more
    test    cl, cl
    jnz     .query                          ; both ended together: the paths are the same
    mov     r8, rax
    mov     r9, rdx
    mov     rdi, [rbx + UE_PATH_A + PR_BASE]
    mov     rsi, r12
    mov     rdx, r13
    mov     rcx, [rbx + UE_PATH_B + PR_BASE]
    xor     r10d, r10d
    call    uri_tokens
    test    eax, eax
    jz      .no
    jmp     .segment
.query:
    mov     rsi, [rbx + UE_A + UP_QUERY]
    mov     r8, [rbx + UE_B + UP_QUERY]
    mov     rdx, rsi
    xor     rdx, r8
    js      .no                             ; a '?' in one alone (an empty query is no absent one)
    test    rsi, rsi
    js      .fragment
    mov     rdi, [rbx + UE_A + UP_PTR]
    mov     rdx, [rbx + UE_A + UP_QUERY_END]
    mov     rcx, [rbx + UE_B + UP_PTR]
    mov     r9, [rbx + UE_B + UP_QUERY_END]
    xor     r10d, r10d
    call    uri_tokens
    test    eax, eax
    jz      .no
.fragment:
    mov     rsi, [rbx + UE_A + UP_FRAG]
    mov     r8, [rbx + UE_B + UP_FRAG]
    mov     rdx, rsi
    xor     rdx, r8
    js      .no
    test    rsi, rsi
    js      .yes
    mov     rdi, [rbx + UE_A + UP_PTR]
    mov     rdx, [rbx + UE_A + UP_LEN]
    mov     rcx, [rbx + UE_B + UP_PTR]
    mov     r9, [rbx + UE_B + UP_LEN]
    xor     r10d, r10d
    call    uri_tokens
    jmp     .out                            ; (eax: the fragments' answer is the URIs')
.octets:
    xor     eax, eax
    mov     rcx, [rbx + UE_A + UP_LEN]
    cmp     rcx, [rbx + UE_B + UP_LEN]
    jne     .out
    mov     rsi, [rbx + UE_A + UP_PTR]
    mov     rdi, [rbx + UE_B + UP_PTR]
    repe    cmpsb                           ; (no octets: no comparison, ZF still the lengths')
    jne     .out
.yes:
    mov     eax, 1
    jmp     .out
.no:
    xor     eax, eax
.out:
    add     rsp, UE_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; uri_parse: rdi = a URI, rsi = its octets, rdx = a record (UP_SIZE octets) -> the record holds
;   where the URI's parts lie (RFC 3986 3's generic syntax, read leniently: its delimiters found,
;   the parts never judged further - a part of any octets compares as those octets) and the
;   scheme's default port when it is one 7.4 names. A URI whose scheme is not RFC 3986 3.1's -
;   no ':', or a first character no letter, or another before the ':' that ALPHA, DIGIT, '+',
;   '-' or '.' is not - keeps UP_SCHEME -1, and nothing else is read. Clobbers rax, rcx,
;   r8-r11 and the flags.
; -----------------------------------------------------------------------------
align 16
uri_parse:
    mov     [rdx + UP_PTR], rdi
    mov     [rdx + UP_LEN], rsi
    mov     rax, -1
    mov     [rdx + UP_SCHEME], rax
    mov     [rdx + UP_AUTH], rax
    mov     [rdx + UP_USER], rax
    mov     [rdx + UP_PORT], rax
    mov     [rdx + UP_QUERY], rax
    mov     [rdx + UP_FRAG], rax
    mov     qword [rdx + UP_DEFAULT], 0
    ; the scheme: a letter, then letters, digits, '+', '-' or '.', up to the first ':'
    test    rsi, rsi
    jz      .done
    movzx   eax, byte [rdi]
    or      eax, 0x20
    sub     eax, 'a'
    cmp     eax, 'z' - 'a'
    ja      .done                           ; not a letter: no scheme
    mov     r8d, 1
.scheme:
    cmp     r8, rsi
    jae     .done                           ; no ':': no scheme
    movzx   eax, byte [rdi + r8]
    cmp     eax, ':'
    je      .scheme_end
    lea     ecx, [rax - '0']
    cmp     ecx, 9
    jbe     .scheme_next
    mov     ecx, eax
    or      ecx, 0x20
    sub     ecx, 'a'
    cmp     ecx, 'z' - 'a'
    jbe     .scheme_next
    cmp     eax, '+'
    je      .scheme_next
    cmp     eax, '-'
    je      .scheme_next
    cmp     eax, '.'
    jne     .done                           ; another character: no scheme
.scheme_next:
    inc     r8
    jmp     .scheme
.scheme_end:
    mov     [rdx + UP_SCHEME], r8
    ; 7.4's four schemes and their default ports. A scheme of 3 octets or more has 4 octets to
    ; read at the URI's start (its ':' among them): one dword, its letters folded by OR 0x20 -
    ; which leaves ':', '+', '-', '.' and the digits as they are (their bit 5 is set already)
    cmp     r8, 3
    jb      .authority
    mov     eax, [rdi]
    or      eax, 0x20202020
    cmp     r8, 3
    jne     .four
    cmp     eax, 'ftp:'
    jne     .authority
    mov     qword [rdx + UP_DEFAULT], 21
    jmp     .authority
.four:
    cmp     r8, 4
    jne     .five
    mov     ecx, 80
    cmp     eax, 'http'
    je      .default
    mov     ecx, 389
    cmp     eax, 'ldap'
    jne     .authority
.default:
    mov     [rdx + UP_DEFAULT], rcx
    jmp     .authority
.five:
    cmp     r8, 5
    jne     .authority
    cmp     eax, 'http'
    jne     .authority
    movzx   ecx, byte [rdi + 4]
    or      ecx, 0x20
    cmp     ecx, 's'
    jne     .authority
    mov     qword [rdx + UP_DEFAULT], 443
.authority:
    lea     r9, [r8 + 1]                    ; after the ':'
    mov     [rdx + UP_PATH], r9             ; (without an authority, the path starts there)
    lea     rax, [r9 + 2]
    cmp     rax, rsi
    ja      .path                           ; not two octets left: no "//"
    cmp     word [rdi + r9], '//'
    jne     .path
    mov     [rdx + UP_AUTH], rax
    mov     r9, rax                         ; its end: the first '/', '?' or '#', or the URI's
    mov     r10, -1                         ; the last '@' met
.auth:
    cmp     r9, rsi
    jae     .auth_end
    movzx   ecx, byte [rdi + r9]
    cmp     ecx, '/'
    je      .auth_end
    cmp     ecx, '?'
    je      .auth_end
    cmp     ecx, '#'
    je      .auth_end
    cmp     ecx, '@'
    jne     .auth_next
    mov     r10, r9
.auth_next:
    inc     r9
    jmp     .auth
.auth_end:
    mov     [rdx + UP_PATH], r9             ; the path starts where the authority ends
    mov     [rdx + UP_USER], r10
    lea     r11, [r10 + 1]                  ; the host: after the '@'
    test    r10, r10
    jns     .host
    mov     r11, rax                        ; (no userinfo: the authority's start)
.host:
    mov     [rdx + UP_HOST], r11
    cmp     r11, r9
    jae     .host_end
    cmp     byte [rdi + r11], '['
    je      .literal
.reg_name:
    ; a reg-name or an IPv4 address: to a ':' (the port) or the authority's end
    cmp     r11, r9
    jae     .host_end
    cmp     byte [rdi + r11], ':'
    je      .port
    inc     r11
    jmp     .reg_name
.literal:
    ; an IP literal: to its ']', which belongs to it; left open, the authority's rest is its
    inc     r11
    cmp     r11, r9
    jae     .host_end
    cmp     byte [rdi + r11], ']'
    jne     .literal
    inc     r11
    cmp     r11, r9
    jae     .host_end
    cmp     byte [rdi + r11], ':'
    je      .port
    mov     r11, r9                         ; something else after the ']': the host's too
.host_end:
    mov     [rdx + UP_HOST_END], r11
    jmp     .path
.port:
    mov     [rdx + UP_HOST_END], r11
    inc     r11
    mov     [rdx + UP_PORT], r11            ; to the authority's end
.path:
    ; the path: to the first '?' or '#', or the URI's end
    mov     r9, [rdx + UP_PATH]
.path_scan:
    cmp     r9, rsi
    jae     .path_end
    movzx   ecx, byte [rdi + r9]
    cmp     ecx, '?'
    je      .path_end
    cmp     ecx, '#'
    je      .path_end
    inc     r9
    jmp     .path_scan
.path_end:
    mov     [rdx + UP_PATH_END], r9
    mov     [rdx + UP_QUERY_END], r9
    cmp     r9, rsi
    jae     .done
    cmp     byte [rdi + r9], '?'
    jne     .fragment                       ; (a '#', the scan's other stop)
    inc     r9
    mov     [rdx + UP_QUERY], r9
.query_scan:
    cmp     r9, rsi
    jae     .query_end
    cmp     byte [rdi + r9], '#'
    je      .query_end
    inc     r9
    jmp     .query_scan
.query_end:
    mov     [rdx + UP_QUERY_END], r9
    cmp     r9, rsi
    jae     .done
.fragment:
    inc     r9                              ; past the '#'
    mov     [rdx + UP_FRAG], r9
.done:
    ret

; -----------------------------------------------------------------------------
; uri_port: rdi = the parts of a URI whose scheme is one of 7.4's four -> rax = its port: the
;   digits' number, or the scheme's default when the port is absent or empty (RFC 3986 6.2.3);
;   -1 when it holds anything but digits or names a number past 2^32 - 1 (compared octet for
;   octet then: no number to normalize). Clobbers rcx, rdx, rsi, r8, r9 and the flags.
; -----------------------------------------------------------------------------
align 16
uri_port:
    mov     rax, [rdi + UP_DEFAULT]
    mov     rcx, [rdi + UP_PORT]
    test    rcx, rcx
    js      .out                            ; no ':': the default
    mov     rdx, [rdi + UP_PATH]            ; the port's end: the authority's
    cmp     rcx, rdx
    je      .out                            ; an empty port: the default
    mov     rsi, [rdi + UP_PTR]
    mov     r8d, -1                         ; 2^32 - 1 (a 32-bit write: zero-extended)
    xor     eax, eax
.digit:
    movzx   r9d, byte [rsi + rcx]
    sub     r9d, '0'
    cmp     r9d, 9
    ja      .octets
    imul    rax, rax, 10                    ; (rax <= 2^32 - 1 here: no overflow)
    add     rax, r9
    cmp     rax, r8
    ja      .octets
    inc     rcx
    cmp     rcx, rdx
    jb      .digit
.out:
    ret
.octets:
    mov     rax, -1
    ret

; -----------------------------------------------------------------------------
; uri_path_range: rdi = a URI's parts, rsi = a range (PR_SIZE octets) -> the range of the path
;   as compared: the URI's own, or "/" (uri_slash) for an empty path of 7.4's four schemes with
;   an authority (RFC 3986 6.2.3: "http://h" is "http://h/"). Clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
align 16
uri_path_range:
    mov     rax, [rdi + UP_PTR]
    mov     rcx, [rdi + UP_PATH]
    mov     rdx, [rdi + UP_PATH_END]
    cmp     rcx, rdx
    jne     .store                          ; not empty: as it is
    cmp     qword [rdi + UP_DEFAULT], 0
    je      .store                          ; another scheme: an empty path stays empty
    cmp     qword [rdi + UP_AUTH], 0
    jl      .store                          ; no authority: nothing to root
    lea     rax, [rel uri_slash]
    xor     ecx, ecx
    mov     edx, 1
.store:
    mov     [rsi + PR_BASE], rax
    mov     [rsi + PR_START], rcx
    mov     [rsi + PR_END], rdx
    ret

; -----------------------------------------------------------------------------
; uri_rooted: rdi = a path's range -> eax 1 when it starts with '/' (dot segments are removed
;   from it), 0 when it is empty or rootless. Clobbers rcx, rdx.
; -----------------------------------------------------------------------------
align 16
uri_rooted:
    xor     eax, eax
    mov     rcx, [rdi + PR_START]
    cmp     rcx, [rdi + PR_END]
    jae     .out
    mov     rdx, [rdi + PR_BASE]
    cmp     byte [rdx + rcx], '/'
    sete    al
.out:
    ret

; -----------------------------------------------------------------------------
; uri_segment: rdi = a rooted path's range, rsi = its iterator (SI_SIZE octets; SI_POS its end,
;   SI_SKIP 0 and SI_LAST 1 to start) -> the path's next segment from its end once RFC 3986
;   5.2.4 removed its dot segments: rax its start, rdx its end, CF clear; CF set when none is
;   left. Read backwards, the removal is a count: a ".." adds one segment to skip, the next
;   segment kept is skipped instead (so "a/b/../.." removes both), a "." vanishes, and a "." or
;   ".." that is the path's last leaves it ending in "/" - returned as an empty segment at its
;   place. Dots are compared percent-normalized: "%2E" is a "." (an unreserved character), so
;   "%2E%2E" is a "..". The path's first octet is a '/', which bounds every scan back.
;   Clobbers rcx, r8-r11 and the flags.
; -----------------------------------------------------------------------------
align 16
uri_segment:
.next:
    mov     rcx, [rsi + SI_POS]
    cmp     rcx, [rdi + PR_START]
    jbe     .none                           ; at the leading '/': no segment left
    mov     r9, [rdi + PR_BASE]
    mov     r10, rcx
.back:
    dec     r10
    cmp     byte [r9 + r10], '/'
    jne     .back                           ; (stops at the leading '/' at the latest)
    mov     [rsi + SI_POS], r10             ; the next segment ends at this '/'
    lea     rax, [r10 + 1]                  ; the segment: [rax, rcx)
    mov     rdx, rcx
    lea     r8, [r9 + rax]                  ; its first octet
    mov     r10, rdx
    sub     r10, rax                        ; its octets
    ; its dot kind once percent-normalized: ecx 0 none, 1 ".", 2 ".."
    xor     ecx, ecx
    cmp     r10, 1
    je      .one
    cmp     r10, 2
    je      .two
    cmp     r10, 3
    je      .three
    cmp     r10, 4
    je      .four
    cmp     r10, 6
    je      .six
    jmp     .kind
.one:                                       ; "."
    cmp     byte [r8], '.'
    jne     .kind
    mov     ecx, 1
    jmp     .kind
.two:                                       ; ".."
    cmp     word [r8], '..'
    jne     .kind
    mov     ecx, 2
    jmp     .kind
.three:                                     ; "%2E"
    URI_PCT2E r8
    jne     .kind
    mov     ecx, 1
    jmp     .kind
.four:                                      ; ".%2E" or "%2E."
    cmp     byte [r8], '.'
    jne     .four_second
    lea     r10, [r8 + 1]
    URI_PCT2E r10
    jne     .kind
    mov     ecx, 2
    jmp     .kind
.four_second:
    cmp     byte [r8 + 3], '.'
    jne     .kind
    URI_PCT2E r8
    jne     .kind
    mov     ecx, 2
    jmp     .kind
.six:                                       ; "%2E%2E"
    URI_PCT2E r8
    jne     .kind
    lea     r10, [r8 + 3]
    URI_PCT2E r10
    jne     .kind
    mov     ecx, 2
.kind:
    mov     r11, [rsi + SI_LAST]            ; (after the macros, which clobber r11d)
    mov     qword [rsi + SI_LAST], 0
    cmp     ecx, 1
    je      .dot
    cmp     ecx, 2
    je      .dot_dot
    ; a segment kept - unless a ".." after it removes it
    cmp     qword [rsi + SI_SKIP], 0
    je      .found
    dec     qword [rsi + SI_SKIP]
    jmp     .next
.dot_dot:
    inc     qword [rsi + SI_SKIP]
.dot:
    test    r11, r11
    jz      .next                           ; inside the path: it leaves nothing
    mov     rax, rdx                        ; the path's last: it ends in "/" - an empty segment
.found:
    clc
    ret
.none:
    stc
    ret

; -----------------------------------------------------------------------------
; uri_tokens: rdi/rsi/rdx = octets, a start and an end; rcx/r8/r9 = others, their start and
;   end; r10d = 1 to compare without regard to ASCII case (a scheme, a host), 0 exactly -> eax
;   1 when the two ranges are the same once percent-normalized (uri_token's), else 0. Clobbers
;   rcx, rdx, rsi, rdi, r8-r11 and the flags (rbx, rbp, r12-r15 kept: pushed).
; -----------------------------------------------------------------------------
align 16
uri_tokens:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rdi                        ; the first range's octets
    mov     r13, rsi                        ; its position
    mov     r14, rdx                        ; its end
    mov     r15, rcx                        ; the second's
    mov     rbx, r8
    mov     rbp, r9
    mov     edi, r10d                       ; case ignored?
.next:
    cmp     r13, r14
    je      .first_ended
    cmp     rbx, rbp
    je      .no                             ; the second ended first
    mov     r8, r12
    mov     r9, r13
    mov     r10, r14
    call    uri_token
    mov     r13, r9
    mov     esi, eax                        ; the first's token
    mov     r8, r15
    mov     r9, rbx
    mov     r10, rbp
    call    uri_token
    mov     rbx, r9
    test    edi, edi
    jz      .compare
    ; ASCII letters folded (a token kept as "%XX" is never a letter: letters are unreserved)
    lea     ecx, [rsi - 'A']
    cmp     ecx, 'Z' - 'A'
    ja      .second_fold
    or      esi, 0x20
.second_fold:
    lea     ecx, [rax - 'A']
    cmp     ecx, 'Z' - 'A'
    ja      .compare
    or      eax, 0x20
.compare:
    cmp     esi, eax
    je      .next
.no:
    xor     eax, eax
    jmp     .out
.first_ended:
    xor     eax, eax
    cmp     rbx, rbp
    sete    al                              ; the same only when the second ended too
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; uri_token: r8 = octets, r9 = a position before r10 = their end -> eax = the percent-normalized
;   token there, r9 past it: an octet; for "%XX" (hex digits of either case) the octet it names
;   when that is unreserved (ALPHA, DIGIT, '-', '.', '_', '~': RFC 3986 2.3 - "%41" is 'A'),
;   else 0x100 + the octet (kept encoded: "%2f" equals "%2F" and never the '/' that delimits);
;   a '%' not followed by two hex digits is the octet '%'. Clobbers ecx, r11 and the flags.
; -----------------------------------------------------------------------------
align 16
uri_token:
    movzx   eax, byte [r8 + r9]
    inc     r9
    cmp     eax, '%'
    jne     .out
    lea     r11, [r9 + 2]
    cmp     r11, r10
    ja      .out                            ; not two octets after it: a '%' alone
    ; the first hex digit's value, in r11d
    movzx   ecx, byte [r8 + r9]
    lea     r11d, [rcx - '0']
    cmp     r11d, 9
    jbe     .first
    or      ecx, 0x20
    lea     r11d, [rcx - 'a']
    cmp     r11d, 'f' - 'a'
    ja      .out                            ; no hex digit: a '%' alone
    add     r11d, 10
.first:
    shl     r11d, 4
    ; the second's, or'ed in
    movzx   ecx, byte [r8 + r9 + 1]
    cmp     ecx, '9'
    ja      .letter
    sub     ecx, '0'
    jb      .out                            ; below '0': no hex digit
    jmp     .value
.letter:
    or      ecx, 0x20
    sub     ecx, 'a'
    cmp     ecx, 'f' - 'a'
    ja      .out
    add     ecx, 10
.value:
    or      r11d, ecx
    add     r9, 2                           ; the triplet taken
    mov     eax, r11d
    ; an unreserved octet stands for itself; any other stays encoded (0x100 above every octet)
    lea     ecx, [rax - '0']
    cmp     ecx, 9
    jbe     .out
    mov     ecx, eax
    or      ecx, 0x20
    sub     ecx, 'a'
    cmp     ecx, 'z' - 'a'
    jbe     .out
    cmp     eax, '-'
    je      .out
    cmp     eax, '.'
    je      .out
    cmp     eax, '_'
    je      .out
    cmp     eax, '~'
    je      .out
    or      eax, 0x100
.out:
    ret
