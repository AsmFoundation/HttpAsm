; =============================================================================
; asn1/identity.asm - service identity (M3 step 6e, RFC 9525): whether an end entity's
; certificate names the service a client meant to reach. httpasm.h documents the contract.
;
; The reference identity is the client's own, built from what it was asked to reach and never
; from the certificate (9525 6.1.1): a DNS-ID - a domain name, compared label by label ignoring
; ASCII case (6.3) - or an IP-ID - an address, compared octet for octet with no network matching
; (6.4). RFC 9110 4.3.4 chooses between them for HTTPS: a literal IP address is an IP-ID, any
; other host a DNS-ID (httpasm_identity_host). The presented identifiers are subjectAltName's
; dNSName and iPAddress entries alone: the subject's common name never (9525 2-9, 2-10; 9110
; 4.3.4: a CN-ID MUST NOT be used), so a certificate without subjectAltName names no service.
;
; Names are RFC 1034 3.5's preferred name syntax as RFC 1123 2.1 relaxes it - labels of letters,
; digits and hyphens, neither starting nor ending with a hyphen, 1 to 63 octets; 253 octets in
; all - with an absolute name's one trailing "." left out, on either side. A reference that is no
; such name is the caller's mistake (-1): an internationalized name's U-labels are the caller's to
; turn into A-labels first (9525 6.3; SNI's HostName is ASCII, RFC 6066 3), and A-labels compare as
; ASCII. A presented dNSName that is no such name matches nothing (6.3-6 for wildcards; the rest by
; RFC 5280 4.2.1.6's syntax).
;
; Wildcards (9525 6.3): "*" as the whole of a presented name's left-most label, once, stands for
; exactly one label of the reference; a "*" anywhere else makes the dNSName invalid, ignored. A
; wildcard over a single label ("*.com") is refused too: its rest would be a top-level domain, for
; which no CA may issue (the CA/Browser Forum's BRs; the Public Suffix List's other entries,
; "*.co.uk", are not known here).
;
; Names are public: nothing here is constant time.
; =============================================================================
default rel
%include "httpasm_core.inc"

extern httpasm_general_name_read            ; asn1/x509ext.asm

ID_NAME_MAX     equ 253                     ; a name's octets at most (255 on the wire: RFC 1035 2.3.4)
ID_LABEL_MAX    equ 63                      ; a label's (RFC 1035 2.3.4)

section .text

; -----------------------------------------------------------------------------
; int httpasm_identity_dns(const httpasm_x509_extensions *extensions, const uint8_t *name,
;                          size_t length)
;   The end entity's subjectAltName dNSNames against the DNS-ID reference name[0..length):
;   1 when one matches (the search stops there: 9525 6.2), 0 when none does (none at all, too),
;   -1 when extensions is NULL or the reference is no name in preferred syntax.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
ID_NAME         equ 0                       ; httpasm_general_name (40)
ID_FRAME        equ 40                      ; (6 pushes + 40: rsp 16-aligned at the calls)

global httpasm_identity_dns:function (httpasm_identity_dns.end - httpasm_identity_dns)
align 16
httpasm_identity_dns:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, ID_FRAME
    mov     eax, -1
    test    rdi, rdi
    jz      .out
    mov     rbx, rdi                        ; the extensions
    mov     r12, rsi                        ; the reference
    mov     r13, rdx
    ; the reference: an absolute name's trailing "." left out, then a name in preferred syntax
    cmp     r13, 1
    jbe     .reference
    cmp     byte [r12 + r13 - 1], '.'
    jne     .reference
    dec     r13
.reference:
    test    r13, r13
    jz      .out                            ; (no octets: no name - and no read at a NULL name)
    mov     rdi, r12
    mov     rsi, r13
    xor     edx, edx                        ; no wildcard in a reference
    call    ha_identity_name
    test    eax, eax
    js      .out
    ; the presented dNSNames, one after another
    mov     r14, [rbx + httpasm_x509_extensions.subject_alt_names]
    mov     r15, [rbx + httpasm_x509_extensions.subject_alt_names_length]
.next:
    xor     eax, eax
    test    r15, r15
    jz      .out                            ; no more names: no match
    lea     rdi, [rsp + ID_NAME]
    mov     rsi, r14
    mov     rdx, r15
    xor     ecx, ecx
    call    httpasm_general_name_read
    test    rax, rax
    jle     .none                           ; (httpasm_certificate_extensions read each one)
    add     r14, rax
    sub     r15, rax
    cmp     dword [rsp + ID_NAME + httpasm_general_name.kind], HTTPASM_GN_DNS
    jne     .next
    mov     rdi, [rsp + ID_NAME + httpasm_general_name.value]
    mov     rsi, [rsp + ID_NAME + httpasm_general_name.value_length]
    cmp     rsi, 1
    jbe     .presented
    cmp     byte [rdi + rsi - 1], '.'
    jne     .presented
    dec     rsi                             ; (an absolute name: its trailing "." left out)
.presented:
    mov     rbp, rdi                        ; (kept across ha_identity_name)
    mov     [rsp + ID_NAME + httpasm_general_name.value_length], rsi
    mov     edx, 1                          ; a wildcard allowed
    call    ha_identity_name
    test    eax, eax
    js      .next                           ; no name: it matches nothing (6.3-6)
    mov     rsi, [rsp + ID_NAME + httpasm_general_name.value_length]
    jnz     .wildcard
    ; the plain rule: the same labels, ASCII case ignored (6.3)
    cmp     rsi, r13
    jne     .next
    mov     rdi, rbp
    mov     rdx, r12
    mov     rcx, r13
    call    id_equal
    test    eax, eax
    jz      .next
    jmp     .out                            ; (eax 1)
.wildcard:
    ; "*.Y": the reference's first label stands for the wildcard, its rest must be Y
    xor     ecx, ecx
.first:
    cmp     byte [r12 + rcx], '.'
    je      .rest
    inc     rcx
    cmp     rcx, r13
    jb      .first
    jmp     .next                           ; a reference of one label: nothing for Y
.rest:
    inc     rcx                             ; past the "."
    mov     rdx, r13
    sub     rdx, rcx                        ; |the reference's rest|
    lea     r8, [rsi - 2]                   ; |Y|
    cmp     rdx, r8
    jne     .next
    lea     rdi, [rbp + 2]
    lea     rdx, [r12 + rcx]
    mov     rcx, r8
    call    id_equal
    test    eax, eax
    jz      .next
    jmp     .out                            ; (eax 1)
.none:
    xor     eax, eax
.out:
    add     rsp, ID_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_identity_ip(const httpasm_x509_extensions *extensions, const uint8_t *address,
;                         size_t length)
;   The end entity's subjectAltName iPAddresses against the IP-ID reference address[0..length)
;   - 4 octets (IPv4) or 16 (IPv6), octet for octet (9525 6.4; an IPv4 address and its IPv4-mapped
;   IPv6 form are two addresses): 1 when one matches, 0 when none does, -1 when extensions or
;   address is NULL or the length is neither 4 nor 16.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_identity_ip:function (httpasm_identity_ip.end - httpasm_identity_ip)
align 16
httpasm_identity_ip:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, ID_FRAME
    mov     eax, -1
    test    rdi, rdi
    jz      .out
    test    rsi, rsi
    jz      .out
    cmp     rdx, 4
    je      .length
    cmp     rdx, 16
    jne     .out
.length:
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, rdx
    mov     r14, [rbx + httpasm_x509_extensions.subject_alt_names]
    mov     r15, [rbx + httpasm_x509_extensions.subject_alt_names_length]
.next:
    xor     eax, eax
    test    r15, r15
    jz      .out
    lea     rdi, [rsp + ID_NAME]
    mov     rsi, r14
    mov     rdx, r15
    xor     ecx, ecx
    call    httpasm_general_name_read
    test    rax, rax
    jle     .none                           ; (httpasm_certificate_extensions read each one)
    add     r14, rax
    sub     r15, rax
    cmp     dword [rsp + ID_NAME + httpasm_general_name.kind], HTTPASM_GN_IP
    jne     .next
    cmp     [rsp + ID_NAME + httpasm_general_name.value_length], r13
    jne     .next                           ; another family
    mov     rsi, [rsp + ID_NAME + httpasm_general_name.value]
    mov     rdi, r12
    mov     rcx, r13
    repe    cmpsb
    jne     .next
    mov     eax, 1
    jmp     .out
.none:
    xor     eax, eax
.out:
    add     rsp, ID_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_identity_host(const httpasm_x509_extensions *extensions, const uint8_t *host,
;                           size_t length)
;   RFC 9110 4.3.4's reference identity from a URI's host, checked: an IP literal - an IPv4
;   address (RFC 3986's IPv4address), an IPv6 address bare or in "[...]" (IPv6address) - an IP-ID
;   (httpasm_identity_ip), any other host a DNS-ID (httpasm_identity_dns). Returns as they do.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
IH_ADDRESS      equ 0                       ; 16 octets: the literal's address
IH_FRAME        equ 16                      ; (3 pushes + 16: rsp 16-aligned at the calls)

global httpasm_identity_host:function (httpasm_identity_host.end - httpasm_identity_host)
align 16
httpasm_identity_host:
    push    rbx
    push    r12
    push    r13
    sub     rsp, IH_FRAME
    mov     eax, -1
    test    rdi, rdi
    jz      .out
    test    rdx, rdx
    jz      .out                            ; (no host: and no read at a NULL one)
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, rdx
    cmp     byte [r12], '['
    jne     .literal
    ; "[...]": an IPv6 literal, nothing else (RFC 3986's IP-literal; IPvFuture is no address)
    cmp     r13, 2
    jbe     .out
    cmp     byte [r12 + r13 - 1], ']'
    jne     .out
    lea     rdi, [rsp + IH_ADDRESS]
    lea     rsi, [r12 + 1]
    lea     rdx, [r13 - 2]
    call    httpasm_ip_parse
    cmp     eax, 16
    jne     .refused
    jmp     .ip
.literal:
    lea     rdi, [rsp + IH_ADDRESS]
    mov     rsi, r12
    mov     rdx, r13
    call    httpasm_ip_parse
    test    eax, eax
    js      .dns                            ; no address: a name
.ip:
    mov     rdi, rbx
    lea     rsi, [rsp + IH_ADDRESS]
    mov     edx, eax                        ; 4 or 16
    call    httpasm_identity_ip
    jmp     .out
.dns:
    mov     rdi, rbx
    mov     rsi, r12
    mov     rdx, r13
    call    httpasm_identity_dns
    jmp     .out
.refused:
    mov     eax, -1
.out:
    add     rsp, IH_FRAME
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_ip_parse(uint8_t address[16], const uint8_t *text, size_t length)
;   An IP address's text form into its octets: RFC 3986's IPv4address (four decimal octets of
;   0 to 255, no leading zeros, three dots) -> 4, address[0..4); IPv6address (RFC 4291 2.2: eight
;   groups of 1 to 4 hex digits, "::" once for one or more groups of zeros, the last 32 bits
;   possibly an IPv4address) -> 16; anything else -> -1 (address[0..16) then undefined, nothing
;   past it ever written: id_ipv6's room check keeps an IPv4 tail inside it): brackets, a zone
;   ("%eth0"), signs, spaces, the shorthands inet_aton takes ("1.2.3", "0x7f.1") are no addresses
;   here. address must hold 16 octets whatever the text; text may be NULL when length is 0.
;   Clobbers rax, rcx, rdx, rsi, rdi, r8-r11 and the flags.
; -----------------------------------------------------------------------------
global httpasm_ip_parse:function (httpasm_ip_parse.end - httpasm_ip_parse)
align 16
httpasm_ip_parse:
    test    rdx, rdx
    jz      .bad
    ; a ':' anywhere: IPv6; else IPv4
    xor     ecx, ecx
.colon:
    cmp     byte [rsi + rcx], ':'
    je      .v6
    inc     rcx
    cmp     rcx, rdx
    jb      .colon
    call    id_ipv4                         ; (rdi = address, rsi/rdx = the text)
    test    eax, eax
    js      .bad
    mov     eax, 4
    ret
.v6:
    jmp     id_ipv6
.bad:
    mov     eax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; id_ipv4: rdi = 4 octets out, rsi = the text, rdx = its length -> eax 0 when it is an
;   IPv4address (RFC 3986 3.2.2's dec-octets: "0", or 1-9 then up to two digits, at most 255),
;   -1 otherwise. Clobbers rax, rcx, r8-r11 and the flags.
; -----------------------------------------------------------------------------
align 16
id_ipv4:
    xor     ecx, ecx                        ; the next character
    xor     r8d, r8d                        ; octets done
.octet:
    cmp     rcx, rdx
    jae     .bad                            ; an octet missing
    movzx   r9d, byte [rsi + rcx]
    sub     r9d, '0'
    cmp     r9d, 9
    ja      .bad
    inc     rcx
    test    r9d, r9d
    jz      .end_octet                      ; "0": nothing may follow it in its octet
.digit:
    cmp     rcx, rdx
    jae     .end_octet
    movzx   r10d, byte [rsi + rcx]
    sub     r10d, '0'
    cmp     r10d, 9
    ja      .end_octet
    imul    r9d, r9d, 10
    add     r9d, r10d
    cmp     r9d, 255
    ja      .bad                            ; (at most three digits follow: 255 < 1000)
    inc     rcx
    jmp     .digit
.end_octet:
    mov     [rdi + r8], r9b
    inc     r8d
    cmp     r8d, 4
    je      .last
    cmp     rcx, rdx
    jae     .bad
    cmp     byte [rsi + rcx], '.'
    jne     .bad
    inc     rcx
    jmp     .octet
.last:
    cmp     rcx, rdx
    jne     .bad                            ; anything after the fourth octet
    xor     eax, eax
    ret
.bad:
    mov     eax, -1
    ret

; -----------------------------------------------------------------------------
; id_ipv6: rdi = 16 octets out, rsi = the text, rdx = its length (which holds a ':') -> eax 16
;   when it is an IPv6address (RFC 3986 3.2.2 = RFC 4291 2.2), -1 otherwise. The groups are
;   written as they come; at "::" the place is remembered, and the groups after it move to the
;   end once all are read, the zeros between.
;   Clobbers rax, rcx, rdx, rsi, rdi, r8-r11 and the flags.
; -----------------------------------------------------------------------------
align 16
id_ipv6:
    push    rbx
    push    r12
    push    r13                             ; (3 pushes: rsp 16-aligned at the call)
    mov     rbx, rdi                        ; the address
    mov     r12, rsi
    mov     r13, rdx
    xor     ecx, ecx                        ; the next character
    xor     r8d, r8d                        ; groups written
    mov     r9d, -1                         ; the group "::" stands before (-1: none yet)
    cmp     byte [r12], ':'
    jne     .group
    ; a leading ':' only as "::"
    cmp     r13, 2
    jb      .bad
    cmp     byte [r12 + 1], ':'
    jne     .bad
    xor     r9d, r9d                        ; "::" before group 0
    mov     ecx, 2
    cmp     rcx, r13
    je      .done                           ; "::" alone: all zeros
.group:
    cmp     r8d, 8
    jae     .bad                            ; a ninth group
    ; the last 32 bits as an IPv4address: a '.' before the next ':' (or the end)
    mov     r10, rcx
.scan:
    cmp     r10, r13
    jae     .hex
    movzx   eax, byte [r12 + r10]
    cmp     al, ':'
    je      .hex
    cmp     al, '.'
    je      .ipv4
    inc     r10
    jmp     .scan
.ipv4:
    cmp     r8d, 6
    ja      .bad                            ; no room for two groups
    lea     rdi, [rbx + r8 * 2]
    lea     rsi, [r12 + rcx]
    mov     rdx, r13
    sub     rdx, rcx                        ; (to the end: nothing may follow it)
    push    r8
    push    r9                              ; (id_ipv4 clobbers r8-r11; 2 pushes keep rsp aligned)
    call    id_ipv4
    pop     r9
    pop     r8
    test    eax, eax
    js      .bad
    add     r8d, 2
    jmp     .done
.hex:
    ; 1 to 4 hex digits
    xor     r10d, r10d                      ; the group's value
    xor     r11d, r11d                      ; its digits
.digit:
    cmp     rcx, r13
    jae     .group_end
    movzx   eax, byte [r12 + rcx]
    lea     edx, [rax - '0']
    cmp     edx, 9
    jbe     .value
    or      eax, 0x20                       ; (ASCII letters to lower case)
    lea     edx, [rax - 'a']
    cmp     edx, 5
    ja      .group_end
    add     edx, 10
.value:
    shl     r10d, 4
    or      r10d, edx
    inc     r11d
    cmp     r11d, 4
    ja      .bad                            ; a fifth digit
    inc     rcx
    jmp     .digit
.group_end:
    test    r11d, r11d
    jz      .bad                            ; no digit: an empty group or a stray character
    mov     eax, r10d
    xchg    al, ah                          ; (network order: the high octet first)
    mov     [rbx + r8 * 2], ax
    inc     r8d
    cmp     rcx, r13
    jae     .done
    cmp     byte [r12 + rcx], ':'
    jne     .bad                            ; anything but ':' after a group
    inc     rcx
    cmp     rcx, r13
    jae     .bad                            ; a trailing single ':'
    cmp     byte [r12 + rcx], ':'
    jne     .group
    ; "::": once, standing for one or more groups of zeros
    test    r9d, r9d
    jns     .bad                            ; a second "::"
    mov     r9d, r8d
    inc     rcx
    cmp     rcx, r13
    jb      .group                          ; groups after it
.done:
    test    r9d, r9d
    js      .full
    ; "::" stands for 8 - r8 groups of zeros (one at least): the groups after it move to the end
    cmp     r8d, 8
    jae     .bad                            ; nothing left for it to stand for
    mov     ecx, r8d
.move:
    cmp     ecx, r9d
    jbe     .zeros
    dec     ecx                             ; group ecx -> group ecx + 8 - r8
    mov     ax, [rbx + rcx * 2]
    lea     edx, [rcx + 8]
    sub     edx, r8d
    mov     [rbx + rdx * 2], ax
    jmp     .move
.zeros:
    ; groups r9 .. r9 + 8 - r8 are the zeros
    mov     ecx, r9d
    lea     edx, [r9 + 8]
    sub     edx, r8d
.zero:
    cmp     ecx, edx
    jae     .ok
    mov     word [rbx + rcx * 2], 0
    inc     ecx
    jmp     .zero
.full:
    cmp     r8d, 8
    jne     .bad                            ; fewer than eight groups without "::"
.ok:
    mov     eax, 16
    jmp     .out
.bad:
    mov     eax, -1
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; ha_identity_name: rdi = a name, rsi = its octets (an absolute name's trailing "." already left out),
;   edx = 1 when a wildcard label is allowed (a presented name) -> eax -1 when it is no name in
;   preferred name syntax - or its last label is all digits (RFC 1123 2.1: the highest-level label
;   is alphabetic, so "8.8.8.8" is never a host name, only an address's text) - 0 a name, 1 a
;   name whose left-most label is "*" (allowed only, and followed by two labels at least).
;   Library-internal (M3 6g): asn1/path.asm holds the names under name constraints to the same
;   syntax (pv_name_form; a mailbox's domain, no wildcard), so a name the identity check would
;   read is the name the constraints judged. Every caller passes an octet at least.
;   Clobbers rcx, rdx, r8-r11 and the flags.
; -----------------------------------------------------------------------------
global ha_identity_name:function hidden (ha_identity_name.end - ha_identity_name)
align 16
ha_identity_name:
    mov     eax, -1
    test    rsi, rsi
    jz      .out
    cmp     rsi, ID_NAME_MAX
    ja      .out
    xor     r11d, r11d                      ; the answer when it is a name: 0, or 1 for a wildcard
    xor     ecx, ecx                        ; the next octet
    test    edx, edx
    jz      .label
    cmp     byte [rdi], '*'
    jne     .label
    cmp     rsi, 2
    jb      .out                            ; "*" alone: no label after the wildcard
    cmp     byte [rdi + 1], '.'
    jne     .out                            ; "*" inside a label: invalid (6.3-6)
    mov     r11d, 1
    mov     ecx, 2
.label:
    mov     r8, rcx                         ; the label's start
    xor     edx, edx                        ; 1 once the label holds a letter or a hyphen
.octet:
    cmp     rcx, rsi
    jae     .label_end
    movzx   r9d, byte [rdi + rcx]
    cmp     r9b, '.'
    je      .label_end
    mov     r10d, r9d
    or      r10d, 0x20                      ; (ASCII letters to lower case)
    sub     r10d, 'a'
    cmp     r10d, 'z' - 'a'
    jbe     .letter                         ; a letter
    lea     r10d, [r9 - '0']
    cmp     r10d, 9
    jbe     .ldh                            ; a digit
    cmp     r9b, '-'
    jne     .out                            ; anything else: "*" past the first label, "_", a space, UTF-8
    cmp     rcx, r8
    je      .out                            ; a hyphen first in its label
    lea     r10, [rcx + 1]
    cmp     r10, rsi
    jae     .out                            ; a hyphen last in the name, so last in its label
    cmp     byte [rdi + r10], '.'
    je      .out                            ; a hyphen last in its label
.letter:
    mov     edx, 1
.ldh:
    inc     rcx
    jmp     .octet
.label_end:
    mov     r10, rcx
    sub     r10, r8
    jz      .out                            ; an empty label ("a..b", ".a")
    cmp     r10, ID_LABEL_MAX
    ja      .out
    cmp     rcx, rsi
    jae     .last                           ; the last label
    inc     rcx                             ; past the "."
    jmp     .label
.last:
    test    edx, edx
    jz      .out                            ; all digits: no host name's top-level label
.whole:
    mov     eax, r11d
    test    r11d, r11d
    jz      .out
    ; a wildcard needs two labels after it ("*.example.com", not "*.com"): a "." past the first
    ; label after "*."
    mov     ecx, 2
.after:
    cmp     rcx, rsi
    jae     .single
    cmp     byte [rdi + rcx], '.'
    je      .out                            ; (eax 1)
    inc     rcx
    jmp     .after
.single:
    mov     eax, -1
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; id_equal: rdi, rdx = two strings of rcx octets each (rcx > 0) -> eax 1 when they are the same
;   with ASCII letters' case ignored (RFC 4343: DNS names), 0 when not.
;   Clobbers rcx, rdi, rdx, r8-r10 and the flags.
; -----------------------------------------------------------------------------
align 16
id_equal:
    xor     eax, eax
.next:
    movzx   r8d, byte [rdi]
    movzx   r9d, byte [rdx]
    lea     r10d, [r8 - 'A']
    cmp     r10d, 'Z' - 'A'
    ja      .folded_a
    or      r8d, 0x20
.folded_a:
    lea     r10d, [r9 - 'A']
    cmp     r10d, 'Z' - 'A'
    ja      .folded_b
    or      r9d, 0x20
.folded_b:
    cmp     r8d, r9d
    jne     .out
    inc     rdi
    inc     rdx
    dec     rcx
    jnz     .next
    mov     eax, 1
.out:
    ret
