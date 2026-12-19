; =============================================================================
; tls/names.asm - the server name and the protocol a TLS 1.3 connection is for (M2 step 4f): RFC
; 6066 3's server_name and RFC 7301's application_layer_protocol_negotiation, the parts both roles
; share - the host name a client may offer, the protocol lists a configuration may hold, the choice
; and the lookups the engines make, the hashes that bind a ticket and a session to a name and a
; protocol, and what a caller asks a connection (httpasm_tls13_server_name, httpasm_tls13_alpn).
;
; The bindings (docs/DESIGN.md M2 4f): a ticket's state and a client's session carry SHA-256 of the
; server_name they were made under, ASCII letters lowered (DNS names compare without regard to
; case, RFC 4343), and SHA-256 of the protocol negotiated; 32 zero octets stand for "none" (no
; SHA-256 output is all zeros in practice: a preimage of zeros is a 2^256 search). A server takes
; a ticket only under the same name (RFC 6066 3: it MUST NOT resume under another; a server whose
; names share ticket keys would otherwise let a ticket made for one name authenticate a client of
; another), and both sides take 0-RTT only under the same protocol (RFC 9846 4.3.10).
;
; Nothing here is secret: names and protocols cross the wire in the clear (ECH aside, whose inner
; hello is the engine's to keep). A leaf each but the hashing routines, which call SHA-256.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "tls/engine.inc"

section .text

; -----------------------------------------------------------------------------
; ha_tls_host_name_check: rsi = a name, rdx = its octets -> eax = 0 when a client may send it as
;   server_name's host_name (RFC 6066 3: "the fully qualified DNS hostname of the server ... using
;   ASCII encoding without a trailing dot", and "Literal IPv4 and IPv6 addresses are not
;   permitted"), -1 otherwise: 1 to HTTPASM_TLS_SERVER_NAME_MAX octets; labels of 1 to 63 octets
;   (no empty one: no leading, trailing or doubled dot), each of ASCII letters, digits, hyphens
;   and underscores (internal names carry underscores; an IDN goes as its A-labels, xn--, which
;   are ASCII); and a last label that is not all digits (no top-level domain is, RFC 3696 2: such
;   a name is an IPv4 address, written as a name; an IPv6 address has colons, refused with every
;   other octet). A leaf: clobbers rax, rcx, rdx, rsi, r8, r9.
; -----------------------------------------------------------------------------
global ha_tls_host_name_check:function hidden (ha_tls_host_name_check.end - ha_tls_host_name_check)
align 16
ha_tls_host_name_check:
    lea     rax, [rdx - 1]
    cmp     rax, HTTPASM_TLS_SERVER_NAME_MAX - 1
    ja      .bad                            ; empty, or past the DNS's bound
    add     rdx, rsi                        ; the end
    xor     ecx, ecx                        ; the label's octets so far
    xor     r8d, r8d                        ; 1 while the label is digits alone
.next:
    cmp     rsi, rdx
    je      .end_label
    movzx   eax, byte [rsi]
    inc     rsi
    cmp     eax, '.'
    je      .dot
    inc     ecx
    cmp     ecx, 63
    ja      .bad                            ; a label past 63 octets (RFC 1035 2.3.4)
    cmp     ecx, 1
    jne     .classed
    mov     r8d, 1                          ; a label's first octet: digits alone so far
.classed:
    lea     r9d, [rax - '0']
    cmp     r9d, 9
    jbe     .next                           ; a digit: the label may still be all digits
    xor     r8d, r8d
    cmp     eax, '-'
    je      .next
    cmp     eax, '_'
    je      .next
    or      eax, 0x20                       ; (letters' cases folded for the range test alone)
    sub     eax, 'a'
    cmp     eax, 'z' - 'a'
    jbe     .next
    jmp     .bad                            ; anything else: a colon, a space, a control, non-ASCII
.dot:
    test    ecx, ecx
    jz      .bad                            ; an empty label: a leading or doubled dot
    xor     ecx, ecx
    jmp     .next
.end_label:
    test    ecx, ecx
    jz      .bad                            ; a trailing dot (RFC 6066: without one)
    test    r8d, r8d
    jnz     .bad                            ; the last label all digits: an address, not a name
    xor     eax, eax
    ret
.bad:
    mov     eax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_alpn_check: rsi = a configuration's protocols, rdx = their octets -> eax = 0 when they are
;   a ProtocolNameList's contents (RFC 7301 3.1): 2 to 65,535 octets, whole names of 1 to 255
;   octets each, each its length octet then its octets; -1 otherwise (an empty name: 3.1-p6's MUST
;   NOT; a name running past the list: a truncated one). A leaf: clobbers rax, rcx, rdx, rsi.
; -----------------------------------------------------------------------------
global ha_tls_alpn_check:function hidden (ha_tls_alpn_check.end - ha_tls_alpn_check)
align 16
ha_tls_alpn_check:
    lea     rax, [rdx - 2]
    cmp     rax, 65535 - 2
    ja      .bad                            ; under 2 octets, or more than the vector holds
    add     rdx, rsi                        ; the end
.next:
    movzx   ecx, byte [rsi]
    test    ecx, ecx
    jz      .bad                            ; an empty name
    lea     rsi, [rsi + rcx + 1]
    cmp     rsi, rdx
    ja      .bad                            ; past the list
    jb      .next
    xor     eax, eax
    ret
.bad:
    mov     eax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_alpn_find: rsi = a name as a list holds it (its length octet, then its octets), rdi = a
;   list's contents, rdx = their octets (well-formed: a configuration's checked by
;   ha_tls_alpn_check, or a hello's by the extension's reader) -> rax = the list's entry of the
;   same name (octet for octet: RFC 7301's names compare exactly), or 0 for none. A leaf:
;   clobbers rax, rcx, rdx, rdi, r8, r9.
; -----------------------------------------------------------------------------
global ha_tls_alpn_find:function hidden (ha_tls_alpn_find.end - ha_tls_alpn_find)
align 16
ha_tls_alpn_find:
    lea     r8, [rdi + rdx]                 ; the list's end
    movzx   r9d, byte [rsi]                 ; the name's octets
.entry:
    cmp     rdi, r8
    jae     .none
    movzx   ecx, byte [rdi]
    cmp     ecx, r9d
    jne     .skip
    ; the same length: the octets compared (a few at most: names are short)
    xor     edx, edx
.octet:
    cmp     edx, ecx
    je      .found
    movzx   eax, byte [rdi + rdx + 1]
    cmp     al, [rsi + rdx + 1]
    jne     .skip
    inc     edx
    jmp     .octet
.skip:
    lea     rdi, [rdi + rcx + 1]
    jmp     .entry
.found:
    mov     rax, rdi
    ret
.none:
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_alpn_choose: rdi = our protocols (a configuration's list, our order of preference), rsi =
;   their octets, rdx = the client's ProtocolNameList's contents (the extension's reader checked
;   them whole), rcx = their octets -> rax = the first of ours the client also offers (RFC 7301
;   3.2: "the most highly preferred protocol that it supports and that is also advertised by the
;   client" - the server's preference, as OpenSSL's and Go's servers rank), our list's entry (it
;   outlives the hello), or 0 for none in common. A leaf: clobbers rax, rcx, rdx, rsi, rdi, r8-r11.
; -----------------------------------------------------------------------------
global ha_tls_alpn_choose:function hidden (ha_tls_alpn_choose.end - ha_tls_alpn_choose)
align 16
ha_tls_alpn_choose:
    lea     r10, [rdi + rsi]                ; our list's end
    mov     r11, rdx                        ; the client's list
.ours:
    cmp     rdi, r10
    jae     .none
    push    rdi
    push    rcx
    mov     rsi, rdi                        ; find(ours, theirs, their octets)
    mov     rdi, r11
    mov     rdx, rcx
    call    ha_tls_alpn_find
    pop     rcx
    pop     rdi
    test    rax, rax
    jnz     .chosen
    movzx   eax, byte [rdi]
    lea     rdi, [rdi + rax + 1]
    jmp     .ours
.chosen:
    mov     rax, rdi                        ; our entry, not the hello's
    ret
.none:
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_name_hash: rdi = out (32 octets), rsi = a server_name's host_name, rdx = its octets (0:
;   none; 255 at most) -> out = SHA-256 of the name with ASCII letters lowered - what a ticket's
;   state and a client's session bind (the connection keeps it in .name_hash from the moment it
;   knows the name) - or 32 zero octets for none. Calls SHA-256: clobbers the caller-saved
;   registers.
; Frame: the name lowered (256 octets).
; -----------------------------------------------------------------------------
NH_NAME         equ 0
NH_OUT          equ 256
NH_FRAME        equ 256 + 8                 ; (the return address's 8 + this: rsp 16-aligned at
                                            ; SHA-256's call - a frame of 272 left it 8 off, and
                                            ; SHA-256's aligned spills faulted)

global ha_tls_name_hash:function hidden (ha_tls_name_hash.end - ha_tls_name_hash)
align 16
ha_tls_name_hash:
    sub     rsp, NH_FRAME
    mov     [rsp + NH_OUT], rdi
    test    rdx, rdx
    jz      .none
    xor     ecx, ecx
.lower:
    movzx   eax, byte [rsi + rcx]
    lea     r8d, [rax - 'A']
    cmp     r8d, 'Z' - 'A'
    ja      .kept
    or      eax, 0x20                       ; an upper-case ASCII letter, lowered
.kept:
    mov     [rsp + NH_NAME + rcx], al
    inc     ecx
    cmp     ecx, edx
    jb      .lower
    lea     rdi, [rsp + NH_NAME]            ; sha256(data, length, out)
    mov     esi, edx
    mov     rdx, [rsp + NH_OUT]
    call    httpasm_sha256
    jmp     .done
.none:
    xor     eax, eax
    mov     [rdi], rax
    mov     [rdi + 8], rax
    mov     [rdi + 16], rax
    mov     [rdi + 24], rax
.done:
    add     rsp, NH_FRAME
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_alpn_hash: rdi = out (32 octets), rsi = a protocol as a list holds it (its length octet,
;   then its name), or 0 for none -> out = SHA-256 of the name (without its length octet), or 32
;   zero octets for none (the connection keeps it in .alpn_hash once the protocol is chosen).
;   Calls SHA-256: clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_tls_alpn_hash:function hidden (ha_tls_alpn_hash.end - ha_tls_alpn_hash)
align 16
ha_tls_alpn_hash:
    test    rsi, rsi
    jz      .none
    mov     rdx, rdi                        ; sha256(data, length, out)
    lea     rdi, [rsi + 1]
    movzx   esi, byte [rsi]
    sub     rsp, 8
    call    httpasm_sha256
    add     rsp, 8
    ret
.none:
    xor     eax, eax
    mov     [rdi], rax
    mov     [rdi + 8], rax
    mov     [rdi + 16], rax
    mov     [rdi + 24], rax
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_alpn_listed: rsi = a protocol's SHA-256 (32 octets), rdi = a list's contents, rdx = their
;   octets (a configuration's, checked) -> eax = 1 when a name of the list hashes to it, 0
;   otherwise. A client asks it whether a session's protocol is one it offers again (0-RTT goes
;   under the session's protocol alone: offering it with that protocol missing from the list would
;   only be refused). Calls SHA-256: clobbers the caller-saved registers.
; Frame: a name's hash (32), the hash sought, the list's walk.
; -----------------------------------------------------------------------------
AL_HASH         equ 0
AL_SOUGHT       equ 32
AL_NEXT         equ 40
AL_END          equ 48
AL_FRAME        equ 56                      ; (8 + this: rsp 16-aligned at the call)

global ha_tls_alpn_listed:function hidden (ha_tls_alpn_listed.end - ha_tls_alpn_listed)
align 16
ha_tls_alpn_listed:
    sub     rsp, AL_FRAME
    mov     [rsp + AL_SOUGHT], rsi
    mov     [rsp + AL_NEXT], rdi
    add     rdx, rdi
    mov     [rsp + AL_END], rdx
.next:
    mov     rdi, [rsp + AL_NEXT]
    cmp     rdi, [rsp + AL_END]
    jae     .none
    movzx   esi, byte [rdi]                 ; sha256(name, length, hash)
    lea     rax, [rdi + rsi + 1]
    mov     [rsp + AL_NEXT], rax
    inc     rdi
    lea     rdx, [rsp + AL_HASH]
    call    httpasm_sha256
    mov     rsi, [rsp + AL_SOUGHT]
    mov     rax, [rsp + AL_HASH]
    xor     rax, [rsi]
    mov     rcx, [rsp + AL_HASH + 8]
    xor     rcx, [rsi + 8]
    or      rax, rcx
    mov     rcx, [rsp + AL_HASH + 16]
    xor     rcx, [rsi + 16]
    or      rax, rcx
    mov     rcx, [rsp + AL_HASH + 24]
    xor     rcx, [rsi + 24]
    or      rax, rcx
    jnz     .next
    mov     eax, 1
    jmp     .done
.none:
    xor     eax, eax
.done:
    add     rsp, AL_FRAME
    ret
.end:

; -----------------------------------------------------------------------------
; size_t httpasm_tls13_server_name(const httpasm_tls13_connection *c, const uint8_t **name)
;   The server_name of the connection's ClientHello - a server's, as the client sent it (a
;   resumption's own, never the earlier session's: RFC 9846 4.7.1-6), or a client's, the one it
;   offered - in *name (NULL allowed), not NUL-terminated, valid until the connection is wiped.
;   Returns its octets, 0 when there is none (no server_name, or no ClientHello yet: *name then
;   NULL). A leaf: clobbers rax, rdx.
; -----------------------------------------------------------------------------
global httpasm_tls13_server_name:function (httpasm_tls13_server_name.end - httpasm_tls13_server_name)
align 16
httpasm_tls13_server_name:
    movzx   eax, byte [rdi + httpasm_tls13_connection.server_name]
    xor     edx, edx
    test    eax, eax
    jz      .store
    lea     rdx, [rdi + httpasm_tls13_connection.server_name + 1]
.store:
    test    rsi, rsi
    jz      .done
    mov     [rsi], rdx
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_is_h2: (M5's client, C3d step 1) whether the connection's negotiated protocol is HTTP/2's "h2": RFC 9113
;   9.2.3's rules hold on it - no post-handshake authentication either way (the client refuses a request, the
;   server makes none). Before the protocol is known (a server's comes with the ClientHello, a client's with
;   EncryptedExtensions) it is not "h2".
;   In: rdi = the connection. Out: eax = 1 when "h2", else 0. A leaf: clobbers rax, rdx.
; -----------------------------------------------------------------------------
global ha_tls_is_h2:function hidden (ha_tls_is_h2.end - ha_tls_is_h2)
align 16
ha_tls_is_h2:
    xor     eax, eax
    mov     rdx, [rdi + httpasm_tls13_connection.alpn]
    test    rdx, rdx
    jz      .done                           ; none negotiated
    cmp     byte [rdx], 2                   ; the entry's length octet, then its name
    jne     .done
    cmp     word [rdx + 1], 0x3268          ; "h2" (0x68 0x32) as a little-endian word
    jne     .done
    inc     eax
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; size_t httpasm_tls13_alpn(const httpasm_tls13_connection *c, const uint8_t **name)
;   The application protocol the handshake negotiated (RFC 7301: definitive for the connection,
;   3.2), in *name (NULL allowed), not NUL-terminated: inside the configuration's own list, valid
;   while the configuration is. Returns its octets, 0 when none was negotiated (or not yet: a
;   server's is chosen from the ClientHello, a client's comes in EncryptedExtensions). A leaf:
;   clobbers rax, rdx.
; -----------------------------------------------------------------------------
global httpasm_tls13_alpn:function (httpasm_tls13_alpn.end - httpasm_tls13_alpn)
align 16
httpasm_tls13_alpn:
    mov     rdx, [rdi + httpasm_tls13_connection.alpn]
    xor     eax, eax
    test    rdx, rdx
    jz      .store
    movzx   eax, byte [rdx]                 ; the entry's length octet, then the name
    inc     rdx
.store:
    test    rsi, rsi
    jz      .done
    mov     [rsi], rdx                      ; (NULL when none)
.done:
    ret
.end:
