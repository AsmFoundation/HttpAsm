; =============================================================================
; quic/quic_packet.asm - QUIC's packet headers and the three packets a server sends with no
; connection (M4 step 4a): httpasm_quic_header reads the unprotected fields of the packet at a
; datagram's offset - a long header's version, connection IDs, token and Length, a short header's
; connection ID - so the datapath can route a datagram, the transport can walk the packets
; coalesced in it (RFC 9000 12.2), and a server can answer what it holds no connection for:
; httpasm_quic_version_negotiation (17.2.1, RFC 9368 2.1), httpasm_quic_retry (17.2.5, 8.1.2)
; and httpasm_quic_stateless_reset (10.3).
;
; Versions: 1 (RFC 9000) and 2 (RFC 9369) are read whole; their long header packet types are
; numbered apart (v1's Initial 0b00, 0-RTT 0b01, Handshake 0b10, Retry 0b11; v2's 0b01, 0b10,
; 0b11, 0b00: RFC 9369 3.2) and both answer HTTPASM_QUIC_PACKET_*. Any other version is read as
; far as RFC 8999 5.1's invariants go - the version, and connection IDs of up to 255 octets each
; (RFC9000-17.2-3.12.1#3: "servers SHOULD be able to read longer connection IDs from other QUIC
; versions" to answer them) - and a version of 0 is a Version Negotiation packet (17.2.1-6).
; Versions 1 and 2 cap a connection ID at 20 octets: a longer one drops the packet
; (17.2-3.12.1#2, 17.2-3.16.1#2).
;
; Nothing here is secret: the header fields are sent in the clear, and the bits under header
; protection (the first octet's low bits, the packet number) are left to httpasm_quic_unprotect.
; =============================================================================
default rel
%include "httpasm_core.inc"

extern ha_quic_varint_take
extern httpasm_quic_retry_tag

section .text

; -----------------------------------------------------------------------------
; int httpasm_quic_header(const uint8_t *datagram, size_t size, size_t cid_length,
;                         httpasm_quic_header_view *view)
;   Reads the header of the packet that starts datagram[0..size) (a datagram, or what follows the
;   packets before it) into *view; cid_length is the length of the connection IDs this endpoint
;   issues, which a short header does not carry (RFC 9000 17.3.1). view->length says where the
;   packet ends: a long header's Length past its packet number's offset, else the rest of
;   datagram (a short header, a Retry, a Version Negotiation and an unknown version's packet
;   cannot be followed by another: RFC 9000 12.2). Returns 0, or -1 (drop the packet, and what
;   follows it) when the packet is cut short (a field or its Length past size), a version 1 or 2
;   connection ID passes 20 octets, a Retry has no room for its 16-octet tag, cid_length passes
;   20, or size is 0. The fixed bit (0x40) is not judged here: view->first carries it to the
;   transport, which knows whether the grease_quic_bit was negotiated (RFC 9287 3). Callee-saved
;   registers kept.
; -----------------------------------------------------------------------------
global httpasm_quic_header:function (httpasm_quic_header.end - httpasm_quic_header)
align 16
httpasm_quic_header:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     rbx, rcx                        ; the view
    mov     r12, rdi                        ; the packet's first octet
    lea     r13, [rdi + rsi]                ; the datagram's end
    mov     r14, rdi                        ; the cursor
    mov     r15, rdx                        ; our connection IDs' length
    xor     eax, eax
    mov     [rbx + httpasm_quic_header_view.version], eax
    mov     [rbx + httpasm_quic_header_view.type], eax   ; type, first, both lengths
    mov     [rbx + httpasm_quic_header_view.dcid], rax
    mov     [rbx + httpasm_quic_header_view.scid], rax
    mov     [rbx + httpasm_quic_header_view.token], rax
    mov     [rbx + httpasm_quic_header_view.token_length], rax
    mov     [rbx + httpasm_quic_header_view.length], rax
    mov     [rbx + httpasm_quic_header_view.pn_offset], rax
    test    rsi, rsi
    jz      .drop
    cmp     r15, HTTPASM_QUIC_CID_MAX
    ja      .drop                           ; no endpoint of versions 1 or 2 issues a longer ID: the
                                            ; caller's mistake, refused for every packet alike
    movzx   eax, byte [r14]
    mov     [rbx + httpasm_quic_header_view.first], al
    test    al, 0x80
    jz      .short

    ; A long header (17.2; RFC 8999 5.1): the first octet, the Version, the DCID's length.
    lea     rax, [r14 + 6]
    cmp     rax, r13
    ja      .drop
    mov     eax, [r14 + 1]
    bswap   eax
    mov     [rbx + httpasm_quic_header_view.version], eax
    ; r9d = 1 for versions 1 and 2, whose connection IDs stop at 20 octets.
    xor     r9d, r9d
    cmp     eax, HTTPASM_QUIC_V1
    sete    r9b
    cmp     eax, HTTPASM_QUIC_V2
    sete    cl
    or      r9b, cl
    add     r14, 5
    call    .cid                            ; the Destination Connection ID
    jc      .drop
    mov     [rbx + httpasm_quic_header_view.dcid], rdi
    mov     [rbx + httpasm_quic_header_view.dcid_length], cl
    call    .cid                            ; the Source Connection ID
    jc      .drop
    mov     [rbx + httpasm_quic_header_view.scid], rdi
    mov     [rbx + httpasm_quic_header_view.scid_length], cl
    mov     eax, [rbx + httpasm_quic_header_view.version]
    test    eax, eax
    jz      .negotiation
    test    r9d, r9d
    jz      .unknown
    ; The packet type: v1's bits as they are, v2's one less (RFC 9369 3.2), so 0 Initial, 1 0-RTT,
    ; 2 Handshake, 3 Retry under both.
    movzx   ecx, byte [r12]
    shr     ecx, 4
    and     ecx, 3
    cmp     eax, HTTPASM_QUIC_V2
    jne     .typed
    dec     ecx
    and     ecx, 3
.typed:
    cmp     ecx, 3
    je      .retry
    mov     [rbx + httpasm_quic_header_view.type], cl
    test    ecx, ecx
    jnz     .length                         ; 0-RTT and Handshake carry no token
    call    ha_quic_varint_take             ; an Initial's Token Length (17.2.2)
    jc      .drop
    mov     rcx, r13
    sub     rcx, r14
    cmp     rax, rcx
    ja      .drop                           ; past the datagram (a token reaching its very end
                                            ; leaves no room for Length: .length drops that one)
    test    rax, rax
    jz      .length                         ; no token: the view's stays NULL
    mov     [rbx + httpasm_quic_header_view.token], r14
    mov     [rbx + httpasm_quic_header_view.token_length], rax
    add     r14, rax
.length:
    call    ha_quic_varint_take             ; Length: the packet number and the payload
    jc      .drop
    mov     rcx, r14
    sub     rcx, r12
    mov     [rbx + httpasm_quic_header_view.pn_offset], rcx
    mov     rdx, r13
    sub     rdx, r14
    cmp     rax, rdx
    ja      .drop                           ; past the datagram
    add     rcx, rax
    mov     [rbx + httpasm_quic_header_view.length], rcx
    jmp     .ok

.retry:
    ; A Retry (17.2.5): the token runs to the 16-octet Retry Integrity Tag at the end.
    mov     byte [rbx + httpasm_quic_header_view.type], HTTPASM_QUIC_PACKET_RETRY
    mov     rax, r13
    sub     rax, r14
    sub     rax, HTTPASM_QUIC_TAG
    jb      .drop                           ; no room for the tag
    mov     [rbx + httpasm_quic_header_view.token], r14
    mov     [rbx + httpasm_quic_header_view.token_length], rax
    jmp     .rest

.negotiation:
    mov     byte [rbx + httpasm_quic_header_view.type], HTTPASM_QUIC_PACKET_VERSION_NEGOTIATION
    jmp     .rest
.unknown:
    mov     byte [rbx + httpasm_quic_header_view.type], HTTPASM_QUIC_PACKET_UNKNOWN
.rest:
    mov     rax, r13
    sub     rax, r12
    mov     [rbx + httpasm_quic_header_view.length], rax
    jmp     .ok

.short:
    ; A short header (17.3.1): the first octet, then our connection ID, the packet number.
    lea     rax, [r14 + 1 + r15]
    cmp     rax, r13
    ja      .drop
    mov     byte [rbx + httpasm_quic_header_view.type], HTTPASM_QUIC_PACKET_1RTT
    lea     rax, [r14 + 1]
    mov     [rbx + httpasm_quic_header_view.dcid], rax
    mov     [rbx + httpasm_quic_header_view.dcid_length], r15b
    lea     rax, [r15 + 1]
    mov     [rbx + httpasm_quic_header_view.pn_offset], rax
    mov     rax, r13
    sub     rax, r12
    mov     [rbx + httpasm_quic_header_view.length], rax
.ok:
    xor     eax, eax
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.drop:
    mov     eax, -1
    jmp     .done

; .cid: a connection ID's length octet at r14 and the ID: rdi = the ID, ecx = its length, r14
; past it; CF set when it runs past r13 or (r9d set: versions 1 and 2) passes 20 octets.
; Clobbers rax.
.cid:
    cmp     r14, r13
    jae     .cid_bad
    movzx   ecx, byte [r14]
    inc     r14
    test    r9d, r9d
    jz      .cid_any
    cmp     ecx, HTTPASM_QUIC_CID_MAX
    ja      .cid_bad
.cid_any:
    lea     rax, [r14 + rcx]
    cmp     rax, r13
    ja      .cid_bad
    mov     rdi, r14
    mov     r14, rax
    clc
    ret
.cid_bad:
    stc
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_quic_version_negotiation(const httpasm_quic_header_view *received, size_t size,
;                                          const uint32_t *versions, size_t count,
;                                          uint32_t random, uint8_t *out, size_t capacity)
;   A Version Negotiation packet (RFC 9000 17.2.1; RFC 9368 2.1) answering the packet `received`
;   (httpasm_quic_header's view of the first packet of a client's datagram of `size` octets, in a
;   version this server does not accept - one the library does not speak, or version 1 or 2 left
;   out of the server's own list) into out[0..capacity): the first octet 0x80 | 0x40 | random's
;   low six bits (the unused bits arbitrary, 0x40 set as 17.2.1-5#2 advises for multiplexing),
;   Version 0 (17.2.1-6), the client's Source Connection ID as the Destination (17.2.1-7#1) and its
;   Destination as the Source (17.2.1-7#2), then versions[0..count) - the versions offered, host
;   order in, network order out - and one reserved version 0x?a?a?a?a made from random (RFC 9000
;   6.3; RFC9368-2.1-1#2) so clients keep ignoring versions they do not know. Returns its octets;
;   -1 (nothing to send) when size is under 1,200 octets (5.2.2: "Servers MUST drop smaller
;   packets that specify unsupported versions"), `received` is no packet that starts a connection
;   - a Version Negotiation (6.1: never one for one), a Retry, a Handshake or a short header packet;
;   an Initial or 0-RTT packet of versions 1 and 2, any long header of another version - its
;   version is among `versions` (acceptable: nothing to negotiate, 6.1), count is 0 or over 256,
;   or it does not fit. One per datagram at most (17.2.1-12): the caller's to keep. out must not
;   overlap the received datagram. Callee-saved registers kept.
; -----------------------------------------------------------------------------
global httpasm_quic_version_negotiation:function (httpasm_quic_version_negotiation.end - httpasm_quic_version_negotiation)
align 16
httpasm_quic_version_negotiation:
    mov     r10, [rsp + 8]                  ; capacity (the seventh argument)
    push    rbx
    push    r12
    mov     rbx, rdi                        ; received
    cmp     rsi, HTTPASM_QUIC_MIN_INITIAL
    jb      .refused                        ; (5.2.2: a smaller datagram is dropped)
    ; What starts a connection: an Initial or a 0-RTT packet of the versions read whole, or any
    ; long header of a version read only to its invariants.
    movzx   eax, byte [rbx + httpasm_quic_header_view.type]
    cmp     eax, HTTPASM_QUIC_PACKET_UNKNOWN
    je      .starts
    cmp     eax, HTTPASM_QUIC_PACKET_0RTT
    ja      .refused                        ; a Handshake, short header, Retry or Version Negotiation
.starts:
    mov     rsi, rdx                        ; versions
    mov     rdx, rcx                        ; count
    mov     ecx, r8d                        ; random
    mov     r8, r9                          ; out
    mov     r9, r10                         ; capacity
    lea     r10, [r8 + r9]                  ; out's end
    mov     r11, r8                         ; out
    test    rdx, rdx
    jz      .refused
    cmp     rdx, 256
    ja      .refused                        ; (no deployment offers more; and count * 4 stays small)
    ; Its version among the offered ones: acceptable, nothing to negotiate (6.1).
    mov     eax, [rbx + httpasm_quic_header_view.version]
    xor     r12d, r12d
.acceptable:
    cmp     [rsi + r12 * 4], eax
    je      .refused
    inc     r12
    cmp     r12, rdx
    jb      .acceptable
    ; first + version + two length octets + both IDs + (count + 1) versions
    movzx   eax, byte [rbx + httpasm_quic_header_view.dcid_length]
    movzx   r12d, byte [rbx + httpasm_quic_header_view.scid_length]
    add     rax, r12
    lea     rax, [rax + rdx * 4 + 4 + 7]
    cmp     rax, r9
    ja      .refused
    mov     r12, rax                        ; the packet's octets
    mov     eax, ecx
    and     eax, 0x3F
    or      eax, 0xC0                       ; long header form, 0x40 set, the rest arbitrary
    mov     [r8], al
    mov     dword [r8 + 1], 0               ; Version 0
    lea     rdi, [r8 + 5]
    movzx   eax, byte [rbx + httpasm_quic_header_view.scid_length]
    mov     [rdi], al                       ; the client's Source Connection ID as our Destination
    inc     rdi
    mov     r8, rsi                         ; versions
    mov     r9, rdx                         ; count
    mov     rsi, [rbx + httpasm_quic_header_view.scid]
    mov     edx, ecx                        ; random
    mov     ecx, eax
    rep     movsb
    movzx   eax, byte [rbx + httpasm_quic_header_view.dcid_length]
    mov     [rdi], al                       ; its Destination as our Source
    inc     rdi
    mov     rsi, [rbx + httpasm_quic_header_view.dcid]
    mov     ecx, eax
    rep     movsb
.version:
    mov     eax, [r8]
    bswap   eax
    mov     [rdi], eax
    add     r8, 4
    add     rdi, 4
    dec     r9
    jnz     .version
    and     edx, 0xF0F0F0F0
    or      edx, 0x0A0A0A0A                 ; a reserved version (RFC 9000 15: 0x?a?a?a?a)
    bswap   edx
    mov     [rdi], edx
    mov     rax, r12
.done:
    pop     r12
    pop     rbx
    ret
.refused:
    mov     rax, -1
    jmp     .done
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_quic_retry(const httpasm_quic_header_view *received, const uint8_t *scid,
;                            size_t scid_length, const uint8_t *token, size_t token_length,
;                            uint8_t *out, size_t capacity)
;   A Retry packet (RFC 9000 17.2.5; RFC 9369 3.2's type bits for version 2) answering the client
;   packet `received` (an Initial or a 0-RTT packet: 17.2.5.1-3#1) into out[0..capacity): the
;   first octet (long header, fixed bit, the version's Retry type, the four unused bits set -
;   "an arbitrary value" (17.2.5-3), chosen as RFC 9001 A.4's and RFC 9369 A.4's examples have
;   them, so those Retries come out octet for octet), received's
;   Version, the client's Source Connection ID as the Destination, scid[0..scid_length) as the
;   Source - the ID the client will address next (17.2.5.1-2#3) - the token (made by the caller,
;   httpasm_quic_token_seal: what proves the address, 8.1.2), then the Retry Integrity Tag over
;   the client's Destination Connection ID (RFC 9001 5.8, httpasm_quic_retry_tag). Returns its
;   octets; -1 (nothing to send) when `received` is not an Initial or 0-RTT packet, scid passes
;   20 octets or equals the client's Destination Connection ID (17.2.5.1-2#1: "MUST NOT be equal"),
;   the token is empty (a client discards such a Retry: 17.2.5.2-2#2), it does not fit, or the tag
;   refuses it (a Retry past 4,096 octets with its ODCID). One per datagram at most
;   (17.2.5.1-3#2): the caller's to keep. out must not overlap the inputs. Callee-saved kept.
; -----------------------------------------------------------------------------
global httpasm_quic_retry:function (httpasm_quic_retry.end - httpasm_quic_retry)
align 16
httpasm_quic_retry:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 16                         ; (16-aligned for the tag's call)
    mov     rbx, rdi                        ; received
    mov     r12, rsi                        ; scid
    mov     r13, rdx                        ; scid_length
    mov     r14, rcx                        ; token
    mov     r15, r8                         ; token_length
    ; r9 = out; capacity is the seventh argument, above the return address and our frame.
    mov     r10, [rsp + 16 + 5 * 8 + 8]
    movzx   eax, byte [rbx + httpasm_quic_header_view.type]
    cmp     eax, HTTPASM_QUIC_PACKET_HANDSHAKE
    jae     .refused                        ; Initial (0) and 0-RTT (1) only
    cmp     r13, HTTPASM_QUIC_CID_MAX
    ja      .refused
    test    r15, r15
    jz      .refused
    ; scid must differ from the client's Destination Connection ID.
    movzx   ecx, byte [rbx + httpasm_quic_header_view.dcid_length]
    cmp     rcx, r13
    jne     .distinct
    mov     rsi, [rbx + httpasm_quic_header_view.dcid]
    mov     rdi, r12
    repe    cmpsb
    je      .refused                        ; every octet the same (or both empty)
.distinct:
    ; first + version + two length octets + both IDs + the token + the tag
    movzx   eax, byte [rbx + httpasm_quic_header_view.scid_length]
    add     rax, r13
    add     rax, r15
    jc      .refused
    add     rax, 7 + HTTPASM_QUIC_TAG
    jc      .refused
    cmp     rax, r10
    ja      .refused
    mov     [rsp], rax                      ; the packet's octets
    mov     edx, [rbx + httpasm_quic_header_view.version]
    mov     eax, 0xFF                       ; long, fixed, v1's Retry type 0b11, unused 0b1111
    cmp     edx, HTTPASM_QUIC_V2
    jne     .first
    mov     eax, 0xCF                       ; v2's Retry type 0b00 (RFC 9369 3.2), unused 0b1111
.first:
    mov     [r9], al
    bswap   edx
    mov     [r9 + 1], edx
    lea     rdi, [r9 + 5]
    movzx   ecx, byte [rbx + httpasm_quic_header_view.scid_length]
    mov     [rdi], cl                       ; the client's Source Connection ID as our Destination
    inc     rdi
    mov     rsi, [rbx + httpasm_quic_header_view.scid]
    rep     movsb
    mov     [rdi], r13b                     ; ours as the Source
    inc     rdi
    mov     rsi, r12
    mov     rcx, r13
    rep     movsb
    mov     rsi, r14                        ; the token
    mov     rcx, r15
    rep     movsb
    ; The tag over the client's original Destination Connection ID, written after the packet.
    mov     [rsp + 8], r9
    mov     edi, [rbx + httpasm_quic_header_view.version]
    mov     rsi, [rbx + httpasm_quic_header_view.dcid]
    movzx   edx, byte [rbx + httpasm_quic_header_view.dcid_length]
    mov     rcx, r9                         ; the packet without its tag
    mov     r8, [rsp]
    sub     r8, HTTPASM_QUIC_TAG
    lea     r9, [rcx + r8]                  ; the tag's place
    call    httpasm_quic_retry_tag
    test    eax, eax
    jnz     .refused
    mov     rax, [rsp]
.done:
    add     rsp, 16
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.refused:
    mov     rax, -1
    jmp     .done
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_quic_stateless_reset(const uint8_t token[16], size_t received,
;                                      httpasm_tls_random_fn random, void *context,
;                                      uint8_t *out, size_t capacity)
;   A Stateless Reset (RFC 9000 10.3) answering a datagram of `received` octets that matches no
;   connection, carrying `token` - the reset token of the connection ID it was addressed to
;   (httpasm_quic_reset_token, from the server's static key) - into out[0..capacity): the first
;   two bits 0b01 (a short header's look, 10.3's Figure 10), unpredictable octets drawn from
;   random(context, ...), the token last. Its size: one octet under `received` up to 43 octets
;   (10.3's SHOULD), else a random size from 43 to received - 1 (at most 1,200) - always smaller
;   than what it answers, so two endpoints resetting each other shrink to silence (10.3.3's
;   MUST), and always 21 octets at least (10.3). Returns its octets; -1 (send nothing) when
;   received is 21 octets or fewer (no reset can be both smaller and valid), it does not fit, or
;   random fails. Footgun: answer only datagrams whose connection ID this server issued with this
;   static key, and keep a budget of resets per address (10.3.3). Callee-saved kept.
; -----------------------------------------------------------------------------
global httpasm_quic_stateless_reset:function (httpasm_quic_stateless_reset.end - httpasm_quic_stateless_reset)
align 16
httpasm_quic_stateless_reset:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 16                         ; (16-aligned at the calls)
    mov     rbx, rdi                        ; token
    mov     r12, rdx                        ; random
    mov     r13, rcx                        ; context
    mov     r14, r8                         ; out
    mov     r15, r9                         ; capacity
    cmp     rsi, HTTPASM_QUIC_RESET_MIN
    jbe     .refused
    lea     rax, [rsi - 1]                  ; received - 1
    cmp     rsi, 43
    jbe     .sized                          ; one octet under what came (10.3)
    ; A random size in [43, min(received - 1, 1200)].
    mov     ecx, 1200
    cmp     rax, rcx
    cmova   rax, rcx
    mov     [rsp], rax
    mov     rdi, r13
    lea     rsi, [rsp + 8]
    mov     edx, 4
    call    r12
    test    eax, eax
    jnz     .refused
    mov     rcx, [rsp]
    sub     rcx, 43 - 1                     ; the sizes to choose from
    mov     eax, [rsp + 8]
    xor     edx, edx
    div     rcx
    lea     rax, [rdx + 43]
.sized:
    cmp     rax, r15
    ja      .refused
    mov     [rsp], rax
    mov     rdi, r13
    mov     rsi, r14
    lea     rdx, [rax - 16]                 ; the unpredictable octets
    call    r12
    test    eax, eax
    jnz     .refused
    mov     rax, [rsp]
    mov     cl, [r14]
    and     cl, 0x3F
    or      cl, 0x40                        ; 0b01: a short header's form and fixed bit
    mov     [r14], cl
    movdqu  xmm0, [rbx]
    movdqu  [r14 + rax - 16], xmm0          ; the token, last
.done:
    add     rsp, 16
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.refused:
    mov     rax, -1
    jmp     .done
.end:
