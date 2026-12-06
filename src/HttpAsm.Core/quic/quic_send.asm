; =============================================================================
; quic/quic_send.asm - the QUIC connection's send path (M4 step 4a-2; RFC 9000 8.1, 10.2.3, 10.3,
; 12.2, 13.2, 14.1, 17; RFC 9001 4.9, 5.4.2, 6.6; RFC 9002 2; RFC 9287 3).
;
; httpasm_quic_send writes a burst: datagrams of HTTPASM_QUIC_MIN_DATAGRAM octets at most (path
; MTU discovery, 4c, raises it), each filled while something is due, the burst ending with the
; first datagram shorter than that - UDP_SEGMENT's shape: every segment the burst's size, the last
; one perhaps smaller. A server that has not validated the client's address sends at most three
; times what it received (8.1-4#1), closing included (10.2.1).
;
; One datagram coalesces a packet per space with something due, Initial, Handshake, then 1-RTT
; (12.2): its frames are an ACK when one is owed (13.2.1) - or, closing, the CONNECTION_CLOSE alone
; - then HANDSHAKE_DONE and NEW_TOKEN in 1-RTT, then as much CRYPTO data as fits. A datagram that
; carries a client's Initial is padded to 1,200 octets, a server's when its Initial is
; ack-eliciting (14.1-1): the padding goes into the datagram's last packet as PADDING frames, and
; each earlier packet leaves room for the ones after it (HA_QUIC_PACKET_RESERVE), so the last one
; always fits and the padding always lands. Every packet holds 4 octets of packet number and
; payload at least, for header protection's sample (RFC 9001 5.4.2), and a short header packet at
; least our ID's length plus 22 octets (10.3-11#1), so that a stateless reset the peer answers it
; with can be both shorter and indistinguishable.
;
; Nothing is written past the room a packet is given, and no state moves for a packet that is not
; sent: the header's octets are known before any of them is written, and a space whose write key
; reached AES-GCM's confidentiality limit (RFC 9001 6.6: 2^23 packets) has nothing due - the seal
; would refuse it after its frames had consumed what they carry. (Step 4d's key update keeps a
; 1-RTT key below the limit; Initial and Handshake keys never come near it.)
;
; Closing (10.2.3): once the handshake is confirmed CONNECTION_CLOSE goes in a 1-RTT packet;
; before that, in every space we hold a write key for, since the peer may lack the later keys - an
; application's close turned, in Initial and Handshake packets, into a transport close with
; APPLICATION_ERROR and no reason.
;
; Keys: a client's first Handshake packet sent discards its Initial keys (RFC 9001 4.9.1).
;
; (4b) The Application space's packets carry, after their ACK, HANDSHAKE_DONE, NEW_TOKEN and CRYPTO
; frames, quic_flow.asm's: control frames owed, DATAGRAM frames, stream data (ha_quic_flow_out),
; each recorded. A client that holds the 0-RTT key and no 1-RTT key yet sends them in 0-RTT packets
; (RFC 9000 17.2.3: a long header of type 1 in version 1, 2 in version 2 - RFC 9369 3.2; RFC 9001 5.6:
; never once it has the 1-RTT key, 5.6-9), which carry no ACK, CRYPTO, HANDSHAKE_DONE or NEW_TOKEN
; (12.5) - a client has none of them to send there anyway.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "quic/conn.inc"

extern httpasm_quic_pn_length
extern httpasm_quic_seal
extern ha_quic_varint_put
extern ha_quic_ack_write
extern ha_quic_sent
extern ha_quic_discard
extern ha_quic_token_make
extern ha_quic_flow_wants
extern ha_quic_flow_out

QS_GCM_LIMIT        equ 1 << 23     ; AES-GCM's confidentiality limit, packets (RFC 9001 6.6; the
                                    ; seal's own QP_GCM_LIMIT)
HA_QUIC_PACKET_RESERVE equ 96       ; the room an earlier packet of a datagram leaves for each later
                                    ; one: the longest Handshake header (53: both IDs at 20 octets,
                                    ; a 4-octet number), an ACK's first octets and the tag

; ha_quic_packet_out's frame (above five pushes: 16-aligned).
PO_PN               equ 0           ; the packet number
PO_PN_LENGTH        equ 8           ; its octets in the header (1 to 4)
PO_HEADER           equ 16          ; the header's octets
PO_FLAGS            equ 24          ; the record's QR_* flags
PO_CRYPTO_OFFSET    equ 32          ; the CRYPTO octets it carries: their stream offset
PO_CRYPTO_LENGTH    equ 40          ; and their count
PO_END              equ 48          ; where the payload must end: the room less the tag
PO_FILL             equ 56          ; the octets the packet must reach (0: none)
PO_SPACE            equ 64          ; the packet number space
PO_LENGTH_AT        equ 72          ; a long header's Length field's address
PO_PAYLOAD          equ 80          ; the payload's octets, at the seal (a cursor before)
PO_SIZE             equ 88          ; the sealed packet's octets
PO_FRAMES           equ 96          ; (4b) its frame records: the first's index, their count << 32
PO_TOKEN            equ 112         ; a NEW_TOKEN's token (QT_TOKEN_MAX octets)
PO_FRAME            equ PO_TOKEN + ((QT_TOKEN_MAX + 15) & -16)

section .rodata
; A space's write level (HTTPASM_QUIC_*), and its long header packet type's bits (already in place,
; << 4) under versions 1 and 2 (RFC 9000 17.2; RFC 9369 3.2: v2 numbers the types differently).
qs_space_level:
    db  HTTPASM_QUIC_INITIAL, HTTPASM_QUIC_HANDSHAKE, HTTPASM_QUIC_APPLICATION
qs_type_v1:
    db  0x00, 0x20, 0x10                    ; Initial 0b00, Handshake 0b10, 0-RTT 0b01 (by space)
qs_type_v2:
    db  0x10, 0x30, 0x20                    ; Initial 0b01, Handshake 0b11, 0-RTT 0b10

section .text

; -----------------------------------------------------------------------------
; int64_t httpasm_quic_send(httpasm_quic_connection *c, uint8_t *out, size_t capacity,
;                           uint64_t now, httpasm_quic_burst *burst)
;   The packets due now (httpasm.h): rdi c, rsi out, rdx capacity, rcx now, r8 burst (0: not
;   described). Returns the octets written (0: nothing due, or the amplification limit reached),
;   -1 when closed.
; -----------------------------------------------------------------------------
global httpasm_quic_send:function (httpasm_quic_send.end - httpasm_quic_send)
align 16
httpasm_quic_send:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    sub     rsp, 8                          ; (16-aligned for the calls)
    mov     rbx, rdi
    mov     r12, rsi                        ; out
    mov     r13, rdx                        ; capacity
    mov     rbp, r8                         ; the burst
    xor     r14d, r14d                      ; octets written
    xor     r15d, r15d                      ; datagrams
    mov     rax, -1
    cmp     dword [rbx + ha_quic_conn.state], QC_CLOSED
    je      .out
    mov     [rbx + ha_quic_conn.now], rcx
    cmp     dword [rbx + ha_quic_conn.state], QC_DRAINING
    je      .told                           ; draining: nothing is sent (10.2.2)
.datagram:
    ; A datagram needs HTTPASM_QUIC_MIN_DATAGRAM octets of the caller's room even when the limit
    ; below gives it fewer: ha_quic_datagram_out never writes past the room it is given, and that
    ; room never passes the caller's.
    mov     rax, r13
    sub     rax, r14
    cmp     rax, HTTPASM_QUIC_MIN_DATAGRAM
    jb      .told
    mov     esi, HTTPASM_QUIC_MIN_DATAGRAM
    ; A server before the client's address is validated: three times what it received, at most
    ; (8.1-4#1); the receive path counts what came, this what goes.
    mov     eax, [rbx + ha_quic_conn.flags]
    and     eax, QF_SERVER | QF_VALIDATED
    cmp     eax, QF_SERVER
    jne     .limited
    mov     rax, [rbx + ha_quic_conn.received_octets]
    lea     rax, [rax + rax * 2]
    sub     rax, [rbx + ha_quic_conn.sent_octets]
    jbe     .told                           ; the limit reached
    cmp     rax, rsi
    jae     .limited
    mov     esi, eax
.limited:
    lea     rdi, [r12 + r14]
    call    ha_quic_datagram_out
    test    rax, rax
    jz      .told
    add     r14, rax
    inc     r15
    mov     ecx, [rbx + ha_quic_conn.flags]
    and     ecx, QF_SERVER | QF_VALIDATED
    cmp     ecx, QF_SERVER
    jne     .counted
    add     [rbx + ha_quic_conn.sent_octets], rax
.counted:
    cmp     rax, HTTPASM_QUIC_MIN_DATAGRAM
    jae     .datagram                       ; a full one: perhaps another behind it
.told:
    test    rbp, rbp
    jz      .written
    ; The burst: its segment size the first datagram's (every one but the last is full).
    mov     rax, HTTPASM_QUIC_MIN_DATAGRAM
    cmp     r15, 1
    ja      .size
    mov     rax, r14                        ; one datagram (or none): its own size
.size:
    mov     [rbp + httpasm_quic_burst.size], rax
    mov     [rbp + httpasm_quic_burst.count], r15
    mov     [rbp + httpasm_quic_burst.length], r14
    mov     dword [rbp + httpasm_quic_burst.ecn], 0
    mov     dword [rbp + httpasm_quic_burst.reserved], 0
    lea     rax, [rbx + ha_quic_conn.path]
    mov     [rbp + httpasm_quic_burst.path], rax
    mov     rax, [rbx + ha_quic_conn.now]
    mov     [rbp + httpasm_quic_burst.release], rax
.written:
    mov     rax, r14
.out:
    add     rsp, 8
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_wants - whether a packet number space has something to send now.
;   In: rbx the connection, esi the space. Out: eax 1 or 0; edx 1 when what is due is
;   ack-eliciting (CRYPTO, HANDSHAKE_DONE, NEW_TOKEN), else 0. Clobbers rcx, r8.
; -----------------------------------------------------------------------------
align 16
ha_quic_wants:
    xor     eax, eax
    xor     edx, edx
    lea     rcx, [rel qs_space_level]
    movzx   ecx, byte [rcx + rsi]
    mov     r8, [rbx + ha_quic_conn.keys_tx + rcx * 8]
    test    r8, r8
    jnz     .keyed
    ; (4b) The Application space with no 1-RTT key: a client's 0-RTT key, while it has one.
    cmp     ecx, HTTPASM_QUIC_APPLICATION
    jne     .done                           ; no write key in it (yet, or any more)
    mov     r8, [rbx + ha_quic_conn.keys_tx + HTTPASM_QUIC_EARLY * 8]
    test    r8, r8
    jz      .done
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jnz     .done                           ; (a server never writes with it: RFC 9001 5.6)
.keyed:
    ; A key AES-GCM may seal no more packets under (RFC 9001 6.6) sends nothing (the file's header).
    cmp     dword [r8 + httpasm_quic_key.suite], HTTPASM_TLS_CHACHA20_POLY1305_SHA256
    je      .usable
    cmp     qword [r8 + httpasm_quic_key.sealed], QS_GCM_LIMIT
    jae     .done
.usable:
    imul    r8d, esi, ha_quic_space_size
    lea     r8, [rbx + ha_quic_conn.spaces + r8]
    test    dword [r8 + ha_quic_space.flags], SF_DISCARDED
    jnz     .done
    test    dword [rbx + ha_quic_conn.flags], QF_CLOSE_OWED
    jz      .open
    ; Closing: the spaces its CONNECTION_CLOSE goes in (10.2.3) - after confirmation 1-RTT alone,
    ; before it every space we can write in.
    test    dword [rbx + ha_quic_conn.flags], QF_CONFIRMED
    jz      .yes
    cmp     esi, QS_APPLICATION
    je      .yes
    ret
.open:
    cmp     dword [rbx + ha_quic_conn.state], QC_CLOSING
    jae     .done                           ; closing, its close sent: nothing until a packet comes
    imul    ecx, esi, ha_quic_crypto_size
    mov     rax, [rbx + ha_quic_conn.crypto + rcx + ha_quic_crypto.send_next]
    cmp     rax, [rbx + ha_quic_conn.crypto + rcx + ha_quic_crypto.send_length]
    jb      .eliciting                      ; CRYPTO octets never sent
    cmp     esi, QS_APPLICATION
    jne     .ack
    test    dword [rbx + ha_quic_conn.flags], QF_DONE_OWED
    jnz     .eliciting
    mov     ecx, [rbx + ha_quic_conn.flags]
    and     ecx, QF_TOKEN_OWED | QF_CONFIRMED
    cmp     ecx, QF_TOKEN_OWED | QF_CONFIRMED
    je      .eliciting                      ; NEW_TOKEN, once confirmed
    push    rsi
    push    r8
    sub     rsp, 8
    call    ha_quic_flow_wants              ; (4b) control, DATAGRAM or stream frames
    add     rsp, 8
    pop     r8
    pop     rsi
    imul    r8d, esi, ha_quic_space_size    ; (the space again: the call took r8)
    lea     r8, [rbx + ha_quic_conn.spaces + r8]
    test    eax, eax
    jnz     .eliciting
.ack:
    xor     eax, eax
    test    dword [r8 + ha_quic_space.flags], SF_ACK_NOW
    jz      .done
.yes:
    mov     eax, 1
.done:
    ret
.eliciting:
    mov     eax, 1
    mov     edx, 1
    ret

; -----------------------------------------------------------------------------
; ha_quic_datagram_out - one datagram: a packet for each space with something due, the last one
; padded when the datagram must reach 1,200 octets (14.1).
;   In: rbx the connection, rdi where it goes, esi its octets at most. Out: rax its octets (0:
;   nothing due, or no room for what is). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_datagram_out:
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    sub     rsp, 16                         ; [rsp] the last space that sends, [rsp+4] padding
                                            ; needed, [rsp+8] QF_CLOSE_OWED as it came
    mov     r12, rdi                        ; the datagram
    mov     r13d, esi                       ; its room
    xor     r14d, r14d                      ; its octets so far
    mov     eax, [rbx + ha_quic_conn.flags]
    and     eax, QF_CLOSE_OWED
    mov     [rsp + 8], eax
    ; The spaces that send (ebp's bits), and whether the datagram is padded: a client's Initial
    ; always (14.1-1#1), a server's when it is ack-eliciting (14.1-1#2).
    xor     ebp, ebp
    mov     dword [rsp + 4], 0
    xor     r15d, r15d
.want:
    mov     esi, r15d
    call    ha_quic_wants
    test    eax, eax
    jz      .want_next
    bts     ebp, r15d
    test    r15d, r15d
    jnz     .want_next                      ; (only an Initial asks for padding)
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jz      .pad
    test    edx, edx
    jz      .want_next
.pad:
    mov     dword [rsp + 4], 1
.want_next:
    inc     r15d
    cmp     r15d, QS_COUNT
    jb      .want
    cmp     dword [rsp + 4], 0
    je      .chosen
    cmp     r13d, HTTPASM_QUIC_MIN_DATAGRAM
    jae     .chosen
    ; No room for a padded Initial (a server's amplification limit): the other spaces may still
    ; send in a smaller datagram (8.1-4#1 counts octets, not datagrams).
    btr     ebp, QS_INITIAL
    mov     dword [rsp + 4], 0
.chosen:
    test    ebp, ebp
    jz      .none
    bsr     eax, ebp
    mov     [rsp], eax                      ; the last space that sends
    xor     r15d, r15d
.space:
    bt      ebp, r15d
    jnc     .space_next
    ; Its room: what is left, less a reserve for each later packet.
    mov     edx, r13d
    sub     edx, r14d
    lea     ecx, [r15 + 1]
    mov     eax, ebp
    shr     eax, cl                         ; the later spaces' bits
    popcnt  eax, eax
    imul    eax, eax, HA_QUIC_PACKET_RESERVE
    sub     edx, eax
    jbe     .space_next                     ; (a room the amplification limit squeezed: the later
                                            ; packets take it)
    xor     ecx, ecx                        ; the fill: none, but for the last packet of a padded
    cmp     r15d, [rsp]                     ; datagram, which reaches 1,200 with the rest
    jne     .packet
    cmp     dword [rsp + 4], 0
    je      .packet
    mov     ecx, HTTPASM_QUIC_MIN_DATAGRAM
    sub     ecx, r14d
.packet:
    mov     esi, r15d
    lea     rdi, [r12 + r14]
    call    ha_quic_packet_out
    add     r14, rax
.space_next:
    inc     r15d
    cmp     r15d, QS_COUNT
    jb      .space
    test    r14, r14
    jz      .none
    ; A close owed went in every space that takes it: owed again only when a packet comes while
    ; closing (10.2.1; the receive path sets it).
    mov     eax, [rsp + 8]
    not     eax
    and     [rbx + ha_quic_conn.flags], eax
    mov     rax, r14
    jmp     .out
.none:
    xor     eax, eax
.out:
    add     rsp, 16
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ha_quic_packet_out - one packet of a space, sealed (the file's header).
;   In: rbx the connection, esi the space, rdi where it goes, edx its octets at most, ecx the
;   octets it must reach at least (0: none). Out: rax its octets; 0 when nothing was written - no
;   room for its header, the sample's octets and the tag, or nothing due after all - and then no
;   state moved. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_packet_out:
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    sub     rsp, PO_FRAME
    mov     r12, rdi                        ; the packet
    mov     eax, esi
    mov     [rsp + PO_SPACE], rax
    mov     eax, ecx
    mov     [rsp + PO_FILL], rax
    xor     eax, eax
    mov     [rsp + PO_FLAGS], rax
    mov     [rsp + PO_CRYPTO_OFFSET], rax
    mov     [rsp + PO_CRYPTO_LENGTH], rax
    mov     [rsp + PO_FRAMES], rax
    mov     r15d, edx                       ; the room
    imul    eax, esi, ha_quic_space_size
    lea     r14, [rbx + ha_quic_conn.spaces + rax]
    lea     rax, [rel qs_space_level]
    movzx   ebp, byte [rax + rsi]           ; the level
    cmp     ebp, HTTPASM_QUIC_APPLICATION
    jne     .leveled
    cmp     qword [rbx + ha_quic_conn.keys_tx + HTTPASM_QUIC_APPLICATION * 8], 0
    jne     .leveled
    mov     ebp, HTTPASM_QUIC_EARLY         ; (4b) a client's 0-RTT packet (ha_quic_wants chose it)
    or      qword [rsp + PO_FLAGS], QR_EARLY
.leveled:
    ; The packet number and its octets (17.1: enough for twice the span unacknowledged).
    mov     rdi, [r14 + ha_quic_space.next_pn]
    mov     [rsp + PO_PN], rdi
    mov     rsi, [r14 + ha_quic_space.largest_acked]
    call    httpasm_quic_pn_length
    mov     [rsp + PO_PN_LENGTH], rax
    ; The header's octets, before any is written: a short header's first octet, the peer's ID and
    ; the number; a long header's first octet, version, both IDs with their lengths, an Initial's
    ; token with its length (a client's; a server's is empty), the 2-octet Length and the number.
    movzx   ecx, byte [rbx + ha_quic_conn.dcid_length]
    lea     rcx, [rcx + rax + 1]
    cmp     ebp, HTTPASM_QUIC_APPLICATION
    je      .measured
    movzx   edx, byte [rbx + ha_quic_conn.scid_length]
    lea     rcx, [rcx + rdx + 4 + 1 + 1 + 2]
    cmp     ebp, HTTPASM_QUIC_INITIAL
    jne     .measured
    inc     rcx                             ; the token's length, one octet when empty
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jnz     .measured
    mov     rdx, [rbx + ha_quic_conn.token_length]
    add     rcx, rdx
    cmp     rdx, 63
    jbe     .measured
    inc     rcx                             ; two octets for 64 .. 16383 (HTTPASM_QUIC_TOKEN_MAX
                                            ; is 1,024)
.measured:
    mov     [rsp + PO_HEADER], rcx
    ; The room: the header, the payload the sample needs (4 octets with the number's, 1 at least),
    ; the tag.
    mov     edx, 4
    sub     edx, eax
    jnz     .least
    mov     edx, 1                          ; (a 4-octet number: one octet of payload still)
.least:
    lea     rax, [rcx + rdx + HTTPASM_QUIC_TAG]
    cmp     rax, r15
    ja      .nothing                        ; (nothing written, nothing moved)
    lea     rax, [r12 + r15 - HTTPASM_QUIC_TAG]
    mov     [rsp + PO_END], rax
    ; The header.
    mov     rdi, r12
    cmp     ebp, HTTPASM_QUIC_APPLICATION
    je      .short
    mov     rsi, [rsp + PO_SPACE]
    lea     rax, [rel qs_type_v1]
    cmp     dword [rbx + ha_quic_conn.version], HTTPASM_QUIC_V2
    jne     .typed
    lea     rax, [rel qs_type_v2]
.typed:
    movzx   eax, byte [rax + rsi]
    or      eax, 0xC0                       ; Header Form and the QUIC Bit (greased below)
    mov     rcx, [rsp + PO_PN_LENGTH]
    lea     eax, [rax + rcx - 1]            ; the number's octets - 1, in the low bits
    call    .grease
    mov     [rdi], al
    mov     eax, [rbx + ha_quic_conn.version]
    bswap   eax
    mov     [rdi + 1], eax
    movzx   ecx, byte [rbx + ha_quic_conn.dcid_length]
    mov     [rdi + 5], cl
    add     rdi, 6
    lea     rsi, [rbx + ha_quic_conn.dcid]
    rep     movsb
    movzx   ecx, byte [rbx + ha_quic_conn.scid_length]
    mov     [rdi], cl
    inc     rdi
    lea     rsi, [rbx + ha_quic_conn.scid]
    rep     movsb
    cmp     ebp, HTTPASM_QUIC_INITIAL
    jne     .length_field
    ; An Initial's token: a client's - a Retry's or a NEW_TOKEN's - and none from a server
    ; (17.2.2). The room was measured: the writer cannot refuse.
    xor     eax, eax
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jnz     .token_length
    mov     rax, [rbx + ha_quic_conn.token_length]
.token_length:
    mov     r13, [rsp + PO_END]
    mov     r8, rax
    call    ha_quic_varint_put
    mov     rcx, r8
    mov     rsi, [rbx + ha_quic_conn.token]
    rep     movsb
.length_field:
    mov     [rsp + PO_LENGTH_AT], rdi       ; two octets, written once the payload is known
    add     rdi, 2
    jmp     .number
.short:
    mov     eax, 0x40                       ; the QUIC Bit (greased below); Spin and Key Phase 0
    mov     rcx, [rsp + PO_PN_LENGTH]
    lea     eax, [rax + rcx - 1]
    call    .grease
    mov     [rdi], al
    inc     rdi
    movzx   ecx, byte [rbx + ha_quic_conn.dcid_length]
    lea     rsi, [rbx + ha_quic_conn.dcid]
    rep     movsb
.number:
    ; The number's low octets, big-endian.
    mov     rax, [rsp + PO_PN]
    mov     rcx, [rsp + PO_PN_LENGTH]
    lea     rdx, [rdi + rcx]
.pn_octet:
    dec     rdx
    mov     [rdx], al
    shr     rax, 8
    cmp     rdx, rdi
    ja      .pn_octet
    add     rdi, rcx
    mov     r15, rdi                        ; the payload's start
    mov     r13, [rsp + PO_END]             ; (the writers' end)
    ; The frames.
    test    dword [rbx + ha_quic_conn.flags], QF_CLOSE_OWED
    jnz     .close
    cmp     ebp, HTTPASM_QUIC_EARLY
    je      .flow                           ; 0-RTT: no ACK, CRYPTO, HANDSHAKE_DONE or NEW_TOKEN
    ; An ACK when one is owed or a packet came since the last one sent here (13.2.1).
    test    dword [r14 + ha_quic_space.flags], SF_ACK_NOW | SF_NEW
    jz      .acked
    mov     rsi, [rsp + PO_SPACE]
    call    ha_quic_ack_write               ; (CF: no range, or no room: then none)
.acked:
    cmp     ebp, HTTPASM_QUIC_APPLICATION
    jne     .crypto
    test    dword [rbx + ha_quic_conn.flags], QF_DONE_OWED
    jz      .new_token
    cmp     rdi, r13
    jae     .crypto                         ; (owed still: the next packet)
    mov     byte [rdi], HTTPASM_QUIC_FRAME_HANDSHAKE_DONE
    inc     rdi
    and     dword [rbx + ha_quic_conn.flags], ~QF_DONE_OWED
    or      qword [rsp + PO_FLAGS], QR_DONE | QR_ACK_ELICITING | QR_IN_FLIGHT
.new_token:
    mov     eax, [rbx + ha_quic_conn.flags]
    and     eax, QF_TOKEN_OWED | QF_CONFIRMED
    cmp     eax, QF_TOKEN_OWED | QF_CONFIRMED
    jne     .crypto
    ; A NEW_TOKEN (8.1.3, 19.7): the room checked before the token is made (it draws randomness
    ; and seals), for the largest token a frame could carry.
    mov     rax, r13
    sub     rax, rdi
    cmp     rax, 1 + 1 + QT_TOKEN_MAX
    jb      .crypto                         ; (owed still: the next packet)
    mov     [rsp + PO_PAYLOAD], rdi         ; (the cursor kept across the call)
    lea     rdi, [rsp + PO_TOKEN]
    call    ha_quic_token_make
    mov     rdi, [rsp + PO_PAYLOAD]
    and     dword [rbx + ha_quic_conn.flags], ~QF_TOKEN_OWED
    test    rax, rax
    jle     .crypto                         ; the random source failed: no token this connection
    mov     byte [rdi], HTTPASM_QUIC_FRAME_NEW_TOKEN
    inc     rdi
    mov     r8, rax
    call    ha_quic_varint_put
    mov     rcx, r8
    lea     rsi, [rsp + PO_TOKEN]
    rep     movsb
    or      qword [rsp + PO_FLAGS], QR_TOKEN | QR_ACK_ELICITING | QR_IN_FLIGHT
.crypto:
    ; CRYPTO (19.6): what TLS queued that was never sent, as much as fits - its offset, a 2-octet
    ; length, the octets. The room is exact, so a packet with more to carry than room ends at its
    ; room's end.
    imul    eax, [rsp + PO_SPACE], ha_quic_crypto_size
    lea     r8, [rbx + ha_quic_conn.crypto + rax]
    mov     rax, [r8 + ha_quic_crypto.send_next]
    mov     rcx, [r8 + ha_quic_crypto.send_length]
    sub     rcx, rax                        ; never sent
    jz      .flow
    mov     rdx, r13
    sub     rdx, rdi
    sub     rdx, 1 + 2 + 1                  ; the type, the length, the offset's first octet
    cmp     rax, 63
    jbe     .offset_sized
    dec     rdx
    cmp     rax, 16383
    jbe     .offset_sized
    sub     rdx, 2
    cmp     rax, 0x3FFFFFFF
    jbe     .offset_sized
    sub     rdx, 4                          ; (an offset past 2^30: eight octets)
.offset_sized:
    test    rdx, rdx
    jle     .flow                           ; not one octet of data fits
    cmp     rcx, rdx
    jbe     .crypto_cap
    mov     rcx, rdx
.crypto_cap:
    cmp     rcx, 16383
    jbe     .crypto_write
    mov     ecx, 16383                      ; (the 2-octet length's most)
.crypto_write:
    mov     [rsp + PO_CRYPTO_OFFSET], rax
    mov     [rsp + PO_CRYPTO_LENGTH], rcx
    mov     byte [rdi], HTTPASM_QUIC_FRAME_CRYPTO
    inc     rdi
    call    ha_quic_varint_put              ; the offset (rax; the room was counted above)
    mov     rcx, [rsp + PO_CRYPTO_LENGTH]
    mov     eax, ecx
    or      eax, 0x4000                     ; the length, always two octets
    xchg    al, ah
    mov     [rdi], ax
    add     rdi, 2
    mov     rsi, [r8 + ha_quic_crypto.send] ; (r8 kept: the writer clobbers rcx and rdx alone)
    add     rsi, [rsp + PO_CRYPTO_OFFSET]
    rep     movsb
    mov     rax, [rsp + PO_CRYPTO_LENGTH]
    add     [r8 + ha_quic_crypto.send_next], rax
    or      qword [rsp + PO_FLAGS], QR_CRYPTO | QR_ACK_ELICITING | QR_IN_FLIGHT
.flow:
    ; (4b) The Application space's frames of quic_flow.asm, each recorded: control frames, DATAGRAM
    ; frames, stream data (0-RTT and 1-RTT packets; Initial and Handshake ones carry none).
    cmp     ebp, HTTPASM_QUIC_HANDSHAKE
    je      .padding
    cmp     ebp, HTTPASM_QUIC_INITIAL
    je      .padding
    call    ha_quic_flow_out                ; (rdi the cursor, r13 the end: rdi moves on)
    test    eax, eax
    jz      .padding
    shl     rax, 32
    or      rax, rdx
    mov     [rsp + PO_FRAMES], rax
    or      qword [rsp + PO_FLAGS], QR_FRAMES | QR_ACK_ELICITING | QR_IN_FLIGHT
    jmp     .padding
.close:
    ; CONNECTION_CLOSE (19.19): a transport's, 0x1c, with its frame type and reason; an
    ; application's, 0x1d, with its reason in a 1-RTT packet, else 0x1c with APPLICATION_ERROR,
    ; frame type 0 and no reason (10.2.3). Not ack-eliciting, nor in flight unless padded
    ; (RFC 9002 2).
    mov     rax, [rbx + ha_quic_conn.error]
    mov     rdx, [rbx + ha_quic_conn.error_frame]
    mov     r8, [rbx + ha_quic_conn.reason_length]
    mov     ecx, HTTPASM_QUIC_FRAME_CONNECTION_CLOSE
    test    dword [rbx + ha_quic_conn.error_flags], HTTPASM_QUIC_EF_APPLICATION
    jz      .close_room
    cmp     ebp, HTTPASM_QUIC_APPLICATION
    je      .close_application
    mov     eax, HTTPASM_QUIC_APPLICATION_ERROR
    xor     edx, edx
    xor     r8d, r8d
    jmp     .close_room
.close_application:
    mov     ecx, HTTPASM_QUIC_FRAME_APPLICATION_CLOSE
.close_room:
    ; The frame's fixed fields at their widest - the type, an 8-octet error, an 8-octet frame
    ; type, a 2-octet reason length (512 octets kept at most) - then the reason when it all fits:
    ; a reason cut to the room could end inside a UTF-8 character (19.19 asks for UTF-8), and it
    ; is diagnostics only, so a packet too small for it carries none.
    mov     r9, r13
    sub     r9, rdi
    sub     r9, 1 + 8 + 8 + 2
    jb      .nothing                        ; (no room: nothing moved; owed still)
    cmp     r8, r9
    jbe     .reason_fits
    xor     r8d, r8d
.reason_fits:
    mov     [rsp + PO_CRYPTO_LENGTH], r8    ; (the slots borrowed: a close's packet has no CRYPTO)
    mov     [rsp + PO_CRYPTO_OFFSET], rdx
    mov     [rdi], cl
    inc     rdi
    mov     r9d, ecx
    call    ha_quic_varint_put              ; the error
    cmp     r9d, HTTPASM_QUIC_FRAME_CONNECTION_CLOSE
    jne     .close_reason
    mov     rax, [rsp + PO_CRYPTO_OFFSET]
    call    ha_quic_varint_put              ; the frame type
.close_reason:
    mov     rax, [rsp + PO_CRYPTO_LENGTH]
    call    ha_quic_varint_put              ; the reason's length
    mov     rcx, [rsp + PO_CRYPTO_LENGTH]
    mov     rsi, [rbx + ha_quic_conn.reason]
    rep     movsb
    xor     eax, eax
    mov     [rsp + PO_CRYPTO_OFFSET], rax   ; (the slots given back: the record carries no CRYPTO)
    mov     [rsp + PO_CRYPTO_LENGTH], rax
.padding:
    ; PADDING: the sample's octets with the number (RFC 9001 5.4.2), a short header's our ID's
    ; length + 22 octets in all (10.3-11#1), and the fill asked for.
    mov     rax, rdi
    sub     rax, r15                        ; the payload's octets so far
    jnz     .sized_up
    cmp     qword [rsp + PO_FILL], 0
    je      .nothing                        ; nothing due after all (the ACK had no range): no
                                            ; frame was written, so no state moved
.sized_up:
    mov     edx, 4
    sub     rdx, [rsp + PO_PN_LENGTH]       ; the payload the sample needs (0 .. 3)
    cmp     rax, rdx
    jae     .sample_kept
    mov     rax, rdx
.sample_kept:
    ; The packet at this payload: header + payload + tag, raised to the minimums.
    mov     rdx, [rsp + PO_HEADER]
    lea     rdx, [rdx + rax + HTTPASM_QUIC_TAG]
    mov     rcx, [rsp + PO_FILL]
    cmp     ebp, HTTPASM_QUIC_APPLICATION
    jne     .fill
    movzx   r8d, byte [rbx + ha_quic_conn.scid_length]
    add     r8d, 22
    cmp     rcx, r8
    jae     .fill
    mov     rcx, r8
.fill:
    cmp     rdx, rcx
    jae     .padded
    sub     rcx, rdx
    add     rax, rcx                        ; more payload, of PADDING
.padded:
    lea     rcx, [r15 + rax]                ; the payload's end, within the room
    cmp     rcx, r13
    jbe     .zeros
    mov     rcx, r13
.zeros:
    sub     rcx, rdi
    jbe     .sized
    or      qword [rsp + PO_FLAGS], QR_IN_FLIGHT    ; padded: in flight (RFC 9002 2)
    xor     eax, eax
    rep     stosb
.sized:
    mov     rax, rdi
    sub     rax, r15
    mov     [rsp + PO_PAYLOAD], rax
    ; A long header's Length: the number, the payload and the tag (17.2), in two octets.
    cmp     ebp, HTTPASM_QUIC_APPLICATION
    je      .seal
    add     rax, [rsp + PO_PN_LENGTH]
    add     eax, HTTPASM_QUIC_TAG
    or      eax, 0x4000
    xchg    al, ah
    mov     rdx, [rsp + PO_LENGTH_AT]
    mov     [rdx], ax
.seal:
    ; The seal cannot refuse: the sample's octets are there, the header holds the number, and
    ; ha_quic_wants kept a spent key out.
    mov     rdi, [rbx + ha_quic_conn.keys_tx + rbp * 8]
    mov     rsi, r12
    mov     rdx, [rsp + PO_HEADER]
    mov     rcx, [rsp + PO_PAYLOAD]
    mov     r8, [rsp + PO_PN]
    call    httpasm_quic_seal
    mov     [rsp + PO_SIZE], rax
    ; Recorded for recovery; the space's next number.
    mov     rsi, [rsp + PO_SPACE]
    mov     rdx, [rsp + PO_PN]
    mov     rcx, rax
    mov     r8, [rsp + PO_FLAGS]
    mov     r9, [rsp + PO_CRYPTO_OFFSET]
    mov     r10, [rsp + PO_CRYPTO_LENGTH]
    mov     r11, [rsp + PO_FRAMES]
    call    ha_quic_sent
    inc     qword [r14 + ha_quic_space.next_pn]
    ; A client's first Handshake packet sent discards its Initial keys (RFC 9001 4.9.1).
    cmp     qword [rsp + PO_SPACE], QS_HANDSHAKE
    jne     .sent
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER | QF_HANDSHAKE_SENT
    jnz     .sent
    or      dword [rbx + ha_quic_conn.flags], QF_HANDSHAKE_SENT
    mov     esi, QS_INITIAL
    call    ha_quic_discard
.sent:
    mov     rax, [rsp + PO_SIZE]
    jmp     .out
.nothing:
    xor     eax, eax
.out:
    add     rsp, PO_FRAME
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret

; .grease: al the first octet. When the QUIC Bit is greased (both sides advertised
; grease_quic_bit: RFC 9287 3), its 0x40 drawn from the connection's xorshift64 state, a fresh
; value per packet so that no observer can count on it. Clobbers rcx, rdx.
.grease:
    test    dword [rbx + ha_quic_conn.flags], QF_GREASE
    jz      .greased
    mov     rdx, [rbx + ha_quic_conn.grease_state]
    mov     rcx, rdx
    shl     rcx, 13
    xor     rdx, rcx
    mov     rcx, rdx
    shr     rcx, 7
    xor     rdx, rcx
    mov     rcx, rdx
    shl     rcx, 17
    xor     rdx, rcx
    mov     [rbx + ha_quic_conn.grease_state], rdx
    shr     rdx, 32                         ; (the state's high half: xorshift's better bits)
    and     al, ~0x40
    and     edx, 0x40
    or      al, dl
.greased:
    ret
