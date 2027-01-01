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
; always fits and the padding always lands. Every packet carries its number in four octets
; ((M4 step 12a) HA_QUIC_PN_OCTETS, whatever the number: no length or offset reveals it, RFC 9001
; 9.5-2 - which also puts header protection's sample in the tag at least, 5.4.2), and a short
; header packet holds at least our ID's length plus 22 octets (10.3-11#1), so that a stateless
; reset the peer answers it with can be both shorter and indistinguishable.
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
;
; (4c) A burst goes on one path (burst->path; burst->flow_label its IPv6 label). A call first serves
; a path other than the active one that owes answers to PATH_CHALLENGE frames or its own challenge:
; one datagram of those probing frames alone (9.1), expanded to 1,200 octets within the path's
; amplification limit (8.2.1-5, 8.2.2-3), its own burst; then the active path's datagrams of its
; PLPMTU (14.2-3), within its limit when the peer's datagrams made it and it is not validated
; (9.3.1); and only when the active path had nothing else, a DPLPMTUD probe it may send (PING and
; PADDING alone, its probed size: RFC 9000 14.4), its own burst - probes fill idle time, never hold
; data back. The active path's 1-RTT packets carry its path frames after their ACK,
; and a datagram that holds one is expanded to 1,200 octets within the limit. The caller calls
; httpasm_quic_send again until it answers 0. Each packet's record names its path slot and the path
; generation it went under (RTT samples: 9.4-1).
;
; (5a) Recovery (quic/quic_loss.asm): CRYPTO octets declared lost or reclaimed by a PTO - the space's
; recovery window - go before any new CRYPTO octet (RFC 9000 13.3-4); a space that owes PTO probes
; (RFC 9002 6.2.4) has something due, and a packet of it that carries nothing ack-eliciting otherwise
; gets a PING (6.2.4-5), every probe being ack-eliciting (6.2.4-1#3); each ack-eliciting packet a space
; sends counts one of its probes off. Probes are owed by a count, not built here: what they carry is
; what the space has due, the reclaimed content first - and (the owner's "Repeat the hello", after M4) a
; client's Initial probe that would carry nothing, the pair's first having taken the whole recovery
; window (a one-datagram ClientHello), carries that hello once more instead of a PING (.initial_hello;
; 6.2.4-4#2).
;
; (5b) Congestion control (quic/quic_cc.asm): before each datagram of the active path the window and the
; pacer are asked (ha_quic_cc_gate: RFC 9002 7-7, 7.7) - a close, and a space owing PTO probes, pass
; both (7.5-1#1) -; a datagram either holds becomes ACK frames alone (DM_ACKS: such packets are not
; congestion controlled, RFC 9002 7, nor paced, 7.7-4), in the spaces whose ACK is due - a client's
; Initial, padded to 1,200 octets and so in flight, waits - and the loop ends there. What a datagram put
; in flight comes out of the pacer's bucket. The loop's end judges the application-limited state (7.8): a
; call that left a datagram's room in the window with nothing due marks it (acknowledgments grow nothing
; then), one the window or the pacer held back clears it (7.8-2), one the caller's room, the
; amplification limit or a short datagram (the burst's end, not the data's) stopped leaves it as it was
; - the next call judges -; a call that ended with nothing due gives up the one datagram past the window
; a recovery period's start allowed (B.6: it goes as the period starts, not whenever the application
; next fills the window). A DPLPMTUD probe is held to both like data (RFC 8899
; 3-3.7#1) - one the window cannot hold whole goes at the window's room when that still probes a step
; past the PLPMTU. (M5 step C4a) A call that ends with something held and no loss detection timer set asks
; for one (quic_loss.asm's ha_quic_held_timer): a client's Finished behind a window of 0-RTT or 1-RTT data
; the server cannot acknowledge without it goes on a probe timeout, or never - and so does data behind a window
; that a lost DPLPMTUD probe fills (2026-12-23). The burst's ECN mark
; (burst.ecn) is the active path's (quic_cc.asm's ha_quic_ecn_mark) - another path's burst and a DPLPMTUD probe's go unmarked -, and every packet of a marked burst is
; recorded QR_ECT0 and counted (ha_quic_ecn_sent), recorded or not.
;
; (5d) Careful Resume (quic/quic_resume.asm, RFC 9959): before the active path's first datagram a jump left
; unvalidated past a smoothed RTT ends (ha_quic_cr_tick); a call that ends with data the gate held back tells it
; (ha_quic_cr_held) - an observing round used its allowance, and a confirmed Reconnaissance that the window or
; the pacer held jumps there, the loop going on under the jump's window.
;
; (M4 step 12c) A flight before the packets that need it: a packet of a later space goes in a datagram only behind
; its earlier spaces' CRYPTO flights ended - a space whose flight this datagram's packet of it cannot carry to its
; last octet is the datagram's last packet, taking the reserves left for the later ones (and the padding), and the
; later spaces wait for the next datagram. The peer can open a later space's packet only once it read the flight
; before it whole: the Handshake keys come from the whole ServerHello, the 1-RTT keys from the server's Finished
; (RFC 8446 7.1), a server's 0-RTT key from the whole ClientHello - so a Handshake packet behind part of a
; ServerHello (X25519MLKEM768's, 1,100 octets and more, never ends in a first datagram's Initial packet), a 1-RTT
; packet behind part of a Handshake flight, or a 0-RTT packet behind part of a ClientHello reaches a peer that can
; only buffer it or drop it (RFC 9001 5.7) - and a capture's decoder cannot open it either: the QUIC interop
; runner's resumption check found no Certificate in our server's first handshake that way (quic-go's client,
; 2026-12-11), the packet that began it unreadable. The space's packet decides it as it measures its header, then
; its CRYPTO frame (PM_REST: the flight's end in the frame, or not) - a room the amplification limit left under the
; reserves too small for the header taking the rest as well. Closing - every space's CONNECTION_CLOSE in the
; datagram - and a datagram of acknowledgments alone (DM_ACKS) carry no CRYPTO frame, and keep the reserves.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "quic/conn.inc"

extern httpasm_quic_seal
extern ha_quic_seal_aead                ; (M4 step 10) quic_protect.asm: a 1-RTT packet's AEAD alone
extern ha_quic_hp_apply                 ; and the header protection of a list of them, in masks passes
extern ha_quic_varint_put
extern ha_quic_ack_write
extern ha_quic_sent
extern ha_quic_discard
extern ha_quic_token_make
extern ha_quic_flow_wants
extern ha_quic_flow_out
extern ha_quic_path_wants
extern ha_quic_path_frames
extern ha_quic_path_room
extern ha_quic_path_sent
extern ha_quic_path_sendable
extern ha_quic_path_left
extern ha_quic_path_dest
extern ha_quic_path_label
extern ha_quic_pmtu_due
extern ha_quic_pmtu_sent
extern ha_quic_ku_limit
extern ha_quic_numbers_spent             ; (M4 step 12a) quic_conn.asm: a space at 2^62 - 1
extern ha_quic_close_dated
extern ha_quic_loss_timer
extern ha_quic_held_timer
extern ha_quic_cc_gate
extern ha_quic_cc_paced
extern ha_quic_cc_limited
extern ha_quic_cr_tick
extern ha_quic_cr_held
extern ha_quic_ecn_mark
extern ha_quic_ecn_sent

QS_GCM_LIMIT        equ HA_QUIC_GCM_LIMIT   ; AES-GCM's confidentiality limit, packets (RFC 9001 6.6;
                                    ; the seal's own QP_GCM_LIMIT)
QS_DATA_LIMIT       equ HA_QUIC_GCM_LIMIT - HA_QUIC_CLOSE_RESERVE   ; (4d) where everything but a
                                    ; CONNECTION_CLOSE stops (conn.inc: the close's reserve)
HA_QUIC_PACKET_RESERVE equ 96       ; the room an earlier packet of a datagram leaves for each later
                                    ; one: the longest Handshake header (53: both IDs at 20 octets,
                                    ; a 4-octet number), an ACK's first octets and the tag

; ha_quic_packet_out's frame (above five pushes: 16-aligned).
PO_PN               equ 0           ; the packet number
                                    ; (8: free - (M4 step 12a) the number's octets are HA_QUIC_PN_OCTETS)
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
PO_MODE             equ 104         ; (4c) its path slot and mode (PM_*)
PO_DCID             equ 112         ; (4c) the Destination ID it carries (the slot's)
PO_DCID_LENGTH      equ 120         ; and its octets
PO_ACKED            equ 128         ; (M4 step 12a) its ACK frame's Largest Acknowledged + 1 (0: none)
PO_REST             equ 136         ; (M4 step 12c) under PM_REST: the datagram's rest (low dword) and the
                                    ; fill it reaches as the datagram's last packet (high dword)
PO_TOKEN            equ 144         ; a NEW_TOKEN's token (QT_TOKEN_MAX octets)
PO_FRAME            equ PO_TOKEN + ((QT_TOKEN_MAX + 15) & -16)

; (4c) ha_quic_packet_out's mode (r8d): the path slot in bits 0-7, and
PM_EXPANDED         equ 1 << 8      ; the datagram reaches 1,200 octets (a challenge in it checks the MTU)
PM_ALTERNATE        equ 1 << 9      ; a path other than the active one: its path frames alone (9.1)
PM_PROBE            equ 1 << 10     ; a DPLPMTUD probe: PING and PADDING alone (14.4)
PM_ACKS             equ 1 << 11     ; (5b) its ACK frame alone: the window or the pacer holds the datagram
PM_REST             equ 1 << 12     ; (M4 step 12c) later packets follow it in the datagram, and its space's
                                    ; CRYPTO flight is owed: when the flight would not end in this packet, the
                                    ; packet takes the datagram's rest (r9: PO_REST) and is its last
PM_TOOK_BIT         equ 13          ; (M4 step 12c) set by ha_quic_packet_out as it takes the rest (PM_REST's):
PM_TOOK             equ 1 << PM_TOOK_BIT    ; its answer's edx

; (5b) ha_quic_datagram_out's mode (edx in) and answer (edx out).
DM_ACKS             equ 1           ; the window or the pacer holds the datagram: ACK frames alone
DM_HELD             equ 2           ; something more than ACK frames was due and held back
; (5b) Why httpasm_quic_send's active-path loop stopped ([rsp+24]): what the application-limited state
; makes of it (RFC 9002 7.8).
SE_NOTHING          equ 0           ; nothing more was due
SE_HELD             equ 1           ; the window or the pacer held something back
SE_ROOM             equ 2           ; the caller's room or the amplification limit
; httpasm_quic_send's frame: its five quadwords (the header's comment at the sub), then (M4 step 10) the call's list
; of 1-RTT packets waiting for their header protection (conn.inc's .hp_batch: HA_QUIC_HP_BATCH places).
SQ_HP               equ 40
SQ_FRAME            equ SQ_HP + HA_QUIC_HP_BATCH * httpasm_quic_seal_item_size  ; six pushes + this: aligned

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
    sub     rsp, SQ_FRAME                   ; [rsp] the burst's segment size, [rsp+8] the path slot
                                            ; it goes on, [rsp+16] a datagram's octets (kept across
                                            ; a call); (5b) [rsp+24] why the active path's loop
                                            ; stopped (SE_*), [rsp+32] the window's and the pacer's
                                            ; verdict on the datagram; (M4 step 10) [rsp+SQ_HP] the
                                            ; header protection's list; 16-aligned for the calls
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
    ; (M4 step 10) The call's 1-RTT packets get their header protection a burst at a time: ha_quic_packet_out seals
    ; each one's AEAD and lists it here, and .written masks the list (ha_quic_hp_flush) - every path that writes a
    ; packet ends there, and the list is gone (.hp_batch 0) before the call returns.
    lea     rax, [rsp + SQ_HP]
    mov     [rbx + ha_quic_conn.hp_batch], rax
    mov     dword [rbx + ha_quic_conn.hp_count], 0
    ; (4d) This call has no events array: the last call's, which the caller may have reused, is not
    ; written - an event made here (a failure's CLOSED: ha_quic_fail) is owed to the next call instead.
    xor     eax, eax
    mov     [rbx + ha_quic_conn.events], rax
    mov     [rbx + ha_quic_conn.event_capacity], rax
    mov     [rbx + ha_quic_conn.event_count], rax
    mov     [rbx + ha_quic_conn.tx_ecn], al ; (5b) unmarked unless the active path's burst says so
    movzx   eax, byte [rbx + ha_quic_conn.active]
    mov     [rsp + 8], rax
    mov     qword [rsp], HTTPASM_QUIC_MIN_DATAGRAM
    cmp     dword [rbx + ha_quic_conn.state], QC_CLOSING
    jae     .ending
.live:
    ; A datagram needs HTTPASM_QUIC_MIN_DATAGRAM octets of the caller's room even when a limit gives
    ; it fewer: nothing writes past the room it is given, and that room never passes the caller's.
    cmp     r13, HTTPASM_QUIC_MIN_DATAGRAM
    jb      .told
    ; (4d) AES-GCM's confidentiality limit, before anything is sealed: our key update as it nears,
    ; or AEAD_LIMIT_REACHED when none can go in time (quic/quic_rekey.asm; RFC 9001 6.6-4) - the
    ; close then goes in this very call.
    call    ha_quic_ku_limit
    ; (4c) Another path's answers and challenge first: probing frames alone, their own burst - none
    ; while closing (the CONNECTION_CLOSE goes on the active path alone).
    cmp     dword [rbx + ha_quic_conn.state], QC_CLOSING
    jae     .active
    mov     rdi, r12
    call    ha_quic_alternate_out
    test    rax, rax
    jz      .active
    mov     r14, rax
    mov     r15d, 1
    mov     [rsp + 8], rdx
    mov     [rsp], rax
    jmp     .told
.active:
    ; The active path's datagrams: its PLPMTU each (14.2-3), within the caller's room - once it has an
    ; ID of the peer's to send to (9.3-2: a path without one waits for a NEW_CONNECTION_ID).
    movzx   edi, byte [rbx + ha_quic_conn.active]
    call    ha_quic_path_sendable
    test    eax, eax
    jz      .told
    QPATH   rax
    mov     eax, [rax + ha_quic_pth.mtu]
    cmp     rax, r13
    jbe     .sized
    mov     rax, r13                        ; (1,200 at least: checked above)
.sized:
    mov     [rsp], rax
    ; (5b) The burst's ECN mark, the active path's (RFC 9000 13.4.2); the pacer's hold judged afresh.
    call    ha_quic_ecn_mark
    mov     [rbx + ha_quic_conn.tx_ecn], al
    and     byte [rbx + ha_quic_conn.cc_flags], ~CC_PACED
    ; (5d) A Careful Resume jump unvalidated for more than a smoothed RTT ends before the window is asked
    ; (RFC 9959 3.3; quic/quic_resume.asm).
    call    ha_quic_cr_tick                 ; (rax, rcx, rdx)
.datagram:
    mov     qword [rsp + 24], SE_ROOM
    mov     rax, r13
    sub     rax, r14
    cmp     rax, [rsp]
    jb      .data_done                      ; no room for one more of the burst's size
    ; A path the peer's datagrams made, not validated: three times what came on it at most
    ; (8.1-4#1, 9.3.1) - the receive path counts what came, ha_quic_path_sent what goes.
    movzx   edi, byte [rbx + ha_quic_conn.active]
    call    ha_quic_path_room
    test    rax, rax
    jz      .data_done                      ; the limit reached
    mov     rsi, [rsp]
    cmp     rax, rsi
    jae     .limited
    mov     rsi, rax
.limited:
    ; (5b) The window and the pacer: the datagram as large as they allow (the window's room may make it
    ; smaller than the burst's size); held back by either, ACK frames alone (DM_ACKS).
    mov     [rsp + 16], rsi
    mov     rax, [rsp]
    call    ha_quic_cc_gate                 ; (rcx, rdx, rsi, r8, r9)
    mov     [rsp + 32], rdx                 ; (the verdict: 0 unless held back)
    test    rax, rax
    jz      .held_back
    cmp     rax, [rsp + 16]
    jae     .sized_up
    mov     [rsp + 16], rax                 ; the window's room: a smaller datagram (the burst's last)
.sized_up:
    mov     qword [rsp + 32], 0
.held_back:
    and     byte [rbx + ha_quic_conn.cc_flags], ~CC_FLIGHT
    xor     edx, edx
    cmp     qword [rsp + 32], 0
    setne   dl                              ; DM_ACKS
    mov     rsi, [rsp + 16]
    lea     rdi, [r12 + r14]
    call    ha_quic_datagram_out            ; (rax its octets; edx DM_HELD when it held something back)
    mov     qword [rsp + 24], SE_NOTHING
    test    edx, DM_HELD
    jz      .judged
    mov     qword [rsp + 24], SE_HELD
.judged:
    test    rax, rax
    jz      .data_done
    add     r14, rax
    inc     r15
    mov     [rsp + 16], rax
    movzx   edi, byte [rbx + ha_quic_conn.active]
    mov     rsi, rax
    call    ha_quic_path_sent
    cmp     qword [rsp + 32], 0
    jne     .data_done                      ; (5b) ACK frames alone went: nothing more until the hold lifts
    ; (5b) A datagram that put a packet in flight pays its octets from the pacer's bucket (CC_FLIGHT: ACK
    ; frames alone pay nothing, RFC 9002 7.7-4).
    test    byte [rbx + ha_quic_conn.cc_flags], CC_FLIGHT
    jz      .unpaid
    mov     rax, [rsp + 16]
    call    ha_quic_cc_paced
.unpaid:
    ; (5b) A datagram shorter than the burst's size ends the burst - its datagrams share one size - but
    ; says nothing of the data due (a stream's recovery tail, a frame the Length field cuts, the window's
    ; room): the call ends as a stop for room does (SE_ROOM), and the next call judges what is left.
    mov     qword [rsp + 24], SE_ROOM
    mov     rax, [rsp + 16]
    cmp     rax, [rsp]
    jae     .datagram                       ; a full one: perhaps another behind it
.data_done:
    ; (5b) The application-limited state (RFC 9002 7.8): set when nothing more was due and the window has
    ; a datagram's room left; cleared when the window or the pacer held something back (7.8-2: the pacer's
    ; delay is not the application's); as it was when the caller's room, the amplification limit or a short
    ; datagram stopped the loop. The pacer's time stands only while it holds something. Nothing more due also
    ; gives up the one datagram past the window a recovery period's start allowed (CC_ONE_MORE, B.6's
    ; MaybeSendOnePacket: sent as the period starts - RFC 9002 7-7's "when entering recovery" -, not
    ; whenever the application next fills the window); a hold keeps it - only the pacer can hold it
    ; (ha_quic_cc_gate), and the send its time allows takes it - and so does a stop for room. (5c) The state
    ; changes through ha_quic_cc_limited, which times them: CUBIC's curve leaves the limited time out.
    cmp     qword [rsp + 24], SE_HELD
    je      .held
    and     byte [rbx + ha_quic_conn.cc_flags], ~CC_PACED
    cmp     qword [rsp + 24], SE_NOTHING
    jne     .probe
    and     byte [rbx + ha_quic_conn.cc_flags], ~CC_ONE_MORE
    QPATH   rax
    mov     eax, [rax + ha_quic_pth.mtu]
    add     rax, [rbx + ha_quic_conn.bytes_in_flight]
    xor     ecx, ecx
    cmp     rax, [rbx + ha_quic_conn.cwnd]
    mov     eax, CC_APP_LIMITED
    cmova   eax, ecx                        ; (no full datagram's room left: the window is used)
    call    ha_quic_cc_limited              ; (5c: its changes timed for CUBIC; rax, rcx)
    jmp     .probe
.held:
    ; (5d) Careful Resume (quic/quic_resume.asm) hears of the hold - the gate's, SE_HELD comes after no other: an
    ; observing round used what it was allowed; a Reconnaissance whose path is confirmed jumps when the window or
    ; the pacer held the data (RFC 9959 3.2-9.1.1#2: deferred to the moment more is due than normal CC allows) -
    ; and the burst goes on under the jump's window, paced.
    call    ha_quic_cr_held                 ; (rax, rcx, rdx)
    test    eax, eax
    jnz     .datagram
    xor     eax, eax
    call    ha_quic_cc_limited
    ; (M5 step C4a) Held with no loss detection timer set: before the handshake is confirmed the Application
    ; space's packets have none (RFC 9002 6.2.1-7), and what the window holds may be the CRYPTO octets the
    ; peer needs to acknowledge them at all - a client's Finished, queued since the timer was last judged (a
    ; datagram received arms it for nothing but what an acknowledgment says). Judged again here, their probe
    ; timeout is set; and data behind a window that only a DPLPMTUD probe fills has one too. A timer set
    ; already stands: one that counts from now would move on with every call, and never come.
    cmp     qword [rbx + ha_quic_conn.loss_timer], 0
    jne     .probe
    mov     edx, [rsp + 32]                 ; the gate's verdict: the window's hold, or the pacer's
    call    ha_quic_held_timer              ; (the caller-saved registers)
.probe:
    ; (4c) A DPLPMTUD probe goes only in a call that had nothing else for the active path: probes
    ; fill idle time and never hold data back. Its own datagram and burst.
    test    r15, r15
    jnz     .told
    call    ha_quic_pmtu_due
    test    eax, eax
    jz      .told
    cmp     rax, r13
    ja      .told                           ; (the caller's room cannot hold it)
    ; (5b) In flight like data: the window and the pacer hold it alike (RFC 8899 3-3.7#1's MAY: the
    ; controller decides when a probe goes - RFC 9002 7-7 kept). One the window cannot hold whole goes at
    ; the window's room, while that still probes a step past the PLPMTU (else it waits): a search that
    ; starts at a jumbo link's MTU, past any initial window, would wait for good otherwise - the search
    ; takes the size probed as it is (ha_quic_pmtu_sent). Unmarked: its loss must tell of its size alone.
    mov     [rsp + 16], rax
    call    ha_quic_cc_gate
    cmp     rax, [rsp + 16]
    jae     .probe_sized
    QPATH   rcx
    mov     ecx, [rcx + ha_quic_pth.mtu]
    add     ecx, HA_QUIC_PMTU_STEP
    cmp     rax, rcx
    jb      .told                           ; held back, or too small to probe anything
    mov     [rsp + 16], rax
.probe_sized:
    mov     byte [rbx + ha_quic_conn.tx_ecn], HTTPASM_QUIC_ECN_NOT_ECT
    mov     rdi, r12
    mov     esi, [rsp + 16]
    call    ha_quic_probe_out
    test    rax, rax
    jz      .told
    mov     r14, rax
    mov     r15d, 1
    mov     [rsp], rax
    call    ha_quic_cc_paced                ; (the probe's octets: all in flight)
.told:
    ; (5a) A server not yet sure of the client's address: its loss detection timer was armed as each packet
    ; was recorded, before ha_quic_path_sent counted the packet's datagram against the amplification
    ; allowance (a datagram counts once it is whole) - judged again now, so an allowance spent disarms the
    ; PTO (RFC 9002 6.2.2.1-1: nothing could be sent at its expiry) until a datagram from the client
    ; lifts it (httpasm_quic_receive arms it again).
    test    r15, r15
    jz      .burst                          ; (nothing went: nothing changed)
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jz      .burst
    QPATH   rax
    test    dword [rax + ha_quic_pth.flags], PF_VALIDATED
    jnz     .burst
    call    ha_quic_loss_timer
.burst:
    test    rbp, rbp
    jz      .written
    ; The burst: its segment size the first datagram's (every one but the last is full).
    mov     rax, [rsp]
    cmp     r15, 1
    ja      .size
    mov     rax, r14                        ; one datagram (or none): its own size
.size:
    mov     [rbp + httpasm_quic_burst.size], rax
    mov     [rbp + httpasm_quic_burst.count], r15
    mov     [rbp + httpasm_quic_burst.length], r14
    movzx   eax, byte [rbx + ha_quic_conn.tx_ecn]   ; (5b) the mark its packets were recorded with
    mov     [rbp + httpasm_quic_burst.ecn], eax
    mov     edi, [rsp + 8]
    call    ha_quic_path_label
    mov     [rbp + httpasm_quic_burst.flow_label], eax
    mov     rax, [rsp + 8]
    imul    eax, eax, HA_QUIC_PATH_SIZE
    lea     rax, [rbx + ha_quic_conn.paths + rax + ha_quic_pth.addr]
    mov     [rbp + httpasm_quic_burst.path], rax
    mov     rax, [rbx + ha_quic_conn.now]
    mov     [rbp + httpasm_quic_burst.release], rax
.written:
    ; (M4 step 10) The listed 1-RTT packets' header protection, in masks passes (none listed: nothing); then no list -
    ; it lives on this frame.
    call    ha_quic_hp_flush
    mov     qword [rbx + ha_quic_conn.hp_batch], 0
    mov     rax, r14
.out:
    add     rsp, SQ_FRAME
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.ending:
    ja      .told                           ; draining: nothing is sent (10.2.2)
    call    ha_quic_close_dated             ; (rax, rcx: a close since the last call begins its period now)
    jmp     .live
.end:

; -----------------------------------------------------------------------------
; ha_quic_hp_flush - (M4 step 10) the send call's listed 1-RTT packets (.hp_batch, .hp_count) get their header
; protection, in masks passes of eight samples through the rounds side by side (ha_quic_hp_apply), and the list is
; empty again. The 1-RTT write key's header protection key masks them whichever generation sealed their AEADs: it is
; never updated (RFC 9001 6-6), so a key update's next key carries the same one (httpasm_quic_key_update keeps it).
;   In: rbx the connection (inside httpasm_quic_send: .hp_batch set). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_hp_flush:
    mov     edx, [rbx + ha_quic_conn.hp_count]
    test    edx, edx
    jz      .none
    mov     dword [rbx + ha_quic_conn.hp_count], 0
    mov     rdi, [rbx + ha_quic_conn.keys_tx + HTTPASM_QUIC_APPLICATION * 8]
    mov     rsi, [rbx + ha_quic_conn.hp_batch]
    jmp     ha_quic_hp_apply                ; (it returns to our caller)
.none:
    ret

; -----------------------------------------------------------------------------
; ha_quic_alternate_out - one datagram for a path other than the active one that owes answers to
; PATH_CHALLENGE frames that came on it or its own PATH_CHALLENGE (the first such slot): its probing
; frames alone in a 1-RTT packet sent to its own ID of the peer's (9.5-3), expanded to 1,200 octets
; when its amplification limit allows (8.2.1-5, 8.2.2-3#2: else smaller), counted against that limit.
;   In: rbx the connection, rdi where it goes (1,200 octets of room at least). Out: rax its octets (0:
;   none owed, or none may go), rdx its slot. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_alternate_out:
    push    r12
    push    r13
    push    r14
    mov     r12, rdi
    xor     eax, eax
    cmp     qword [rbx + ha_quic_conn.keys_tx + HTTPASM_QUIC_APPLICATION * 8], 0
    je      .out                            ; (no 1-RTT key: no other path exists yet)
    xor     r13d, r13d
.slot:
    cmp     r13b, [rbx + ha_quic_conn.active]
    je      .next
    mov     edi, r13d
    call    ha_quic_path_sendable
    test    eax, eax
    jz      .next
    mov     edi, r13d
    call    ha_quic_path_wants
    test    eax, eax
    jz      .next
    mov     edi, r13d
    call    ha_quic_path_room
    test    rax, rax
    jz      .next                           ; its limit reached: it waits for more to come
    mov     edx, HTTPASM_QUIC_MIN_DATAGRAM
    cmp     rax, rdx
    jbe     .room
    mov     eax, edx
.room:
    mov     r14, rax                        ; the room
    xor     ecx, ecx                        ; the fill: 1,200 when the room holds it, else none
    mov     r8d, r13d
    or      r8d, PM_ALTERNATE
    cmp     r14, HTTPASM_QUIC_MIN_DATAGRAM
    jb      .fill
    mov     ecx, HTTPASM_QUIC_MIN_DATAGRAM
    or      r8d, PM_EXPANDED
.fill:
    mov     esi, QS_APPLICATION
    mov     rdi, r12
    mov     edx, r14d
    call    ha_quic_packet_out
    test    rax, rax
    jz      .next
    mov     r14, rax
    mov     edi, r13d
    mov     rsi, rax
    call    ha_quic_path_sent
    mov     edi, r13d
    call    ha_quic_path_left               ; (a path let go: freed once its last answers went)
    mov     rax, r14
    mov     edx, r13d
    jmp     .out
.next:
    inc     r13d
    cmp     r13d, HTTPASM_QUIC_PATHS
    jb      .slot
    xor     eax, eax
.out:
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ha_quic_probe_out - a DPLPMTUD probe on the active path (RFC 9000 14.4): a 1-RTT packet of PING and
; PADDING alone filling esi octets, its own datagram, recorded as a probe (QR_PROBE) and in flight
; (ha_quic_pmtu_sent, from ha_quic_packet_out).
;   In: rbx the connection, rdi where it goes, esi its size. Out: rax its octets (0: the Application
;   space cannot send now). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_probe_out:
    push    r12
    push    r13
    sub     rsp, 8
    mov     r12, rdi
    mov     r13d, esi
    ; A 1-RTT key there, not spent (RFC 9001 6.6: ha_quic_wants' rule - the seal would refuse after
    ; the packet was built), and the connection not closing.
    cmp     dword [rbx + ha_quic_conn.state], QC_CLOSING
    jae     .none
    mov     rax, [rbx + ha_quic_conn.keys_tx + HTTPASM_QUIC_APPLICATION * 8]
    test    rax, rax
    jz      .none
    cmp     dword [rax + httpasm_quic_key.suite], HTTPASM_TLS_CHACHA20_POLY1305_SHA256
    je      .write
    ; (Unreachable since 4d - tests/coverage/unreachable.tsv: this call's ha_quic_ku_limit updated the
    ; key or closed the connection first - so which limit stands here is for the reading: a mutant that
    ; puts the confidentiality limit itself here survives as equivalent.)
    cmp     qword [rax + httpasm_quic_key.sealed], QS_DATA_LIMIT
    jae     .none                           ; (4d) a probe is no close: the reserve is not its
.write:
    lea     rcx, [rbx + ha_quic_conn.spaces + QS_APPLICATION * ha_quic_space_size]
    mov     eax, [rcx + ha_quic_space.sent_count]
    cmp     eax, [rcx + ha_quic_space.sent_capacity]
    jae     .none                           ; (its record must be kept: its acknowledgment counts)
    mov     esi, QS_APPLICATION
    mov     rdi, r12
    mov     edx, r13d
    mov     ecx, r13d
    movzx   r8d, byte [rbx + ha_quic_conn.active]
    or      r8d, PM_PROBE | PM_EXPANDED
    call    ha_quic_packet_out
    test    rax, rax
    jz      .out
    mov     r12, rax
    movzx   edi, byte [rbx + ha_quic_conn.active]
    mov     rsi, rax
    call    ha_quic_path_sent
    mov     rax, r12
    jmp     .out
.none:
    xor     eax, eax
.out:
    add     rsp, 8
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ha_quic_wants - whether a packet number space has something to send now.
;   In: rbx the connection, esi the space. Out: eax 1 or 0; edx 1 when what is due is
;   ack-eliciting (CRYPTO, HANDSHAKE_DONE, NEW_TOKEN; (4b) stream and control frames; (4c) the
;   active path's PATH_RESPONSE or PATH_CHALLENGE; (5a) CRYPTO octets to send again, a probe owed),
;   else 0. Clobbers rcx, rdi, r8, r9.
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
    ; A key AES-GCM may seal no more packets under (RFC 9001 6.6) sends nothing (the file's header);
    ; (4d) and short of that, the close's reserve is a CONNECTION_CLOSE's alone: anything else stops
    ; at QS_DATA_LIMIT, so a call that seals many packets past quic_rekey.asm's KU_CLOSE - which the
    ; next call's ha_quic_ku_limit judges - leaves its close the packets it needs.
    cmp     dword [r8 + httpasm_quic_key.suite], HTTPASM_TLS_CHACHA20_POLY1305_SHA256
    je      .usable
    mov     r9, QS_DATA_LIMIT
    test    dword [rbx + ha_quic_conn.flags], QF_CLOSE_OWED
    jz      .limited
    mov     r9, QS_GCM_LIMIT                ; a close may take the reserve, to the limit itself
.limited:
    cmp     [r8 + httpasm_quic_key.sealed], r9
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
    ; (5a) CRYPTO octets to send again, and a probe a PTO owes here (quic_loss.asm).
    mov     rax, [rbx + ha_quic_conn.crypto_rec_next + rsi * 8]
    cmp     rax, [rbx + ha_quic_conn.crypto_rec_end + rsi * 8]
    jb      .eliciting
    cmp     byte [rbx + ha_quic_conn.probes + rsi], 0
    jne     .eliciting
    imul    ecx, esi, ha_quic_crypto_size
    mov     rax, [rbx + ha_quic_conn.crypto + rcx + ha_quic_crypto.send_next]
    cmp     rax, [rbx + ha_quic_conn.crypto + rcx + ha_quic_crypto.send_length]
    jb      .eliciting                      ; CRYPTO octets never sent
    cmp     esi, QS_APPLICATION
    jne     .ack
    test    dword [rbx + ha_quic_conn.flags], QF_DONE_OWED
    jnz     .eliciting
    test    dword [rbx + ha_quic_conn.flags], QF_PING_OWED
    jnz     .eliciting                      ; (4d) httpasm_quic_ping's (asked only once connected:
                                            ; the 1-RTT key is there, not a 0-RTT one alone)
    mov     ecx, [rbx + ha_quic_conn.flags]
    and     ecx, QF_TOKEN_OWED | QF_CONFIRMED
    cmp     ecx, QF_TOKEN_OWED | QF_CONFIRMED
    je      .eliciting                      ; NEW_TOKEN, once confirmed
    ; (4c) The active path's answers to PATH_CHALLENGE frames, or its own challenge.
    push    rsi
    push    r8
    sub     rsp, 8
    movzx   edi, byte [rbx + ha_quic_conn.active]
    call    ha_quic_path_wants
    add     rsp, 8
    pop     r8
    pop     rsi
    test    eax, eax
    jnz     .eliciting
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
; ha_quic_datagram_out - one datagram on the active path: a packet for each space with something
; due, the last one padded when the datagram must reach 1,200 octets (14.1) - or (4c) when its 1-RTT
; packet carries a PATH_CHALLENGE or PATH_RESPONSE (8.2.1-5, 8.2.2-3#1), as far as the room allows.
; (5b) Under DM_ACKS - the window or the pacer holds the datagram - a packet for each space whose ACK is
; due, its ACK frame alone (PM_ACKS) and nothing padded: a client's Initial, which would be padded to
; 1,200 octets and so be in flight, waits; and DM_HELD answers that something more was due.
; (M4 step 12c) A space whose CRYPTO flight its packet here cannot carry to the end is the datagram's
; last packet (the file's header): its packet decides (PM_REST, the rest and its fill in r9; a room the
; reserves overdraw given as 0, which no header fits), and the later spaces wait.
;   In: rbx the connection, rdi where it goes, esi its octets at most, edx (5b) DM_ACKS or 0. Out: rax
;   its octets (0: nothing due, or no room for what is), edx (5b) DM_HELD when DM_ACKS held back more
;   than ACK frames, else 0. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_datagram_out:
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    sub     rsp, 16                         ; [rsp] the last space that sends, [rsp+4] padding
                                            ; needed (1 an Initial's, 2 path frames'), [rsp+8]
                                            ; QF_CLOSE_OWED as it came, [rsp+12] (5b) DM_ACKS as
                                            ; asked and DM_HELD as found
    mov     r12, rdi                        ; the datagram
    mov     r13d, esi                       ; its room
    xor     r14d, r14d                      ; its octets so far
    mov     [rsp + 12], edx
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
    test    dword [rsp + 12], DM_ACKS
    jnz     .acks_only
    bts     ebp, r15d
    test    r15d, r15d
    jnz     .want_path                      ; (only an Initial asks for padding - or path frames)
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jz      .pad
    test    edx, edx
    jz      .want_next
.pad:
    mov     dword [rsp + 4], 1
    jmp     .want_next
.want_path:
    cmp     r15d, QS_APPLICATION
    jne     .want_next
    test    dword [rbx + ha_quic_conn.flags], QF_CLOSE_OWED
    jnz     .want_next                      ; (a close carries no path frame)
    movzx   edi, byte [rbx + ha_quic_conn.active]
    call    ha_quic_path_wants
    test    eax, eax
    jz      .want_next
    or      dword [rsp + 4], 2
    jmp     .want_next
.acks_only:
    ; (5b) The window or the pacer holds the datagram: the space sends its ACK alone, when one is due;
    ; whatever else it had is held back (DM_HELD). A client's Initial is padded to 1,200 octets (14.1-1#1)
    ; - in flight, so it waits for the window too.
    test    edx, edx
    jz      .acks_due
    or      dword [rsp + 12], DM_HELD
.acks_due:
    imul    eax, r15d, ha_quic_space_size
    test    dword [rbx + ha_quic_conn.spaces + rax + ha_quic_space.flags], SF_ACK_NOW
    jz      .want_next
    test    r15d, r15d
    jnz     .acks_wanted
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jz      .want_next
.acks_wanted:
    bts     ebp, r15d
.want_next:
    inc     r15d
    cmp     r15d, QS_COUNT
    jb      .want
    cmp     dword [rsp + 4], 0
    je      .chosen
    cmp     r13d, HTTPASM_QUIC_MIN_DATAGRAM
    jae     .chosen
    ; No room for a padded datagram (an amplification limit): an Initial waits, the other spaces may
    ; still send in a smaller datagram (8.1-4#1 counts octets, not datagrams); path frames go
    ; unexpanded (8.2.1-5, 8.2.2-3#2) - a challenge so sent validates the path but not its MTU.
    test    dword [rsp + 4], 1
    jz      .unpadded
    btr     ebp, QS_INITIAL
.unpadded:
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
    mov     ecx, eax                        ; how many they are: v - v / 2, for the 0 to 3 that two bits hold. Not
    shr     ecx, 1                          ; popcnt, which came with x86-64-v2: this routine has one version, for
    sub     eax, ecx                        ; every processor
    imul    eax, eax, HA_QUIC_PACKET_RESERVE
    ; (M4 step 12c) A packet with later ones behind it, of a space whose CRYPTO flight is owed - neither
    ; closing (every space's CONNECTION_CLOSE goes in the datagram, the reserves kept for them) nor held
    ; to acknowledgments (DM_ACKS: no CRYPTO frame) -: the flight must end in it before the later spaces
    ; may follow (the file's header). PM_REST lets its packet take the datagram's rest when the flight
    ; would not end in its room - and a room the reserves overdraw (what the amplification limit leaves)
    ; is given as none, which its header cannot fit: the packet takes the rest at once, the flight's
    ; octets the datagram's first need (the later packets could not be opened before the flight anyway).
    ; (Mutation testing: without the first test - F8 - nothing changes, an equivalent mutant: the last packet's room is
    ; the rest already and its fill the one a take would give, and it has no later spaces to clear. Without the third
    ; - F2 - a rare one: a datagram of acknowledgments alone has no CRYPTO frame, but its packet could still take the
    ; rest at its header, were the room under the reserves too small for one - the window or the pacer holding a
    ; datagram that the amplification limit cut short at once, its space's flight owed: before the address is
    ; validated, the client's datagrams having lent more than the window holds in flight (ten datagrams), the
    ; allowance then nearly spent. No test provokes it. QuicCloseTests' KeepsItsClosesReservesWithItsFlightOwed
    ; catches the second's, F1.)
    xor     r10d, r10d                      ; (the mode's PM_REST: none yet)
    test    eax, eax
    jz      .reserved                       ; the last packet: the rest is its room already
    cmp     dword [rsp + 8], 0
    jne     .reserved                       ; closing
    test    dword [rsp + 12], DM_ACKS
    jnz     .reserved
    mov     rcx, [rbx + ha_quic_conn.crypto_rec_next + r15 * 8]
    cmp     rcx, [rbx + ha_quic_conn.crypto_rec_end + r15 * 8]
    jb      .flight_owed                    ; octets to send again
    imul    ecx, r15d, ha_quic_crypto_size
    mov     r9, [rbx + ha_quic_conn.crypto + rcx + ha_quic_crypto.send_next]
    cmp     r9, [rbx + ha_quic_conn.crypto + rcx + ha_quic_crypto.send_length]
    jae     .reserved                       ; no flight owed: the reserves as ever
.flight_owed:
    mov     r10d, PM_REST
    sub     edx, eax
    jg      .filled                         ; (mutation testing's F7, jge, is equivalent: a room of 0 is the 0
    xor     edx, edx                        ; given here) overdrawn: no room under the reserves
    jmp     .filled
.reserved:
    sub     edx, eax
    jbe     .space_next                     ; (a room the amplification limit squeezed: the later
                                            ; packets take it)
.filled:
    xor     ecx, ecx                        ; the fill: none, but for the last packet of a padded
    cmp     r15d, [rsp]                     ; datagram, which reaches 1,200 with the rest
    jne     .packet
    cmp     dword [rsp + 4], 0
    je      .packet
    mov     ecx, HTTPASM_QUIC_MIN_DATAGRAM
    sub     ecx, r14d
.packet:
    ; (4c) The active path's packet; a padded datagram reaches 1,200 octets (a challenge in it
    ; checks the MTU too: PM_EXPANDED). (5b) Held by the window or the pacer: its ACK alone (PM_ACKS).
    movzx   r8d, byte [rbx + ha_quic_conn.active]
    cmp     dword [rsp + 4], 0
    je      .expanded
    or      r8d, PM_EXPANDED
.expanded:
    test    dword [rsp + 12], DM_ACKS
    jz      .moded
    or      r8d, PM_ACKS
.moded:
    ; (M4 step 12c) Under PM_REST, r9 the datagram's rest (low dword) and the fill the packet reaches
    ; should it take the rest (high dword: a padded datagram's 1,200 octets less those before it, else 0).
    ; (Mutation testing: the fill left out - F9 - or not less the octets before it - F11 - survives as rare: a
    ; packet that takes the rest fills it with its flight in every case a test makes, since it takes the rest
    ; because the flight overflows it; the fill pads it only where its CRYPTO frame ends short of the rest in a
    ; padded datagram - octets sent again, fewer than the rest, with new ones behind them (an amplification limit
    ; cut the flight, then a loss reclaimed part of it), or a whole flight smaller than a rest whose room under
    ; the reserves could not hold the header.)
    or      r8d, r10d
    mov     r9d, r13d
    sub     r9d, r14d                       ; the rest (a 32-bit write: the high dword cleared)
    cmp     dword [rsp + 4], 0
    je      .rest_set
    mov     eax, HTTPASM_QUIC_MIN_DATAGRAM
    sub     eax, r14d
    shl     rax, 32
    or      r9, rax
.rest_set:
    mov     esi, r15d
    lea     rdi, [r12 + r14]
    call    ha_quic_packet_out
    add     r14, rax
    ; (M4 step 12c) Its packet took the rest (PM_TOOK): it is the datagram's last, the later spaces wait -
    ; their bits cleared, so no later packet reads [rsp], the last space that sends, which keeps the one
    ; chosen before.
    test    edx, edx
    jz      .space_next
    lea     ecx, [r15 + 1]
    mov     eax, 1
    shl     eax, cl
    dec     eax
    and     ebp, eax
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
    mov     edx, [rsp + 12]
    and     edx, DM_HELD                    ; (5b) the answer: something held back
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
;   octets it must reach at least (0: none), r8d (4c) the path slot it goes on and its mode (PM_*:
;   PM_ALTERNATE a 1-RTT packet of that path's frames alone, PM_PROBE a DPLPMTUD probe of PING and
;   PADDING, PM_EXPANDED the datagram reaches 1,200 octets, (5b) PM_ACKS its ACK frame alone, (M4 step
;   12c) PM_REST later packets follow it, and r9 the datagram's rest (low dword) with the fill it reaches
;   as the datagram's last packet (high dword): when its space's CRYPTO flight would not end in this
;   packet's room - its header not fitting the room (0 for one the reserves overdraw), its CRYPTO frame
;   cut, not one octet of it fitting, or octets sent again with new ones behind them (one CRYPTO frame a
;   packet) - the packet's room becomes the rest and its fill that one, decided as the header, then the
;   frame, is measured (the header and an ACK were written under the room given, which only grows).
;   (5b) In a burst marked ECT(0) (.tx_ecn) it is recorded QR_ECT0 and counted. Out: rax its
;   octets; 0 when nothing was written - no room for its header, the sample's octets and the tag, or
;   nothing due after all - and then no state moved; edx (M4 step 12c) 1 when it took the datagram's
;   rest (PM_TOOK: the caller's later spaces wait - even when not even the rest held its header, so
;   nothing was written), else 0. Clobbers the caller-saved registers.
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
    mov     eax, r8d
    mov     [rsp + PO_MODE], rax
    mov     [rsp + PO_REST], r9             ; (M4 step 12c) read only under PM_REST
    xor     eax, eax
    mov     [rsp + PO_FLAGS], rax
    mov     [rsp + PO_ACKED], rax
    mov     [rsp + PO_CRYPTO_OFFSET], rax
    mov     [rsp + PO_CRYPTO_LENGTH], rax
    mov     [rsp + PO_FRAMES], rax
    mov     r15d, edx                       ; the room
    ; (4c) Where it goes: the slot's ID of the peer's (the active path's .dcid).
    movzx   edi, r8b
    call    ha_quic_path_dest
    mov     [rsp + PO_DCID], rsi
    mov     [rsp + PO_DCID_LENGTH], rcx
    mov     rsi, [rsp + PO_SPACE]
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
    ; The packet number and its octets (17.1: enough for twice the span unacknowledged). (M4 step 12a)
    ; 2^62 - 1 is never sent (RFC 9000 12.3-10#2): a space that reaches it ends the connection, silently
    ; (ha_quic_numbers_spent), and nothing of this packet is written.
    mov     rdi, [r14 + ha_quic_space.next_pn]
    mov     rax, HA_QUIC_PN_END
    cmp     rdi, rax
    jae     .numbers_spent
    mov     [rsp + PO_PN], rdi
    ; The header's octets, before any is written: a short header's first octet, the peer's ID and
    ; the number; a long header's first octet, version, both IDs with their lengths, an Initial's
    ; token with its length (a client's; a server's is empty), the 2-octet Length and the number -
    ; (M4 step 12a) always HA_QUIC_PN_OCTETS of it, so neither the number nor how far it is past
    ; what the peer acknowledged moves any length or offset below (RFC 9001 9.5-2; conn.inc).
    mov     rcx, [rsp + PO_DCID_LENGTH]
    add     rcx, HA_QUIC_PN_OCTETS + 1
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
    ; The room: the header, one octet of payload at least, the tag. (Header protection's sample - 16
    ; octets from the number's fourth on, RFC 9001 5.4.2 - always fits: the tag alone covers it.)
    ; (Mutation testing: asking no payload octet survives as equivalent - a room of the header and the tag
    ; alone takes no frame, so the packet ends at .nothing all the same; a fill, which could carry an
    ; empty packet, never meets such a room: every earlier packet leaves HA_QUIC_PACKET_RESERVE.)
    lea     rax, [rcx + 1 + HTTPASM_QUIC_TAG]
    cmp     rax, r15
    ja      .header_room                    ; (nothing written, nothing moved)
.roomed:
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
    or      eax, 0xC0 | (HA_QUIC_PN_OCTETS - 1)    ; Header Form, the QUIC Bit (greased below), the
                                            ; number's octets - 1 in the low bits
    call    .grease
    mov     [rdi], al
    mov     eax, [rbx + ha_quic_conn.version]
    bswap   eax
    mov     [rdi + 1], eax
    mov     rcx, [rsp + PO_DCID_LENGTH]
    mov     [rdi + 5], cl
    add     rdi, 6
    mov     rsi, [rsp + PO_DCID]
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
    ; The QUIC Bit (greased below), (M4 step 12a) the Spin bit at random (.short_bits), (4d) the Key
    ; Phase of the write generation in use (RFC 9000 17.3.1, RFC 9001 6: the bit, header-protected, is
    ; what tells the peer an update happened), the number's length.
    movzx   eax, byte [rbx + ha_quic_conn.tx_phase]
    shl     eax, 2
    or      eax, 0x40 | (HA_QUIC_PN_OCTETS - 1)
    call    .short_bits
    mov     [rdi], al
    inc     rdi
    mov     rcx, [rsp + PO_DCID_LENGTH]
    mov     rsi, [rsp + PO_DCID]
    rep     movsb
.number:
    ; The number's low four octets, big-endian, in one store whatever the number (RFC 9001 9.5-2).
    mov     rax, [rsp + PO_PN]
    bswap   eax
    mov     [rdi], eax
    add     rdi, HA_QUIC_PN_OCTETS
    mov     r15, rdi                        ; the payload's start
    mov     r13, [rsp + PO_END]             ; (the writers' end)
    ; The frames.
    test    dword [rsp + PO_MODE], PM_PROBE
    jnz     .probe
    test    dword [rsp + PO_MODE], PM_ALTERNATE
    jnz     .alternate
    test    dword [rbx + ha_quic_conn.flags], QF_CLOSE_OWED
    jnz     .close
    cmp     ebp, HTTPASM_QUIC_EARLY
    je      .flow                           ; 0-RTT: no ACK, CRYPTO, HANDSHAKE_DONE or NEW_TOKEN
    ; An ACK when one is owed or a packet came since the last one sent here (13.2.1).
    test    dword [r14 + ha_quic_space.flags], SF_ACK_NOW | SF_NEW
    jz      .acked
    mov     rsi, [rsp + PO_SPACE]
    call    ha_quic_ack_write               ; (CF: no range, or no room: then none)
    jc      .acked
    ; (M4 step 12a) What it named: the highest range's largest, kept in the packet's record - its
    ; acknowledgment lets the space stop naming what this frame named (ha_quic_ack_trim).
    mov     rax, [r14 + ha_quic_space.ranges]
    mov     rax, [rax + 8]
    inc     rax
    mov     [rsp + PO_ACKED], rax
.acked:
    test    dword [rsp + PO_MODE], PM_ACKS
    jnz     .padding                        ; (5b) the window or the pacer holds the rest
    cmp     ebp, HTTPASM_QUIC_APPLICATION
    jne     .crypto
    ; (4c) The active path's answers to PATH_CHALLENGE frames and its own challenge (not
    ; retransmitted as such: a validation sends its challenge again on its own timer, and an answer
    ; is never repeated - 8.2.2-4 - so no frame record).
    mov     esi, [rsp + PO_MODE]
    call    ha_quic_path_frames
    test    eax, eax
    jz      .done_owed
    or      qword [rsp + PO_FLAGS], QR_ACK_ELICITING | QR_IN_FLIGHT
.done_owed:
    test    dword [rbx + ha_quic_conn.flags], QF_DONE_OWED
    jz      .ping
    cmp     rdi, r13
    jae     .crypto                         ; (owed still: the next packet)
    mov     byte [rdi], HTTPASM_QUIC_FRAME_HANDSHAKE_DONE
    inc     rdi
    and     dword [rbx + ha_quic_conn.flags], ~QF_DONE_OWED
    or      qword [rsp + PO_FLAGS], QR_DONE | QR_ACK_ELICITING | QR_IN_FLIGHT
.ping:
    ; (4d) The PING httpasm_quic_ping asked for (RFC 9000 10.1.1, 10.1.2): ack-eliciting, so the
    ; peer's acknowledgment shows it is there and both idle timers start again. Not recorded for a
    ; resend: a lost one is the caller's to ask again.
    test    dword [rbx + ha_quic_conn.flags], QF_PING_OWED
    jz      .new_token
    cmp     rdi, r13
    jae     .crypto                         ; (owed still: the next packet)
    mov     byte [rdi], HTTPASM_QUIC_FRAME_PING
    inc     rdi
    and     dword [rbx + ha_quic_conn.flags], ~QF_PING_OWED
    or      qword [rsp + PO_FLAGS], QR_ACK_ELICITING | QR_IN_FLIGHT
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
    ; CRYPTO (19.6): (5a) the space's recovery window first - octets declared lost or reclaimed by a
    ; PTO, sent again before anything new (RFC 9000 13.3-4) -, else what TLS queued that was never sent;
    ; as much as fits - its offset, a 2-octet length, the octets. The room is exact, so a packet with
    ; more to carry than room ends at its room's end.
    imul    eax, [rsp + PO_SPACE], ha_quic_crypto_size
    lea     r8, [rbx + ha_quic_conn.crypto + rax]
    mov     r9, [rsp + PO_SPACE]
    mov     rax, [rbx + ha_quic_conn.crypto_rec_next + r9 * 8]
    mov     rcx, [rbx + ha_quic_conn.crypto_rec_end + r9 * 8]
    sub     rcx, rax                        ; octets to send again
    ja      .crypto_room
    mov     rax, [r8 + ha_quic_crypto.send_next]
    mov     rcx, [r8 + ha_quic_crypto.send_length]
    sub     rcx, rax                        ; never sent
    jz      .flow
.crypto_room:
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
    ; (M4 step 12c) Later packets follow this one (PM_REST): they may, only once the space's flight ends
    ; in this frame - every octet owed fitting (rcx within rdx), and none new behind octets sent again;
    ; else the packet takes the datagram's rest, its fill the datagram's last packet's, and the frame is
    ; measured again to that end (the decision once: PM_REST cleared).
    test    dword [rsp + PO_MODE], PM_REST
    jz      .rest_judged
    and     dword [rsp + PO_MODE], ~PM_REST
    test    rdx, rdx
    jle     .take_rest                      ; not one octet fits under the reserves
    cmp     rcx, rdx
    ja      .take_rest                      ; the frame would be cut: the flight's end past it
    cmp     rax, [r8 + ha_quic_crypto.send_next]
    jae     .rest_judged                    ; new octets, all of them in the frame: the flight ends here
    mov     r9, [r8 + ha_quic_crypto.send_next]
    cmp     r9, [r8 + ha_quic_crypto.send_length]
    jae     .rest_judged                    ; octets sent again, nothing new behind them
.take_rest:
    ; The frame's end moves to the rest's (r13 alone from here: nothing reads PO_END again in an Initial or
    ; Handshake packet, the only ones that take). (Mutation testing: the fill left out - P13 - or PM_TOOK
    ; left unset - P14 - survives as rare, as the fill's own entries in ha_quic_datagram_out say: the packet
    ; fills the rest with its flight, so no padding is due and no later packet finds room, but where its
    ; CRYPTO frame ends short of the rest - octets sent again, fewer than the rest, with new ones behind
    ; them - where a later packet would then follow a flight not ended.)
    mov     r9, [rsp + PO_REST]
    mov     r10d, r9d                       ; the rest
    lea     r13, [r12 + r10 - HTTPASM_QUIC_TAG]
    shr     r9, 32
    mov     [rsp + PO_FILL], r9             ; the fill of the datagram's last packet
    or      dword [rsp + PO_MODE], PM_TOOK
    jmp     .crypto_room
.rest_judged:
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
    ; What the frame took moves on: the window's start for octets below what was ever sent (the
    ; window's), else the next new offset.
    mov     rax, [rsp + PO_CRYPTO_LENGTH]
    mov     rcx, [rsp + PO_CRYPTO_OFFSET]
    cmp     rcx, [r8 + ha_quic_crypto.send_next]
    jb      .crypto_resent
    add     [r8 + ha_quic_crypto.send_next], rax
    jmp     .crypto_taken
.crypto_resent:
    mov     rcx, [rsp + PO_SPACE]
    add     [rbx + ha_quic_conn.crypto_rec_next + rcx * 8], rax
.crypto_taken:
    or      qword [rsp + PO_FLAGS], QR_CRYPTO | QR_ACK_ELICITING | QR_IN_FLIGHT
.flow:
    ; (4b) The Application space's frames of quic_flow.asm, each recorded: control frames, DATAGRAM
    ; frames, stream data (0-RTT and 1-RTT packets; Initial and Handshake ones carry none).
    cmp     ebp, HTTPASM_QUIC_HANDSHAKE
    je      .pto_ping
    cmp     ebp, HTTPASM_QUIC_INITIAL
    je      .initial_hello
    call    ha_quic_flow_out                ; (rdi the cursor, r13 the end: rdi moves on)
    test    eax, eax
    jz      .pto_ping
    shl     rax, 32
    or      rax, rdx
    mov     [rsp + PO_FRAMES], rax
    or      qword [rsp + PO_FLAGS], QR_FRAMES | QR_ACK_ELICITING | QR_IN_FLIGHT
.pto_ping:
    ; (5a) A probe owed in the space (RFC 9002 6.2.4) must be ack-eliciting (6.2.4-1#3): a packet that
    ; carries nothing ack-eliciting otherwise - no data to send again or new, the probe's "nothing to
    ; send" case (6.2.4-5) - carries a PING. One the room cannot take leaves the probe owed for the
    ; next packet.
    test    qword [rsp + PO_FLAGS], QR_ACK_ELICITING
    jnz     .padding
    mov     rax, [rsp + PO_SPACE]
    cmp     byte [rbx + ha_quic_conn.probes + rax], 0
    je      .padding
    ; (Mutation testing's SE8 - no room check, the PING written at the room's end - survives on a rare path
    ; alone: the frames before it ending on the room's last octet with a probe owed - the coverage list's jae
    ; .padding entry.)
    cmp     rdi, r13
    jae     .padding
    mov     byte [rdi], HTTPASM_QUIC_FRAME_PING
    inc     rdi
    or      qword [rsp + PO_FLAGS], QR_ACK_ELICITING | QR_IN_FLIGHT
    jmp     .padding
.initial_hello:
    ; (The owner's "Repeat the hello", after M4) An Initial packet that carries nothing ack-eliciting yet -
    ; the recovery window empty, nothing new - while a probe is owed and the PTO left the hello owed once
    ; more (quic_loss.asm's ha_quic_loss_expire: a client's Initial PTO, its window holding octets): the
    ; pair's first took the whole window - a one-datagram ClientHello - so this is its second, which would
    ; else be a PING. The window is armed again with the octets the first probe took - its last .hello_len,
    ; below its end, which that probe's taking left in place - and the CRYPTO frame goes as any window's
    ; does (RFC 9002 6.2.4-4#2), so this probe brings the whole hello too. A packet that elicits already
    ; took the window itself (the pair's first: the repeat waits for the next packet); probes owed and the
    ; repeat are tested together, one branch (the count only says whether any is owed). Out of line, and
    ; only Initial packets come here: every other level's path is as it was. (Mutation testing's S2 - the
    ; count ANDed as it stands, no setnz - is equivalent: only the pair's second probe reaches the repeat, its
    ; count then 1, the first having taken the window; setnz keeps the test the count's truth whatever it is.)
    test    qword [rsp + PO_FLAGS], QR_ACK_ELICITING
    jnz     .pto_ping
    movzx   eax, byte [rbx + ha_quic_conn.probes + QS_INITIAL]
    test    eax, eax
    setnz   al
    and     al, [rbx + ha_quic_conn.hello_again]
    jz      .pto_ping
    mov     byte [rbx + ha_quic_conn.hello_again], 0
    mov     ecx, [rbx + ha_quic_conn.hello_len]
    mov     rax, [rbx + ha_quic_conn.crypto_rec_end + QS_INITIAL * 8]
    sub     rax, rcx                        ; the window's start again: [end - length, end)
    mov     [rbx + ha_quic_conn.crypto_rec_next + QS_INITIAL * 8], rax
    jmp     .crypto_room                    ; (rax the offset, rcx the octets, r8 the Initial CRYPTO stream's)
.probe:
    ; (4c) A DPLPMTUD probe: PING and PADDING to its size alone (14.4: what a larger packet carries is
    ; likelier lost), ack-eliciting so its acknowledgment tells the size holds.
    mov     byte [rdi], HTTPASM_QUIC_FRAME_PING
    inc     rdi
    or      qword [rsp + PO_FLAGS], QR_PROBE | QR_ACK_ELICITING | QR_IN_FLIGHT
    jmp     .padding
.alternate:
    ; (4c) Another path's packet: its probing frames alone (9.1) - nothing owed after all, nothing
    ; written.
    mov     esi, [rsp + PO_MODE]
    call    ha_quic_path_frames
    test    eax, eax
    jz      .nothing
    or      qword [rsp + PO_FLAGS], QR_ACK_ELICITING | QR_IN_FLIGHT | QR_ALTERNATE   ; ((5a) outside the PTO)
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
    ; PADDING: a short header's our ID's length + 22 octets in all (10.3-11#1), and the fill asked
    ; for. (Header protection's sample needs none: (M4 step 12a) the number's four octets put it in
    ; the tag at least - RFC 9001 5.4.2.)
    mov     rax, rdi
    sub     rax, r15                        ; the payload's octets so far
    jnz     .sized_up
    cmp     qword [rsp + PO_FILL], 0
    je      .nothing                        ; nothing due after all (the ACK had no range): no
                                            ; frame was written, so no state moved
.sized_up:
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
    add     eax, HA_QUIC_PN_OCTETS + HTTPASM_QUIC_TAG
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
    ; (M4 step 10) A 1-RTT packet: its AEAD now (the key's count one more, as a whole seal makes it - ha_quic_wants
    ; judges the limit by it), its header protection with the call's other 1-RTT packets in a masks pass
    ; (httpasm_quic_send's .written; at once when the list is full). Nothing reads a packet's octets between: what is
    ; recorded below is its number and frames, and the datagrams leave the call whole. (This routine runs only inside
    ; httpasm_quic_send - its three callers, ha_quic_datagram_out, ha_quic_alternate_out and ha_quic_probe_out, are that
    ; call's - which sets .hp_batch before any of them: a caller outside it would write through a null list and fault.)
    ; (Mutation testing's S1 - a 1-RTT packet sealed whole as well - is equivalent: the same octets, its mask made
    ; alone rather than in the pass; only the time tells them apart, which sealbench measured: 4.8% of a seal against 1.)
    cmp     ebp, HTTPASM_QUIC_APPLICATION
    jne     .seal_whole
    call    ha_quic_seal_aead
    mov     [rsp + PO_SIZE], rax
    mov     ecx, [rbx + ha_quic_conn.hp_count]
    imul    rcx, rcx, httpasm_quic_seal_item_size
    add     rcx, [rbx + ha_quic_conn.hp_batch]
    mov     [rcx + httpasm_quic_seal_item.packet], r12
    mov     rax, [rsp + PO_HEADER]
    mov     [rcx + httpasm_quic_seal_item.header_length], eax
    inc     dword [rbx + ha_quic_conn.hp_count]
    cmp     dword [rbx + ha_quic_conn.hp_count], HA_QUIC_HP_BATCH
    jb      .listed
    call    ha_quic_hp_flush                ; (the list full: masked now, and empty again)
.listed:
    mov     rax, [rsp + PO_SIZE]
    jmp     .seal_done
.seal_whole:
    call    httpasm_quic_seal
    mov     [rsp + PO_SIZE], rax
.seal_done:
    ; Recorded for recovery - with (4c) the path slot it went on; the space's next number.
    mov     rsi, [rsp + PO_SPACE]
    mov     rdx, [rsp + PO_PN]
    mov     rcx, rax
    mov     r8, [rsp + PO_FLAGS]
    movzx   eax, byte [rsp + PO_MODE]       ; (4c) the slot, and its epoch beside it (bits 2-7)
    imul    r9d, eax, HA_QUIC_PATH_SIZE
    movzx   r9d, byte [rbx + ha_quic_conn.paths + r9 + ha_quic_pth.epoch]
    shl     r9d, 2
    or      eax, r9d
    shl     eax, 16
    or      r8d, eax
    ; (5b) A packet of a burst marked ECT(0) is recorded so (its acknowledgment must raise the peer's
    ; counts: RFC 9000 13.4.2.1) and counted, recorded or not (the peer counts every marked packet it takes).
    cmp     byte [rbx + ha_quic_conn.tx_ecn], HTTPASM_QUIC_ECN_ECT0
    jne     .unmarked
    or      r8d, QR_ECT0
.unmarked:
    mov     r9, [rsp + PO_CRYPTO_OFFSET]
    mov     r10, [rsp + PO_CRYPTO_LENGTH]
    mov     r11, [rsp + PO_FRAMES]
    mov     rdi, [rsp + PO_ACKED]
    call    ha_quic_sent
    inc     qword [r14 + ha_quic_space.next_pn]
    cmp     byte [rbx + ha_quic_conn.tx_ecn], HTTPASM_QUIC_ECN_ECT0
    jne     .counted
    mov     rsi, [rsp + PO_SPACE]
    call    ha_quic_ecn_sent                ; (clobbers nothing)
.counted:
    ; (5a) An ack-eliciting packet of a space that owes PTO probes is one of them (RFC 9002 6.2.4) -
    ; recorded or not (an Application packet the full ring left unrecorded still went). DPLPMTUD's
    ; probes and another path's probing packets answer to timers of their own, not to a PTO.
    ; (A space that owes probes writes no packet that elicits nothing - .pto_ping adds a PING to it - but one
    ; whose frames took its room to the last octet, the rare path above: only there could this test, which
    ; mutation testing's SE11 removes, tell a packet from a probe.)
    test    qword [rsp + PO_FLAGS], QR_ACK_ELICITING
    jz      .probed
    test    dword [rsp + PO_MODE], PM_PROBE | PM_ALTERNATE
    jnz     .probed
    mov     rax, [rsp + PO_SPACE]
    cmp     byte [rbx + ha_quic_conn.probes + rax], 0
    je      .probed
    dec     byte [rbx + ha_quic_conn.probes + rax]
.probed:
    ; (4d) The first ack-eliciting packet sent since the last packet taken starts the idle timer
    ; again (RFC 9000 10.1-2); the ones after it do not, so a peer that stopped answering still
    ; times out however much we send.
    test    qword [rsp + PO_FLAGS], QR_ACK_ELICITING
    jz      .idle_kept
    test    dword [rbx + ha_quic_conn.flags], QF_ELICITED
    jnz     .idle_kept
    or      dword [rbx + ha_quic_conn.flags], QF_ELICITED
    mov     rax, [rbx + ha_quic_conn.now]
    mov     [rbx + ha_quic_conn.idle_from], rax
.idle_kept:
    ; (4c) DPLPMTUD: a probe is in flight now; any other ack-eliciting 1-RTT packet is data, which
    ; lets the next probe go (an idle connection probes nothing: RFC8899-4.3-6#1).
    test    dword [rsp + PO_MODE], PM_PROBE
    jz      .data
    mov     rdx, [rsp + PO_PN]
    mov     rcx, [rsp + PO_SIZE]
    call    ha_quic_pmtu_sent
    jmp     .recorded
.data:
    cmp     ebp, HTTPASM_QUIC_APPLICATION
    jne     .recorded
    test    qword [rsp + PO_FLAGS], QR_ACK_ELICITING
    jz      .recorded
    mov     byte [rbx + ha_quic_conn.pmtu_data], 1
.recorded:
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
.header_room:
    ; (M4 step 12c) No room for the header under the reserves: a packet that may take the datagram's rest
    ; (PM_REST: its space's flight owed, later packets behind it) takes it now - the flight cannot end in
    ; a packet that cannot be written - and is measured against the rest; any other writes nothing.
    ; Its fill stays the one given, 0: this take comes only in a datagram not padded - a padded one has 1,200
    ; octets at least, its first packet 1,008 of them under the reserves, and every earlier packet leaves
    ; each later one 96, which hold any later header (a Handshake one's 53 at most) with an octet and the tag.
    ; (Mutation testing: PM_REST left set here - P3 - is equivalent: the CRYPTO frame's judgment then sees the
    ; rest as the room, and a take there sets the same end and fill again.)
    test    dword [rsp + PO_MODE], PM_REST
    jz      .nothing
    and     dword [rsp + PO_MODE], ~PM_REST
    or      dword [rsp + PO_MODE], PM_TOOK
    mov     r15d, [rsp + PO_REST]           ; the rest (rax: the header, an octet and the tag, still)
    cmp     rax, r15
    jbe     .roomed
    jmp     .nothing                        ; (not even the rest holds it: nothing written - and the later
                                            ; spaces wait all the same, PM_TOOK: they would follow no flight)
    ; (Mutation testing: without that check - P5 - the packet goes on into a room smaller than its header and ends
    ; at .nothing all the same, no frame fitting and no fill asked, having written its header's octets past the
    ; rest: never past the caller's room, since a call given less than a datagram's 1,200 octets writes nothing at
    ; all, so a rest this small is the amplification limit's, inside a room that holds the header - equivalent.
    ; Kept: nothing is written past the room a packet is given, the file's rule.)
.numbers_spent:
    call    ha_quic_numbers_spent
.nothing:
    xor     eax, eax
.out:
    ; (M4 step 12c) Whether it took the datagram's rest (PM_TOOK): the caller's later spaces wait.
    xor     edx, edx
    bt      dword [rsp + PO_MODE], PM_TOOK_BIT
    setc    dl
    add     rsp, PO_FRAME
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret

; .grease: al the first octet. When the QUIC Bit is greased (the peer advertised grease_quic_bit:
; RFC 9287 3.1), its 0x40 drawn from the connection's xorshift64 state, a fresh value per packet
; so that no observer can count on it. Clobbers rcx, rdx.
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

; .short_bits: al a short header's first octet, its QUIC bit set and its Spin bit clear. (M4 step 12a) One
; step of the connection's xorshift64 state per packet draws its Spin bit: the latency spin bit is never
; enabled (RFC 9000 17.4-3#1 not taken), and a disabled one is best set at random, here for each packet
; (17.4-5#3's RECOMMENDED value; the receive path never reads the bit, 17.4-5#2) - and, when the QUIC Bit
; is greased (.grease's rule), that bit too, from another bit of the same draw. Clobbers rcx, rdx.
.short_bits:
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
    mov     ecx, edx
    and     ecx, 0x20
    or      al, cl                          ; the Spin bit
    test    dword [rbx + ha_quic_conn.flags], QF_GREASE
    jz      .short_bits_done
    and     al, ~0x40
    and     edx, 0x40
    or      al, dl                          ; the greased QUIC Bit
.short_bits_done:
    ret
