; =============================================================================
; include/quic/conn.inc - what the QUIC connection's files share (M4 step 4a-2: quic/quic_conn.asm
; the calls and the receive path, quic/quic_send.asm the packets out, quic/quic_ack.asm the
; acknowledgments both ways, quic/quic_crypto.asm the CRYPTO streams, the TLS pump and the keys):
; the connection's layout, its states and flags, and the internal routines' contracts.
;
; The connection (httpasm_quic_connection, opaque to callers) is one block of the caller's
; struct memory holding the fixed state and the TLS 1.3 connection; everything sized by the
; configuration - the TLS connection's memory, the packet protection keys, the CRYPTO streams,
; the received ranges, the sent records - is carved from the caller's memory at accept or connect
; time (ha_quic_carve), so nothing ever grows. Every internal routine takes the connection in rbx
; and keeps it there, as the TLS engine keeps its own. Routines that can fail answer minus a QUIC
; transport error code (HTTPASM_QUIC_*); ha_quic_fail turns the first one into the connection's
; close, in one place.
; =============================================================================
%ifndef HTTPASM_QUIC_CONN_INC
%define HTTPASM_QUIC_CONN_INC

; The connection's states (.state). Equality only.
QC_HANDSHAKE        equ 0       ; the handshake under way
QC_CONNECTED        equ 1       ; TLS completed (a client: the server's parameters validated too)
QC_CLOSING          equ 2       ; we closed: our CONNECTION_CLOSE answers what comes (10.2.1)
QC_DRAINING         equ 3       ; the peer closed or a stateless reset came: nothing sent (10.2.2)
QC_CLOSED           equ 4       ; over: every call refuses

; .flags
QF_SERVER           equ 0x00000001  ; the server's role
                                    ; (0x00000002, the handshake address's validation until 4c,
                                    ; is the path slot's PF_VALIDATED now)
QF_COMPLETE         equ 0x00000004  ; TLS completed
QF_CONFIRMED        equ 0x00000008  ; the handshake confirmed (RFC 9001 4.1.2)
QF_RETRIED          equ 0x00000010  ; a client: it took a Retry (one per attempt, 17.2.5.2)
QF_NEGOTIATED       equ 0x00000020  ; a client: it acted on a Version Negotiation (RFC 9368 4)
QF_RECEIVED         equ 0x00000040  ; a client: it processed a packet from the server (no Retry or
                                    ; Version Negotiation is taken after that: 6.2, 17.2.5.2)
QF_HANDSHAKE_SENT   equ 0x00000080  ; a client: it sent a Handshake packet (Initial keys go: 4.9.1)
QF_DONE_OWED        equ 0x00000100  ; a server: HANDSHAKE_DONE to send (RFC 9001 4.1.2)
                                    ; (0x00000200, the peer's single reset token until 4c: the
                                    ; peer ID table's PI_TOKEN now)
QF_PEER_PARAMS      equ 0x00000400  ; the peer's transport parameters read and checked
QF_GREASE           equ 0x00000800  ; the peer advertised grease_quic_bit: our bit drawn (RFC 9287 3.1)
QF_TOKEN_OWED       equ 0x00001000  ; a server: a NEW_TOKEN to send once confirmed
QF_CLOSE_OWED       equ 0x00002000  ; CONNECTION_CLOSE to send (closing)
QF_EARLY            equ 0x00004000  ; 0-RTT offered (client) or accepted (server)
QF_CONNECTED_TOLD   equ 0x00008000  ; the CONNECTED event was given
QF_PEER_GREASES     equ 0x00010000  ; the peer advertised grease_quic_bit (set with QF_GREASE; the peer's
                                    ; own bit at 0 is taken by our advertisement, CF_GREASE_BIT, alone)
QF_HELLO_TAKEN      equ 0x00020000  ; a server: the first ClientHello given to TLS (until then the
                                    ; Initial CRYPTO stream is held whole: its version_information
                                    ; picks the version before TLS builds the flight)
QF_OLD_INITIAL      equ 0x00040000  ; a server: KS_INITIAL_OLD_RX in use (original-version Initials)
QF_SWITCHED         equ 0x00080000  ; the version changed by compatible negotiation
QF_NO_MIGRATION     equ 0x00100000  ; (4c) the peer sent disable_active_migration (RFC 9000 9-3)
QF_ELICITED         equ 0x00200000  ; (4d) an ack-eliciting packet went since the last packet taken:
                                    ; the next one does not restart the idle timer (RFC 9000 10.1-2)
QF_PING_OWED        equ 0x00400000  ; (4d) httpasm_quic_ping asked: a PING in the next 1-RTT packet
QF_CLOSED_OWED      equ 0x00800000  ; (4d) a failure in a call with no events array (httpasm_quic_send:
                                    ; AES-GCM's limit with no update possible) owes the CLOSED event to
                                    ; the next call's report pass (httpasm_quic_deadline answers 0 till then)
QF_DONE_ACKED       equ 0x01000000  ; (5a) a server: a packet with HANDSHAKE_DONE was acknowledged - a copy
                                    ; declared lost or reclaimed by a PTO later owes none again (RFC 9000
                                    ; 13.3-3.16: sent again "until it is acknowledged", and no further)
QF_VERSION_SET      equ 0x02000000  ; (M4 step 9d) a client: the version is settled - the server's first long
                                    ; header in another version switched it, or a CRYPTO frame came in ours
                                    ; (RFC 9369 4). Until then a server's packet in another version it offered
                                    ; may switch it, however many packets came first: an acknowledgment alone
                                    ; (a server's of the first datagram of a two-datagram first flight, sent
                                    ; before the rest came and so before it could choose) settles nothing
QF_BLOCKED_TOLD     equ 0x04000000  ; (M4 step 12a) a DATA_BLOCKED or STREAM_DATA_BLOCKED went: while nothing
                                    ; ack-eliciting is in flight, half the idle timeout on the sender says so
                                    ; again where it still waits (RFC 9000 4.1-10#2: quic_conn.asm's
                                    ; ha_quic_blocked_at, quic_flow.asm's ha_quic_blocked_again, which clears
                                    ; it once nothing waits at a limit it told)
QF_CLOSE_UNDATED    equ 0x08000000  ; httpasm_quic_close closed, which has no clock: .close_deadline is counted
                                    ; from the last call's time until the next send or timer's run counts it
                                    ; anew (quic_conn.asm's ha_quic_close_dated)
QF_HELD             equ 0x10000000  ; a packet was held for its key (.held): the slots have octets of the peer's, opened in place, for
                                    ; as long as the memory does - an event may still point at them when the slot is free again

; Packet number spaces (.spaces[]): Initial, Handshake, Application (0-RTT and 1-RTT share it).
QS_INITIAL          equ 0
QS_HANDSHAKE        equ 1
QS_APPLICATION      equ 2
QS_COUNT            equ 3

; ha_quic_space.flags
SF_ACK_NOW          equ 0x0001      ; send an ACK in the next packet of the space (Initial and
                                    ; Handshake: at once, 13.2.1; 1-RTT: the second ack-eliciting)
SF_DISCARDED        equ 0x0002      ; the space's keys discarded: nothing sent or taken in it
SF_NEW              equ 0x0004      ; a packet opened since our last ACK here: the next packet sent
                                    ; in the space carries one (13.2.1-5#1); an ACK-only packet
                                    ; goes only for ack-eliciting ones (13.2.1-4)

; One packet number space (104 octets).
struc ha_quic_space
    .next_pn:           resq 1      ; the next packet number we send in it
    .largest_acked:     resq 1      ; the largest of ours the peer acknowledged; -1 none
    .largest_sent:      resq 1      ; the largest we sent; -1 none
    .largest_received:  resq 1      ; the largest we opened; -1 none
    .received_time:     resq 1      ; when .largest_received came (us): ACK Delay's base - a held
                                    ; packet's arrival, not its taking (M4 step 12a: RFC 9000 13.2.5-2#2)
    .ranges:            resq 1      ; the ranges received: [smallest, largest] pairs, the
                                    ; highest first, in the caller's memory
    .range_count:       resd 1
    .range_capacity:    resd 1
    .ack_eliciting:     resd 1      ; ack-eliciting packets opened since our last ACK here
    .flags:             resd 1      ; SF_*
    .ack_deadline:      resq 1      ; when an ACK is owed by (1-RTT: max_ack_delay); 0: none
    .sent:              resq 1      ; the sent records (ring) in the caller's memory
    .sent_head:         resd 1      ; the oldest record's index
    .sent_count:        resd 1
    .sent_capacity:     resd 1
    .reserved:          resd 1
    .floor:             resq 1      ; packet numbers below it count as seen: ranges dropped when
                                    ; full took what was known of them (RFC9000-12.3-11#1)
endstruc

; One sent packet's record (64 octets: HA_QUIC_RECORD_SHIFT): what recovery (5a, quic/quic_loss.asm)
; needs of it, and (4b) the frame records of the stream, control and DATAGRAM frames it carried.
QR_ACK_ELICITING    equ 0x0001
QR_IN_FLIGHT        equ 0x0002
QR_CRYPTO           equ 0x0004      ; it carried CRYPTO octets [.crypto_offset, + .crypto_length)
QR_DONE             equ 0x0008      ; it carried HANDSHAKE_DONE
QR_TOKEN            equ 0x0010      ; it carried NEW_TOKEN
QR_EARLY            equ 0x0020      ; (4b) a 0-RTT packet (a client's)
QR_FRAMES           equ 0x0040      ; (4b) .frame_count frame records from .frames (the ring's index)
QR_PROBE            equ 0x0080      ; (4c) a DPLPMTUD probe of .size octets on path slot .slot: its
                                    ; acknowledgment raises that path's PLPMTU (RFC 8899 5.2); its
                                    ; loss is no sign of congestion (RFC9000-14.4-2: step 5)
QR_LOST             equ 0x0100      ; (5a) declared lost (RFC 9002 6.1), set beside QR_ACKED: released
                                    ; like an acknowledged one - out of the bytes in flight, what it
                                    ; carried queued again -, so a late ACK naming it finds it released
                                    ; already and changes nothing (its frames went again: RFC 9002 allows
                                    ; the spurious retransmission rather than tracking acknowledged frames)
QR_RECLAIMED        equ 0x0200      ; (5a) a PTO queued what it carried again without releasing it (RFC
                                    ; 9002 6.2.4: probes carry data sent before): still in flight, never
                                    ; reclaimed twice, and its later loss queues nothing more - the probe
                                    ; that carried its frames has a record of its own whose loss does
QR_ALTERNATE        equ 0x0400      ; (5a) a packet of probing frames alone on a path other than the active
                                    ; one (quic_send.asm's PM_ALTERNATE): in flight, but outside the PTO's
                                    ; count - its PATH_CHALLENGE goes again on path validation's own timer
                                    ; (RFC 9000 8.2.1-3, 8.2.4), a PATH_RESPONSE never goes again (8.2.2-4),
                                    ; and a PTO probe on the active path could answer for neither
QR_ECT0             equ 0x0800      ; (5b) its datagram went marked ECT(0) (burst.ecn): an acknowledgment
                                    ; of it must raise the peer's ECT(0) and CE counts (RFC 9000
                                    ; 13.4.2.1), and the loss of every marked packet of a path's test
                                    ; fails its ECN (13.4.2)
QR_ACKED            equ 0x8000      ; released: the peer acknowledged it, (5a) it was declared lost, or the
                                    ; ring dropped it (it leaves the ring when it reaches the head)

; (5a) What a lost or reclaimed record's frames do (quic_flow.asm's ha_quic_frames_lost, r9d): a loss of a
; record not reclaimed before does both; a PTO's reclaim queues alone (the packet stays in flight); the
; loss of a record reclaimed before counts alone (its content went in the probe already).
FL_COUNT            equ 1           ; the packet left flight: its STREAM frames leave their streams' counts
FL_QUEUE            equ 2           ; what it carried is owed again
HA_QUIC_RECORD_SHIFT equ 6
struc ha_quic_record
    .pn:                resq 1
    .time:              resq 1
    .crypto_offset:     resq 1
    .crypto_length:     resw 1
    .size:              resw 1      ; the packet's octets (bytes in flight)
    .flags:             resw 1
    .gen:               resw 1      ; (4c) the path generation it was sent under (.path_gen, low 16
                                    ; bits): its acknowledgment samples the RTT only when that is
                                    ; still the active path's (RFC9000-9.4-1)
    .frames:            resd 1      ; (4b) its first frame record (QR_FRAMES), an index into the ring
    .frame_count:       resd 1
    .slot:              resb 1      ; (4c) the path slot it went on (bits 0-1) and the slot's epoch
                                    ; then (bits 2-7: ha_quic_pth.epoch), so an acknowledgment that
                                    ; comes after the slot was taken for another path is told apart
    .pad:               resb 7
    .ack_named:         resq 1      ; (M4 step 12a) its ACK frame's Largest Acknowledged + 1 (0: none): once
                                    ; the peer acknowledges the packet it holds that frame, and the space's
                                    ; ranges at or below it need not be named again (RFC 9000 13.2.3-3,
                                    ; 13.2.4: quic_ack.asm's ha_quic_ack_trim)
    .reserved2:         resq 1      ; (step 5's: kept zero)
endstruc

; ---- 4b: streams, flow control, datagrams (quic/quic_stream.asm, quic/quic_flow.asm) ----

; A stream's .state bits.
SS_LOCAL            equ 0x00000001  ; ours (we opened it)
SS_UNI              equ 0x00000002  ; unidirectional
SS_RECV_DONE        equ 0x00000004  ; the receiving part is over and told - or it has none (ours, uni)
SS_SEND_DONE        equ 0x00000008  ; the sending part is over (its FIN or our reset acknowledged) -
                                    ; or it has none (the peer's, uni)
SS_OPEN_TOLD        equ 0x00000010  ; a peer's stream: EF_OPENED given (on its first event)
SS_FINAL            equ 0x00000020  ; the final size known (.recv_final: a FIN or RESET_STREAM)
SS_FIN_TOLD         equ 0x00000040  ; the FIN delivered (EF_FIN given)
SS_RESET_IN         equ 0x00000080  ; the peer reset its side (RESET_STREAM came)
SS_STOPPED          equ 0x00000100  ; we sent STOP_SENDING: what comes is discarded, no events
SS_FIN_OUT          equ 0x00000200  ; a FIN written: .send_end is the final size
SS_FIN_SENT         equ 0x00000400  ; a frame carrying the FIN went
SS_RESET_OUT        equ 0x00000800  ; our side reset (by the caller, or answering STOP_SENDING):
                                    ; .send_next is its final size
SS_FIN_ACKED        equ 0x00001000  ; the frame with the FIN acknowledged
SS_LISTED_SEND      equ 0x00010000  ; in its urgency's send list
SS_LISTED_CONTROL   equ 0x00020000  ; in the control list
SS_LISTED_NEWS      equ 0x00040000  ; in the news list

; A stream's .news (what waits to be told; the report pass tells it in this order).
SN_DATA             equ 0x01        ; held data now in order
SN_RESET            equ 0x02        ; STREAM_RESET
SN_STOP             equ 0x04        ; STOP_SENDING
SN_ACKED            equ 0x08        ; ACKED (the count moved, or the FIN acknowledged)

; A stream's .owed (control frames to send for it).
SO_MAX_DATA         equ 0x01        ; MAX_STREAM_DATA
SO_BLOCKED          equ 0x02        ; STREAM_DATA_BLOCKED
SO_RESET            equ 0x04        ; RESET_STREAM
SO_STOP             equ 0x08        ; STOP_SENDING

; The connection's .conn_owed and .conn_news.
CO_MAX_DATA         equ 0x01
CO_MAX_STREAMS_BIDI equ 0x02
CO_MAX_STREAMS_UNI  equ 0x04
CO_DATA_BLOCKED     equ 0x08
CO_BLOCKED_BIDI     equ 0x10        ; STREAMS_BLOCKED (bidi)
CO_BLOCKED_UNI      equ 0x20
CN_STREAMS          equ 0x01        ; STREAMS: the peer raised MAX_STREAMS

; The kinds of streams that are counted apart (the .peer_* arrays' index; which kind ha_quic_stream_new makes): the
; peer's bidirectional streams, its unidirectional ones, ours. Any slot serves any of them: each kind stays within its own
; count - the limits we advertise, .local_free - and the slots are as many as the three together.
SP_BIDI             equ 0
SP_UNI              equ 1
SP_LOCAL            equ 2

HA_QUIC_URGENCIES   equ 8           ; RFC 9218's 0-7
HA_QUIC_URGENCY     equ 3           ; the default
HA_QUIC_ACK_RANGES  equ 4           ; acknowledged ranges kept per stream above .send_acked (a full
                                    ; set only delays the release: see .inflight)
HA_QUIC_SFRAMES     equ 512         ; frame records of the default flight (a power of two: twice 256);
                                    ; (5e) a connection's own are .sframe_mask + 1, by config.flight
HA_QUIC_HASH_LOW_BITS equ 13        ; the ID index takes its home from the product's bits 32 and up
                                    ; up to 2^13 entries, from its top bits above (.hash_shift)

; One stream (512 octets since M4 step 5a: HA_QUIC_STREAM_SHIFT; 256 before its recovery window).
struc ha_quic_stream
    .id:                resq 1      ; its ID; free slots keep their last
    .state:             resd 1      ; SS_*
    .news:              resb 1      ; SN_*
    .owed:              resb 1      ; SO_*
    .urgency:           resb 1      ; 0-7
    .pad0:              resb 1
    .next_news:         resd 1      ; the lists' links (slot + 1; 0 ends) - the free list uses
    .next_send:         resd 1      ; .next_news (a slot that never had a stream has nothing: .slots_used)
    .next_control:      resd 1
    .held:              resd 1      ; its held chunks (chunk + 1), by ascending offset
    ; receiving
    .recv_next:         resq 1      ; delivered from 0 up to here
    .recv_highest:      resq 1      ; the highest offset received + 1 (what flow control counts)
    .recv_final:        resq 1      ; the final size (SS_FINAL)
    .recv_limit:        resq 1      ; the MAX_STREAM_DATA we advertised
    .recv_window:       resq 1      ; the window it keeps: our initial limit for its kind, (C4h) or what it grew to
    .consumed:          resq 1      ; the caller's consumed octets
    .peer_reset:        resq 1      ; the peer's RESET_STREAM error
    .stop_code:         resq 1      ; our STOP_SENDING's error
    ; sending
    .send_limit:        resq 1      ; the peer's MAX_STREAM_DATA
    .send_next:         resq 1      ; the next offset to send for the first time
    .send_end:          resq 1      ; written from 0 up to here
    .send_acked:        resq 1      ; acknowledged from 0 up to here
    .send_base:         resq 1      ; the oldest kept segment's offset
    .segments:          resq 1      ; its ring: config.segments of {pointer, length}
    .seg_head:          resd 1
    .seg_count:         resd 1
    .inflight:          resd 1      ; its STREAM frames in packets not acknowledged: none and
                                    ; everything sent was acknowledged (until step 5's losses)
    .ack_count:         resd 1      ; ranges in .acks
    .acks:              resq 2 * HA_QUIC_ACK_RANGES ; [start, end) above .send_acked, ascending
    .blocked_at:        resq 1      ; STREAM_DATA_BLOCKED sent at this limit, + 1 (0: never)
    .reset_code:        resq 1      ; our RESET_STREAM's error
    .peer_stop:         resq 1      ; the peer's STOP_SENDING error (SN_STOP)
    .told_acked:        resq 1      ; the count the last ACKED event gave
    ; (5a) The recovery window (msquic's way): octets [.rec_next, .rec_end) were sent and some of them
    ; lost - sent again before any new octet past .send_next, skipping what .send_acked and .acks say
    ; arrived. One loss resends exactly its range; two far apart resend what lies between (spurious,
    ; bounded by the window). Flow control is not touched: only octets past .send_next are new. An
    ; empty window has .rec_next == .rec_end.
    .rec_next:          resq 1
    .rec_end:           resq 1
    .held_last:         resd 1      ; (C4g) the last of its held chunks (chunk + 1; 0: none held): what comes past a
                                    ; gap comes in order, so its place is nearly always behind this one
    .prev_send:         resd 1      ; (M5's client) the one before it in its send list (slot + 1), so that it can leave from
                                    ; any place in it - while it is not the list's first: the first one's says nothing
    .credit_at:         resq 1      ; (C4h) when the last MAX_STREAM_DATA for half a window consumed went (us; 0: none
                                    ; yet, longer ago than two round trips): the next is timed from it (ha_quic_window_next)
    ; (2027-01-01) How long its octets wait at .send_limit, for a peer whose reader does not take them: what our server counts against a client
    ; that leaves an answer where it is (ha_quic_shut). Everything else that holds a stream back holds all of them back.
    .shut_since:        resq 1      ; since when some do (us), or 0: none does now
    .shut_for:          resq 1      ; and how long some did before that, all of it together (us)
    .pad5a:             resb 512 - 256 - 16 - 4 - 4 - 8 - 8 - 8 ; (the slot is 512 octets: HA_QUIC_STREAM_SHIFT)
endstruc

; -----------------------------------------------------------------------------
; HQ_SHUT: octets of a stream wait at its own limit, from now on, unless they did already.
; HQ_OPENED: its limit was raised, and none waits there any more.
;   In: rbx = the connection (its .now: the last call's that said one. Writing says none: ha_quic_clock), r12 = the stream. Clobber rax, HQ_OPENED rcx as well, and the flags.
; -----------------------------------------------------------------------------
%macro HQ_SHUT 0
    cmp     qword [r12 + ha_quic_stream.shut_since], 0
    jne     %%known
    mov     rax, [rbx + ha_quic_conn.now]
    mov     [r12 + ha_quic_stream.shut_since], rax
%%known:
%endmacro

%macro HQ_OPENED 0
    mov     rcx, [r12 + ha_quic_stream.shut_since]
    test    rcx, rcx
    jz      %%open
    mov     rax, [rbx + ha_quic_conn.now]
    sub     rax, rcx
    add     [r12 + ha_quic_stream.shut_for], rax
    mov     qword [r12 + ha_quic_stream.shut_since], 0
%%open:
%endmacro
HA_QUIC_WINDOW_MOST equ 1 << 30     ; (C4h) config.window_most at most: a GiB a round trip
HA_QUIC_STREAM_SHIFT equ 9          ; a stream slot's octets, as a shift (quic_stream.asm's checks hold
                                    ; ha_quic_stream_size to it): every slot index multiplies by it

; One held chunk of stream data (32 octets), owning block i of the pool (chunk i): HTTPASM_QUIC_POOL_BLOCK
; octets, so a frame held takes as many blocks as its octets need (a 1,167-octet frame five, 1,280
; octets), and a small one a block of its own.
CF_FIN              equ 0x0001      ; the stream's FIN follows its last octet
CF_EARLY            equ 0x0002      ; it came in 0-RTT
struc ha_quic_chunk
    .offset:            resq 1      ; its first octet's stream offset
    .stream:            resd 1      ; its stream's slot
    .length:            resw 1      ; its octets (HTTPASM_QUIC_POOL_BLOCK at most)
    .flags:             resw 1      ; CF_*
    .next:              resd 1      ; the stream's next (chunk + 1), or the free and spent lists'
    .pad:               resd 1
    .reserved:          resq 1
endstruc

; One frame record (24 octets): what an Application packet carried that its acknowledgment or loss
; (step 5) must act on.
SK_STREAM           equ 1           ; .id, .value its offset, .length, SKF_FIN
SK_RESET            equ 2           ; RESET_STREAM: .id, .value the final size
SK_STOP             equ 3           ; STOP_SENDING: .id
SK_MAX_STREAM_DATA  equ 4           ; .id, .value
SK_STREAM_BLOCKED   equ 5           ; STREAM_DATA_BLOCKED: .id, .value
SK_MAX_DATA         equ 6           ; .value
SK_MAX_STREAMS      equ 7           ; .id 0 bidi / 1 uni, .value
SK_DATA_BLOCKED     equ 8           ; .value
SK_STREAMS_BLOCKED  equ 9           ; .id 0 bidi / 1 uni, .value
SK_DATAGRAM         equ 10          ; .value its number, .length
SK_NEW_ID           equ 11          ; (4c) NEW_CONNECTION_ID: .id its sequence number
SK_RETIRE_ID        equ 12          ; (4c) RETIRE_CONNECTION_ID: .id the sequence number retired
SKF_FIN             equ 0x01
struc ha_quic_sframe
    .id:                resq 1
    .value:             resq 1
    .length:            resd 1
    .kind:              resb 1      ; SK_*
    .flags:             resb 1      ; SKF_*
    .pad:               resw 1
endstruc

; One encryption level's CRYPTO stream (72 octets): Initial, Handshake, 1-RTT (.crypto[]).
; What comes early waits in a ring: the octet of stream offset o at .ring[o & (.room - 1)], its
; bit in .map set while it waits; a run from .recv_offset goes to TLS straight from the ring, in
; two calls when it wraps, so nothing is ever shifted. An octet at or past .recv_offset + .room
; has no place: CRYPTO_BUFFER_EXCEEDED (RFC 9000 7.5).
struc ha_quic_crypto
    .send:              resq 1      ; our octets from offset 0 (TLS's chunks copied in: QUIC keeps
                                    ; them until acknowledged)
    .send_length:       resq 1
    .send_capacity:     resq 1
    .send_next:         resq 1      ; the next offset sent for the first time
    .recv_offset:       resq 1      ; the next offset TLS takes
    .ring:              resq 1      ; .room octets
    .map:               resq 1      ; .room bits
    .room:              resq 1      ; a power of two
    .held_end:          resq 1      ; the highest stream offset + 1 ever put in the ring: at or below
                                    ; .recv_offset, nothing waits (the common case skips the ring)
endstruc

; QKEY reg, slot: reg = the connection's own key slot `slot` (a KS_* below HA_QUIC_KEYS_OWN); rbx the connection.
%macro QKEY 2
    mov     %1, [rbx + ha_quic_conn.key_slots]
    add     %1, (%2) * httpasm_quic_key_size
    times -((%2) >= HA_QUIC_KEYS_OWN) db 0  ; (the handshake's: QKEY_HS)
%endmacro

; QKEY_HS reg, slot: reg = the handshake's key slot `slot` (a KS_* from HA_QUIC_KEYS_OWN on); rbx the connection. It is there until
; ha_quic_handshake_over alone: whoever asks for one has seen that its level is not discarded.
%macro QKEY_HS 2
    mov     %1, [rbx + ha_quic_conn.handshake]
    add     %1, ((%2) - HA_QUIC_KEYS_OWN) * httpasm_quic_key_size
    times -((%2) < HA_QUIC_KEYS_OWN) db 0   ; (the connection's own: QKEY)
%endmacro

; The key slots carved per connection (httpasm_quic_key each), by use: the first ones are the connection's while it lives
; (.key_slots), the others its handshake's (.handshake).
KS_APP_RX           equ 0
KS_APP_TX           equ 1
KS_NEXT_RX          equ 2           ; the key update's next generation (4d)
KS_NEXT_TX          equ 3
KS_PREVIOUS_RX      equ 4           ; the generation before (4d)
HA_QUIC_KEYS_OWN    equ 5
KS_INITIAL_RX       equ 5
KS_INITIAL_TX       equ 6
KS_EARLY            equ 7           ; 0-RTT: a client's to write, a server's to read - (M4 step 12a)
                                    ; wiped by ha_quic_early_discard: a client's at its 1-RTT write
                                    ; key, a server's at its first 1-RTT packet (RFC 9001 4.9.3)
KS_HANDSHAKE_RX     equ 8
KS_HANDSHAKE_TX     equ 9
KS_INITIAL_OLD_RX   equ 10          ; a server after compatible negotiation: the original version's
                                    ; Initial read key, kept until a Handshake packet of the new
                                    ; version comes (RFC 9369 4.1-7#2)
HA_QUIC_KEYS        equ 11
HA_QUIC_TLS_AT      equ (HA_QUIC_KEYS - HA_QUIC_KEYS_OWN) * httpasm_quic_key_size   ; TLS's memory in the handshake's
                                    ; part: right behind its keys
HA_QUIC_TLS_ROOM    equ HA_TLS_SETTLED_QUIC ; and the octets that TLS keeps once the handshake is over, behind the
                                    ; connection's own keys (ha_tls_settle)
HA_QUIC_RANGES      equ 32          ; received ranges kept per space
HA_QUIC_SENT_INITIAL equ 16         ; sent records: Initial
HA_QUIC_SENT_HANDSHAKE equ 32       ; Handshake
HA_QUIC_SENT_APPLICATION equ 256    ; Application by default ((5e) config.flight: HTTPASM_QUIC_DEFAULT_FLIGHT)
HA_QUIC_TICKET_ROOM equ HTTPASM_TLS_TICKETS_MAX * (4 + 4 + 4 + 2 + 2 + HTTPASM_TLS_IDENTITY_MAX + 2 + 8)
                                    ; 1-RTT CRYPTO octets kept to send: a server's tickets, the most a
                                    ; handshake gives (8), each NewSessionTicket at its largest - its
                                    ; header, lifetime, age_add, one-octet nonce, a ticket store's
                                    ; 1,024-octet identity, early_data - so no store's tickets overflow
                                    ; it (4,096 did: INTERNAL_ERROR after the handshake)
HA_QUIC_PN_END      equ (1 << 62) - 1 ; (M4 step 12a) a packet number never sent: a space that reaches it
                                    ; ends the connection silently (RFC 9000 12.3-10#2; quic_send.asm)
HA_QUIC_PN_OCTETS   equ 4           ; (M4 step 12a) the octets every packet of ours carries its number
                                    ; in: one size whatever the number and the peer's acknowledgments,
                                    ; so nothing about it - the header's length, the payload's offset,
                                    ; the AEAD's split of header and payload, header protection's
                                    ; octets - can reveal it (RFC 9001 9.5-2). Four octets hold 2^32
                                    ; numbers, far more than twice any range in flight (RFC 9000
                                    ; 17.1-4), and every number before an acknowledgment whole
                                    ; (17.1-3); their price, 0 to 3 octets a packet over the shortest
                                    ; encoding, was measured (docs/DESIGN.md, M4 step 12a)
HA_QUIC_HELD        equ 4           ; packets held for keys not there yet (RFC 9001 4.1.4: SHOULD
                                    ; buffer): a Handshake packet behind a ServerHello a large key
                                    ; share split across datagrams, 1-RTT before the handshake ends
HA_QUIC_HELD_SLOT   equ 1536        ; a held packet's slot: its octets with its datagram's ECN mark
                                    ; above them (8; 0: free), (M4 step 12a) the time it came (8: its
                                    ; RTT sample leaves out the time it waited, RFC 9002 5.3-8), then
                                    ; the packet (1,520 octets at most: a longer one is not held)
HA_QUIC_HELD_HEAD   equ 16          ; the slot's octets before the packet
QC_REASON_MAX       equ 512         ; a close's reason kept, octets at most (httpasm_quic_close)

; The address validation tokens a server mints (quic_conn.asm's ha_quic_token_make and
; ha_quic_token_in; quic_send.asm sizes NEW_TOKEN's room by them): a nonce, the sealed content -
; its kind, the version, the time, and a Retry's two IDs with their lengths - and the AEAD's tag.
QT_RETRY            equ 1           ; a token's kind
QT_NEW_TOKEN        equ 2
QT_CONTENT_MAX      equ 1 + 4 + 8 + 1 + 20 + 1 + 20
QT_PLAIN            equ 1 + 4 + 8   ; a NEW_TOKEN token's content: kind, version, time
QT_RESUME           equ QT_PLAIN + 8 + 8 + 18   ; (5d) and an observation: saved_cwnd, saved_rtt, the
                                    ; server's own address (family, octets) - quic_resume.asm
QT_NONCE            equ 12
QT_TAG              equ 16
QT_TOKEN_MAX        equ QT_NONCE + QT_CONTENT_MAX + QT_TAG

; ---- 4c: connection IDs, paths, DPLPMTUD (quic/quic_cid.asm, quic/quic_path.asm) ----

HA_QUIC_OUR_IDS     equ HTTPASM_QUIC_IDS_MAX        ; our IDs' entries
HA_QUIC_PEER_IDS    equ 3 * HTTPASM_QUIC_IDS_MAX    ; the peer's: the most our limit lets it give, and
                                                    ; twice that retiring - each held until its
                                                    ; RETIRE_CONNECTION_ID is acknowledged (RFC9000-5.1.2-6#2)
HA_QUIC_RESPONSES   equ 4                           ; PATH_RESPONSEs owed at once (each challenge is
                                                    ; answered once: 8.2.2-4; past four, the oldest goes)
HA_QUIC_NONE        equ 0xFF                        ; .rx_path, .rx_id: none
HA_QUIC_ID_SIZE     equ 48                          ; an ID entry, ours or the peer's
HA_QUIC_PMTU_STEP   equ 20                          ; DPLPMTUD's search ends when the size left to try is
                                                    ; this close to the one that holds (RFC8899-5.3.2-1)
HA_QUIC_MAX_PROBES  equ 3                           ; DPLPMTUD's MAX_PROBES (RFC 8899 5.1.2)
HA_QUIC_PROBE_FLOOR equ 1000000                     ; PROBE_TIMER at least, us (RFC8899-5.1.1-2.2.1#1)
HA_QUIC_RAISE_TIME  equ 600000000                   ; PMTU_RAISE_TIMER, us (RFC 8899 5.1.1)

; One of our connection IDs (48 octets: HA_QUIC_ID_SIZE).
OI_USED             equ 0x01        ; the entry holds an ID
OI_TELL             equ 0x02        ; NEW_ID to tell the caller (no frame gives it to the peer before)
OI_OWED             equ 0x04        ; NEW_CONNECTION_ID to send
OI_RETIRED          equ 0x08        ; the peer retired it: RETIRED_ID to tell, then the entry goes
OI_SPENT            equ 0x10        ; RETIRED_ID told this call: freed at the next one (the event
                                    ; points at its octets until then)
OI_PARAM            equ 0x20        ; a server's preferred address's ID: its transport parameters
                                    ; carry it, so no NEW_CONNECTION_ID does
struc ha_quic_ourid
    .seq:               resq 1
    .token:             resb 16     ; its stateless reset token
    .cid:               resb HTTPASM_QUIC_CID_MAX
    .length:            resb 1
    .flags:             resb 1      ; OI_*
    .pad:               resb 2
endstruc

; One of the peer's connection IDs (48 octets).
PI_USED             equ 0x01        ; the entry holds an ID
PI_TOKEN            equ 0x02        ; with a stateless reset token
PI_SENT             equ 0x04        ; we sent packets with it: its token is a reset's (RFC9000-10.3.1-3)
PI_TAKEN            equ 0x08        ; given to a path: never given to another (RFC9000-9.5-3, 9.5-4#1)
PI_RETIRE           equ 0x10        ; retired by us: RETIRE_CONNECTION_ID owed
PI_RETIRING         equ 0x20        ; RETIRE_CONNECTION_ID sent: freed once acknowledged
struc ha_quic_peerid
    .seq:               resq 1
    .token:             resb 16
    .cid:               resb HTTPASM_QUIC_CID_MAX
    .length:            resb 1
    .flags:             resb 1      ; PI_*
    .pad:               resb 2
endstruc

; A path slot's .flags.
PF_USED             equ 0x0001      ; the slot holds a path
PF_VALIDATED        equ 0x0002      ; validated: the handshake's address validation (RFC 9000 8.1) or a
                                    ; PATH_RESPONSE (8.2) - no amplification limit on it
PF_MTU_OK           equ 0x0004      ; validated by a datagram of 1,200 octets at least: BASE_PLPMTU
                                    ; holds (8.2.1-6, RFC 8899 5.2's BASE)
PF_INBOUND          equ 0x0008      ; made by the peer's datagrams: until validated we send at most
                                    ; three times what came on it (8.1, 9.3.1)
PF_CHALLENGING      equ 0x0010      ; a validation under way: .challenge its data
PF_CHALLENGE_OWED   equ 0x0020      ; its PATH_CHALLENGE goes in the next packet on it
PF_OLD              equ 0x0040      ; the last validated path, kept while the active one validates:
                                    ; the way back if it fails (9.3.2-2), challenged itself (9.3.3-4)
PF_PREFERRED        equ 0x0080      ; (client) to the server's preferred address (9.6)
PF_NONPROBING       equ 0x0100      ; (server) a non-probing packet with a new largest number came on
                                    ; it at another local address: active once validated (9.6.2-2)
PF_TELL_OK          equ 0x0200      ; PATH_VALIDATED to tell
PF_TELL_FAILED      equ 0x0400      ; PATH_VALIDATED with EF_FAILED to tell; the slot goes once told
PF_EXPANDED         equ 0x0800      ; the current challenge went in a datagram of 1,200 octets at least
PF_PROBE            equ 0x1000      ; (client) httpasm_quic_probe's: kept validated for a migrate
PF_MIGRATING        equ 0x2000      ; the active path since a migration, not validated yet: its failure
                                    ; reverts to the PF_OLD path
PF_ABANDONED        equ 0x4000      ; a path left by a preferred-address move, kept receive-only (no
                                    ; ID, nothing sent there): a server's own original local address -
                                    ; packets on it newer than the move are dropped (9.6.2-4#1), older
                                    ; ones taken - or, at a client, the server's original address, whose
                                    ; packets are taken until the server sees the move (9.6.2-2); a
                                    ; client's probe or migrate there makes the path anew
PF_EARLIER          equ 0x8000      ; .challenge_earlier holds the PATH_CHALLENGE sent before the current
                                    ; one: each goes once with data of its own (8.2.1-4), and a late
                                    ; answer to the one before still validates the path
PF_EARLIER_EXPANDED equ 0x10000     ; that earlier challenge went in a datagram of 1,200 octets at least:
                                    ; its answer proves the size (8.2.1-6), the later one's need not
PF_LEAVING          equ 0x20000     ; let go (the way back once a migration validated) with answers to
                                    ; PATH_CHALLENGE frames still owed on it: it sends them (8.2.2-1#1 -
                                    ; the peer's poke of the path we left, 9.3.3-4, is answered), then
                                    ; the slot is freed; no datagram finds it meanwhile

; DPLPMTUD's states (RFC 8899 5.2) in a path slot's .mtu_state. BASE is confirmed by the handshake's
; 1,200-octet datagrams on the first path and by an expanded validation on a later one, so a search
; starts at SEARCHING; (5e) a black hole returns the PLPMTU to BASE_PLPMTU and the slot to SEARCHING
; (quic_path.asm's ha_quic_pmtu_black_hole: BASE needs no confirming - every datagram of the handshake
; had its size); ERROR - BASE_PLPMTU itself gone - is a dead path, which the idle timeout ends.
MS_DISABLED         equ 0           ; not searching (yet): a path not confirmed at 1,200 octets
MS_SEARCHING        equ 1           ; probing for a larger PLPMTU
MS_COMPLETE         equ 2           ; SEARCH_COMPLETE: until the PMTU_RAISE_TIMER

; One path slot (160 octets).
struc ha_quic_pth
    .addr:              resb httpasm_quic_path_size     ; its local and remote addresses
    .flags:             resd 1      ; PF_*
    .peer_id:           resb 1      ; the peer's ID its packets carry: the entry + 1 (0: none, and
                                    ; nothing goes on it until one comes)
    .our_id:            resb 1      ; ours the peer addressed on it last: the entry + 1 (0: none, or
                                    ; the client's original or a Retry's)
    .mtu_state:         resb 1      ; MS_*
    .probe_count:       resb 1      ; DPLPMTUD's PROBE_COUNT: probes in a row not acknowledged
    .challenge:         resq 1      ; our PATH_CHALLENGE's data (PF_CHALLENGING): the one owed or sent
                                    ; last - each sent once, the next drawn anew (8.2.1-4)
    .challenge_earlier: resq 1      ; the one sent before it (PF_EARLIER): its answer still counts
    .challenge_at:      resq 1      ; when its PATH_CHALLENGE goes again
    .challenge_gap:     resq 1      ; the wait after the next one (doubling, as an Initial's: 8.2.1-3)
    .validate_end:      resq 1      ; when the validation is abandoned (8.2.4)
    .received:          resq 1      ; octets the peer sent on it (the amplification limit's)
    .sent:              resq 1      ; octets we sent on it before it was validated
    .used_at:           resq 1      ; the last datagram taken on it (the slot reused is the oldest)
    .probe_pn:          resq 1      ; the DPLPMTUD probe in flight: its packet number
    .probe_at:          resq 1      ; SEARCHING: when the next probe may go, or (one in flight) its
                                    ; PROBE_TIMER; SEARCH_COMPLETE: its PMTU_RAISE_TIMER
    .mtu:               resd 1      ; PLPMTU: its datagrams' size
    .mtu_max:           resd 1      ; MAX_PLPMTU
    .mtu_hi:            resd 1      ; the search's top: MAX_PLPMTU, or a failed size less 1
    .probed:            resd 1      ; PROBED_SIZE of the probe in flight (0: none)
    .flow_label:        resd 1      ; its IPv6 flow label (9.7; 0 on IPv4)
    .label_for:         resb 1      ; the .peer_id the label was made for, + 1 (0: none made yet): a
                                    ; burst remakes it when the path's ID changed
    .epoch:             resb 1      ; how often the slot was taken for a path, mod 64: each packet's
                                    ; record carries it, so a late acknowledgment of a DPLPMTUD probe
                                    ; sent on the slot's former path raises nothing on its new one
    .pad:               resb 2
endstruc
HA_QUIC_PATH_SIZE   equ 160

; QPATH reg: reg = the active path's slot; rbx the connection. Clobbers nothing else.
%macro QPATH 1
    movzx   %1, byte [rbx + ha_quic_conn.active]
    imul    %1, %1, HA_QUIC_PATH_SIZE
    lea     %1, [rbx + ha_quic_conn.paths + %1]
%endmacro

; The connection (httpasm_quic_connection's octets).
struc ha_quic_conn
    .tls:               resb httpasm_tls13_connection_size  ; the TLS connection (16-aligned first)
    .tls_pad:           resb 8      ; (to a multiple of 16)
    .config:            resq 1      ; the httpasm_quic_config, kept by pointer
    .memory:            resq 1      ; the caller's memory (0: never carved, nothing in it to wipe)
    .handshake:         resq 1      ; the part of it that the handshake alone needs (ha_quic_layout): its keys, TLS's memory,
                                    ; both parameters, the Initial and Handshake levels' CRYPTO and records, the held packets.
                                    ; 0 once it went back to whoever lent it (ha_quic_handshake_over)
    .state:             resd 1      ; QC_*
    .flags:             resd 1      ; QF_*
    .version:           resd 1      ; the version our long headers carry and our keys use
    .original_version:  resd 1      ; a client's first flight's (RFC 9368's Original Version)
    .now:               resq 1      ; the time the current call was given (us)
    .scid:              resb HTTPASM_QUIC_CID_MAX   ; ours: what the peer addresses (sequence 0;
                                    ; 4c's table, .our_ids, holds it and the ones issued after it)
    .dcid:              resb HTTPASM_QUIC_CID_MAX   ; the peer's: what we address (on the active path:
                                    ; 4c copies its peer ID here whenever that changes)
    .odcid:             resb HTTPASM_QUIC_CID_MAX   ; the client's first Destination Connection ID
    .rscid:             resb HTTPASM_QUIC_CID_MAX   ; a Retry's Source Connection ID
    .iscid:             resb HTTPASM_QUIC_CID_MAX   ; the peer's first Source Connection ID
    .scid_length:       resb 1
    .dcid_length:       resb 1
    .odcid_length:      resb 1
    .rscid_length:      resb 1
    .iscid_length:      resb 1
    .cid_pad:           resb 7      ; (five 20-octet IDs and their lengths: to a multiple of 16, so
                                    ; every quadword after is aligned)
    .spaces:            resb QS_COUNT * ha_quic_space_size
    .crypto:            resb QS_COUNT * ha_quic_crypto_size ; by space: Initial, Handshake, 1-RTT
    .keys_rx:           resq HTTPASM_QUIC_LEVELS    ; by level; 0: none
    .keys_tx:           resq HTTPASM_QUIC_LEVELS
    .key_slots:         resq 1      ; the connection's own keys (HA_QUIC_KEYS_OWN of them)
    .latest_rtt:        resq 1      ; RFC 9002 5 (us)
    .smoothed_rtt:      resq 1
    .rttvar:            resq 1
    .min_rtt:           resq 1
    .rtt_flags:         resq 1      ; 1: a sample taken
                                    ; (what the peer sent and we sent before its address was
                                    ; validated, 8.1, are the path slot's .received and .sent: 4c)
    .peer:              resb httpasm_quic_params_size   ; the peer's parameters (QF_PEER_PARAMS)
    .params:            resq 1      ; ours, encoded, in the caller's memory (TLS keeps the pointer)
    .params_length:     resq 1
    .version_list:      resq 1      ; our versions in network order (version_information's list),
                                    ; 16 octets, then a server's early-data context's scratch
    .token:             resq 1      ; a client's token to send in its Initials (a Retry's or a
                                    ; NEW_TOKEN's), in the caller's memory
    .token_length:      resq 1
    .tls_options:       resb httpasm_tls13_client_options_size  ; a client's, its session split off: read again when
                                    ; a Version Negotiation begins another attempt (ha_quic_restart)
    .remembered:        resq 1      ; a client resuming: the server's remembered parameters (in
                                    ; the session), for 0-RTT's limits (7.4.1)
    .remembered_length: resq 1
    .events:            resq 1      ; the current call's event array
    .event_count:       resq 1
    .event_capacity:    resq 1
    .error:             resq 1      ; the close's error code
    .error_frame:       resq 1      ; its frame type (a transport error's)
    .error_flags:       resd 1      ; HTTPASM_QUIC_EF_APPLICATION - or, (C4g) of the peer's close while its CLOSED is
                                    ; owed, that event's flags
    .tickets:           resd 1      ; a client's: tickets TLS holds
    .reason:            resq 1      ; the close's reason phrase (httpasm_quic_close's, QC_REASON_MAX
                                    ; octets carved), sent in its CONNECTION_CLOSE
    .reason_length:     resq 1      ; its octets (0: none, as every failure's close)
    .failed_frame:      resd 1      ; the frame type a receive failure came from (its close's)
    .held_count:        resd 1      ; packets held (HA_QUIC_HELD at most)
    .grease_state:      resq 1      ; xorshift64 state (seeded from the random source): the greased
                                    ; QUIC bit's unpredictable value per packet (RFC9287-3.1-1) and (M4
                                    ; step 12a) every short header's Spin bit (RFC 9000 17.4-5#3)
    .close_deadline:    resq 1      ; closing / draining ends (3 PTOs, 10.2)
    .alpn:              resq 1      ; the protocol TLS agreed (into TLS's memory)
    .alpn_length:       resq 1
    .held:              resq 1      ; the held packets' slots (HA_QUIC_HELD of HA_QUIC_HELD_SLOT
                                    ; octets), in the caller's memory
    .closing_count:     resd 1      ; datagrams that came while closing: our close answers the 1st,
                                    ; 2nd, 4th, 8th ... (RFC9000-10.2.1-3: the rate limited)
    .slot_count:        resd 1      ; (4b) the stream slots in all: the peer's bidi, its uni, ours
    ; ---- 4b: streams, flow control, datagrams ----
    .streams:           resq 1      ; the slots (ha_quic_stream each), in the caller's memory
    .stream_hash:       resq 1      ; the ID index: dwords of slot + 1 (0: empty), .hash_mask + 1
    .hash_mask:         resd 1
    .free_slot:         resd 1      ; the slots whose streams ended (slot + 1), the last one first, by .next_news
    .slots_used:        resd 1      ; how many slots ever had a stream: the first so many. Those behind them were never
                                    ; written, so nobody may read one, and their pages are no memory yet
    .pool_used:         resd 1      ; the blocks of its own pool that ever held octets: the first so many (what a wipe has to do)
    .news_head:         resd 1      ; streams with news, oldest first (slot + 1)
    .news_tail:         resd 1
    .control_head:      resd 1      ; streams owing control frames
    .control_tail:      resd 1
    .send_head:         resd HA_QUIC_URGENCIES  ; streams with data to send, by urgency
    .send_tail:         resd HA_QUIC_URGENCIES
    .conn_owed:         resd 1      ; CO_*
    .conn_news:         resd 1      ; CN_*
    .recv_limit:        resq 1      ; the MAX_DATA we advertised
    .recv_window:       resq 1      ; our initial_max_data: the window it keeps
    .recv_total:        resq 1      ; every stream's highest offset (its final size) summed
    .consumed:          resq 1      ; the caller's consumed octets, all streams, with the credit
                                    ; given back by resets and stops
    .send_limit:        resq 1      ; the peer's MAX_DATA
    .send_total:        resq 1      ; the highest offsets we sent, summed
    .data_blocked_at:   resq 1      ; DATA_BLOCKED sent at this limit, + 1 (0: never)
    .peer_opened:       resq 2      ; the peer's streams opened (implicitly too): bidi, uni
    .peer_limit:        resq 2      ; the MAX_STREAMS we advertised
    .peer_slots:        resq 2      ; their slots: our initial_max_streams_bidi and _uni
    .retired:           resq 2      ; the peer's streams ended and freed
    .local_opened:      resq 2      ; ours opened: bidi, uni
    .local_limit:       resq 2      ; the peer's MAX_STREAMS for ours
    .blocked_at:        resq 2      ; STREAMS_BLOCKED sent at this limit, + 1 (0: never)
    .stream_limits:     resq 3      ; the peer's initial limits on what we send: on its bidi streams
                                    ; (its bidi_local), on our bidi (its bidi_remote), on our uni
                                    ; (its uni) - in 0-RTT the remembered ones (7.4.1)
    .datagram_max:      resq 1      ; the peer's max_datagram_frame_size in effect (0: none)
    .pool:              resq 1      ; the reassembly pool's blocks
    .chunks:            resq 1      ; their records (ha_quic_chunk each)
    .chunk_hint:        resd 1      ; the free map's first qword that may hold a free chunk
    .spent_chunks:      resd 1      ; told during the current call: freed by the next one (chunk + 1)
    .sframes:           resq 1      ; the frame records' ring ((5e) .sframe_mask + 1 records)
    .sframe_head:       resd 1
    .sframe_count:      resd 1
    .dgram:             resq 1      ; the DATAGRAM queue: a ring of [length (2)][payload]
    .dgram_room:        resd 1      ; its octets (0: none)
    .dgram_head:        resd 1      ; the oldest's offset in it
    .dgram_used:        resd 1      ; octets queued
    .dgram_urgency:     resd 1      ; the datagrams' urgency (0-7)
    .dgram_next:        resq 1      ; the next datagram's number
    .early_end:         resq 1      ; a client whose 0-RTT was refused: Application packet numbers
                                    ; below it were 0-RTT (an ACK of one: PROTOCOL_VIOLATION)
    .dgram_queued:      resd 1      ; datagrams queued (the oldest's number: .dgram_next less them)
    .segment_slots:     resd 1      ; config.segments, as normalized
    .chunk_map:         resq 1      ; the pool's free map: a bit a chunk, set while free - taken lowest
                                    ; first, so a frame's blocks tend to lie side by side and are told as one
    .hash_shift:        resd 1      ; the ID index's home: the product's bits from this one up (HQ_HASH_LOW_BITS)
    .local_free:        resd 1      ; (M5's client, C4a) how many more streams of ours the slots allow: config.streams less
                                    ; those open (httpasm_quic_stream_open, httpasm_quic_streams_left)
    ; ---- 4c: connection IDs, paths, DPLPMTUD ----
    .our_ids:           resb HA_QUIC_OUR_IDS * HA_QUIC_ID_SIZE      ; ha_quic_ourid each
    .peer_ids:          resb HA_QUIC_PEER_IDS * HA_QUIC_ID_SIZE     ; ha_quic_peerid each
    .paths:             resb HTTPASM_QUIC_PATHS * HA_QUIC_PATH_SIZE ; ha_quic_pth each
    .responses:         resq 2 * HA_QUIC_RESPONSES  ; PATH_RESPONSEs owed, oldest first: the
                                    ; challenge's data, then the path slot it came on
    .our_next:          resq 1      ; the sequence number our next ID takes
    .peer_rpt:          resq 1      ; the largest Retire Prior To the peer sent
    .peer_seen:         resq 1      ; the peer's sequence numbers seen: bit d for .peer_seen_top - 1 -
                                    ; d - so a NEW_CONNECTION_ID repeated after its ID was retired and
                                    ; forgotten is not taken again; one 64 or more below the top
                                    ; counts as seen
    .peer_seen_top:     resq 1      ; the largest sequence number seen + 1 (0: none)
    .path_pn:           resq 1      ; the largest non-probing 1-RTT packet number taken (-1: none):
                                    ; only a higher one moves the active path (RFC9000-9.3-3)
    .flow_key:          resb 16     ; the flow labels' key (9.7), drawn at the start
    .our_count:         resd 1      ; our IDs issued and not retired
    .path_gen:          resd 1      ; the active path's generation: each move that resets the RTT
                                    ; estimate takes a new one (records carry it: 9.4-1)
    .path_news:         resd 1      ; MIGRATED to tell: its EF_* flags | HA_PATH_NEWS
    .active:            resb 1      ; the active path's slot
    .rx_path:           resb 1      ; the datagram being taken: its path's slot (HA_QUIC_NONE: none
                                    ; yet - a packet must open before a new path takes a slot)
    .rx_id:             resb 1      ; its Destination ID: our entry (HA_QUIC_NONE: the client's
                                    ; original ID or a Retry's, a server's during the handshake)
    .response_count:    resb 1
    .pmtu_data:         resb 1      ; an ack-eliciting packet other than a probe went since the last
                                    ; DPLPMTUD probe: an idle connection sends none (RFC8899-4.3-6#1)
    .ids_owed:          resb 1      ; (M4 step 10) a NEW_CONNECTION_ID or RETIRE_CONNECTION_ID may be owed:
                                    ; set wherever OI_OWED or PI_RETIRE is (quic_cid.asm), cleared only by
                                    ; ha_quic_ids_wants's scan that finds none - so 0 means none is owed, and
                                    ; ha_quic_ids_wants and ha_quic_ids_out answer at once instead of walking
                                    ; both tables for every packet (the step 10 profile's largest per-packet
                                    ; item). A site that sets either flag without setting this one leaves
                                    ; its frame unsent until another site does: set it beside every one
    .pad4c:             resb 6
    .rx_size:           resq 1      ; the datagram being taken: its octets (a new path's first count)
    .rx_addr:           resq 1      ; and the caller's path it came on (a new slot copies it)
    ; ---- 4d: the key update (RFC 9001 6, quic/quic_rekey.asm) and the idle timeout (RFC 9000 10.1) ----
    .secret_rx:         resb 48     ; the current read generation's 1-RTT secret (the suite hash's
                                    ; octets, 32 or 48), kept as TLS handed it over - TLS discards its
                                    ; own with the handshake, and every next generation derives from
                                    ; it (RFC 9001 6.1). Secret: wiped with the connection
    .secret_tx:         resb 48     ; the current write generation's
    .next_secret_rx:    resb 48     ; KS_NEXT_RX's secret, made with it, ahead of any need (9.5-3)
    .next_secret_tx:    resb 48     ; KS_NEXT_TX's
    .rx_first_pn:       resq 1      ; the number of the packet that opened the current read generation
                                    ; (0 for the first): a packet of the other phase below it is the
                                    ; previous generation's, at or above it the next one's (RFC 9001
                                    ; 6.5) - the peer's numbers only grow, so every packet it sent
                                    ; under an older generation lies below it
    .tx_first_pn:       resq 1      ; the first 1-RTT number sent under the current write generation:
                                    ; an acknowledgment of it or later lets our next update go
                                    ; (6.1-5#2); one that an ACK the previous read generation opened
                                    ; names went under newer keys than that ACK (6.2-4)
    .ack_sent_next:     resq 1      ; one past the largest 1-RTT number an ACK frame of ours named (0:
                                    ; none): a peer's update before any named the packet that began its
                                    ; current generation is one of the consecutive kind (6.2-3)
    .previous_until:    resq 1      ; when KS_PREVIOUS_RX is wiped: three PTOs after the update that
                                    ; made it the previous (6.5-7) - meaningful under KU_PREVIOUS
    .update_at:         resq 1      ; the earliest time our next update may go: three PTOs after the
                                    ; acknowledgment that confirmed the last one (6.5-6)
    .idle_from:         resq 1      ; the idle timer's start (RFC 9000 10.1-2: the last packet taken,
                                    ; or the first ack-eliciting packet sent after it)
    .idle_timeout:      resq 1      ; the effective max_idle_timeout in microseconds: the smaller of
                                    ; ours and the peer's that are non-zero (0: none) - raised to three
                                    ; PTOs where it is used (10.1-4)
    .forged_total:      resq 1      ; packets that failed to open, every key of the connection
                                    ; together (RFC 9001 6.6-6: the integrity limit counts them all)
    .rx_phase:          resb 1      ; the current read generation's key phase (0 or 1)
    .tx_phase:          resb 1      ; the current write generation's
    .ku_flags:          resb 1      ; KU_*
    .rx_key:            resb 1      ; the packet being taken: the read key that opened it (RK_*)
    .pad4d:             resb 4
    ; ---- (5a) recovery (quic/quic_loss.asm; RFC 9002 6, A): per packet number space as arrays of three
    ; (Initial, Handshake, Application - QS_*), beside ha_quic_space rather than in it, so the space's
    ; layout - which tests read white-box - stays as 4a-2 made it, and so do the CRYPTO streams'.
    .loss_time:         resq 3      ; per space: when the earliest record short of its loss would be
                                    ; lost by time (6.1.2: its send time + the loss delay); 0: none
    .eliciting_time:    resq 3      ; per space: the last ack-eliciting packet's send time (the PTO's
                                    ; base: 6.2.1); meaningful while .eliciting_count is not 0
    .crypto_rec_next:   resq 3      ; per space: the CRYPTO stream's recovery window [next, end) - octets
    .crypto_rec_end:    resq 3      ; declared lost or reclaimed by a PTO, sent again before anything new
                                    ; (RFC 9000 13.3-4); empty when next >= end. Nothing tracks which of
                                    ; them were acknowledged meanwhile: a handshake's flight is small and
                                    ; one loss sends exactly its range again, two far apart what lies
                                    ; between (spurious, bounded by the flight)
    .bytes_in_flight:   resq 1      ; octets of in-flight records not yet released (acknowledged, lost or
                                    ; their space discarded): congestion control's (5b) - the active
                                    ; path's, of records sent under the current .path_gen (a move that
                                    ; starts the controller again zeroes it: RFC 9002 B.3, 9000 9.4-1)
    .loss_timer:        resq 1      ; the loss detection timer as RFC 9002 A.8's SetLossDetectionTimer
                                    ; last armed it - a loss by time or the PTO -, kept rather than
                                    ; recomputed at each deadline because the client's anti-deadlock PTO
                                    ; counts from when it was armed (A.8: now + the period); 0: none
    .eliciting_count:   resd 3      ; per space: ack-eliciting records in flight, not yet released
    .pto_count:         resd 1      ; the PTO's backoff: probes timed out in a row (6.2.1)
    .probes:            resb 3      ; per space: ack-eliciting probe packets a PTO owes there (6.2.4: two
                                    ; in the space whose PTO ran out, one in each other space with
                                    ; ack-eliciting packets in flight - 6.2.4-2 -, one for a client's
                                    ; anti-deadlock PTO - 6.2.2.1)
    .hello_again:       resb 1      ; (the owner's "Repeat the hello", after M4) a client's Initial space: 1
                                    ; while the probe pair of its PTO owes the ClientHello once more - written
                                    ; by quic_loss.asm's ha_quic_loss_expire at every PTO (1 for a client's
                                    ; Initial PTO whose recovery window holds octets), taken by quic_send.asm's
                                    ; .initial_hello for a probe that would else be a PING: the pair's second
                                    ; when its first took the whole window (a one-datagram ClientHello, X25519
                                    ; alone; the hybrid share's two-datagram one goes as its two halves).
                                    ; Either datagram of the pair then brings the whole hello (RFC 9002
                                    ; 6.2.4-4#2: previously sent data MAY be sent), at no extra octet (an
                                    ; Initial datagram pads to 1,200 either way), and no server meets an
                                    ; Initial of ours without it - msquic acknowledged such a PING under the
                                    ; client's own Destination ID and changed its Source ID after, which RFC
                                    ; 9000 7.2-7 makes the client discard. 0 otherwise, and 0 once taken;
                                    ; nothing clears it elsewhere - only a PTO owes probes, and it is written
                                    ; whenever one does, the anti-deadlock PTO writing 0 (its probe a PING)
    .hello_len:         resd 1      ; the octets that probe repeats: the Initial recovery window's length as
                                    ; the PTO left it, re-armed below the window's end once the first probe
                                    ; emptied it (a ClientHello: far below 2^32)
    ; ---- (5b) congestion control (quic/quic_cc.asm; RFC 9002 7 and B), pacing (7.7), ECN (RFC 9000
    ; 13.4): one controller and one ECN state for the active path - a move that starts the RTT estimate
    ; again starts them again (RFC 9000 9.4-2#1, 13.4.2).
    .cwnd:              resq 1      ; congestion_window, octets (B.2)
    .ssthresh:          resq 1      ; the slow start threshold, octets (UINT64_MAX: infinite, B.3)
    .recovery_start:    resq 1      ; congestion_recovery_start_time (B.2): a packet sent at or before it
                                    ; is of the recovery period - it grows nothing and starts no other;
                                    ; 0: none
    .ca_acked:          resq 1      ; congestion avoidance's octets acknowledged since the window last
                                    ; grew (B.5's integer alternative, RFC 3465 2.1: one datagram's size
                                    ; added for each window acknowledged)
    .first_sample:      resq 1      ; when the first RTT sample was taken (B.8's first_rtt_sample): no
                                    ; persistent congestion from packets sent before it (7.6.2-4); 0
                                    ; none - and none again when a move starts the estimate again
    .pace_tokens:       resq 1      ; the pacer's bucket, octets (7.7: up to the initial window)
    .pace_time:         resq 1      ; when the bucket was last filled
    .pace_next:         resq 1      ; when the pacer lets what it holds back go (CC_PACED)
    .ecn_recv:          resq 3 * 3  ; per space, the datagrams' marks of the packets we took: ECT(0),
                                    ; ECT(1), CE (RFC 9000 13.4.1) - what our ACK_ECN frames report
    .ecn_peer:          resq 3 * 3  ; per space, the peer's last counts that validated: ECT(0), ECT(1),
                                    ; CE (13.4.2.1: each ACK frame's are judged against them)
    .ect0_sent:         resq 3      ; per space, packets we sent marked ECT(0): no count may pass it
    .ecn_marked:        resd 1      ; packets marked in the path's test: ten, and the tail of the burst
                                    ; the tenth went in (its datagrams share one mark)
    .ecn_lost:          resd 1      ; of those, declared lost: all of them lost fails the test
    .ecn_state:         resb 1      ; EC_*
    .cc_flags:          resb 1      ; CC_*
    .cc_algorithm:      resb 1      ; the controller: config.cc as config_init normalized it
    .rx_ecn:            resb 1      ; the datagram being taken: its ECN mark (HTTPASM_QUIC_ECN_*)
    .tx_ecn:            resb 1      ; the burst being written: its mark (burst.ecn) - each packet of it
                                    ; recorded QR_ECT0 and counted when it is ECT(0)
    .cc_slow_start:     resb 1      ; (5c) the slow start: config.slow_start as config_init normalized it
                                    ; (HTTPASM_QUIC_SLOW_START_STANDARD or _HYSTART)
    .pad5b:             resb 2
    ; ---- (5c) CUBIC (quic/quic_cc.asm; RFC 9438) and HyStart++ (RFC 9406): the active path's, as 5b's - a
    ; move that starts the controller again starts them again (ha_quic_cc_start). Windows in octets, times
    ; in microseconds, a segment max_datagram_size (the active path's PLPMTU, as RFC 9002 B.2's).
    .cubic_wmax:        resq 1      ; W_max (RFC 9438 4.1.2): the window just before the last reduction -
                                    ; fast convergence lowers it (4.7) -, the plateau the curve climbs
                                    ; back to; 0 before any congestion event
    .cubic_prior:       resq 1      ; cwnd_prior: the window when the threshold was last set - before the
                                    ; last reduction, or as HyStart++ left slow start (4.10) -: W_est's
                                    ; alpha turns 1 once W_est reaches it (4.3-11)
    .cubic_k:           resq 1      ; K (4.2), signed: the time from the epoch's start to W_max on the curve
                                    ; - negative when the epoch began above W_max (Figure 2's cube root of
                                    ; a negative); |K| below 2^32 (71 minutes)
    .cubic_epoch:       resq 1      ; t_epoch: when the current congestion avoidance stage began, moved
                                    ; later by every application-limited stretch inside it (4.2-12); valid
                                    ; under CB_EPOCH
    .cubic_west:        resq 1      ; W_est (4.3): Reno's window as it would stand, octets
    .cubic_west_acked:  resq 1      ; W_est's octets acknowledged toward its next datagram, times 9 (alpha
                                    ; 9/17) or 17 (alpha 1): a datagram's growth each 17 windows of it
    .cubic_rem:         resq 1      ; the window's growth short of a whole octet: the remainder of N x
                                    ; (target - cwnd) / cwnd (4.4, 4.5), in 1/cwnd octets
    .cc_limited_at:     resq 1      ; when the application-limited state began (CC_APP_LIMITED; valid under
                                    ; it): its time leaves the curve's t when it ends (4.2-12)
    .ecn_hold:          resq 1      ; CUBIC at one datagram with ECN-CE persisting: nothing ack-eliciting
                                    ; goes before this time (4.6-7#2; the gate holds as the pacer does);
                                    ; 0 none
    .hs_window_end:     resq 1      ; HyStart++'s windowEnd (RFC 9406 4.2): the Application packet number
                                    ; whose acknowledgment ends the round (SND.NXT at its start)
    .hs_last_min:       resq 1      ; lastRoundMinRTT (UINT64_MAX: infinity)
    .hs_cur_min:        resq 1      ; currentRoundMinRTT (UINT64_MAX: infinity)
    .hs_baseline:       resq 1      ; cssBaselineMinRtt (UINT64_MAX: infinity)
    .hs_samples:        resd 1      ; rttSampleCount: the round's RTT samples so far
    .hs_css_rounds:     resb 1      ; CSS rounds ended since CSS began (CSS_ROUNDS: congestion avoidance)
    .hs_state:          resb 1      ; HS_*
    .cubic_flags:       resb 1      ; CB_*
    .ecn_backoff:       resb 1      ; the ECN hold's doublings so far (4.6-7#2)
    ; ---- (5d) Careful Resume (quic/quic_resume.asm; RFC 9959): a server's, armed at accept by a NEW_TOKEN token
    ; that carries an observation, and the observation its own NEW_TOKEN tokens carry. The active path's, as 5b's:
    ; a move that starts the controller again ends it and starts the observation again (ha_quic_cc_start).
    ; Packet numbers are the Application space's; octets are what 5a counts in flight.
    .cr_saved_cwnd:     resq 1      ; saved_cwnd: what one round trip delivered when the token was made
    .cr_saved_rtt:      resq 1      ; saved_rtt: the least RTT then, microseconds
    .cr_saved_at:       resq 1      ; when the observation stood (the token's time): its Lifetime counts
                                    ; from here
    .cr_pipe:           resq 1      ; PipeSize: the flight at the jump, then every octet acknowledged since
                                    ; (3.3, 3.4, 3.5): the capacity the jump validated
    .cr_recon_pn:       resq 1      ; the last packet of the initial data: every Application packet sent
                                    ; until the first acknowledgment fixes it (CR_FIXED); its
                                    ; acknowledgment confirms the path (3.2-9.1.1)
    .cr_first_pn:       resq 1      ; the first packet the jump may send (the first unvalidated packet)
    .cr_last_pn:        resq 1      ; the last packet sent in the Unvalidated Phase (first - 1: none)
    .cr_end_pn:         resq 1      ; the last sent in the Unvalidated or the Validating Phase: Safe
                                    ; Retreat lasts until it is acknowledged (3.5)
    .cr_start:          resq 1      ; when the Unvalidated Phase began: it lasts one RTT at most (3.3)
    .obs_end:           resq 1      ; the observation's round: the packet number sent next at its start,
                                    ; whose acknowledgment ends it (as HyStart++'s windowEnd)
    .obs_acked:         resq 1      ; octets acknowledged in the round so far
    .obs_cwnd:          resq 1      ; the observed capacity: what a round delivered (3.1), the
                                    ; next token's saved_cwnd
    .obs_told:          resq 1      ; what the last token made carried (0: none - a plain token)
    .cr_phase:          resb 1      ; CR_*
    .cr_flags:          resb 1      ; CR_FIXED, CR_CONFIRMED, CR_FULL
    .pad5d:             resb 2
    ; ---- (5e) the frame ring's size by config.flight (in 5d's padding: the connection stays 8,960)
    .sframe_mask:       resd 1      ; the frame records less 1 (a power of two less 1: indexes are masked)
    ; ---- (M4 step 10) header protection a burst at a time (quic/quic_send.asm; the connection grew to 8,976)
    .hp_batch:          resq 1      ; httpasm_quic_send's frame array of 1-RTT packets sealed but for their header
                                    ; protection, which the call's masks passes apply (QS_GROUP at most a pass:
                                    ; ha_quic_hp_flush); 0 outside a send call, where no packet is written
                                    ; (ha_quic_packet_out runs only inside one)
    .hp_count:          resd 1      ; packets in it, waiting for their masks
    ; ---- (M4 step 12a) a held packet's local delay (in step 10's padding: the connection stays 8,976)
    .rx_held:           resd 1      ; the packet being taken: how long it waited in a held slot for its keys,
                                    ; microseconds (UINT32_MAX at most: 71 minutes); 0 for one taken as it came.
                                    ; Its RTT sample leaves that time out (RFC 9002 5.3-8: a local delay, not
                                    ; the path's - quic_ack.asm), while its acknowledgment's ACK Delay counts
                                    ; it (13.2.5-2#2: ha_quic_received); ha_quic_release sets it around each held
                                    ; packet it takes and puts it back to 0 after
    ; ---- (M5's client, C4g) the reassembly pool that grows past the connection's own memory (quic/quic_stream.asm's
    ; ha_quic_pool_grow; the connection grew to 9,024): .pool, .chunks and .chunk_map say where it is now
    .pool_own:          resq 1      ; the pool in the connection's own memory, where it starts and comes back to
    .pool_grown:        resq 1      ; the memory of config.room's that holds it now (0: its own)
    .pool_left:         resq 1      ; memory of config.room's that it left during the current call, whose events may
                                    ; point into it: the next call gives it back (0: none)
    .pool_blocks:       resd 1      ; its blocks now
    .pool_taken:        resd 1      ; those that hold octets: waiting, or told by the current call
    .pool_walk:         resd 1      ; the steps the current call may still take along the streams' held chunks (HQ_WALK)
    .pad_c4g:           resd 1
    .window_learned:    resq 1      ; (C4h) the widest receive window a stream of the connection grew to (0: none did): a
                                    ; narrower one takes it over (ha_quic_credit_stream, ha_quic_window_next)
endstruc

; (M4 step 10) The send call's list of 1-RTT packets waiting for their header protection (.hp_batch): its places,
; httpasm_quic_seal_item each (24 octets on httpasm_quic_send's frame). A full list is masked at once and starts again,
; so a call's packets beyond it cost one more masks pass each 64, nothing more: 64 is a 64 KB GSO train's datagrams
; at 1,024 octets, and the masks routine takes eight samples a pass side by side.
HA_QUIC_HP_BATCH    equ 64

; (5b) .cc_flags.
CC_APP_LIMITED      equ 0x01        ; the last send call left a datagram's room in the window with nothing
                                    ; due: acknowledgments grow nothing until it is used (RFC 9002 7.8)
CC_ONE_MORE         equ 0x02        ; a recovery period just began: one datagram may pass the window (B.6's
                                    ; MaybeSendOnePacket, 7.3.2-3)
CC_PACED            equ 0x04        ; the pacer holds something back: httpasm_quic_deadline names .pace_next
CC_FLIGHT           equ 0x08        ; the datagram being written put a packet in flight (quic_loss.asm's
                                    ; ha_quic_loss_sent sets it, quic_send.asm clears it before each datagram):
                                    ; the pacer's bucket pays the datagram's octets - not the change in the
                                    ; bytes in flight, which a space its datagram discards can make negative

; (5c) ha_quic_cc_congestion's edx: what the congestion event is (CUBIC's window goes to one datagram at
; least for an ECN-CE count, two for a loss: RFC 9438 4.6).
CC_EVENT_LOSS       equ 0           ; a packet declared lost (RFC 9002 B.8)
CC_EVENT_ECN        equ 1           ; the peer's ECN-CE count grown (B.7)

; (5c) .cubic_flags.
CB_EPOCH            equ 0x01        ; a congestion avoidance stage runs: .cubic_epoch, .cubic_k, W_est hold
CB_RESTART          equ 0x02        ; the next stage starts with K 0 and W_max the window it starts at: after
                                    ; persistent congestion (RFC 9438 4.8) or HyStart++'s exit without a
                                    ; loss (4.10-3)

; (5c) .hs_state (RFC 9406 4.2).
HS_SLOW_START       equ 0           ; standard slow start, the delay increase watched
HS_CSS              equ 1           ; Conservative Slow Start: a quarter the growth, the RTT watched to fall

; (5d) .cr_phase (RFC 9959 3): where Careful Resume stands. CR_NONE is normal congestion control - and,
; on a server with HTTPASM_QUIC_CF_RESUME, the Observing of 3.1.
CR_NONE             equ 0           ; not resuming (normal CC; observing)
CR_RECON            equ 1           ; the Reconnaissance Phase (3.2): normal CC, the path confirmed
CR_UNVALIDATED      equ 2           ; the Unvalidated Phase (3.3): the window the jump, paced, not grown
CR_VALIDATING       equ 3           ; the Validating Phase (3.4): normal growth until the jump is acknowledged
CR_RETREAT          equ 4           ; the Safe Retreat Phase (3.5): drained, never grown

; (5d) .cr_flags.
CR_FIXED            equ 0x01        ; Reconnaissance: the first acknowledgment came - the initial data ends at
                                    ; .cr_recon_pn
CR_CONFIRMED        equ 0x02        ; Reconnaissance: the initial data acknowledged - the jump waits for the
                                    ; window or the pacer to hold data back (3.2-9.1.1#2)
CR_FULL             equ 0x04        ; Observing: the window or the pacer held data back in the round - its
                                    ; delivery measures the path, not the application

; (5b) .ecn_state (RFC 9000 13.4.2, A.4).
EC_TESTING          equ 0           ; the path's first packets go marked ECT(0)
EC_UNKNOWN          equ 1           ; the test's packets went; unmarked until an ACK validates
EC_CAPABLE          equ 2           ; validated: every packet marked
EC_FAILED           equ 3           ; validation failed: nothing marked again on this path (13.4.2.2-1)
EC_TEST_PACKETS     equ 10          ; the test's marked packets (13.4.2: "the first ten outgoing packets")
HA_PATH_NEWS        equ 0x80000000  ; .path_news: MIGRATED waits to be told

; (4d) .ku_flags:
KU_PREVIOUS         equ 0x01        ; KS_PREVIOUS_RX holds the generation before (until .previous_until)
KU_TX_ACKED         equ 0x02        ; a packet sent under the current write generation was acknowledged:
                                    ; our next update may go (RFC 9001 6.1-5#2) - set from the start for the
                                    ; first generation, as 6.1-5#2 binds subsequent updates alone
KU_RX_UPDATED       equ 0x04        ; the current read generation came by an update (generation 1 on): a
                                    ; peer's update before we acknowledged the packet that began it is one of
                                    ; the consecutive kind (6.2-3) - the first update follows none
; (4d) .rx_key: which read key opened the packet being taken - an ACK in one the previous generation
; opened may not acknowledge what the current one protected (RFC 9001 6.2-4).
RK_CURRENT          equ 0
RK_PREVIOUS         equ 1
RK_NEXT             equ 2           ; the next generation's: the peer's update (promoted as it opened)
; (4d) AES-GCM's confidentiality limit (RFC 9001 6.6: 2^23 packets under one key), and the packets short
; of it kept for a CONNECTION_CLOSE alone: quic_send.asm seals nothing else past the reserve's start, so
; that a connection no update can save still has the packets its AEAD_LIMIT_REACHED close needs
; (quic_rekey.asm's KU_CLOSE) however many packets one httpasm_quic_send call seals before the next call
; judges the limit.
HA_QUIC_GCM_LIMIT       equ 1 << 23
HA_QUIC_CLOSE_RESERVE   equ 64
RK_STALE            equ 3           ; the next generation's too, tried for a packet of the old phase numbered
                                    ; below the current generation's first once the previous generation is
                                    ; gone: one open as in every other case (RFC 9001 6.3-1, 9.5-1); a peer
                                    ; that keeps 6.4-2#1 never makes it open, so one that does is
                                    ; KEY_UPDATE_ERROR (quic_recv.asm)

%endif
