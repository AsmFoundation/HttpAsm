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
QF_VALIDATED        equ 0x00000002  ; the peer's address validated (8.1): no amplification limit
QF_COMPLETE         equ 0x00000004  ; TLS completed
QF_CONFIRMED        equ 0x00000008  ; the handshake confirmed (RFC 9001 4.1.2)
QF_RETRIED          equ 0x00000010  ; a client: it took a Retry (one per attempt, 17.2.5.2)
QF_NEGOTIATED       equ 0x00000020  ; a client: it acted on a Version Negotiation (RFC 9368 4)
QF_RECEIVED         equ 0x00000040  ; a client: it processed a packet from the server (no Retry or
                                    ; Version Negotiation is taken after that: 6.2, 17.2.5.2)
QF_HANDSHAKE_SENT   equ 0x00000080  ; a client: it sent a Handshake packet (Initial keys go: 4.9.1)
QF_DONE_OWED        equ 0x00000100  ; a server: HANDSHAKE_DONE to send (RFC 9001 4.1.2)
QF_PEER_TOKEN       equ 0x00000200  ; .reset_token holds the peer's (its stateless_reset_token)
QF_PEER_PARAMS      equ 0x00000400  ; the peer's transport parameters read and checked
QF_GREASE           equ 0x00000800  ; both sides advertised grease_quic_bit: our bit may be 0
QF_TOKEN_OWED       equ 0x00001000  ; a server: a NEW_TOKEN to send once confirmed
QF_CLOSE_OWED       equ 0x00002000  ; CONNECTION_CLOSE to send (closing)
QF_EARLY            equ 0x00004000  ; 0-RTT offered (client) or accepted (server)
QF_CONNECTED_TOLD   equ 0x00008000  ; the CONNECTED event was given
QF_PEER_GREASES     equ 0x00010000  ; the peer advertised grease_quic_bit: accept its bit at 0
QF_HELLO_TAKEN      equ 0x00020000  ; a server: the first ClientHello given to TLS (until then the
                                    ; Initial CRYPTO stream is held whole: its version_information
                                    ; picks the version before TLS builds the flight)
QF_OLD_INITIAL      equ 0x00040000  ; a server: KS_INITIAL_OLD_RX in use (original-version Initials)
QF_SWITCHED         equ 0x00080000  ; the version changed by compatible negotiation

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
    .received_time:     resq 1      ; when .largest_received came (us): ACK Delay's base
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

; One sent packet's record (32 octets): what recovery (step 5) will need of it.
QR_ACK_ELICITING    equ 0x0001
QR_IN_FLIGHT        equ 0x0002
QR_CRYPTO           equ 0x0004      ; it carried CRYPTO octets [.crypto_offset, + .crypto_length)
QR_DONE             equ 0x0008      ; it carried HANDSHAKE_DONE
QR_TOKEN            equ 0x0010      ; it carried NEW_TOKEN
QR_ACKED            equ 0x8000      ; the peer acknowledged it: released (it leaves the ring when it
                                    ; reaches the head)
struc ha_quic_record
    .pn:                resq 1
    .time:              resq 1
    .crypto_offset:     resq 1
    .crypto_length:     resw 1
    .size:              resw 1      ; the packet's octets (bytes in flight)
    .flags:             resw 1
    .reserved:          resw 1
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

; QKEY reg, slot: reg = the connection's key slot `slot` (KS_*); rbx the connection.
%macro QKEY 2
    mov     %1, [rbx + ha_quic_conn.key_slots]
    add     %1, (%2) * httpasm_quic_key_size
%endmacro

; The key slots carved per connection (.key_slots, httpasm_quic_key each), by use:
KS_INITIAL_RX       equ 0
KS_INITIAL_TX       equ 1
KS_EARLY            equ 2           ; 0-RTT: a client's to write, a server's to read
KS_HANDSHAKE_RX     equ 3
KS_HANDSHAKE_TX     equ 4
KS_APP_RX           equ 5
KS_APP_TX           equ 6
KS_NEXT_RX          equ 7           ; the key update's next generation (4d)
KS_NEXT_TX          equ 8
KS_PREVIOUS_RX      equ 9           ; the generation before (4d)
KS_INITIAL_OLD_RX   equ 10          ; a server after compatible negotiation: the original version's
                                    ; Initial read key, kept until a Handshake packet of the new
                                    ; version comes (RFC 9369 4.1-7#2)
HA_QUIC_KEYS        equ 11
HA_QUIC_RANGES      equ 32          ; received ranges kept per space
HA_QUIC_SENT_INITIAL equ 16         ; sent records: Initial
HA_QUIC_SENT_HANDSHAKE equ 32       ; Handshake
HA_QUIC_SENT_APPLICATION equ 256    ; Application
HA_QUIC_TICKET_ROOM equ HTTPASM_TLS_TICKETS_MAX * (4 + 4 + 4 + 2 + 2 + HTTPASM_TLS_IDENTITY_MAX + 2 + 8)
                                    ; 1-RTT CRYPTO octets kept to send: a server's tickets, the most a
                                    ; handshake gives (8), each NewSessionTicket at its largest - its
                                    ; header, lifetime, age_add, one-octet nonce, a ticket store's
                                    ; 1,024-octet identity, early_data - so no store's tickets overflow
                                    ; it (4,096 did: INTERNAL_ERROR after the handshake)
HA_QUIC_HELD        equ 4           ; packets held for keys not there yet (RFC 9001 4.1.4: SHOULD
                                    ; buffer): a Handshake packet behind a ServerHello a large key
                                    ; share split across datagrams, 1-RTT before the handshake ends
HA_QUIC_HELD_SLOT   equ 1536        ; a held packet's slot: its octets (8; 0: free), then the packet
                                    ; (1,528 octets at most: a longer one is not held)
QC_REASON_MAX       equ 512         ; a close's reason kept, octets at most (httpasm_quic_close)

; The address validation tokens a server mints (quic_conn.asm's ha_quic_token_make and
; ha_quic_token_in; quic_send.asm sizes NEW_TOKEN's room by them): a nonce, the sealed content -
; its kind, the version, the time, and a Retry's two IDs with their lengths - and the AEAD's tag.
QT_RETRY            equ 1           ; a token's kind
QT_NEW_TOKEN        equ 2
QT_CONTENT_MAX      equ 1 + 4 + 8 + 1 + 20 + 1 + 20
QT_NONCE            equ 12
QT_TAG              equ 16
QT_TOKEN_MAX        equ QT_NONCE + QT_CONTENT_MAX + QT_TAG

; The connection (httpasm_quic_connection's octets).
struc ha_quic_conn
    .tls:               resb httpasm_tls13_connection_size  ; the TLS connection (16-aligned first)
    .tls_pad:           resb 8      ; (to a multiple of 16)
    .config:            resq 1      ; the httpasm_quic_config, kept by pointer
    .memory:            resq 1      ; the caller's memory
    .memory_end:        resq 1
    .state:             resd 1      ; QC_*
    .flags:             resd 1      ; QF_*
    .version:           resd 1      ; the version our long headers carry and our keys use
    .original_version:  resd 1      ; a client's first flight's (RFC 9368's Original Version)
    .now:               resq 1      ; the time the current call was given (us)
    .path:              resb httpasm_quic_path_size
    .scid:              resb HTTPASM_QUIC_CID_MAX   ; ours: what the peer addresses
    .dcid:              resb HTTPASM_QUIC_CID_MAX   ; the peer's: what we address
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
    .reset_token:       resb 16     ; the peer's stateless reset token for .dcid (QF_PEER_TOKEN)
    .our_reset_token:   resb 16     ; a server's for .scid
    .spaces:            resb QS_COUNT * ha_quic_space_size
    .crypto:            resb QS_COUNT * ha_quic_crypto_size ; by space: Initial, Handshake, 1-RTT
    .keys_rx:           resq HTTPASM_QUIC_LEVELS    ; by level; 0: none
    .keys_tx:           resq HTTPASM_QUIC_LEVELS
    .key_slots:         resq 1      ; the carved keys' first (HA_QUIC_KEYS of them)
    .latest_rtt:        resq 1      ; RFC 9002 5 (us)
    .smoothed_rtt:      resq 1
    .rttvar:            resq 1
    .min_rtt:           resq 1
    .rtt_flags:         resq 1      ; 1: a sample taken
    .received_octets:   resq 1      ; before validation: what the peer sent us (8.1)
    .sent_octets:       resq 1      ; and what we sent it
    .peer:              resb httpasm_quic_params_size   ; the peer's parameters (QF_PEER_PARAMS)
    .params:            resq 1      ; ours, encoded, in the caller's memory (TLS keeps the pointer)
    .params_length:     resq 1
    .version_list:      resq 1      ; our versions in network order (version_information's list),
                                    ; 16 octets, then a server's early-data context's scratch
    .token:             resq 1      ; a client's token to send in its Initials (a Retry's or a
                                    ; NEW_TOKEN's), in the caller's memory
    .token_length:      resq 1
    .tls_options:       resb httpasm_tls13_client_options_size  ; a client's, its session split off
    .remembered:        resq 1      ; a client resuming: the server's remembered parameters (in
                                    ; the session), for 0-RTT's limits (7.4.1)
    .remembered_length: resq 1
    .events:            resq 1      ; the current call's event array
    .event_count:       resq 1
    .event_capacity:    resq 1
    .error:             resq 1      ; the close's error code
    .error_frame:       resq 1      ; its frame type (a transport error's)
    .error_flags:       resd 1      ; HTTPASM_QUIC_EF_APPLICATION
    .tickets:           resd 1      ; a client's: tickets TLS holds
    .reason:            resq 1      ; the close's reason phrase (httpasm_quic_close's, QC_REASON_MAX
                                    ; octets carved), sent in its CONNECTION_CLOSE
    .reason_length:     resq 1      ; its octets (0: none, as every failure's close)
    .failed_frame:      resd 1      ; the frame type a receive failure came from (its close's)
    .held_count:        resd 1      ; packets held (HA_QUIC_HELD at most)
    .grease_state:      resq 1      ; xorshift64 state (seeded from the random source): the greased
                                    ; QUIC bit's unpredictable value per packet (RFC9287-3.1-1)
    .close_deadline:    resq 1      ; closing / draining ends (3 PTOs, 10.2)
    .alpn:              resq 1      ; the protocol TLS agreed (into TLS's memory)
    .alpn_length:       resq 1
    .held:              resq 1      ; the held packets' slots (HA_QUIC_HELD of HA_QUIC_HELD_SLOT
                                    ; octets), in the caller's memory
    .closing_count:     resd 1      ; datagrams that came while closing: our close answers the 1st,
                                    ; 2nd, 4th, 8th ... (RFC9000-10.2.1-3: the rate limited)
    .reserved_end:      resd 1      ; (to a multiple of 16)
endstruc

%endif
