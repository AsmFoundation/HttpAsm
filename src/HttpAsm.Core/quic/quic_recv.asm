; =============================================================================
; quic/quic_recv.asm - the QUIC connection's receive path (M4 step 4a-2; RFC 9000 5.2, 6, 7.2,
; 10.2, 10.3.1, 12, 13, 17, 19; RFC 9001 5; RFC 9368; RFC 9369 4).
;
; A datagram is walked packet by packet (12.2): each packet's header read (httpasm_quic_header),
; its Destination ID matched to ours - later packets with another than the first's are ignored
; (12.2-4#3) -, then by kind: a Version Negotiation or a Retry for a client (their rules below),
; an unknown version ignored, and a frame-carrying packet checked, opened in place and taken
; (ha_quic_packet). A packet that cannot be opened is dropped and the walk goes on (12.2-5#3);
; one whose key is not there yet is held (RFC 9001 4.1.4: SHOULD buffer; HA_QUIC_HELD slots) and
; taken after a later datagram brings the key (ha_quic_release) - (M4 step 12a) an RTT sample it
; gives then leaves out the time it waited (RFC 9002 5.3-8); when no packet of the datagram
; opened, its last 16 octets are compared with the peer's stateless reset token, in constant time
; (10.3.1).
;
; Before opening (what is dropped without a word - 5.2, 17.2): a version other than the
; connection's (5.2.1-3), except a client's switch to the version a server's first Initial carries
; when it offered it (RFC 9368 2.3, RFC 9369 4.1) and a server's original-version Initials while
; KS_INITIAL_OLD_RX lasts (RFC9369-4.1-7#2); a cleared QUIC bit unless we advertised
; grease_quic_bit (17.2-3.4.1; RFC9287-3-2); a 0-RTT packet at a client; a server's Initial with a
; token (17.2.2-4.2.1#2: discarded); a long header from the server whose Source ID is not the one
; its first Initial gave (7.2-7), and (M4 step 12a) a client's Initial whose Source ID is not its first
; Initial's (7.2-8#3); a discarded space. (Keys not there yet: held, above.)
; After opening: reserved bits set are PROTOCOL_VIOLATION (17.2-8.2.1#2, 17.3.1-4.8.1#2); a
; duplicate is dropped (12.3-11, judged only now).
;
; (4b) A 0-RTT or 1-RTT packet's stream and flow control frames, and its DATAGRAM frames, are
; quic_stream.asm's; when a STREAM frame's data finds no room in the reassembly pool the packet's
; number is not recorded - it is never acknowledged (13.1: only a packet whose frames were all
; processed is), so the peer sends its frames again. Each call starts by freeing the pool blocks the
; previous call's events pointed into, and ends with the report pass (ha_quic_report).
;
; (4c) Each datagram's path is found first (quic_path.asm's ha_quic_path_rx: a client drops one
; from an address it never sent to, a server one from a new address before the handshake is
; confirmed); a new path takes a slot only once one of its packets opened. The Destination ID must be
; one of ours in use (quic_cid.asm's table; a server's original and Retry IDs during the handshake),
; and a datagram none of whose packets opened is matched against the stateless reset tokens of every
; ID of the peer's we sent with (10.3.1-3). NEW_CONNECTION_ID and RETIRE_CONNECTION_ID go to
; quic_cid.asm, PATH_CHALLENGE and PATH_RESPONSE to quic_path.asm; after a 1-RTT packet's frames,
; whether it carried a non-probing frame (9.1: anything but PADDING, PATH_CHALLENGE, PATH_RESPONSE
; and NEW_CONNECTION_ID) decides the moves of ha_quic_path_packet.
;
; (4d) A 1-RTT packet's Key Phase bit picks its read key - current, previous or next generation
; (quic_rekey.asm's header), chosen without a branch - one key tried, and one open whatever the bits
; say: a packet of the old phase below the current generation's first, its previous generation gone,
; is tried under the next keys rather than dropped unopened (RFC 9001 6.3-1), and one that opens
; there is KEY_UPDATE_ERROR (6.4-2#1). A packet the next generation opened moves the read side on before its
; frames are taken (ha_quic_ku_read). Every failed open counts toward the integrity limit across the
; connection's keys (ha_quic_ku_forged: AEAD_LIMIT_REACHED past it). Every packet taken starts the
; idle timer again (RFC 9000 10.1-2).
;
; (5b) The datagram's ECN mark (the caller's ecn: the IP header's two bits) is kept for the call
; (.rx_ecn); each packet taken counts it in its space - coalesced packets once each, duplicates and
; packets that did not open never (RFC 9000 13.4.1) - in quic_ack.asm's ha_quic_received. A packet
; held for its keys keeps its datagram's mark beside its octets and counts it when it is taken.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "quic/conn.inc"

extern httpasm_quic_header
extern httpasm_quic_unprotect_ct              ; (M4 step 10e) the length-oblivious pair (RFC9001-9.5-1)
extern httpasm_quic_open_ct
extern httpasm_quic_retry_verify
extern httpasm_quic_frame_read
extern httpasm_tls13_wipe
extern httpasm_tls13_quic_client_init
extern ha_quic_initial_keys
extern ha_quic_crypto_in
extern ha_quic_ack_in
extern ha_quic_seen
extern ha_quic_received
extern ha_quic_discard
extern ha_quic_early_discard                ; (M4 step 12a) a server's first 1-RTT packet ends 0-RTT
extern ha_quic_loss_forget
extern ha_quic_loss_requeue              ; (M4 step 12a) quic_loss.asm: a Retry's 0-RTT owed again
extern ha_quic_loss_timer
extern ha_quic_fail
extern ha_quic_drain
extern ha_quic_event
extern ha_quic_ku_read
extern ha_quic_ku_forged
extern ha_quic_random
extern ha_quic_params_encode
extern ha_quic_token_drop
extern ha_quic_crypto_wipe
extern ha_quic_pump
extern ha_quic_reclaim
extern ha_quic_report
extern ha_quic_stream_in
extern ha_quic_reset_in
extern ha_quic_stop_in
extern ha_quic_max_data_in
extern ha_quic_max_stream_data_in
extern ha_quic_max_streams_in
extern ha_quic_blocked_in
extern ha_quic_datagram_in
extern ha_quic_id_ours
extern ha_quic_peer_first
extern ha_quic_new_id_in
extern ha_quic_retire_id_in
extern ha_quic_reset_match
extern ha_quic_path_rx
extern ha_quic_path_take
extern ha_quic_path_gate
extern ha_quic_path_packet
extern ha_quic_challenge_in
extern ha_quic_response_in
extern ha_quic_preferred_start

section .rodata
; A level's packet number space: Initial 0, 0-RTT (Application) 2, Handshake 1, 1-RTT 2.
qr_level_space:
    db  QS_INITIAL, QS_APPLICATION, QS_HANDSHAKE, QS_APPLICATION

section .text

; -----------------------------------------------------------------------------
; int64_t httpasm_quic_receive(httpasm_quic_connection *c, uint8_t *datagram, size_t size,
;                              const httpasm_quic_path *path, uint32_t ecn, uint64_t now,
;                              httpasm_quic_event *events, size_t capacity)
;   Takes one datagram (httpasm.h): (5b) ecn's low two bits its ECN mark. Returns the events written,
;   or -1 when closed.
; -----------------------------------------------------------------------------
global httpasm_quic_receive:function (httpasm_quic_receive.end - httpasm_quic_receive)
align 16
httpasm_quic_receive:
    push    rbx
    mov     rbx, rdi
    mov     rax, -1
    cmp     dword [rbx + ha_quic_conn.state], QC_CLOSED
    je      .done
    mov     [rbx + ha_quic_conn.now], r9
    ; (5b) The datagram's ECN mark (the IP header's two bits): each of its packets taken counts it in
    ; its space (quic_ack.asm's ha_quic_received; RFC 9000 13.4.1).
    and     r8d, 3
    mov     [rbx + ha_quic_conn.rx_ecn], r8b
    push    rsi
    push    rdx
    push    rcx
    call    ha_quic_reclaim                 ; (4b) the blocks the last call's events pointed into
    pop     rcx
    pop     rdx
    pop     rsi
    mov     rdi, rsi
    mov     rsi, rdx
    mov     rdx, rcx
    mov     rcx, [rsp + 8 + 8]              ; events (the seventh)
    mov     r8, [rsp + 8 + 16]              ; capacity (the eighth)
    ; (5a) A server its amplification limit may hold from arming its PTO (RFC 9002 6.2.2.1-1): its active
    ; path not validated as the datagram comes - judged before it, since the datagram may validate the
    ; path (a Handshake packet does: RFC 9000 8.1) and so lift the limit it came under.
    xor     eax, eax
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jz      .unheld
    QPATH   r11
    test    dword [r11 + ha_quic_pth.flags], PF_VALIDATED
    setz    al
.unheld:
    sub     rsp, 16                         ; (16-aligned for the call, as before)
    mov     [rsp], rax
    call    ha_quic_datagram
    mov     rax, [rsp]
    add     rsp, 16
    ; (5a) Such a server may send again now that the client's datagram counted or validated its address
    ; (A.6's OnDatagramReceived): its timer armed anew - a time already past is the caller's next
    ; deadline, due at once. Closing, no timer is the loss detector's.
    test    eax, eax
    jz      .reported
    cmp     dword [rbx + ha_quic_conn.state], QC_CLOSING
    jae     .reported
    call    ha_quic_loss_timer
.reported:
    call    ha_quic_report                  ; (4b) what waits to be told, into the slots left
    mov     rax, [rbx + ha_quic_conn.event_count]
.done:
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_datagram - one datagram taken (the file's header).
;   In: rbx the connection, rdi the datagram, rsi its octets, rdx the path, rcx the events (0:
;   none), r8 their room. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_datagram:function hidden (ha_quic_datagram.end - ha_quic_datagram)
align 16
ha_quic_datagram:
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    sub     rsp, httpasm_quic_header_view_size + 24 + 16 ; the view; [V] the first DCID, its octets,
                                                        ; 1 when a packet opened
    mov     [rbx + ha_quic_conn.events], rcx
    mov     [rbx + ha_quic_conn.event_capacity], r8
    mov     qword [rbx + ha_quic_conn.event_count], 0
    mov     r12, rdi                        ; the datagram
    mov     r13, rsi                        ; its octets
    cmp     dword [rbx + ha_quic_conn.state], QC_DRAINING
    jae     .done                           ; draining or closed: nothing taken (10.2.2)
    ; (4c) Its path: a known one counts what came - the amplification limit's, closing included
    ; (8.1-4#2, 10.2.1-7) -; one a client never sent to, or a server's new one before confirmation
    ; or while it closes, is dropped.
    mov     rsi, rdx
    mov     rdx, r13
    call    ha_quic_path_rx
    test    eax, eax
    jnz     .done
    mov     eax, [rbx + ha_quic_conn.state]
.walk:
    cmp     eax, QC_CLOSING
    jne     .packets
    ; Closing: our CONNECTION_CLOSE answers what comes (10.2.1), within the amplification limit
    ; httpasm_quic_send keeps - at the 1st, 2nd, 4th, 8th ... datagram, so a peer that keeps
    ; sending meets fewer and fewer answers (10.2.1-3: SHOULD limit the rate); a peer's
    ; CONNECTION_CLOSE takes us to draining (10.2.2-3), so the packets are still opened for it.
    inc     dword [rbx + ha_quic_conn.closing_count]
    mov     eax, [rbx + ha_quic_conn.closing_count]
    lea     ecx, [rax - 1]
    test    eax, ecx
    jnz     .packets                        ; not a power of two: no answer to this one
    or      dword [rbx + ha_quic_conn.flags], QF_CLOSE_OWED
.packets:
    xor     r14d, r14d                      ; the walk's offset
    mov     qword [rsp + httpasm_quic_header_view_size + 16], 0     ; nothing opened yet
.packet:
    cmp     r14, r13
    jae     .walked
    lea     rdi, [r12 + r14]
    mov     rsi, r13
    sub     rsi, r14
    mov     rax, [rbx + ha_quic_conn.config]
    mov     edx, [rax + httpasm_quic_config.cid_length]
    mov     rcx, rsp
    call    httpasm_quic_header
    test    eax, eax
    jnz     .walked                         ; this packet and what follows it dropped
    ; The first packet's Destination ID is the datagram's: later ones must carry it (12.2-4#3).
    mov     rsi, [rsp + httpasm_quic_header_view.dcid]
    movzx   ecx, byte [rsp + httpasm_quic_header_view.dcid_length]
    test    r14, r14
    jnz     .same_id
    mov     [rsp + httpasm_quic_header_view_size], rsi
    mov     [rsp + httpasm_quic_header_view_size + 8], rcx
    call    .ours                           ; addressed to us at all?
    jne     .walked
    jmp     .kind
.same_id:
    cmp     rcx, [rsp + httpasm_quic_header_view_size + 8]
    jne     .walked
    mov     rdi, [rsp + httpasm_quic_header_view_size]
    repe    cmpsb
    jne     .walked
.kind:
    movzx   eax, byte [rsp + httpasm_quic_header_view.type]
    test    eax, eax
    jnz     .kind_other
    ; A server discards an Initial carried in a datagram under 1,200 octets (14.1-4#1) - a client
    ; pads every datagram with one to that (14.1-1#1) - and goes on with the datagram's other
    ; packets (12.2-5#3).
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jz      .frames
    cmp     r13, HTTPASM_QUIC_MIN_DATAGRAM
    jb      .next
    jmp     .frames
.kind_other:
    cmp     eax, HTTPASM_QUIC_PACKET_1RTT
    jbe     .frames
    cmp     eax, HTTPASM_QUIC_PACKET_RETRY
    je      .retry
    cmp     eax, HTTPASM_QUIC_PACKET_VERSION_NEGOTIATION
    je      .negotiation
    jmp     .walked                         ; an unknown version's packet: ignored
.frames:
    lea     rdi, [r12 + r14]
    mov     rsi, rsp
    call    ha_quic_packet
    test    eax, eax
    js      .failed
    jz      .next                           ; dropped
    mov     qword [rsp + httpasm_quic_header_view_size + 16], 1
    cmp     dword [rbx + ha_quic_conn.state], QC_DRAINING
    jae     .walked                         ; the peer closed: nothing more is taken
.next:
    add     r14, [rsp + httpasm_quic_header_view.length]
    jmp     .packet
.retry:
    lea     rdi, [r12 + r14]
    mov     rsi, rsp
    call    ha_quic_retry_in
    jmp     .walked                         ; (a Retry ends its datagram)
.negotiation:
    test    r14, r14
    jnz     .walked                         ; (only ever a datagram's first and only packet)
    lea     rdi, [r12 + r14]
    mov     rsi, rsp
    call    ha_quic_vn_in
    jmp     .walked
.failed:
    neg     eax
    mov     esi, eax
    mov     edx, [rbx + ha_quic_conn.failed_frame]
    call    ha_quic_fail
    jmp     .done
.walked:
    ; The held packets whose keys this datagram brought (RFC 9001 4.1.4), taken now.
    cmp     dword [rbx + ha_quic_conn.held_count], 0
    je      .reset
    cmp     dword [rbx + ha_quic_conn.state], QC_DRAINING
    jae     .reset
    call    ha_quic_release
    test    eax, eax
    js      .failed
.reset:
    ; A datagram none of whose packets opened may be a stateless reset (10.3.1-2#2) - whatever its
    ; first octet says (10.3-15#2: another version's long header included): its last 16 octets
    ; against the tokens of the peer's IDs we sent with and did not retire (10.3.1-3), each in
    ; constant time (10.3.1-4).
    cmp     qword [rsp + httpasm_quic_header_view_size + 16], 0
    jne     .done
    cmp     r13, HTTPASM_QUIC_RESET_MIN
    jb      .done
    lea     rdi, [r12 + r13 - 16]
    call    ha_quic_reset_match
    test    eax, eax
    jz      .done
    xor     esi, esi
    xor     edx, edx
    mov     ecx, HTTPASM_QUIC_EF_RESET | HTTPASM_QUIC_EF_PEER
    xor     r8d, r8d
    xor     r9d, r9d
    call    ha_quic_drain                   ; draining: nothing more is sent (10.3.1-5)
.done:
    add     rsp, httpasm_quic_header_view_size + 24 + 16
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret

; .ours: ZF set when the first packet's Destination ID (rsi, rcx octets) is one of ours: an ID of
; ours in use (4c: the table, .rx_id naming its entry), or - a server's, for a client's Initial and
; 0-RTT packets, which carry it until our Initial arrives (7.2) - the client's original Destination
; ID, or after a Retry the Retry's ID.
.ours:
    call    ha_quic_id_ours                 ; (keeps rsi, rcx; the frame below is the caller's)
    je      .ours_done
.ours_original:
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jz      .ours_not
    cmp     byte [rsp + 8 + httpasm_quic_header_view.type], HTTPASM_QUIC_PACKET_0RTT
    ja      .ours_not                       ; (Initial 0, 0-RTT 1 only)
    lea     rdi, [rbx + ha_quic_conn.rscid]
    cmp     cl, [rbx + ha_quic_conn.rscid_length]
    jne     .ours_odcid
    test    dword [rbx + ha_quic_conn.flags], QF_RETRIED
    jz      .ours_odcid
    push    rsi
    push    rcx
    repe    cmpsb
    pop     rcx
    pop     rsi
    je      .ours_done
.ours_odcid:
    cmp     cl, [rbx + ha_quic_conn.odcid_length]
    jne     .ours_not
    lea     rdi, [rbx + ha_quic_conn.odcid]
    repe    cmpsb
    ret
.ours_not:
    cmp     esp, 0                          ; (clears ZF: esp is never 0)
.ours_done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_packet - one frame-carrying packet (the file's header): checked, opened in place, its
; frames taken, its number recorded.
;   In: rbx the connection, rdi the packet, rsi its header view. Out: eax 1 taken, 0 dropped, or
;   -error (.failed_frame the frame type that caused it). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_packet:function hidden (ha_quic_packet.end - ha_quic_packet)
align 16
ha_quic_packet:
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    sub     rsp, 32                         ; [rsp] the packet number, [rsp+8] its octets (a dword,
                                            ; secret until the open: M4 step 10e), [rsp+16] a client's
                                            ; candidate version (0: none)
    mov     r12, rdi                        ; the packet
    mov     r13, rsi                        ; its view
    movzx   r14d, byte [r13 + httpasm_quic_header_view.type]   ; its level
    lea     rax, [rel qr_level_space]
    movzx   r15d, byte [rax + r14]          ; its space
    mov     dword [rbx + ha_quic_conn.failed_frame], 0
    mov     qword [rsp + 16], 0
    ; The QUIC bit: cleared only when we advertised grease_quic_bit (RFC9287-3-2).
    test    byte [r13 + httpasm_quic_header_view.first], 0x40
    jnz     .bit
    mov     rax, [rbx + ha_quic_conn.config]
    test    dword [rax + httpasm_quic_config.flags], HTTPASM_QUIC_CF_GREASE_BIT
    jz      .dropped
.bit:
    ; Which key opens it.
    mov     rbp, [rbx + ha_quic_conn.keys_rx + r14 * 8]
    cmp     r14d, HTTPASM_QUIC_APPLICATION
    je      .key_chosen
    ; A long header: the version.
    mov     eax, [r13 + httpasm_quic_header_view.version]
    cmp     eax, [rbx + ha_quic_conn.version]
    je      .version_ok
    cmp     r14d, HTTPASM_QUIC_EARLY
    jne     .other_version
    cmp     eax, [rbx + ha_quic_conn.original_version]
    je      .version_ok                     ; 0-RTT stays in the original version (RFC9369-4.1-9)
.other_version:
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jnz     .server_version
    ; A client: the version a server's Initial carries, when it offered it (RFC 9368 2.3), until the
    ; version is settled (QF_VERSION_SET: RFC 9369 4 - "The client learns the negotiated version by
    ; observing the first long header Version field that differs from the original version"; a
    ; CRYPTO frame in the original version settles it there). (M4 step 9d) Not only the server's
    ; first packet: QF_RECEIVED stopped it before, so a server that acknowledged the first datagram
    ; of a two-datagram first flight in the original version - before the rest came, so before it
    ; could choose - and then switched had every packet of the new version dropped, and the
    ; handshake stalled (the tests' scripted HTTP/3 server over its socket; QuicConnTests'
    ; SwitchesVersionsWhenTheServerAnswersTheFirstDatagramAlone).
    test    dword [rbx + ha_quic_conn.flags], QF_VERSION_SET
    jnz     .dropped
    test    r14d, r14d
    jnz     .dropped                        ; (only an Initial tells it)
    call    .offered
    jne     .dropped
    ; A candidate read key under it, in the slot a client never uses otherwise: the switch is
    ; made only once the packet opened with it (.commit) - Initial keys are anyone's to make, so
    ; a packet that does not open must change nothing. From the ID our Initials' keys come from
    ; (.initial_base), not .dcid: a packet before this one may have replaced that already.
    mov     [rsp + 16], eax                 ; the candidate version
    mov     esi, eax
    call    .initial_base
    QKEY_HS r8, KS_INITIAL_OLD_RX
    xor     r9d, r9d
    call    ha_quic_initial_keys
    test    eax, eax
    jnz     .failed
    QKEY_HS rbp, KS_INITIAL_OLD_RX
    jmp     .version_ok
.server_version:
    ; A server switched by compatible negotiation: the client's Initials in its first version,
    ; under the original version's read key, until a Handshake packet of the new one comes.
    test    r14d, r14d
    jnz     .dropped                        ; Handshake packets must be the new version's (4.1-8#2)
    test    dword [rbx + ha_quic_conn.flags], QF_OLD_INITIAL
    jz      .dropped
    cmp     eax, [rbx + ha_quic_conn.original_version]
    jne     .dropped
    QKEY_HS rbp, KS_INITIAL_OLD_RX
.version_ok:
    ; Rules by role and kind.
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jnz     .client_initial
    cmp     r14d, HTTPASM_QUIC_EARLY
    je      .dropped                        ; a client takes no 0-RTT
    test    r14d, r14d
    jnz     .scid
    cmp     qword [r13 + httpasm_quic_header_view.token_length], 0
    jne     .dropped                        ; a server's Initial with a token (17.2.2-4.2.1#2)
.scid:
    ; A client: the server's Source ID - its first Initial's sets it (7.2-8#1); after that every
    ; long header must carry the same (7.2-7).
    test    dword [rbx + ha_quic_conn.flags], QF_RECEIVED
    jz      .key_chosen
    movzx   ecx, byte [r13 + httpasm_quic_header_view.scid_length]
    cmp     cl, [rbx + ha_quic_conn.iscid_length]
    jne     .dropped
    mov     rsi, [r13 + httpasm_quic_header_view.scid]
    lea     rdi, [rbx + ha_quic_conn.iscid]
    repe    cmpsb
    jne     .dropped
    jmp     .key_chosen
.client_initial:
    ; (M4 step 12a) A server: the client's Initials after its first carry that one's Source ID - the ID
    ; the server addresses (7.2-8#2) - or are discarded (7.2-8#3: it changes only by NEW_CONNECTION_ID).
    ; The rule names Initials alone, so the other long headers are not judged. (Mutation testing: a
    ; mutant that judges them too is equivalent - a client's 0-RTT and Handshake packets carry its one
    ; Source ID, and only their keys' holder can make another's.)
    test    r14d, r14d
    jnz     .key_chosen
    movzx   ecx, byte [r13 + httpasm_quic_header_view.scid_length]
    cmp     cl, [rbx + ha_quic_conn.iscid_length]
    jne     .dropped
    mov     rsi, [r13 + httpasm_quic_header_view.scid]
    lea     rdi, [rbx + ha_quic_conn.iscid]
    repe    cmpsb
    jne     .dropped
.key_chosen:
    test    rbp, rbp
    jz      .hold                           ; no key yet: held for it (RFC 9001 4.1.4)
    imul    eax, r15d, ha_quic_space_size
    lea     rax, [rbx + ha_quic_conn.spaces + rax]
    test    dword [rax + ha_quic_space.flags], SF_DISCARDED
    jnz     .dropped
    ; Header protection off, then the AEAD (RFC 9001 5.3, 5.4) - (M4 step 10e) the length-oblivious
    ; pair: the packet number's length stays secret from here until the tag has verified - no
    ; branch, address or count follows it in between, the open's included (RFC9001-9.5-1: "the
    ; entire process of header protection removal, packet number recovery, and packet protection
    ; removal MUST be applied together without timing and other side channels"). The payload then
    ; sits at pn_offset + 4 whatever the length (quic_protect.asm: httpasm_quic_open_ct).
    mov     rdi, rbp
    mov     rsi, r12
    mov     rdx, [r13 + httpasm_quic_header_view.length]
    mov     rcx, [r13 + httpasm_quic_header_view.pn_offset]
    mov     r8, [rax + ha_quic_space.largest_received]
    mov     r9, rsp                         ; the number
    lea     rax, [rsp + 8]                  ; its octets
    sub     rsp, 16                         ; the seventh argument, rsp kept aligned for the call
    mov     [rsp], rax
    call    httpasm_quic_unprotect_ct
    add     rsp, 16
    test    eax, eax
    jnz     .dropped                        ; no room for the sample (public: the lengths alone)
    ; (4d) A 1-RTT packet's read key by its Key Phase bit, unmasked now (RFC 9001 6.5; header
    ; protection never changes with an update, so the current key's took it off): the current
    ; generation's when the bit is its phase; else, numbered below the current generation's first
    ; packet, the previous generation's while it is kept (RK_PREVIOUS); else the next one's, made
    ; ahead (quic/quic_rekey.asm: RK_NEXT). One key tried, as a failed open zeroes the payload - and
    ; one open whatever the bits say: below the first packet with the previous generation gone
    ; (6.5-7: three PTOs after the current one began), the next generation's key is tried all the
    ; same (RK_STALE) rather than the packet dropped unopened, since the open a dropped packet skipped
    ; is what would time it apart. Such a late packet was sealed under the previous keys, so its open
    ; fails and it counts as a forgery (6.6-6#1); one that opens is the peer's next keys on a number
    ; below a packet of older ones, which 6.4-2#1 forbids it (.take: KEY_UPDATE_ERROR). The choice is
    ; branch-free (cmov alone): the Key Phase bit and the number are what header protection hid, so
    ; the time a packet takes tells an attacker who flips its protected bits nothing of the bit, of
    ; where the current generation began, or of whether the previous one is still kept (RFC 9001
    ; 6.3-1) - nothing added to the AEAD length's residual quic_protect.asm's header records.
    ; Checked as the source assembles: the choice below computes RK_STALE - 2 * (ku_flags &
    ; KU_PREVIOUS) as RK_PREVIOUS - a TIMES of -1 refuses to assemble when that does not hold (a
    ; TIMES, not an %if: an %if over equ symbols keeps the source from being preprocessed alone, and
    ; the coverage build then assembles it without its markers - tests/coverage/instrument.cs).
    times -(RK_STALE - 2 != RK_PREVIOUS) db 0
    times -(KU_PREVIOUS != 1) db 0
    mov     byte [rbx + ha_quic_conn.rx_key], RK_CURRENT
    cmp     r14d, HTTPASM_QUIC_APPLICATION
    jne     .keyed                          ; (the level is the header's form and type: public)
    xor     ecx, ecx
    mov     rax, [rsp]
    cmp     rax, [rbx + ha_quic_conn.rx_first_pn]
    setb    cl                              ; below the current generation's first packet
    movzx   edx, byte [rbx + ha_quic_conn.ku_flags]
    and     edx, KU_PREVIOUS                ; 1 while the previous generation is kept
    mov     r8d, RK_STALE
    sub     r8d, edx
    sub     r8d, edx                        ; below: RK_PREVIOUS while kept, else RK_STALE
    mov     r9d, RK_NEXT
    test    ecx, ecx
    cmovnz  r9d, r8d                        ; another phase's choice
    QKEY    r10, KS_NEXT_RX
    QKEY    r11, KS_PREVIOUS_RX
    cmp     r9d, RK_PREVIOUS
    cmove   r10, r11                        ; its key
    movzx   eax, byte [r12]
    shr     eax, 2
    and     eax, 1                          ; the Key Phase bit (RFC 9000 17.3.1)
    cmp     al, [rbx + ha_quic_conn.rx_phase]
    cmovne  rbp, r10                        ; the current generation's phase keeps its key
    mov     eax, RK_CURRENT                 ; (mov leaves the flags: the cmp's still choose)
    cmovne  eax, r9d
    mov     [rbx + ha_quic_conn.rx_key], al
.keyed:
    mov     rdi, rbp
    mov     rsi, r12
    mov     rdx, [r13 + httpasm_quic_header_view.length]
    mov     rcx, [r13 + httpasm_quic_header_view.pn_offset]
    mov     r8d, [rsp + 8]                  ; the number's octets (secret)
    mov     r9, [rsp]                       ; the number (secret)
    call    httpasm_quic_open_ct
    test    rax, rax                        ; (the verdict and, once it verified, the length: public)
    js      .forged
    mov     rbp, rax                        ; the payload's octets (at r12 + pn_offset + 4)
    ; Reserved bits, unprotected now: 0 (17.2-8.2.1#2, 17.3.1-4.8.1#2).
    movzx   eax, byte [r12]
    mov     ecx, 0x0C                       ; a long header's
    cmp     r14d, HTTPASM_QUIC_APPLICATION
    jne     .reserved
    mov     ecx, 0x18                       ; a short header's
.reserved:
    test    eax, ecx
    jnz     .violation
    ; A duplicate goes (12.3-11#1), judged only now (12.3-11#2).
    mov     esi, r15d
    mov     rdx, [rsp]
    call    ha_quic_seen
    test    eax, eax
    jnz     .dropped
    ; (4c) A new path takes a slot now that a packet of its datagram opened - a 1-RTT one alone: the
    ; handshake runs on the path it started on - and the address a server left for its preferred
    ; one drops what comes there newer than the move (9.6.2-4#1).
    cmp     byte [rbx + ha_quic_conn.rx_path], HA_QUIC_NONE
    jne     .pathed
    cmp     r14d, HTTPASM_QUIC_APPLICATION
    jne     .dropped
    call    ha_quic_path_take
    test    eax, eax
    jnz     .dropped
.pathed:
    mov     rdx, [rsp]
    call    ha_quic_path_gate
    test    eax, eax
    jnz     .dropped
    ; A client: the switch a server's Initial asked for, then its first packet's IDs.
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jnz     .server_rules
    mov     eax, [rsp + 16]
    test    eax, eax
    jz      .first_packet
    ; The switch the server's Initial asked for, committed now that it opened (RFC 9368 2.3) - on
    ; the server's first packet, or (M4 step 9d, RFC 9369 4) a later one when those before it
    ; settled nothing: the version, the candidate read key, a write key under it - from the ID our
    ; Initials' keys come from (.initial_base: the server's first packet may have replaced .dcid
    ; already) - and the version settled.
    mov     [rbx + ha_quic_conn.version], eax
    or      dword [rbx + ha_quic_conn.flags], QF_SWITCHED | QF_VERSION_SET
    QKEY_HS rsi, KS_INITIAL_OLD_RX
    QKEY_HS rdi, KS_INITIAL_RX
    mov     ecx, httpasm_quic_key_size
    rep     movsb
    QKEY_HS rdi, KS_INITIAL_OLD_RX
    xor     eax, eax
    mov     ecx, httpasm_quic_key_size
    rep     stosb                           ; (the candidate's slot wiped)
    mov     esi, [rbx + ha_quic_conn.version]
    call    .initial_base
    xor     r8d, r8d
    QKEY_HS r9, KS_INITIAL_TX
    call    ha_quic_initial_keys
    test    eax, eax
    jnz     .failed
.first_packet:
    ; The server's first packet: its Source ID becomes our Destination (7.2-8#1).
    test    dword [rbx + ha_quic_conn.flags], QF_RECEIVED
    jnz     .take
    or      dword [rbx + ha_quic_conn.flags], QF_RECEIVED
.first_ids:
    movzx   ecx, byte [r13 + httpasm_quic_header_view.scid_length]
    mov     [rbx + ha_quic_conn.dcid_length], cl
    mov     [rbx + ha_quic_conn.iscid_length], cl
    mov     rsi, [r13 + httpasm_quic_header_view.scid]
    lea     rdi, [rbx + ha_quic_conn.dcid]
    push    rsi
    push    rcx
    rep     movsb
    pop     rcx
    pop     rsi
    lea     rdi, [rbx + ha_quic_conn.iscid]
    rep     movsb
    call    ha_quic_peer_first              ; (4c) sequence 0 of the server's IDs
    jmp     .take
.server_rules:
    ; A server's first Handshake packet: the address validated (8.1: the handshake's path, the
    ; active one) and the Initial keys gone (RFC 9001 4.9.1) - the original version's read key with
    ; them (RFC9369-4.1-7#2).
    cmp     r14d, HTTPASM_QUIC_HANDSHAKE
    jne     .take
    QPATH   rax
    or      dword [rax + ha_quic_pth.flags], PF_VALIDATED
    mov     esi, QS_INITIAL
    call    ha_quic_discard
.take:
    ; (4d) Opened under the next read generation: the peer's key update, or its answer to ours - the
    ; read side moves on (and, the peer's, the write side) before the frames are taken, so nothing
    ; they make us send goes under the old keys (RFC 9001 6.2-2; quic/quic_rekey.asm).
    cmp     byte [rbx + ha_quic_conn.rx_key], RK_NEXT
    jb      .frames                         ; the current or the previous generation's
    ja      .newer_below
    mov     rdx, [rsp]
    call    ha_quic_ku_read
    test    eax, eax
    js      .out
.frames:
    ; (M4 step 12a) A server's first 1-RTT packet ends 0-RTT: its key is discarded at once (RFC 9001
    ; 4.9.3-3#1; quic_crypto.asm's ha_quic_early_discard), so a 0-RTT packet that comes after it is
    ; dropped unopened. (A 1-RTT packet is taken only once the handshake completed: RFC 9001 5.7.)
    cmp     r14d, HTTPASM_QUIC_APPLICATION
    jne     .early_kept
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jz      .early_kept
    cmp     qword [rbx + ha_quic_conn.keys_rx + HTTPASM_QUIC_EARLY * 8], 0
    je      .early_kept                     ; none made, or gone already
    call    ha_quic_early_discard
.early_kept:
    mov     rdi, [r13 + httpasm_quic_header_view.pn_offset]
    lea     rdi, [r12 + rdi + 4]            ; the payload: where httpasm_quic_open_ct leaves it
    mov     rsi, rbp
    mov     edx, r14d
    mov     ecx, r15d
    call    ha_quic_frames
    test    eax, eax
    js      .out
    ; (4c) A 1-RTT packet's path: the ID of ours it addressed, and the moves its being non-probing
    ; (bit 2) may make (9.3) - not once its frames closed the connection.
    cmp     r14d, HTTPASM_QUIC_APPLICATION
    jne     .moved
    cmp     dword [rbx + ha_quic_conn.state], QC_CLOSING
    jae     .moved
    mov     [rsp + 24], eax                 ; (the frames' answer, kept across the call)
    mov     ecx, eax
    shr     ecx, 2
    and     ecx, 1
    mov     rdx, [rsp]
    call    ha_quic_path_packet
    test    eax, eax
    js      .out
    mov     eax, [rsp + 24]
.moved:
    test    eax, 2
    jnz     .unrecorded                     ; (4b) stream data without room: never acknowledged
    mov     ecx, eax
    and     ecx, 1                          ; ack-eliciting
    mov     esi, r15d
    mov     rdx, [rsp]
    call    ha_quic_received
.alive:
    ; (4d) A packet taken: the idle timer starts again (RFC 9000 10.1-2), and so will the next
    ; ack-eliciting packet we send - the first after this one alone.
    mov     rax, [rbx + ha_quic_conn.now]
    mov     [rbx + ha_quic_conn.idle_from], rax
    and     dword [rbx + ha_quic_conn.flags], ~QF_ELICITED
    mov     eax, 1
.out:
    add     rsp, 32
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret
.dropped:
    xor     eax, eax
    jmp     .out
.forged:
    ; (4d) Counted across the connection's keys: past the AEAD's integrity limit the connection ends
    ; with AEAD_LIMIT_REACHED (RFC 9001 6.6-6#2; quic/quic_rekey.asm); else the packet is dropped.
    mov     rdi, rbp
    call    ha_quic_ku_forged
    test    eax, eax
    jnz     .out
    jmp     .dropped
.unrecorded:
    ; Opened (so the datagram counts it), its frames before the one that found no room acted on,
    ; its number kept out of the ranges: the peer, never told, sends its frames again. The peer is
    ; alive all the same: the idle timer starts again.
    jmp     .alive
.violation:
    mov     eax, -HTTPASM_QUIC_PROTOCOL_VIOLATION
    jmp     .out
.newer_below:
    ; (4d) Opened under the next generation's keys though numbered below the first packet of the
    ; current one (.stale above): newer keys on a lower number than a packet of older keys, which
    ; RFC 9001 6.4-2#1 forbids the sender - KEY_UPDATE_ERROR, as 6.4-2#2 has for the mirror case
    ; (older keys opening a number above a packet of newer ones). Nothing of the packet is taken,
    ; and no generation moves.
    mov     eax, -HTTPASM_QUIC_KEY_UPDATE_ERROR
    jmp     .out
.failed:
    jmp     .out
.hold:
    ; No key for its level yet (RFC 9001 4.1.4: SHOULD buffer - a handshake must not wait for
    ; recovery because a ServerHello a large key share split across datagrams came after the
    ; Handshake packet behind it): kept whole in a free slot for ha_quic_release, which takes it
    ; once a later datagram brings the key. Not held, but dropped (recovery resends it), when its
    ; key can no longer come - its space discarded, or 0-RTT a server's TLS declined when it took
    ; the hello - when it is longer than a slot, or when every slot is taken.
    imul    eax, r15d, ha_quic_space_size
    test    dword [rbx + ha_quic_conn.spaces + rax + ha_quic_space.flags], SF_DISCARDED
    jnz     .dropped
    cmp     r14d, HTTPASM_QUIC_EARLY
    jne     .hold_room
    test    dword [rbx + ha_quic_conn.flags], QF_HELLO_TAKEN
    jnz     .dropped
.hold_room:
    mov     rcx, [r13 + httpasm_quic_header_view.length]
    cmp     rcx, HA_QUIC_HELD_SLOT - HA_QUIC_HELD_HEAD
    ja      .dropped
    cmp     dword [rbx + ha_quic_conn.held_count], HA_QUIC_HELD
    jae     .dropped
    mov     rdi, [rbx + ha_quic_conn.held]
.hold_slot:
    cmp     qword [rdi], 0
    je      .hold_free
    add     rdi, HA_QUIC_HELD_SLOT
    jmp     .hold_slot                      ; (a free one exists: the count is below the slots)
.hold_free:
    ; Its octets, and (5b) its datagram's ECN mark in bits 32-33 beside them: the packet counts the mark
    ; it came with when it is taken (RFC 9000 13.4.1), not the one of the datagram that brings its key.
    movzx   eax, byte [rbx + ha_quic_conn.rx_ecn]
    shl     rax, 32
    or      rax, rcx
    mov     [rdi], rax
    ; (M4 step 12a) And when it came: the time it waits here for its key is a delay of ours, not the
    ; path's, which an RTT sample its ACK frame gives leaves out when it is taken (RFC 9002 5.3-8: a client
    ; holds the 1-RTT packet that acknowledges its 0-RTT ones until its handshake completes).
    mov     rax, [rbx + ha_quic_conn.now]
    mov     [rdi + 8], rax
    add     rdi, HA_QUIC_HELD_HEAD
    mov     rsi, r12
    rep     movsb
    inc     dword [rbx + ha_quic_conn.held_count]
    or      dword [rbx + ha_quic_conn.flags], QF_HELD   ; (from now on the slots are to be wiped)
    jmp     .dropped                        ; (not taken now: 0, as a dropped packet)

; .offered: ZF set when eax is one of the configuration's versions. Keeps eax.
.offered:
    mov     rcx, [rbx + ha_quic_conn.config]
    xor     edx, edx
.offered_next:
    cmp     edx, HTTPASM_QUIC_VERSIONS_MAX
    jae     .offered_not
    cmp     [rcx + httpasm_quic_config.versions + rdx * 4], eax
    je      .offered_done
    inc     edx
    jmp     .offered_next
.offered_not:
    cmp     esp, 0
.offered_done:
    ret

; .initial_base: (M4 step 9d) the ID a client's Initial keys come from (RFC 9001 5.2) - its first
; Destination ID, or after a Retry the Retry's Source ID (17.2.5.3), as quic_conn.asm's switch for a
; server computes it (a Version Negotiation's new attempt drew a new first ID: .odcid holds it) -
; into rdx (its octets) and ecx (its length). Not .dcid: the server's first packet replaces that
; with its own Source ID, and a switch may come on a later packet. A leaf: clobbers nothing else.
.initial_base:
    lea     rdx, [rbx + ha_quic_conn.odcid]
    movzx   ecx, byte [rbx + ha_quic_conn.odcid_length]
    test    dword [rbx + ha_quic_conn.flags], QF_RETRIED
    jz      .initial_based
    lea     rdx, [rbx + ha_quic_conn.rscid]
    movzx   ecx, byte [rbx + ha_quic_conn.rscid_length]
.initial_based:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_release - the held packets whose keys came (RFC 9001 4.1.4; ha_quic_packet's .hold):
; each taken as if it arrived now - but for (M4 step 12a) an RTT sample its ACK frame gives, which
; leaves out the time it waited (RFC 9002 5.3-8: .rx_held) - and its slot freed, whatever
; ha_quic_packet answers; the passes
; repeat while one is taken, since a held Handshake packet's CRYPTO can bring the 1-RTT key a held
; 1-RTT packet waits for. One whose key can no longer come is freed unopened: its space discarded,
; or 0-RTT a server's TLS declined (it took the hello and gave no early key).
;   In: rbx the connection. Out: eax 0, or -error (a held packet's failure, .failed_frame set:
;   the caller closes). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_release:function hidden (ha_quic_release.end - ha_quic_release)
align 16
ha_quic_release:
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    sub     rsp, httpasm_quic_header_view_size + 8   ; the held packet's header view (16-aligned)
.pass:
    xor     r15d, r15d                      ; taken this pass
    mov     r12, [rbx + ha_quic_conn.held]
    xor     r13d, r13d                      ; the slot's index
.slot:
    cmp     r13d, HA_QUIC_HELD
    jae     .passed
    mov     r14, [r12]                      ; its packet's octets (0: free), (5b) its ECN mark above them
    test    r14, r14
    jz      .next
    mov     r14d, r14d                      ; (the octets alone: the mark is read again at .take)
    lea     rdi, [r12 + HA_QUIC_HELD_HEAD]
    mov     rsi, r14
    mov     rax, [rbx + ha_quic_conn.config]
    mov     edx, [rax + httpasm_quic_config.cid_length]
    mov     rcx, rsp
    call    httpasm_quic_header
    test    eax, eax
    jnz     .free                           ; (it read when it was held: cannot happen)
    movzx   eax, byte [rsp + httpasm_quic_header_view.type]     ; its level
    cmp     qword [rbx + ha_quic_conn.keys_rx + rax * 8], 0
    jne     .take
    ; Still no key: kept, unless it can no longer come.
    lea     rcx, [rel qr_level_space]
    movzx   ecx, byte [rcx + rax]
    imul    ecx, ecx, ha_quic_space_size
    test    dword [rbx + ha_quic_conn.spaces + rcx + ha_quic_space.flags], SF_DISCARDED
    jnz     .free
    cmp     eax, HTTPASM_QUIC_EARLY
    jne     .next
    test    dword [rbx + ha_quic_conn.flags], QF_HELLO_TAKEN
    jnz     .free
    jmp     .next
.take:
    ; (4c) A held packet came during the handshake, on its path - the active one - addressed to an
    ; ID its datagram's first packet showed ours. Which ID of ours it addressed is looked up again
    ; (.rx_id): a RETIRE_CONNECTION_ID in a held 1-RTT packet may not retire that one (19.16-8#2),
    ; which none would let through. (A held 0-RTT packet addressed to the client's original ID
    ; leaves .rx_id none: no RETIRE_CONNECTION_ID is taken in 0-RTT, RFC 9000 12.5.) Its .rx_path
    ; is set for its own sake: the packet whose keys release it came by the active path too, the only
    ; one before the handshake completes (a server makes none from a new address before confirmation,
    ; a client takes only the server's).
    movzx   eax, byte [rbx + ha_quic_conn.active]
    mov     [rbx + ha_quic_conn.rx_path], al
    mov     byte [rbx + ha_quic_conn.rx_id], HA_QUIC_NONE
    mov     rsi, [rsp + httpasm_quic_header_view.dcid]
    movzx   ecx, byte [rsp + httpasm_quic_header_view.dcid_length]
    call    ha_quic_id_ours                 ; (.rx_id its entry when one of ours in use)
    ; (5b) The packet counts the ECN mark its own datagram came with (kept with it at .hold_free); the
    ; current datagram's goes back after it.
    movzx   ebp, byte [rbx + ha_quic_conn.rx_ecn]
    mov     eax, [r12 + 4]
    mov     [rbx + ha_quic_conn.rx_ecn], al
    ; (M4 step 12a) The time it waited here - from when it came (kept at .hold_free) to now - is a local
    ; delay its ACK frame's RTT sample leaves out (RFC 9002 5.3-8; quic_ack.asm reads .rx_held). Held to
    ; UINT32_MAX microseconds (71 minutes: no key is waited for that long, the idle timeout ends a
    ; handshake first unless both sides turned it off); a clock that went back counts none.
    mov     rax, [rbx + ha_quic_conn.now]
    xor     edx, edx
    sub     rax, [r12 + 8]
    cmovb   rax, rdx                        ; (a clock that went back: none. Branch-free: the caller's clock is
                                            ; monotonic by contract, so this is a guard, not a path to run)
    mov     ecx, 0xFFFFFFFF
    cmp     rax, rcx
    cmova   rax, rcx
    mov     [rbx + ha_quic_conn.rx_held], eax
    lea     rdi, [r12 + HA_QUIC_HELD_HEAD]
    mov     rsi, rsp
    call    ha_quic_packet                  ; (with its key there it is never held again)
    ; Every packet after it is taken as it comes (or, held too, sets its own here first).
    mov     dword [rbx + ha_quic_conn.rx_held], 0
    ; (Mutation testing: held packets are taken after the datagram's own (.walked), each setting its own
    ; mark first, so nothing reads the mark put back here before the next datagram sets its own: kept for
    ; a caller that takes held packets mid-datagram - an equivalent mutant drops it.)
    mov     [rbx + ha_quic_conn.rx_ecn], bpl
    mov     qword [r12], 0
    dec     dword [rbx + ha_quic_conn.held_count]
    test    eax, eax
    js      .out                            ; a failure: the caller closes
    or      r15d, eax                       ; 1 taken, 0 dropped
    jmp     .next
.free:
    mov     qword [r12], 0
    dec     dword [rbx + ha_quic_conn.held_count]
.next:
    add     r12, HA_QUIC_HELD_SLOT
    inc     r13d
    jmp     .slot
.passed:
    test    r15d, r15d
    jz      .done                           ; nothing taken: nothing new to open with
    cmp     dword [rbx + ha_quic_conn.held_count], 0
    jne     .pass
.done:
    xor     eax, eax
.out:
    add     rsp, httpasm_quic_header_view_size + 8
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_frames - a packet's payload, frame by frame (RFC 9000 12.4, 19): each read for the
; packet's level (httpasm_quic_frame_read judges its encoding and where it may appear) and acted
; on - PADDING nothing; PING ack-eliciting; ACK to ha_quic_ack_in; CRYPTO to ha_quic_crypto_in;
; NEW_TOKEN a client's event (a server's PROTOCOL_VIOLATION, 19.7-7#2); CONNECTION_CLOSE the drain
; (10.2.2), taking nothing after it; HANDSHAKE_DONE a client's confirmation - its Handshake keys
; gone (RFC 9001 4.1.2, 4.9.2) - (a server's PROTOCOL_VIOLATION, 19.20-4#2); (4b) RESET_STREAM,
; STOP_SENDING, STREAM, MAX_DATA, MAX_STREAM_DATA, MAX_STREAMS and STREAM_DATA_BLOCKED to
; quic_stream.asm (DATA_BLOCKED and STREAMS_BLOCKED ask nothing: ack-eliciting alone); DATAGRAM
; without our max_datagram_frame_size, or larger than it, PROTOCOL_VIOLATION (RFC9221-3-3#3, 3-3#4),
; else told (ha_quic_datagram_in); (4c) NEW_CONNECTION_ID and RETIRE_CONNECTION_ID to quic_cid.asm,
; PATH_CHALLENGE and PATH_RESPONSE to quic_path.asm; a client's HANDSHAKE_DONE starts its move to the
; server's preferred address when it follows one (ha_quic_preferred_start). A payload with no frame
; is PROTOCOL_VIOLATION (12.4-3#3). A STREAM frame whose data found no room ends the walk: the packet
; is not to be acknowledged.
;   In: rbx the connection, rdi the payload, rsi its octets, edx the level, ecx the space.
;   Out: eax bit 0 ack-eliciting, bit 1 (4b) "do not acknowledge the packet", bit 2 (4c) a
;   non-probing frame came (RFC 9000 9.1: any but PADDING, PATH_CHALLENGE, PATH_RESPONSE and
;   NEW_CONNECTION_ID); or -error with .failed_frame set. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_frames:function hidden (ha_quic_frames.end - ha_quic_frames)
align 16
ha_quic_frames:
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    sub     rsp, httpasm_quic_frame_size + 16
    mov     r12, rdi                        ; the cursor
    lea     r13, [rdi + rsi]                ; the end
    mov     r14d, edx                       ; the level
    mov     r15d, ecx                       ; the space
    xor     ebp, ebp                        ; ack-eliciting
    mov     qword [rsp + httpasm_quic_frame_size + 8], 0    ; (4c) a non-probing frame came
    test    rsi, rsi
    jz      .violation                      ; no frame at all (12.4-3#3)
.frame:
    cmp     r12, r13
    jae     .done
    mov     rdi, r12
    mov     rsi, r13
    sub     rsi, r12
    mov     edx, r14d
    mov     rcx, rsp
    call    httpasm_quic_frame_read
    test    rax, rax
    js      .read_error
    add     r12, rax
    mov     [rsp + httpasm_quic_frame_size], rax    ; the frame's octets (a DATAGRAM's bound)
    mov     rax, [rsp + httpasm_quic_frame.type]
    cmp     dword [rbx + ha_quic_conn.state], QC_CLOSING
    jb      .open
    ; Closing: a peer's CONNECTION_CLOSE alone is acted on (RFC9000-10.2.1-4#2: the keys are kept
    ; to read one; 10.2.2-3: it takes us to draining); everything else is let be.
    cmp     rax, HTTPASM_QUIC_FRAME_CONNECTION_CLOSE
    je      .close
    cmp     rax, HTTPASM_QUIC_FRAME_APPLICATION_CLOSE
    je      .close
    jmp     .frame
.open:
    cmp     rax, HTTPASM_QUIC_FRAME_PADDING
    je      .frame
    ; (4c) Every other frame but PATH_CHALLENGE, PATH_RESPONSE and NEW_CONNECTION_ID makes the packet
    ; non-probing (9.1): only such a packet can move a connection to its path (9.3).
    cmp     rax, HTTPASM_QUIC_FRAME_NEW_CONNECTION_ID
    je      .probing
    cmp     rax, HTTPASM_QUIC_FRAME_PATH_CHALLENGE
    je      .probing
    cmp     rax, HTTPASM_QUIC_FRAME_PATH_RESPONSE
    je      .probing
    mov     byte [rsp + httpasm_quic_frame_size + 8], 1
.probing:
    cmp     rax, HTTPASM_QUIC_FRAME_ACK_ECN
    jbe     .ack_or_ping
    cmp     rax, HTTPASM_QUIC_FRAME_CRYPTO
    je      .crypto
    cmp     rax, HTTPASM_QUIC_FRAME_NEW_TOKEN
    je      .token
    ; (4b) The stream and flow control frames.
    cmp     rax, HTTPASM_QUIC_FRAME_RESET_STREAM
    je      .reset_stream
    cmp     rax, HTTPASM_QUIC_FRAME_STOP_SENDING
    je      .stop_sending
    cmp     rax, HTTPASM_QUIC_FRAME_STREAM
    jb      .not_stream
    cmp     rax, HTTPASM_QUIC_FRAME_STREAM + 7
    jbe     .stream
.not_stream:
    cmp     rax, HTTPASM_QUIC_FRAME_MAX_DATA
    je      .max_data
    cmp     rax, HTTPASM_QUIC_FRAME_MAX_STREAM_DATA
    je      .max_stream_data
    cmp     rax, HTTPASM_QUIC_FRAME_MAX_STREAMS_BIDI
    je      .max_streams
    cmp     rax, HTTPASM_QUIC_FRAME_MAX_STREAMS_UNI
    je      .max_streams
    cmp     rax, HTTPASM_QUIC_FRAME_STREAM_DATA_BLOCKED
    je      .stream_blocked
    cmp     rax, HTTPASM_QUIC_FRAME_CONNECTION_CLOSE
    je      .close
    cmp     rax, HTTPASM_QUIC_FRAME_APPLICATION_CLOSE
    je      .close
    cmp     rax, HTTPASM_QUIC_FRAME_HANDSHAKE_DONE
    je      .done_frame
    ; (4c) Connection IDs and paths.
    cmp     rax, HTTPASM_QUIC_FRAME_NEW_CONNECTION_ID
    je      .new_id
    cmp     rax, HTTPASM_QUIC_FRAME_RETIRE_CONNECTION_ID
    je      .retire_id
    cmp     rax, HTTPASM_QUIC_FRAME_PATH_CHALLENGE
    je      .challenge
    cmp     rax, HTTPASM_QUIC_FRAME_PATH_RESPONSE
    je      .response
    cmp     rax, HTTPASM_QUIC_FRAME_DATAGRAM
    jb      .later
    ; DATAGRAM: only when we advertised a size for it (RFC9221-3-3#3), and no larger than that size -
    ; the frame whole: type, length and data (RFC 9221 3; 3-3#4).
    mov     rcx, [rbx + ha_quic_conn.config]
    mov     rcx, [rcx + httpasm_quic_config.params + httpasm_quic_params.max_datagram_frame_size]
    test    rcx, rcx
    jz      .frame_violation
    cmp     [rsp + httpasm_quic_frame_size], rcx
    ja      .frame_violation
    mov     ebp, 1
    mov     rdx, rsp
    mov     ecx, r14d
    call    ha_quic_datagram_in             ; (4b) told in place, or dropped with no room
    jmp     .frame
.later:
    mov     ebp, 1                          ; (DATA_BLOCKED, STREAMS_BLOCKED: ack-eliciting alone)
    jmp     .frame
.new_id:
    mov     rdx, rsp
    call    ha_quic_new_id_in
    jmp     .acted
.retire_id:
    mov     rdx, rsp
    call    ha_quic_retire_id_in
    jmp     .acted
.challenge:
    mov     rdx, rsp
    call    ha_quic_challenge_in
    xor     eax, eax
    jmp     .acted
.response:
    mov     rdx, rsp
    call    ha_quic_response_in
    jmp     .acted
.stream:
    mov     ebp, 1
    mov     rdx, rsp
    mov     ecx, r14d
    call    ha_quic_stream_in
    test    eax, eax
    js      .failed
    jz      .frame
    mov     eax, 7                          ; no room to hold its data: ack-eliciting, unrecorded,
                                            ; non-probing (a STREAM frame)
    jmp     .out
.reset_stream:
    mov     rdx, rsp
    call    ha_quic_reset_in
    jmp     .acted
.stop_sending:
    mov     rdx, rsp
    call    ha_quic_stop_in
    jmp     .acted
.max_data:
    mov     rdx, rsp
    call    ha_quic_max_data_in
    jmp     .acted
.max_stream_data:
    mov     rdx, rsp
    call    ha_quic_max_stream_data_in
    jmp     .acted
.max_streams:
    mov     rdx, rsp
    mov     ecx, eax
    and     ecx, 1                          ; 0x12 bidi, 0x13 uni
    call    ha_quic_max_streams_in
    jmp     .acted
.stream_blocked:
    mov     rdx, rsp
    call    ha_quic_blocked_in
.acted:
    mov     ebp, 1
    test    eax, eax
    jnz     .failed
    jmp     .frame
.ack_or_ping:
    cmp     rax, HTTPASM_QUIC_FRAME_PING
    jne     .ack
    mov     ebp, 1
    jmp     .frame
.ack:
    mov     esi, r15d
    mov     rdx, rsp
    call    ha_quic_ack_in
    test    eax, eax
    jnz     .failed
    jmp     .frame
.crypto:
    mov     ebp, 1
    ; (M4 step 9d) A client's version is settled by the server's CRYPTO data in it (RFC 9369 4: "If
    ; the client receives a CRYPTO frame from the server in the original version, it indicates that
    ; the negotiated version is equal to the original version") - after this no packet of another
    ; version switches it (.other_version). (A server's flag, set too, is read by nothing.)
    or      dword [rbx + ha_quic_conn.flags], QF_VERSION_SET
    mov     esi, r15d
    mov     rdx, rsp
    call    ha_quic_crypto_in
    test    eax, eax
    jnz     .failed
    cmp     dword [rbx + ha_quic_conn.state], QC_CLOSING
    jae     .done                           ; (TLS's failure closed it meanwhile)
    jmp     .frame
.token:
    mov     ebp, 1
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jnz     .frame_violation                ; a server takes no NEW_TOKEN (19.7-7#2)
    mov     esi, HTTPASM_QUIC_EVENT_NEW_TOKEN
    xor     edx, edx
    xor     ecx, ecx
    xor     r8d, r8d
    mov     r9, [rsp + httpasm_quic_frame.data]
    push    qword [rsp + httpasm_quic_frame.length]
    call    ha_quic_event
    add     rsp, 8
    jmp     .frame
.close:
    ; The peer closed: draining (10.2.2), CLOSED with its error, frame type and reason.
    mov     ecx, HTTPASM_QUIC_EF_PEER
    cmp     rax, HTTPASM_QUIC_FRAME_APPLICATION_CLOSE
    jne     .close_flags
    or      ecx, HTTPASM_QUIC_EF_APPLICATION
.close_flags:
    mov     rsi, [rsp + httpasm_quic_frame.v1]
    mov     rdx, [rsp + httpasm_quic_frame.v2]
    mov     r8, [rsp + httpasm_quic_frame.data]
    mov     r9, [rsp + httpasm_quic_frame.length]
    call    ha_quic_drain
    jmp     .done
.done_frame:
    mov     ebp, 1
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jnz     .frame_violation                ; a server takes no HANDSHAKE_DONE (19.20-4#2)
    test    dword [rbx + ha_quic_conn.flags], QF_CONFIRMED
    jnz     .frame
    or      dword [rbx + ha_quic_conn.flags], QF_CONFIRMED
    mov     esi, QS_HANDSHAKE
    call    ha_quic_discard                 ; (RFC 9001 4.9.2)
    call    ha_quic_preferred_start         ; (4c) confirmed: the server's preferred address (9.6.1-3)
    test    eax, eax
    jnz     .failed
    jmp     .frame
.done:
    movzx   eax, byte [rsp + httpasm_quic_frame_size + 8]
    shl     eax, 2                          ; (4c) bit 2: non-probing
    or      eax, ebp
.out:
    add     rsp, httpasm_quic_frame_size + 16
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret
.read_error:
    mov     ecx, [rsp + httpasm_quic_frame.type]
    mov     [rbx + ha_quic_conn.failed_frame], ecx
    jmp     .out                            ; (its -error)
.frame_violation:
    mov     rcx, [rsp + httpasm_quic_frame.type]
    mov     [rbx + ha_quic_conn.failed_frame], ecx
.violation:
    mov     eax, -HTTPASM_QUIC_PROTOCOL_VIOLATION
    jmp     .out
.failed:
    mov     rcx, [rsp + httpasm_quic_frame.type]
    mov     [rbx + ha_quic_conn.failed_frame], ecx
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; ha_quic_retry_in - a Retry for a client (RFC 9000 17.2.5.2, 8.1.2): taken once per attempt and
; only before any packet from the server (17.2.5.2-1), its tag verified over our original
; Destination ID (17.2.5.2-2#1; RFC 9001 5.8), its token not empty (17.2.5.2-2#2), its Source ID
; not our first Destination ID (17.2.5.1-2#2), its version ours (RFC9369-4.1-2#1: a Retry keeps
; the original version) - else discarded silently. Taken: its Source ID becomes our Destination
; (17.2.5.1-2#3) and the Retry ID 7.3 checks, its token what our Initials carry, the Initial keys
; made again from that ID (RFC 9001 5.2), and our Initial stream sent again from its start - the
; same ClientHello (17.2.5.3-2#1) - with packet numbers going on (17.2.5.3-4#1); (5a) recovery starts
; over in the Initial space (RFC 9002 6.3: the packets the Retry answered will never be acknowledged,
; and their timers go) - and (M4 step 12a) in the Application space, whose 0-RTT packets' data is owed
; again (17.2.3-5#1: ha_quic_loss_requeue).
;   In: rbx the connection, rdi the packet (the datagram's rest), rsi its header view. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_retry_in:
    push    r12
    push    r13
    sub     rsp, 8
    mov     r12, rdi
    mov     r13, rsi
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER | QF_RETRIED | QF_RECEIVED
    jnz     .discarded
    mov     eax, [r13 + httpasm_quic_header_view.version]
    cmp     eax, [rbx + ha_quic_conn.version]
    jne     .discarded
    mov     rcx, [r13 + httpasm_quic_header_view.token_length]
    test    rcx, rcx
    jz      .discarded
    cmp     rcx, HTTPASM_QUIC_TOKEN_MAX
    ja      .discarded                      ; (more than we keep)
    movzx   ecx, byte [r13 + httpasm_quic_header_view.scid_length]
    cmp     cl, [rbx + ha_quic_conn.odcid_length]
    jne     .new_id
    mov     rsi, [r13 + httpasm_quic_header_view.scid]
    lea     rdi, [rbx + ha_quic_conn.odcid]
    repe    cmpsb
    je      .discarded                      ; the same as our first Destination ID
.new_id:
    mov     edi, [r13 + httpasm_quic_header_view.version]
    lea     rsi, [rbx + ha_quic_conn.odcid]
    movzx   edx, byte [rbx + ha_quic_conn.odcid_length]
    mov     rcx, r12
    mov     r8, [r13 + httpasm_quic_header_view.length]
    call    httpasm_quic_retry_verify
    test    eax, eax
    jnz     .discarded
    ; Taken.
    or      dword [rbx + ha_quic_conn.flags], QF_RETRIED
    movzx   ecx, byte [r13 + httpasm_quic_header_view.scid_length]
    mov     [rbx + ha_quic_conn.dcid_length], cl
    mov     [rbx + ha_quic_conn.rscid_length], cl
    mov     rsi, [r13 + httpasm_quic_header_view.scid]
    lea     rdi, [rbx + ha_quic_conn.dcid]
    push    rsi
    push    rcx
    rep     movsb
    pop     rcx
    pop     rsi
    lea     rdi, [rbx + ha_quic_conn.rscid]
    rep     movsb
    call    ha_quic_token_drop              ; (one from an earlier connection)
    mov     rcx, [r13 + httpasm_quic_header_view.token_length]
    mov     [rbx + ha_quic_conn.token_length], rcx
    mov     rsi, [r13 + httpasm_quic_header_view.token]
    mov     rdi, [rbx + ha_quic_conn.token]
    rep     movsb
    mov     esi, [rbx + ha_quic_conn.version]
    lea     rdx, [rbx + ha_quic_conn.dcid]
    movzx   ecx, byte [rbx + ha_quic_conn.dcid_length]
    QKEY_HS r8, KS_INITIAL_RX
    QKEY_HS r9, KS_INITIAL_TX
    call    ha_quic_initial_keys
    mov     qword [rbx + ha_quic_conn.crypto + QS_INITIAL * ha_quic_crypto_size + ha_quic_crypto.send_next], 0
    mov     esi, QS_INITIAL
    call    ha_quic_loss_forget
    ; (M4 step 12a) The 0-RTT packets that went before it never reached a connection: their data owed again,
    ; sent in 0-RTT packets after the new Initial (RFC 9000 17.2.3-5#1), to the Retry's ID (17.2.5.3-3), with
    ; numbers going on (17.2.3-5#2).
    call    ha_quic_loss_requeue
.discarded:
    add     rsp, 8
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ha_quic_vn_in - a Version Negotiation for a client (RFC 9000 6.2; RFC 9368 2.1, 4; RFC 8999 6):
; discarded after any other packet from the server or a Version Negotiation acted on (6.2-2#2,
; RFC9368-4-2#2), when its IDs are not ours swapped (8999 6), when it lists no version or a cut one
; (RFC8999-6-5), and when it lists the version we chose (6.2-2#3, RFC9368-4-2#1: a downgrade's
; mark). Else the first of our versions it lists is taken (RFC9368-2.1-3#3): a new first flight in
; it - TLS started again, its ClientHello's parameters naming the new version, new Initial keys
; from a new Destination ID - QF_NEGOTIATED for the checks 4-8 and 4-9 make once the server's
; parameters come; none of ours: the attempt ends (2.1-3#2), CLOSED with EF_REFUSED.
;   In: rbx the connection, rdi the packet, rsi its header view. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_vn_in:
    push    r12
    push    r13
    push    r14
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER | QF_RECEIVED | QF_NEGOTIATED
    jnz     .discarded
    mov     r12, rdi
    mov     r13, rsi
    ; Its Source ID must be our first Destination ID (its Destination ID, ours, matched already).
    movzx   ecx, byte [r13 + httpasm_quic_header_view.scid_length]
    cmp     cl, [rbx + ha_quic_conn.odcid_length]
    jne     .discarded
    mov     rsi, [r13 + httpasm_quic_header_view.scid]
    lea     rdi, [rbx + ha_quic_conn.odcid]
    repe    cmpsb
    jne     .discarded
    ; The Supported Versions: after the Source ID, four octets each, at least one.
    mov     rsi, [r13 + httpasm_quic_header_view.scid]
    movzx   eax, byte [r13 + httpasm_quic_header_view.scid_length]
    add     rsi, rax                        ; the list
    mov     rcx, r12
    add     rcx, [r13 + httpasm_quic_header_view.length]
    sub     rcx, rsi                        ; its octets
    jz      .discarded
    test    ecx, 3
    jnz     .discarded
    shr     rcx, 2
    mov     r14, rsi
    ; The version we chose listed: discarded.
    mov     eax, [rbx + ha_quic_conn.original_version]
    bswap   eax
    mov     rdx, rcx
    mov     rdi, rsi
.chosen:
    cmp     [rdi], eax
    je      .discarded
    add     rdi, 4
    dec     rdx
    jnz     .chosen
    ; Our first version it lists.
    mov     r8, [rbx + ha_quic_conn.config]
    xor     r9d, r9d
.ours:
    cmp     r9d, HTTPASM_QUIC_VERSIONS_MAX
    jae     .refused
    mov     eax, [r8 + httpasm_quic_config.versions + r9 * 4]
    test    eax, eax
    jz      .refused
    bswap   eax
    mov     rdx, rcx
    mov     rdi, r14
.theirs:
    cmp     [rdi], eax
    je      .found
    add     rdi, 4
    dec     rdx
    jnz     .theirs
    inc     r9d
    jmp     .ours
.found:
    bswap   eax
    mov     [rbx + ha_quic_conn.version], eax
    or      dword [rbx + ha_quic_conn.flags], QF_NEGOTIATED
    call    ha_quic_restart
    test    eax, eax
    jz      .discarded
    mov     esi, HTTPASM_QUIC_INTERNAL_ERROR
    xor     edx, edx
    call    ha_quic_fail
    jmp     .discarded
.refused:
    mov     esi, HTTPASM_QUIC_VERSION_NEGOTIATION_ERROR
    xor     edx, edx
    mov     ecx, HTTPASM_QUIC_EF_REFUSED
    xor     r8d, r8d
    xor     r9d, r9d
    call    ha_quic_drain                   ; (nothing to send: the server speaks none of ours)
.discarded:
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ha_quic_restart - a client's new first flight after a Version Negotiation (RFC9368-2.1-3#3):
; a new Destination ID drawn (8 octets, unpredictable: 7.2-3), Initial keys from it under the new
; version, our parameters encoded naming it, TLS started again (its first hello forgotten) and its
; new ClientHello in a fresh Initial stream; (5a) recovery started over in the Initial space (RFC 9002
; 6.3: the first flight's packets will never be acknowledged). TLS is asked for what it was asked for
; first - the server's name, the identity its certificate must prove, ECH - without the session and its early
; data (RFC9368-6-4: a new connection); and an address token stays behind, the other version's (RFC9369-5-1).
;   In: rbx the connection (.version the new version). Out: eax 0 or -error. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_restart:
    sub     rsp, 8
    lea     rsi, [rbx + ha_quic_conn.dcid]
    mov     edx, 8
    call    ha_quic_random
    test    eax, eax
    jnz     .out
    mov     byte [rbx + ha_quic_conn.dcid_length], 8
    mov     byte [rbx + ha_quic_conn.odcid_length], 8
    mov     rax, [rbx + ha_quic_conn.dcid]
    mov     [rbx + ha_quic_conn.odcid], rax
    mov     esi, [rbx + ha_quic_conn.version]
    lea     rdx, [rbx + ha_quic_conn.dcid]
    mov     ecx, 8
    QKEY_HS r8, KS_INITIAL_RX
    QKEY_HS r9, KS_INITIAL_TX
    call    ha_quic_initial_keys
    test    eax, eax
    jnz     .out
    call    ha_quic_params_encode
    test    eax, eax
    jnz     .out
    lea     rdi, [rbx + ha_quic_conn.tls]
    call    httpasm_tls13_wipe
    lea     rdx, [rbx + ha_quic_conn.crypto + QS_INITIAL * ha_quic_crypto_size]
    call    ha_quic_crypto_wipe             ; (the first hello: it named a session, so it may have been the longer one)
    mov     [rdx + ha_quic_crypto.send_length], rax
    mov     [rdx + ha_quic_crypto.send_next], rax
    mov     [rbx + ha_quic_conn.keys_tx + HTTPASM_QUIC_EARLY * 8], rax
    call    ha_quic_token_drop
    mov     esi, QS_INITIAL
    call    ha_quic_loss_forget             ; (its CRYPTO window too: the new stream starts at 0)
    mov     rax, [rbx + ha_quic_conn.config]
    lea     rdi, [rbx + ha_quic_conn.tls]
    mov     rsi, [rax + httpasm_quic_config.tls_client]
    mov     rdx, [rbx + ha_quic_conn.handshake]
    add     rdx, HA_QUIC_TLS_AT
    mov     rcx, [rsi + httpasm_tls13_client_config.memory]
    lea     r8, [rbx + ha_quic_conn.tls_options]    ; (all zero when connect was given none: the same to TLS)
    xor     eax, eax
    mov     [r8 + httpasm_tls13_client_options.session], rax    ; (without one, TLS offers no early data either)
    mov     [r8 + httpasm_tls13_client_options.session_length], rax
    mov     r9, [rbx + ha_quic_conn.params]
    sub     rsp, 8
    push    qword [rbx + ha_quic_conn.params_length]
    call    httpasm_tls13_quic_client_init
    add     rsp, 16
    test    eax, eax
    jnz     .internal
    call    ha_quic_pump
.out:
    add     rsp, 8
    ret
.internal:
    mov     eax, -HTTPASM_QUIC_INTERNAL_ERROR
    jmp     .out
