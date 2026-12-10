; =============================================================================
; quic/quic_path.asm - the QUIC connection's paths (M4 step 4c; RFC 9000 8.2, 9, 14; RFC 8899).
;
; A connection keeps up to HTTPASM_QUIC_PATHS paths (.paths): the active one, where every packet but
; a probe goes, and at most three others - one it validates or answers on, the last validated path
; kept through a migration, a client's probes and the server's preferred address. One path carries
; the connection at a time: there is no multipath. Each datagram names the path it came on (the
; caller's local and remote addresses; a local address of family 0 matches any): a client drops one
; from an address it never sent to (9-6, 9.6-2); a server takes one from a new address only once the
; handshake is confirmed (9-2: no migration before) and only once one of its packets opened, so a
; forged or replayed datagram makes no path.
;
; Validation (8.2): a PATH_CHALLENGE of 8 random octets (8.2.1-4) in a datagram expanded to 1,200
; octets unless the path's amplification limit forbids it (8.2.1-5) - then the path validates but not
; its MTU, and a second, expanded validation follows (8.2.1-6, 8.2.3-2) - sent again after an
; Initial's PTO, doubling (8.2.1-3), each time with new data (8.2.1-4: every frame's own, so an answer
; tells which datagram, and so which size, it answers), abandoned after three times the larger of the
; PTO and an unknown path's (8.2.4-2#2). A PATH_RESPONSE with the data of the challenge sent last, or
; of the one before it (a late answer), validates the path it was sent on, whichever path it came on
; (8.2.2-2#2); one with other data is ignored (19.18-4's MAY not taken: a late answer to an older
; challenge is no attack). Each PATH_CHALLENGE is answered once (8.2.2-4), without delay
; (8.2.2-1#2), on the path it came on (8.2.2-2#1), in a datagram expanded to 1,200 octets within the
; path's limit (8.2.2-3); on the active path a PING goes with the answer, so the reply is never a
; probing packet alone (9.3.3-5). On a path other than the active one only probing frames go (9.1).
;
; Migration, a server's (9.3): a non-probing packet with a new largest number on another path - at
; the active path's local address - moves the connection there at once (9.3-2#1), its validation
; started if not under way, the old path kept as the way back (9.3.2-2) and challenged itself (9.3.3-4);
; at another local address of ours - the client moving to our preferred address - only once that path
; is validated (9.6.2-2), the new path challenged from that address (9.6.2-3); newer packets at the
; address left behind are dropped after (9.6.2-4). A path the client only probed is validated (9.6.3-4)
; and answered but not moved to. Until validated, a path the peer's datagrams made carries three
; times what came on it (9.3.1). Each new path sends with an ID of the peer's not used before (9.5-3,
; 9.5-4#1) - the active path's when the peer kept addressing the same ID of ours, a NAT rebinding's
; mark (9.5-4#2) - and without one nothing goes there until a NEW_CONNECTION_ID brings one (9.3-2).
; The RTT estimate (and step 5's congestion state) starts again on a move unless only the peer's port
; changed (9.4-2); a packet sent before a move gives no RTT sample after it (9.4-1: .path_gen). A
; migration that fails to validate goes back to the old path (MIGRATED with EF_REVERTED); with none
; kept, the connection ends silently (9.3.2-3#1). A validated move drops the old path and retires its
; ID (5.1.2-3) and owes the client a new NEW_TOKEN (9.3-7).
;
; A client's: httpasm_quic_probe validates a path without moving (9.1-1); httpasm_quic_migrate moves
; (9.2) - neither before the handshake is confirmed (9-2), to a new local address after the server's
; disable_active_migration (9-3#1), toward a server of zero-length IDs (9.5-7), or without an unused
; ID of the server's (9.5-3). With HTTPASM_QUIC_CF_PREFERRED it validates the server's preferred
; address of the active path's family once confirmed (9.6.1-3; 9.6.3-5) and moves there when it
; answers (9.6.1-4#1, EF_PREFERRED), staying where it is when it does not (9.6.1-4#2); it never
; sends non-probing frames there before (21.5.3-2), and once moved it still takes what the server
; sends from its original address, as the server does until the client's first packet at the
; preferred address reaches it (9.6.2-2). A failed random draw in either call leaves the connection
; as it was: the call answers -1, a slot it made is given back, and a path left receive-only that it
; made again is left receive-only again.
;
; DPLPMTUD (RFC 8899 as RFC 9000 14.3 adapts it), on the active path: BASE_PLPMTU is 1,200 octets
; (14.3-2), confirmed by the handshake's datagrams on the first path and by an expanded validation on
; a later one, so a search starts in SEARCHING, at handshake completion or such a validation
; (14.3.1). MAX_PLPMTU is the configured link MTU less the IP and UDP headers, and no more than the
; peer's max_udp_payload_size. The first probe tries MAX_PLPMTU (most paths carry the link's MTU),
; then a binary search below each failure; a probe is a 1-RTT packet of PING and PADDING alone, its
; own datagram (14.4), acknowledged to raise the PLPMTU (5.2), failed when its PROBE_TIMER - the larger
; of 1 second (8899 5.1.1's MUST) and three PTOs - runs out; three failures in a row (MAX_PROBES) or a
; range under 20 octets end the search (SEARCH_COMPLETE), until the PMTU_RAISE_TIMER (600 s) starts
; another. An idle connection probes nothing (4.3-6#1). The probe's interval is an acknowledgment or a
; PROBE_TIMER at least, so never under one RTT (8899 3-3.7#2, 8-2). (5e) A black hole - the path no
; longer carrying the PLPMTU: the second probe timeout in a row with nothing acknowledged
; (quic_loss.asm) - returns the PLPMTU to BASE_PLPMTU and starts the search again below the size that
; vanished (ha_quic_pmtu_black_hole). 8899 5.2's ERROR state - BASE_PLPMTU itself gone - is a dead path
; to QUIC: the probe timeouts go on at 1,200 octets until the idle timeout ends the connection (RFC
; 9000 14.2-4#2's MAY).
;
; Flow labels (9.7): an IPv6 path's label is HMAC-SHA-256 of its peer ID under a key drawn per
; connection (.flow_key), 20 bits, never 0 - a new ID gives an unrelated label (9.7-2).
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "quic/conn.inc"

extern ha_quic_cc_start
extern httpasm_quic_reset_token
extern ha_quic_random
extern ha_quic_event_data
extern ha_quic_peer_take
extern ha_quic_peer_release
extern ha_quic_drain

QP_INITIAL_PTO      equ 999000      ; an unknown path's PTO less max_ack_delay: kInitialRtt (333 ms)
                                    ; + 4 x its half (RFC 9002 6.2.2)
QP_IPV4_HEADERS     equ 20 + 8      ; IPv4's and UDP's headers: MAX_PLPMTU is the MTU less them
QP_IPV6_HEADERS     equ 40 + 8      ; IPv6's (a path of family 0 counts as IPv6: the smaller room)

section .rodata
; A path slot is HA_QUIC_PATH_SIZE octets (the walks step by it): either difference negative stops
; the build. And there are four slots: a packet's record carries the slot in two bits beside its
; epoch (ha_quic_record.slot).
    times ha_quic_pth_size - HA_QUIC_PATH_SIZE db 0
    times HA_QUIC_PATH_SIZE - ha_quic_pth_size db 0
    times HTTPASM_QUIC_PATHS - 4 db 0
    times 4 - HTTPASM_QUIC_PATHS db 0

section .text

; QSLOT reg, index: reg = path slot `index` (a 64-bit register whose upper half is zero); rbx the
; connection.
%macro QSLOT 2
    imul    %1, %2, HA_QUIC_PATH_SIZE
    lea     %1, [rbx + ha_quic_conn.paths + %1]
%endmacro

; -----------------------------------------------------------------------------
; ha_quic_address_equal - two addresses (24 octets each: family, port, scope, octets) alike.
;   In: rsi, rdi the addresses. Out: ZF set when equal. Clobbers rax, xmm0, xmm1.
; -----------------------------------------------------------------------------
align 16
ha_quic_address_equal:
    mov     rax, [rsi]
    cmp     rax, [rdi]
    jne     .done
    movdqu  xmm0, [rsi + 8]
    movdqu  xmm1, [rdi + 8]
    pcmpeqb xmm0, xmm1
    pmovmskb eax, xmm0
    cmp     eax, 0xFFFF
.done:
    ret

; -----------------------------------------------------------------------------
; ha_quic_path_equal - two paths alike: their remote addresses equal, and their local ones equal
; unless either is of family 0 (a caller that does not know the address it received on: a client's
; single socket) - so such a caller matches its one path as before 4c.
;   In: rsi, rdi the paths. Out: ZF set when equal. Clobbers rax, xmm0, xmm1.
; -----------------------------------------------------------------------------
align 16
ha_quic_path_equal:
    push    rsi
    push    rdi
    add     rsi, httpasm_quic_path.remote
    add     rdi, httpasm_quic_path.remote
    call    ha_quic_address_equal
    pop     rdi
    pop     rsi
    jne     .done
    cmp     word [rsi + httpasm_quic_path.local + httpasm_quic_address.family], 0
    je      .equal
    cmp     word [rdi + httpasm_quic_path.local + httpasm_quic_address.family], 0
    je      .equal
    jmp     ha_quic_address_equal           ; (the locals: at offset 0 of each path)
.equal:
    cmp     eax, eax                        ; (sets ZF)
.done:
    ret

; -----------------------------------------------------------------------------
; ha_quic_path_find - the slot of a path the connection keeps (not one failed and waiting to be told,
; nor one let go that only sends its last answers: what comes from there is a new path's).
;   In: rbx the connection, rsi the path. Out: eax the slot, or HA_QUIC_NONE. Clobbers rcx, rdi,
;   r8, xmm0, xmm1.
; -----------------------------------------------------------------------------
align 16
ha_quic_path_find:
    movzx   ecx, byte [rbx + ha_quic_conn.active]  ; the active path first: nearly every datagram's
    QSLOT   rdi, rcx
    call    ha_quic_path_equal
    je      .active
    xor     r8d, r8d
.slot:
    cmp     r8b, [rbx + ha_quic_conn.active]
    je      .next
    QSLOT   rdi, r8
    mov     eax, [rdi + ha_quic_pth.flags]
    and     eax, PF_USED | PF_TELL_FAILED | PF_LEAVING
    cmp     eax, PF_USED
    jne     .next
    call    ha_quic_path_equal
    je      .found
.next:
    inc     r8d
    cmp     r8d, HTTPASM_QUIC_PATHS
    jb      .slot
    mov     eax, HA_QUIC_NONE
    ret
.found:
    mov     eax, r8d
    ret
.active:
    movzx   eax, byte [rbx + ha_quic_conn.active]
    ret

; -----------------------------------------------------------------------------
; ha_quic_path_init - a slot made ready for a path: zeroed but for its epoch, which moves on (a
; record of a packet sent on the slot's former path no longer matches it), the addresses, flags
; PF_USED and more, the PLPMTU at BASE (1,200), used now.
;   In: rbx the connection, rdi the slot, rsi the path (0: addresses zero), edx more PF_* flags.
;   Clobbers rax, rcx, rsi, rdi, r8.
; -----------------------------------------------------------------------------
align 16
ha_quic_path_init:
    movzx   r8d, byte [rdi + ha_quic_pth.epoch]
    inc     r8d
    and     r8d, 63                         ; (six bits: the record's slot octet holds them)
    push    rdi
    push    rsi
    xor     eax, eax
    mov     ecx, HA_QUIC_PATH_SIZE
    rep     stosb
    pop     rsi
    pop     rdi
    mov     [rdi + ha_quic_pth.epoch], r8b
    test    rsi, rsi
    jz      .flags
    push    rdi
    mov     ecx, httpasm_quic_path_size
    rep     movsb
    pop     rdi
.flags:
    or      edx, PF_USED
    mov     [rdi + ha_quic_pth.flags], edx
    mov     dword [rdi + ha_quic_pth.mtu], HTTPASM_QUIC_MIN_DATAGRAM
    mov     rax, [rbx + ha_quic_conn.now]
    mov     [rdi + ha_quic_pth.used_at], rax
    ret

; -----------------------------------------------------------------------------
; ha_quic_paths_setup - a connection's paths at its start: slot 0 the path it starts on, active - a
; client's validated (the server answers it: 8.1 binds the server alone), a server's made by the
; client's datagram (three times what came, until the handshake validates the address: 8.1) - and
; both confirmed at 1,200 octets by the handshake's datagrams (BASE_PLPMTU, RFC 8899 5.2). Its .our_id
; is our sequence 0, the table's first entry, which the handshake's packets address (a server's
; Initial and 0-RTT ones the client's original ID before that): only 1-RTT packets record it later,
; and a NAT rebinding before the first one must still find the peer kept its ID (9.5-4#2) - else the
; new path takes an unused ID of the peer's, which a peer that only confirms on our HANDSHAKE_DONE
; has not issued yet, and nothing goes there. Draws nothing: the flow labels' key comes after the
; IDs (ha_quic_paths_key).
;   In: rbx the connection (its configuration set), rsi the path (0: none given). Clobbers rax, rcx,
;   rdx, rsi, rdi.
; -----------------------------------------------------------------------------
global ha_quic_paths_setup:function hidden (ha_quic_paths_setup.end - ha_quic_paths_setup)
align 16
ha_quic_paths_setup:
    mov     edx, PF_VALIDATED | PF_MTU_OK
    mov     rax, [rbx + ha_quic_conn.config]
    test    dword [rax + httpasm_quic_config.flags], HTTPASM_QUIC_CF_SERVER
    jz      .role
    mov     edx, PF_INBOUND | PF_MTU_OK
.role:
    lea     rdi, [rbx + ha_quic_conn.paths]
    call    ha_quic_path_init
    mov     byte [rbx + ha_quic_conn.paths + ha_quic_pth.our_id], 1     ; (sequence 0's entry + 1)
    mov     byte [rbx + ha_quic_conn.active], 0
    mov     byte [rbx + ha_quic_conn.rx_path], HA_QUIC_NONE
    mov     byte [rbx + ha_quic_conn.rx_id], HA_QUIC_NONE
    mov     qword [rbx + ha_quic_conn.path_pn], -1
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_paths_key - the flow labels' key (9.7), 16 octets of the random source - drawn after the
; start's IDs, so the source's first draws stay the greased bit's seed and the IDs.
;   In: rbx the connection. Out: eax 0, or -1 when the random source failed. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_paths_key:function hidden (ha_quic_paths_key.end - ha_quic_paths_key)
align 16
ha_quic_paths_key:
    sub     rsp, 8
    lea     rsi, [rbx + ha_quic_conn.flow_key]
    mov     edx, 16
    call    ha_quic_random
    add     rsp, 8
    test    eax, eax
    jz      .done
    mov     eax, -1
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_path_rx - a datagram's path, before its packets: its slot (.rx_path), or none yet - a
; client drops a datagram from an address it never sent to (9-6, 9.6-2), a server one from a new
; address before the handshake is confirmed (9-2) or while it closes; else a slot is taken once a
; packet opens (ha_quic_path_take). A known path counts what came (the amplification limit's).
;   In: rbx the connection, rsi the path (0: the active one), rdx the datagram's octets. Out: eax 0,
;   or -1 (drop it). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_path_rx:function hidden (ha_quic_path_rx.end - ha_quic_path_rx)
align 16
ha_quic_path_rx:
    mov     [rbx + ha_quic_conn.rx_addr], rsi
    mov     [rbx + ha_quic_conn.rx_size], rdx
    mov     byte [rbx + ha_quic_conn.rx_id], HA_QUIC_NONE
    movzx   eax, byte [rbx + ha_quic_conn.active]
    test    rsi, rsi
    jz      .known
    call    ha_quic_path_find
    cmp     eax, HA_QUIC_NONE
    je      .unknown
.known:
    mov     [rbx + ha_quic_conn.rx_path], al
    QSLOT   rcx, rax
    mov     rax, [rbx + ha_quic_conn.now]
    mov     [rcx + ha_quic_pth.used_at], rax
    mov     rax, [rbx + ha_quic_conn.rx_size]
    add     [rcx + ha_quic_pth.received], rax
    xor     eax, eax
    ret
.unknown:
    mov     byte [rbx + ha_quic_conn.rx_path], HA_QUIC_NONE
    mov     eax, -1
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jz      .done                           ; a client: an unknown server address (9-6)
    cmp     dword [rbx + ha_quic_conn.state], QC_CLOSING
    jae     .done
    test    dword [rbx + ha_quic_conn.flags], QF_CONFIRMED
    jz      .done                           ; no migration before confirmation (9-2)
    xor     eax, eax
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_path_take - a slot for the datagram's new path, now that one of its packets opened: a free
; one, or the one used longest ago that is neither active nor kept as the way back (its ID retired
; unless another path shares it); counted as made by the peer (PF_INBOUND: three times what came on
; it until validated) with the datagram's octets.
;   In: rbx the connection (.rx_path none, .rx_addr and .rx_size the datagram's). Out: eax 0 (.rx_path
;   set), or -1 when no slot can be had (the packet is dropped). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_path_take:function hidden (ha_quic_path_take.end - ha_quic_path_take)
align 16
ha_quic_path_take:
    push    r12
    call    ha_quic_path_slot
    cmp     eax, HA_QUIC_NONE
    je      .none
    mov     r12d, eax
    QSLOT   rdi, r12
    mov     rsi, [rbx + ha_quic_conn.rx_addr]
    mov     edx, PF_INBOUND
    call    ha_quic_path_init
    QSLOT   rdi, r12
    mov     rax, [rbx + ha_quic_conn.rx_size]
    mov     [rdi + ha_quic_pth.received], rax
    mov     [rbx + ha_quic_conn.rx_path], r12b
    xor     eax, eax
    pop     r12
    ret
.none:
    mov     eax, -1
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_path_slot - a slot to put a new path in: a free one, else the one used longest ago that is
; not the active path, not the way back (PF_OLD), and not waiting to be told (PATH_VALIDATED) -
; freed, its ID retired unless shared. (The server's abandoned address may go: once it does, a
; packet that comes there is a new path's, which only a newer non-probing packet moves to.)
;   In: rbx the connection. Out: eax the slot (free now), or HA_QUIC_NONE. Clobbers the caller-saved
;   registers but r8-r11.
; -----------------------------------------------------------------------------
align 16
ha_quic_path_slot:
    push    r12
    push    r13
    push    r14
    xor     r12d, r12d
.free:
    QSLOT   rax, r12
    test    dword [rax + ha_quic_pth.flags], PF_USED
    jz      .found
    inc     r12d
    cmp     r12d, HTTPASM_QUIC_PATHS
    jb      .free
    ; None free: the oldest one that may go.
    mov     r13d, HA_QUIC_NONE              ; the candidate
    mov     r14, -1                         ; its used_at
    xor     r12d, r12d
.oldest:
    cmp     r12b, [rbx + ha_quic_conn.active]
    je      .oldest_next
    QSLOT   rax, r12
    test    dword [rax + ha_quic_pth.flags], PF_OLD | PF_TELL_OK | PF_TELL_FAILED
    jnz     .oldest_next
    cmp     [rax + ha_quic_pth.used_at], r14
    jae     .oldest_next
    mov     r14, [rax + ha_quic_pth.used_at]
    mov     r13d, r12d
.oldest_next:
    inc     r12d
    cmp     r12d, HTTPASM_QUIC_PATHS
    jb      .oldest
    cmp     r13d, HA_QUIC_NONE
    je      .none
    mov     r12d, r13d
    QSLOT   rax, r12
    movzx   eax, byte [rax + ha_quic_pth.peer_id]
    mov     edx, r12d
    call    ha_quic_peer_release
    QSLOT   rax, r12
    mov     dword [rax + ha_quic_pth.flags], 0
.found:
    ; Answers still owed on the slot's former path go with it: a PATH_RESPONSE goes on the path its
    ; challenge came on (8.2.2-2#1), never on the new one that takes the slot (a path let go - the
    ; old one once a client's migration validated - leaves its answers behind until then).
    xor     ecx, ecx                        ; the queue's read index
    xor     edx, edx                        ; its write index
.purge:
    cmp     cl, [rbx + ha_quic_conn.response_count]
    jae     .purged
    mov     rax, rcx
    shl     rax, 4
    cmp     [rbx + ha_quic_conn.responses + rax + 8], r12
    je      .purge_next
    mov     rsi, [rbx + ha_quic_conn.responses + rax]
    mov     rdi, [rbx + ha_quic_conn.responses + rax + 8]
    mov     rax, rdx
    shl     rax, 4
    mov     [rbx + ha_quic_conn.responses + rax], rsi
    mov     [rbx + ha_quic_conn.responses + rax + 8], rdi
    inc     edx
.purge_next:
    inc     ecx
    jmp     .purge
.purged:
    mov     [rbx + ha_quic_conn.response_count], dl
    mov     eax, r12d
    jmp     .out
.none:
    mov     eax, HA_QUIC_NONE
.out:
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ha_quic_path_gate - whether a packet that opened on the server's abandoned address (the one it
; left for its preferred address) is taken: one numbered past the move is newer and dropped
; (9.6.2-4#1), an older one is a late arrival, taken (9.6.2-4#2). A client takes everything the
; server's original address still brings after the client moved to the preferred one: the server
; sends from there until it moves too (9.6.2-2).
;   In: rbx the connection (.rx_path set), rdx the packet number. Out: eax 0 take it, -1 drop it.
;   Clobbers rcx.
; -----------------------------------------------------------------------------
global ha_quic_path_gate:function hidden (ha_quic_path_gate.end - ha_quic_path_gate)
align 16
ha_quic_path_gate:
    xor     eax, eax
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jz      .done
    movzx   ecx, byte [rbx + ha_quic_conn.rx_path]
    QSLOT   rcx, rcx
    test    dword [rcx + ha_quic_pth.flags], PF_ABANDONED
    jz      .done
    cmp     rdx, [rbx + ha_quic_conn.path_pn]
    jbe     .done                           ; (path_pn is the move's packet number at least)
    mov     eax, -1
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_path_packet - after a 1-RTT packet's frames: the ID of ours the peer addressed on the path,
; and the moves 9.3 and 9.6.2 make (the file's header). A client moves on nothing it receives.
;   In: rbx the connection (.rx_path, .rx_id the packet's), rdx its number, ecx 1 when it carried a
;   non-probing frame (9.1), else 0. Out: eax 0, or -error (the random source failed starting a
;   validation). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_path_packet:function hidden (ha_quic_path_packet.end - ha_quic_path_packet)
align 16
ha_quic_path_packet:
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 8
    mov     r13, rdx                        ; its number
    mov     r14d, ecx                       ; non-probing
    movzx   r15d, byte [rbx + ha_quic_conn.rx_path]
    QSLOT   r12, r15
    movzx   eax, byte [rbx + ha_quic_conn.rx_id]
    cmp     eax, HA_QUIC_NONE
    je      .addressed
    inc     eax
    mov     [r12 + ha_quic_pth.our_id], al
.addressed:
    cmp     r15b, [rbx + ha_quic_conn.active]
    jne     .other
    ; The active path: its largest non-probing number moves on.
    test    r14d, r14d
    jz      .done
    cmp     r13, [rbx + ha_quic_conn.path_pn]
    jle     .done                           ; (signed: -1 is "none")
    mov     [rbx + ha_quic_conn.path_pn], r13
    jmp     .done
.other:
    test    dword [r12 + ha_quic_pth.flags], PF_ABANDONED
    jnz     .done                           ; (an older packet at the address left: taken, no more)
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jz      .done                           ; a client moves only by its own choice
    ; A server validates every path the client sends from (9.3-2#1, 9.6.3-4), from the address it
    ; came to (9.6.2-3), with an ID of the client's for it.
    mov     edi, r15d
    call    ha_quic_path_id
    test    dword [r12 + ha_quic_pth.flags], PF_VALIDATED | PF_CHALLENGING
    jnz     .move
    mov     rdi, r12
    call    ha_quic_path_validate
    test    eax, eax
    jnz     .out
.move:
    ; Only the highest-numbered non-probing packet moves the connection (9.3-3).
    test    r14d, r14d
    jz      .done
    cmp     r13, [rbx + ha_quic_conn.path_pn]
    jle     .done
    mov     [rbx + ha_quic_conn.path_pn], r13
    ; At the active path's local address: the client moved - follow it now (9.3-2#1). At another
    ; one of ours (our preferred address): once validated (9.6.2-2).
    QPATH   rdi
    lea     rsi, [r12 + ha_quic_pth.addr + httpasm_quic_path.local]
    add     rdi, ha_quic_pth.addr + httpasm_quic_path.local
    call    ha_quic_address_equal
    je      .switch
    mov     eax, [r12 + ha_quic_pth.flags]
    and     eax, PF_VALIDATED | PF_MTU_OK
    cmp     eax, PF_VALIDATED | PF_MTU_OK
    je      .switch                         ; (validated in full: its address and 1,200 octets)
    or      dword [r12 + ha_quic_pth.flags], PF_NONPROBING
    jmp     .done
.switch:
    mov     esi, r15d
    mov     edx, HTTPASM_QUIC_EF_PEER
    call    ha_quic_path_switch
    test    eax, eax
    jnz     .out                            ; (the old path's poke found no randomness: the error)
.done:
    xor     eax, eax
.out:
    add     rsp, 8
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_path_id - an ID of the peer's for a slot that has none: the active path's when the peer
; addresses the same ID of ours on both (it kept its Destination ID: a NAT rebinding, 9.5-4#2's
; MAY) or when the peer uses zero-length IDs (there is no other), else an unused one (9.5-4#1; none:
; the path waits for a NEW_CONNECTION_ID).
;   In: rbx the connection, edi the slot. Clobbers rax, rcx, rdx, rsi, rdi.
; -----------------------------------------------------------------------------
align 16
ha_quic_path_id:
    QSLOT   rsi, rdi
    cmp     byte [rsi + ha_quic_pth.peer_id], 0
    jne     .done
    QPATH   rdi
    mov     al, [rdi + ha_quic_pth.peer_id]
    cmp     byte [rbx + ha_quic_conn.dcid_length], 0
    je      .share
    mov     cl, [rsi + ha_quic_pth.our_id]
    test    cl, cl
    jz      .take
    cmp     cl, [rdi + ha_quic_pth.our_id]
    je      .share
.take:
    push    rsi
    call    ha_quic_peer_take
    pop     rsi
.share:
    mov     [rsi + ha_quic_pth.peer_id], al
.done:
    ret

; -----------------------------------------------------------------------------
; ha_quic_pto - the current PTO without backoff (RFC 9002 6.2.1): smoothed_rtt + max(4 rttvar, 1 ms) +
; the peer's max_ack_delay - from kInitialRtt (333 ms, half that its variance) before any sample.
; (4d: the key update's and the idle timeout's three PTOs are timed by it too - quic_rekey.asm,
; quic_conn.asm.)
;   In: rbx the connection. Out: rax, microseconds. Clobbers rcx.
; -----------------------------------------------------------------------------
global ha_quic_pto:function hidden (ha_quic_pto.end - ha_quic_pto)
align 16
ha_quic_pto:
    mov     rax, 333000
    mov     rcx, 166500
    cmp     qword [rbx + ha_quic_conn.rtt_flags], 0
    je      .variance
    mov     rax, [rbx + ha_quic_conn.smoothed_rtt]
    mov     rcx, [rbx + ha_quic_conn.rttvar]
.variance:
    shl     rcx, 2
    cmp     rcx, 1000
    jae     .sum
    mov     ecx, 1000                       ; kGranularity
.sum:
    add     rax, rcx
    imul    rcx, [rbx + ha_quic_conn.peer + httpasm_quic_params.max_ack_delay], 1000
    add     rax, rcx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_path_validate - a validation of a slot's path started (8.2.1): 8 unpredictable octets
; (8.2.1-4), a PATH_CHALLENGE owed now, sent again after an unknown path's PTO and doubling from
; there (no more often than an Initial: 8.2.1-3), abandoned after three times the larger of the PTO
; and an unknown path's (8.2.4-2#2: the new path may be slower). Any earlier validation's challenges
; are forgotten: a late answer to the unexpanded one before a second, expanded validation must not
; pass for the second's (8.2.1-6). (Every caller finds those flags clear already - a validation ends,
; answered or failed, clearing them, and none starts one on a path being validated - and PF_EXPANDED
; set only on a path validated in full, a poke's, whose answer changes nothing: the mask states where
; a validation starts, for callers to come.)
;   In: rbx the connection, rdi the slot. Out: eax 0 or -HTTPASM_QUIC_INTERNAL_ERROR (the random
;   source failed). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_path_validate:
    push    r12
    mov     r12, rdi
    lea     rsi, [r12 + ha_quic_pth.challenge]
    mov     edx, 8
    call    ha_quic_random
    test    eax, eax
    jnz     .out
    mov     eax, [r12 + ha_quic_pth.flags]
    and     eax, ~(PF_EXPANDED | PF_EARLIER | PF_EARLIER_EXPANDED)
    or      eax, PF_CHALLENGING | PF_CHALLENGE_OWED
    mov     [r12 + ha_quic_pth.flags], eax
    imul    rcx, [rbx + ha_quic_conn.peer + httpasm_quic_params.max_ack_delay], 1000
    add     rcx, QP_INITIAL_PTO             ; an unknown path's PTO
    mov     [r12 + ha_quic_pth.challenge_gap], rcx
    push    rcx
    call    ha_quic_pto
    pop     rcx
    cmp     rax, rcx
    jae     .longer
    mov     rax, rcx
.longer:
    lea     rax, [rax + rax * 2]
    add     rax, [rbx + ha_quic_conn.now]
    mov     [r12 + ha_quic_pth.validate_end], rax
    xor     eax, eax
.out:
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ha_quic_path_switch - the active path becomes slot esi (the file's header): the RTT estimate starts
; again unless only the peer's port changed (9.4-2: a client's own move always resets it, 9.2); a new
; path not validated in full yet (its address and 1,200 octets) - its validation under way: every
; caller starts it before the switch - has the old one kept as the way back when that was (and
; challenged itself after the peer's apparent move: 9.3.3-4), any earlier way back dropped; a
; validated new path needs no way back: the old one goes - or, the server having
; moved to its preferred address, stays to drop newer packets that come to it (PF_ABANDONED:
; 9.6.2-4#1); the new path's ID into .dcid; MIGRATED told with edx's flags; the new path's DPLPMTUD
; starts when its BASE_PLPMTU holds.
;   In: rbx the connection, esi the slot, edx HTTPASM_QUIC_EF_* flags (EF_PEER: the peer moved).
;   Out: eax 0 or -HTTPASM_QUIC_INTERNAL_ERROR (a validation's random draw failed). Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_path_switch:function hidden (ha_quic_path_switch.end - ha_quic_path_switch)
align 16
ha_quic_path_switch:
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    mov     r14d, esi                       ; the new slot
    mov     ebp, edx                        ; the flags
    movzx   r15d, byte [rbx + ha_quic_conn.active]  ; the old one
    xor     eax, eax
    cmp     r14d, r15d
    je      .out
    QSLOT   r12, r14
    QSLOT   r13, r15
    ; ---- The RTT estimate and (5b) the congestion controller start again (9.4-2#1) - unless the peer
    ; moved its port alone (9.4-2#2: a NAT rebinding's usual mark).
    test    ebp, HTTPASM_QUIC_EF_PEER
    jz      .reset
    lea     rsi, [r12 + ha_quic_pth.addr + httpasm_quic_path.local]
    lea     rdi, [r13 + ha_quic_pth.addr + httpasm_quic_path.local]
    call    ha_quic_address_equal
    jne     .reset
    mov     eax, [r12 + ha_quic_pth.addr + httpasm_quic_path.remote]   ; family and port
    mov     ecx, [r13 + ha_quic_pth.addr + httpasm_quic_path.remote]
    cmp     ax, cx
    jne     .reset                          ; another family
    mov     eax, [r12 + ha_quic_pth.addr + httpasm_quic_path.remote + httpasm_quic_address.scope_id]
    cmp     eax, [r13 + ha_quic_pth.addr + httpasm_quic_path.remote + httpasm_quic_address.scope_id]
    jne     .reset
    movdqu  xmm0, [r12 + ha_quic_pth.addr + httpasm_quic_path.remote + httpasm_quic_address.address]
    movdqu  xmm1, [r13 + ha_quic_pth.addr + httpasm_quic_path.remote + httpasm_quic_address.address]
    pcmpeqb xmm0, xmm1
    pmovmskb eax, xmm0
    cmp     eax, 0xFFFF
    je      .estimated                      ; the port alone: the estimate kept
.reset:
    inc     dword [rbx + ha_quic_conn.path_gen]
    xor     eax, eax
    mov     [rbx + ha_quic_conn.rtt_flags], rax
    mov     [rbx + ha_quic_conn.latest_rtt], rax
    mov     [rbx + ha_quic_conn.smoothed_rtt], rax
    mov     [rbx + ha_quic_conn.rttvar], rax
    mov     [rbx + ha_quic_conn.min_rtt], rax
    ; (5b) The controller's initial values for the new path, its window sized by that path's PLPMTU
    ; (RFC 9002 B.3), and its ECN tested again (RFC 9000 13.4.2: "on active connection migration to a
    ; new path"); the old path's packets still in flight leave as they are acknowledged or lost, their
    ; generation the old one (9.4-1: they grow nothing and start no recovery here).
    mov     rdi, r12
    call    ha_quic_cc_start                ; (rax, rcx, rdx alone)
.estimated:
    ; Validated in full - its address and 1,200 octets (ha_quic_path_validated): a path whose second,
    ; expanded validation is still under way is no way back yet, nor a path to move to without one.
    mov     eax, [r12 + ha_quic_pth.flags]
    and     eax, PF_VALIDATED | PF_MTU_OK
    cmp     eax, PF_VALIDATED | PF_MTU_OK
    je      .validated
    ; ---- Not validated: the way back is the old path when it was validated (any earlier way back
    ; goes), else the one kept before; the new path validated, the old one challenged after the peer
    ; moved (9.3.3-4).
    or      dword [r12 + ha_quic_pth.flags], PF_MIGRATING
    mov     eax, [r13 + ha_quic_pth.flags]
    and     eax, PF_VALIDATED | PF_MTU_OK
    cmp     eax, PF_VALIDATED | PF_MTU_OK
    jne     .old_unvalidated
    mov     edi, r14d
    mov     esi, r15d
    call    ha_quic_path_drop_old           ; (any earlier way back, but neither of these)
    ; The old path becomes the way back. (It was validated in full, and such a path never holds
    ; PF_MIGRATING - ha_quic_path_validated clears it as the active path completes, and a migrating
    ; path stops being active only by a switch that lets it go or a revert that clears it - so the
    ; flag's clearing below keeps the way back's flags plain rather than changing an outcome.)
    or      dword [r13 + ha_quic_pth.flags], PF_OLD
    and     dword [r13 + ha_quic_pth.flags], ~PF_MIGRATING
    test    ebp, HTTPASM_QUIC_EF_PEER
    jz      .new_challenge
    test    dword [r13 + ha_quic_pth.flags], PF_CHALLENGING
    jnz     .new_challenge
    mov     rdi, r13
    call    ha_quic_path_validate
    test    eax, eax
    jnz     .out
    jmp     .new_challenge
.old_unvalidated:
    ; The old path was itself an unvalidated move: let it go (its ID retired unless shared). (It is
    ; never the way back here - the active path never holds PF_OLD, and only a path validated in full
    ; is ever made the way back - so the PF_OLD test keeps that rule should either change.)
    test    dword [r13 + ha_quic_pth.flags], PF_OLD
    jnz     .new_challenge
    movzx   eax, byte [r13 + ha_quic_pth.peer_id]
    mov     edx, r15d
    call    ha_quic_peer_release
    mov     dword [r13 + ha_quic_pth.flags], 0
.new_challenge:
    ; (the new path's own validation runs already: ha_quic_path_packet and httpasm_quic_migrate start
    ; it before they switch)
    jmp     .moved
.validated:
    ; ---- Validated already: no way back is needed - the new path itself may have been the way back
    ; (the peer's packets came back to it: 9.3.3), which it no longer is once active. (Nothing reads
    ; PF_OLD on the active path - ha_quic_path_slot and ha_quic_path_drop_old pass over the active
    ; slot, and ha_quic_path_failed looks for the way back only as an active path never validated in
    ; full fails - so the clearing keeps the flag meaning the way back alone, not an outcome.)
    and     dword [r12 + ha_quic_pth.flags], ~PF_OLD
    mov     edi, r14d
    mov     esi, r15d
    call    ha_quic_path_drop_old
    movzx   eax, byte [r13 + ha_quic_pth.peer_id]
    mov     edx, r15d
    call    ha_quic_peer_release
    ; The server moving to another local address of its own (its preferred one) keeps the address
    ; it left, to drop what comes there newer than the move (9.6.2-4#1); a client moving to the
    ; server's preferred address keeps the server's original one, to take what the server still
    ; sends from there until the client's first packet at the preferred address reaches it
    ; (9.6.2-2) - both send nothing there (PF_ABANDONED: no ID). Else the old path goes.
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jz      .client_old
    lea     rsi, [r12 + ha_quic_pth.addr + httpasm_quic_path.local]
    lea     rdi, [r13 + ha_quic_pth.addr + httpasm_quic_path.local]
    call    ha_quic_address_equal
    je      .old_gone
.abandon:
    mov     dword [r13 + ha_quic_pth.flags], PF_USED | PF_ABANDONED
    mov     byte [r13 + ha_quic_pth.peer_id], 0
    jmp     .moved
.client_old:
    test    ebp, HTTPASM_QUIC_EF_PREFERRED
    jnz     .abandon
.old_gone:
    mov     dword [r13 + ha_quic_pth.flags], 0
.moved:
    mov     [rbx + ha_quic_conn.active], r14b
    call    ha_quic_path_dcid
    or      ebp, HA_PATH_NEWS
    mov     [rbx + ha_quic_conn.path_news], ebp
    ; DPLPMTUD runs on the active path alone: the new one starts where its BASE_PLPMTU holds.
    mov     rdi, r12
    call    ha_quic_pmtu_start
    xor     eax, eax
.out:
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_path_drop_old - the way back (a PF_OLD slot other than edi and esi) let go: its ID
; retired unless shared, the slot freed - or, with answers to the peer's PATH_CHALLENGE frames still
; owed on it (the peer pokes the path we left: 9.3.3-4), kept as PF_LEAVING until they went
; (8.2.2-1#1; ha_quic_path_left frees it then). The retirement goes on the active path, after the
; answers in the same call: each call sends other paths' datagrams first.
;   In: rbx the connection, edi, esi slots to keep. Clobbers rax, rcx, rdx, r8, r9, r10.
; -----------------------------------------------------------------------------
align 16
ha_quic_path_drop_old:
    xor     r9d, r9d
.slot:
    cmp     r9d, edi
    je      .next
    cmp     r9d, esi
    je      .next
    QSLOT   r10, r9
    test    dword [r10 + ha_quic_pth.flags], PF_OLD
    jz      .next
    push    rdi
    push    rsi
    movzx   eax, byte [r10 + ha_quic_pth.peer_id]
    mov     edx, r9d
    call    ha_quic_peer_release
    pop     rsi
    pop     rdi
    QSLOT   r10, r9
    movzx   ecx, byte [rbx + ha_quic_conn.response_count]
.owed:
    test    ecx, ecx
    jz      .free
    dec     ecx
    mov     rax, rcx
    shl     rax, 4
    cmp     [rbx + ha_quic_conn.responses + rax + 8], r9
    jne     .owed
    mov     dword [r10 + ha_quic_pth.flags], PF_USED | PF_LEAVING   ; (its addresses, ID and PLPMTU kept)
    jmp     .next
.free:
    mov     dword [r10 + ha_quic_pth.flags], 0
.next:
    inc     r9d
    cmp     r9d, HTTPASM_QUIC_PATHS
    jb      .slot
    ret

; -----------------------------------------------------------------------------
; ha_quic_path_dcid - the active path's peer ID into .dcid (what every packet on it is sent to).
; A path with none (it waits for a NEW_CONNECTION_ID) leaves .dcid as it was: nothing is sent on it
; meanwhile (ha_quic_path_sendable).
;   In: rbx the connection. Clobbers rax, rcx, rsi, rdi.
; -----------------------------------------------------------------------------
global ha_quic_path_dcid:function hidden (ha_quic_path_dcid.end - ha_quic_path_dcid)
align 16
ha_quic_path_dcid:
    QPATH   rax
    movzx   eax, byte [rax + ha_quic_pth.peer_id]
    test    eax, eax
    jz      .done
    dec     eax
    imul    eax, eax, HA_QUIC_ID_SIZE
    lea     rsi, [rbx + ha_quic_conn.peer_ids + rax]
    movzx   ecx, byte [rsi + ha_quic_peerid.length]
    mov     [rbx + ha_quic_conn.dcid_length], cl
    add     rsi, ha_quic_peerid.cid
    lea     rdi, [rbx + ha_quic_conn.dcid]
    rep     movsb
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_paths_ids - after a NEW_CONNECTION_ID: each path whose ID was retired (a larger Retire
; Prior To) takes an unused one - the active path first, so it is never left without one while
; another path takes the last (5.1.2-5: the retired ID is not used again) - and each path that waited
; for one takes one; the active path's goes into .dcid.
;   In: rbx the connection. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_paths_ids:function hidden (ha_quic_paths_ids.end - ha_quic_paths_ids)
align 16
ha_quic_paths_ids:
    push    r12
    push    r13
    sub     rsp, 8
    movzx   edi, byte [rbx + ha_quic_conn.active]
    call    .renew
    xor     r13d, r13d
.slot:
    cmp     r13b, [rbx + ha_quic_conn.active]
    je      .next
    mov     edi, r13d
    call    .renew
.next:
    inc     r13d
    cmp     r13d, HTTPASM_QUIC_PATHS
    jb      .slot
    call    ha_quic_path_dcid
    add     rsp, 8
    pop     r13
    pop     r12
    ret

; .renew: slot edi's ID renewed when retired, taken when missing (a path in use only: not one failed,
; told, abandoned, or leaving - its last answers go with the ID it had). Clobbers the caller-saved
; registers, r12.
.renew:
    QSLOT   r12, rdi
    mov     eax, [r12 + ha_quic_pth.flags]
    and     eax, PF_USED | PF_TELL_FAILED | PF_ABANDONED | PF_LEAVING
    cmp     eax, PF_USED
    jne     .renewed
    movzx   eax, byte [r12 + ha_quic_pth.peer_id]
    test    eax, eax
    jz      .take
    dec     eax
    imul    eax, eax, HA_QUIC_ID_SIZE
    test    byte [rbx + ha_quic_conn.peer_ids + rax + ha_quic_peerid.flags], PI_RETIRE | PI_RETIRING
    jz      .renewed
.take:
    ; (a client's first path before the server's first packet has no ID in the table: .dcid is the
    ; original one, and no NEW_CONNECTION_ID can come yet)
    call    ha_quic_peer_take
    mov     [r12 + ha_quic_pth.peer_id], al
.renewed:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_challenge_in - a PATH_CHALLENGE (19.17): its answer owed on the path it came on (8.2.2-1#1,
; 8.2.2-2#1), once (8.2.2-4) - queued with the path's slot; with HA_QUIC_RESPONSES owed already, the
; oldest gives way (a peer challenging faster than we answer has the newer ones answered). One that
; came to the address a server left for its preferred one is not answered: that packet was older
; than the move (newer ones are dropped: 9.6.2-4), taken for its data alone, and nothing goes there.
;   In: rbx the connection (.rx_path set), rdx the frame (data: its 8 octets). Clobbers rax, rcx,
;   rdx, rsi, rdi.
; -----------------------------------------------------------------------------
global ha_quic_challenge_in:function hidden (ha_quic_challenge_in.end - ha_quic_challenge_in)
align 16
ha_quic_challenge_in:
    movzx   eax, byte [rbx + ha_quic_conn.rx_path]
    QSLOT   rcx, rax
    test    dword [rcx + ha_quic_pth.flags], PF_ABANDONED
    jnz     .done
    mov     rax, [rdx + httpasm_quic_frame.data]
    mov     rax, [rax]
    movzx   ecx, byte [rbx + ha_quic_conn.response_count]
    cmp     ecx, HA_QUIC_RESPONSES
    jb      .room
    lea     rdi, [rbx + ha_quic_conn.responses]
    lea     rsi, [rdi + 16]
    mov     ecx, 16 * (HA_QUIC_RESPONSES - 1)
    rep     movsb                           ; (the oldest out: the rest move down)
    mov     ecx, HA_QUIC_RESPONSES - 1
.room:
    shl     ecx, 4
    mov     [rbx + ha_quic_conn.responses + rcx], rax
    movzx   eax, byte [rbx + ha_quic_conn.rx_path]
    mov     [rbx + ha_quic_conn.responses + rcx + 8], rax
    shr     ecx, 4
    inc     ecx
    mov     [rbx + ha_quic_conn.response_count], cl
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_response_in - a PATH_RESPONSE (19.18): the path whose challenge it answers - the one sent
; last, or the one before it - is validated, whatever path it came on (8.2.2-2#2), its MTU with it
; when the answered challenge's own datagram reached 1,200 octets; one that answers no challenge of
; ours is ignored.
;   In: rbx the connection, rdx the frame. Out: eax 0 or -error (a next validation's random draw).
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_response_in:function hidden (ha_quic_response_in.end - ha_quic_response_in)
align 16
ha_quic_response_in:
    push    r12
    push    r13
    sub     rsp, 8
    mov     rax, [rdx + httpasm_quic_frame.data]
    mov     r13, [rax]                      ; its data
    xor     r12d, r12d
.slot:
    QSLOT   rdi, r12
    mov     eax, [rdi + ha_quic_pth.flags]
    and     eax, PF_USED | PF_CHALLENGING
    cmp     eax, PF_USED | PF_CHALLENGING
    jne     .next
    cmp     r13, [rdi + ha_quic_pth.challenge]
    je      .answered
    test    dword [rdi + ha_quic_pth.flags], PF_EARLIER
    jz      .next
    cmp     r13, [rdi + ha_quic_pth.challenge_earlier]
    jne     .next
    ; The earlier one answered: what its datagram proved is what counts (PF_EXPANDED is the
    ; validated path's MTU proof), not the later one's.
    mov     eax, [rdi + ha_quic_pth.flags]
    and     eax, ~PF_EXPANDED
    test    eax, PF_EARLIER_EXPANDED
    jz      .sized
    or      eax, PF_EXPANDED
.sized:
    mov     [rdi + ha_quic_pth.flags], eax
.answered:
    mov     esi, r12d
    call    ha_quic_path_validated
    jmp     .out
.next:
    inc     r12d
    cmp     r12d, HTTPASM_QUIC_PATHS
    jb      .slot
    xor     eax, eax
.out:
    add     rsp, 8
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_path_validated - a slot's validation answered (the file's header): its address validated
; (no amplification limit now), and at 1,200 octets when the answered challenge's datagram was that
; large; when it was not (an amplification limit held it smaller), a second validation in an expanded
; datagram follows (8.2.1-6, 8.2.3-2) and the path counts as validated only once that answers - a
; migration to it keeps its way back until then, and a path that cannot carry 1,200 octets fails as
; any other (14-2, 14.2-4#1: QUIC is not used there). The way back's poke (9.3.3) needs nothing more.
; Validated in full: PATH_VALIDATED told; a migration confirmed (its way back dropped, a server owing
; a new NEW_TOKEN: 9.3-7, DPLPMTUD starting); a server's path that a non-probing packet came on at
; another local address of ours becomes active (9.6.2-2); a client's preferred address becomes active
; (9.6.1-4#1, EF_PREFERRED).
;   In: rbx the connection, rdi the slot, esi its index. Out: eax 0 or -error (the second
;   validation's random draw, or a switch's). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_path_validated:
    push    r12
    push    r13
    sub     rsp, 8
    mov     r12, rdi
    mov     r13d, esi
    mov     eax, [r12 + ha_quic_pth.flags]
    and     eax, ~(PF_CHALLENGING | PF_CHALLENGE_OWED | PF_EARLIER | PF_EARLIER_EXPANDED)
    mov     ecx, eax
    and     ecx, PF_VALIDATED | PF_MTU_OK
    cmp     ecx, PF_VALIDATED | PF_MTU_OK
    je      .poked                          ; validated in full before: the way back's poke (9.3.3-4)
    or      eax, PF_VALIDATED
    test    eax, PF_EXPANDED
    jz      .flagged
    or      eax, PF_MTU_OK
.flagged:
    mov     [r12 + ha_quic_pth.flags], eax
    test    eax, PF_MTU_OK
    jnz     .usable
    mov     rdi, r12
    call    ha_quic_path_validate           ; (validated now: no limit, so this one is expanded)
    jmp     .out
.usable:
    or      dword [r12 + ha_quic_pth.flags], PF_TELL_OK
    cmp     r13b, [rbx + ha_quic_conn.active]
    jne     .alternate
    test    dword [r12 + ha_quic_pth.flags], PF_MIGRATING
    jz      .pmtu
    ; A migration confirmed: no way back needed; a server owes the client's new address a token.
    and     dword [r12 + ha_quic_pth.flags], ~PF_MIGRATING
    mov     edi, r13d
    mov     esi, r13d
    call    ha_quic_path_drop_old
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jz      .pmtu
    mov     rax, [rbx + ha_quic_conn.config]
    cmp     qword [rax + httpasm_quic_config.token_key], 0
    je      .pmtu
    or      dword [rbx + ha_quic_conn.flags], QF_TOKEN_OWED
.pmtu:
    mov     rdi, r12
    call    ha_quic_pmtu_start
    jmp     .done
.alternate:
    test    dword [r12 + ha_quic_pth.flags], PF_NONPROBING
    jz      .preferred
    mov     esi, r13d
    mov     edx, HTTPASM_QUIC_EF_PEER
    call    ha_quic_path_switch
    jmp     .out
.preferred:
    test    dword [r12 + ha_quic_pth.flags], PF_PREFERRED
    jz      .done
    ; Acting on the server's preferred address frees the client of its disable_active_migration,
    ; which binds the handshake's address alone (18.2-4.30.1).
    and     dword [rbx + ha_quic_conn.flags], ~QF_NO_MIGRATION
    mov     esi, r13d
    mov     edx, HTTPASM_QUIC_EF_PREFERRED
    call    ha_quic_path_switch
    jmp     .out
.poked:
    ; The poke answered: the path stays as it was (the way back, or active again), nothing told.
    mov     [r12 + ha_quic_pth.flags], eax
.done:
    xor     eax, eax
.out:
    add     rsp, 8
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ha_quic_path_failed - a slot's validation abandoned, its time out (8.2.4): a path validated in full
; before - the way back poked after the peer's apparent move (9.3.3-4), active again or not - changes
; nothing (a lost answer to the poke must not end a connection the path still carries); a migrated
; path goes back to the way back (9.3.2-2, MIGRATED with EF_REVERTED) - with none kept, the connection
; ends silently (9.3.2-3#1: drained, no CONNECTION_CLOSE, CLOSED with NO_VIABLE_PATH; a migrating
; active path always has a way back - the first move leaves the validated path it left as one, a move
; from a migrating path keeps it, and nothing frees it while the active path validates - so this
; stays a guard) - and any other path is let go (a client's preferred address: the client stays,
; 9.6.1-4#2); a failed path's PATH_VALIDATED has EF_FAILED and its slot is freed once told, its ID
; retired unless shared. A path validated without its MTU whose expanded validation failed cannot
; carry 1,200 octets (14-2, 14.2-4#1): it fails the same way.
;   In: rbx the connection, rdi the slot, esi its index. Out: eax 0 (nothing in it draws or fails
;   today; its caller keeps the -error contract for a failure loss detection may add). Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_path_failed:
    push    r12
    push    r13
    sub     rsp, 8
    mov     r12, rdi
    mov     r13d, esi
    mov     eax, [r12 + ha_quic_pth.flags]
    and     eax, ~(PF_CHALLENGING | PF_CHALLENGE_OWED | PF_EARLIER | PF_EARLIER_EXPANDED)
    mov     [r12 + ha_quic_pth.flags], eax
    and     eax, PF_VALIDATED | PF_MTU_OK
    cmp     eax, PF_VALIDATED | PF_MTU_OK
    je      .done                           ; a poke of a path validated in full: nothing changes
    cmp     r13b, [rbx + ha_quic_conn.active]
    jne     .let_go
    ; The active path: back to the way back, or - none - the end.
    xor     eax, eax
.old:
    QSLOT   rdi, rax
    test    dword [rdi + ha_quic_pth.flags], PF_OLD
    jnz     .revert
    inc     eax
    cmp     eax, HTTPASM_QUIC_PATHS
    jb      .old
    mov     esi, HTTPASM_QUIC_NO_VIABLE_PATH
    xor     edx, edx
    xor     ecx, ecx
    xor     r8d, r8d
    xor     r9d, r9d
    call    ha_quic_drain
    jmp     .done
.revert:
    ; The failed path is told and let go; the way back, validated, becomes active - its PF_OLD cleared,
    ; the active path being no way back (nothing reads the flag there: see ha_quic_path_switch's
    ; .validated; ha_quic_path_switch_back drops no way back of its own).
    and     dword [rdi + ha_quic_pth.flags], ~PF_OLD
    or      dword [r12 + ha_quic_pth.flags], PF_TELL_FAILED
    and     dword [r12 + ha_quic_pth.flags], ~PF_MIGRATING
    mov     esi, eax
    mov     edx, HTTPASM_QUIC_EF_REVERTED
    call    ha_quic_path_switch_back
    jmp     .out
.let_go:
    movzx   eax, byte [r12 + ha_quic_pth.peer_id]
    mov     edx, r13d
    call    ha_quic_peer_release
    mov     byte [r12 + ha_quic_pth.peer_id], 0
    or      dword [r12 + ha_quic_pth.flags], PF_TELL_FAILED
.done:
    xor     eax, eax
.out:
    add     rsp, 8
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ha_quic_path_switch_back - a failed migration's return to the way back (slot esi, validated): the
; RTT estimate and (5b) the congestion controller start again (the failed path's samples and window
; were its own), the failed active path's ID
; retired unless shared (its slot stays until its PATH_VALIDATED is told), the way back active,
; MIGRATED told with edx's flags, DPLPMTUD restarting there.
;   In: rbx the connection, esi the slot, edx the flags. Out: eax 0. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_path_switch_back:
    push    r12
    push    r13
    push    r14
    mov     r13d, esi
    mov     r14d, edx
    inc     dword [rbx + ha_quic_conn.path_gen]
    xor     eax, eax
    mov     [rbx + ha_quic_conn.rtt_flags], rax
    mov     [rbx + ha_quic_conn.latest_rtt], rax
    mov     [rbx + ha_quic_conn.smoothed_rtt], rax
    mov     [rbx + ha_quic_conn.rttvar], rax
    mov     [rbx + ha_quic_conn.min_rtt], rax
    QPATH   r12
    ; The failed path's ID released - its slot's .peer_id cleared first, though ha_quic_peer_release
    ; passes over the slot it is given anyway: the slot waits to be told (PATH_VALIDATED, EF_FAILED),
    ; and a release by a path that shared the ID in that time must not count it among the ID's users.
    movzx   eax, byte [r12 + ha_quic_pth.peer_id]
    movzx   edx, byte [rbx + ha_quic_conn.active]
    mov     byte [r12 + ha_quic_pth.peer_id], 0     ; (released first: the way back may share it)
    call    ha_quic_peer_release
    mov     [rbx + ha_quic_conn.active], r13b
    ; (5b) The controller starts again too, for the way back (its window sized by that path's PLPMTU),
    ; its ECN tested again: the failed path's state was the failed path's.
    QPATH   rdi
    call    ha_quic_cc_start
    call    ha_quic_path_dcid
    or      r14d, HA_PATH_NEWS
    mov     [rbx + ha_quic_conn.path_news], r14d
    QSLOT   rdi, r13
    call    ha_quic_pmtu_start
    xor     eax, eax
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ha_quic_paths_expire - the paths' timers due at now: a validation abandoned past its end, a
; PATH_CHALLENGE owed again past its time, with new data (the next wait twice as long); the active
; path's DPLPMTUD probe failed past its PROBE_TIMER, and SEARCH_COMPLETE's PMTU_RAISE_TIMER starting a
; new search.
;   In: rbx the connection (.now set). Out: eax 0 or -error (a challenge's random draw failed).
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_paths_expire:function hidden (ha_quic_paths_expire.end - ha_quic_paths_expire)
align 16
ha_quic_paths_expire:
    push    r12
    push    r13
    sub     rsp, 8
    xor     r13d, r13d
.slot:
    QSLOT   r12, r13
    mov     eax, [r12 + ha_quic_pth.flags]
    and     eax, PF_USED | PF_CHALLENGING
    cmp     eax, PF_USED | PF_CHALLENGING
    jne     .next
    mov     rax, [rbx + ha_quic_conn.now]
    cmp     rax, [r12 + ha_quic_pth.validate_end]
    jb      .again
    mov     rdi, r12
    mov     esi, r13d
    call    ha_quic_path_failed
    test    eax, eax
    jnz     .out
    jmp     .next
.again:
    test    dword [r12 + ha_quic_pth.flags], PF_CHALLENGE_OWED
    jnz     .next
    cmp     rax, [r12 + ha_quic_pth.challenge_at]
    jb      .next
    mov     rdi, r12
    call    ha_quic_challenge_again
    test    eax, eax
    jnz     .out
.next:
    inc     r13d
    cmp     r13d, HTTPASM_QUIC_PATHS
    jb      .slot
    ; DPLPMTUD on the active path.
    QPATH   r12
    mov     rax, [rbx + ha_quic_conn.now]
    cmp     byte [r12 + ha_quic_pth.mtu_state], MS_COMPLETE
    je      .raise
    cmp     byte [r12 + ha_quic_pth.mtu_state], MS_SEARCHING
    jne     .done
    cmp     dword [r12 + ha_quic_pth.probed], 0
    je      .done                           ; no probe in flight
    cmp     rax, [r12 + ha_quic_pth.probe_at]
    jb      .done
    ; The probe failed: its size and above are taken as too large (a lost probe the next search
    ; tries again); three in a row, or nothing left worth a probe, end the search.
    mov     eax, [r12 + ha_quic_pth.probed]
    dec     eax
    mov     [r12 + ha_quic_pth.mtu_hi], eax
    mov     dword [r12 + ha_quic_pth.probed], 0
    inc     byte [r12 + ha_quic_pth.probe_count]
    cmp     byte [r12 + ha_quic_pth.probe_count], HA_QUIC_MAX_PROBES
    jae     .complete
    mov     eax, [r12 + ha_quic_pth.mtu_hi]
    sub     eax, [r12 + ha_quic_pth.mtu]
    cmp     eax, HA_QUIC_PMTU_STEP
    jl      .complete
    mov     rax, [rbx + ha_quic_conn.now]
    mov     [r12 + ha_quic_pth.probe_at], rax       ; the next probe: as soon as it may go
    jmp     .done
.complete:
    mov     rdi, r12
    call    ha_quic_pmtu_complete
    jmp     .done
.raise:
    cmp     rax, [r12 + ha_quic_pth.probe_at]
    jb      .done
    mov     rdi, r12
    mov     byte [r12 + ha_quic_pth.mtu_state], MS_DISABLED
    call    ha_quic_pmtu_start              ; (a new search, from the PLPMTU it has)
.done:
    xor     eax, eax
.out:
    add     rsp, 8
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_challenge_again - a slot's PATH_CHALLENGE owed again, with new data (8.2.1-4: every frame's
; data its own, so an answer tells which datagram - and so which size - it answers): the one sent
; last becomes the earlier one, still answerable, with whether its datagram reached 1,200 octets; the
; one before that is forgotten (its answer is ignored, the validation goes on).
;   In: rbx the connection, rdi the slot (its challenge sent: not owed). Out: eax 0 or
;   -HTTPASM_QUIC_INTERNAL_ERROR (the random source failed; the connection ends). Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_challenge_again:
    push    r12
    mov     r12, rdi
    mov     rax, [r12 + ha_quic_pth.challenge]
    mov     [r12 + ha_quic_pth.challenge_earlier], rax
    mov     eax, [r12 + ha_quic_pth.flags]
    and     eax, ~(PF_EXPANDED | PF_EARLIER_EXPANDED)
    test    dword [r12 + ha_quic_pth.flags], PF_EXPANDED
    jz      .earlier
    or      eax, PF_EARLIER_EXPANDED
.earlier:
    or      eax, PF_EARLIER | PF_CHALLENGE_OWED
    mov     [r12 + ha_quic_pth.flags], eax
    lea     rsi, [r12 + ha_quic_pth.challenge]
    mov     edx, 8
    call    ha_quic_random                  ; (rsp 16-aligned here: one push after the call)
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ha_quic_paths_deadline - the paths' earliest timer: each validation's next PATH_CHALLENGE (when not
; owed already) and its end; the active path's probe in flight (its PROBE_TIMER) or SEARCH_COMPLETE's
; PMTU_RAISE_TIMER. A probe that may go now is no timer: the next send takes it.
;   In: rdi the connection. Out: rax the time, or UINT64_MAX. Clobbers rcx, rdx, r8.
; -----------------------------------------------------------------------------
global ha_quic_paths_deadline:function hidden (ha_quic_paths_deadline.end - ha_quic_paths_deadline)
align 16
ha_quic_paths_deadline:
    mov     rax, -1
    xor     ecx, ecx
.slot:
    imul    r8d, ecx, HA_QUIC_PATH_SIZE
    lea     r8, [rdi + ha_quic_conn.paths + r8]
    mov     edx, [r8 + ha_quic_pth.flags]
    and     edx, PF_USED | PF_CHALLENGING
    cmp     edx, PF_USED | PF_CHALLENGING
    jne     .next
    mov     rdx, [r8 + ha_quic_pth.validate_end]
    cmp     rdx, rax
    cmovb   rax, rdx
    test    dword [r8 + ha_quic_pth.flags], PF_CHALLENGE_OWED
    jnz     .next
    mov     rdx, [r8 + ha_quic_pth.challenge_at]
    cmp     rdx, rax
    cmovb   rax, rdx
.next:
    inc     ecx
    cmp     ecx, HTTPASM_QUIC_PATHS
    jb      .slot
    movzx   ecx, byte [rdi + ha_quic_conn.active]
    imul    r8d, ecx, HA_QUIC_PATH_SIZE
    lea     r8, [rdi + ha_quic_conn.paths + r8]
    cmp     byte [r8 + ha_quic_pth.mtu_state], MS_COMPLETE
    je      .timer
    cmp     byte [r8 + ha_quic_pth.mtu_state], MS_SEARCHING
    jne     .done
    cmp     dword [r8 + ha_quic_pth.probed], 0
    je      .done
.timer:
    mov     rdx, [r8 + ha_quic_pth.probe_at]
    cmp     rdx, rax
    cmovb   rax, rdx
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_paths_report - the report pass's paths (quic_stream.asm's ha_quic_report calls it): MIGRATED
; when the active path changed (the latest move's flags; its data the active path), then each
; slot's PATH_VALIDATED (EF_FAILED for a failure, whose slot is then freed - its addresses stay the
; event's data until the next call, since no call takes a slot before that). Stops at the first event
; that finds no room.
;   In: rbx the connection. Out: CF set when the array filled. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_paths_report:function hidden (ha_quic_paths_report.end - ha_quic_paths_report)
align 16
ha_quic_paths_report:
    push    r12
    push    r13
    sub     rsp, 8
    mov     edx, [rbx + ha_quic_conn.path_news]
    test    edx, HA_PATH_NEWS
    jz      .slots
    and     edx, 0xFFFF
    QPATH   r9
    mov     esi, HTTPASM_QUIC_EVENT_MIGRATED
    xor     ecx, ecx
    xor     r8d, r8d
    push    httpasm_quic_path_size
    call    ha_quic_event_data
    pop     rax
    jc      .out
    mov     dword [rbx + ha_quic_conn.path_news], 0
.slots:
    xor     r13d, r13d
.slot:
    QSLOT   r12, r13
    test    dword [r12 + ha_quic_pth.flags], PF_TELL_OK | PF_TELL_FAILED
    jz      .next
    xor     edx, edx
    test    dword [r12 + ha_quic_pth.flags], PF_TELL_FAILED
    jz      .flags
    mov     edx, HTTPASM_QUIC_EF_FAILED
.flags:
    mov     esi, HTTPASM_QUIC_EVENT_PATH_VALIDATED
    xor     ecx, ecx
    xor     r8d, r8d
    lea     r9, [r12 + ha_quic_pth.addr]
    push    httpasm_quic_path_size
    call    ha_quic_event_data
    pop     rax
    jc      .out
    test    dword [r12 + ha_quic_pth.flags], PF_TELL_FAILED
    jz      .told
    mov     dword [r12 + ha_quic_pth.flags], 0      ; failed and told: the slot is free
    jmp     .next
.told:
    and     dword [r12 + ha_quic_pth.flags], ~PF_TELL_OK
.next:
    inc     r13d
    cmp     r13d, HTTPASM_QUIC_PATHS
    jb      .slot
    clc
.out:
    lea     rsp, [rsp + 8]                  ; (lea keeps CF, the answer: an add would clear it, and the
                                            ; report pass would go on past a full array)
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_paths_pending - whether path events wait to be told (httpasm_quic_deadline answers 0).
;   In: rdi the connection. Out: eax 1 or 0. Clobbers rcx, rdx.
; -----------------------------------------------------------------------------
global ha_quic_paths_pending:function hidden (ha_quic_paths_pending.end - ha_quic_paths_pending)
align 16
ha_quic_paths_pending:
    mov     eax, 1
    test    dword [rdi + ha_quic_conn.path_news], HA_PATH_NEWS
    jnz     .done
    lea     rcx, [rdi + ha_quic_conn.paths]
    mov     edx, HTTPASM_QUIC_PATHS
.slot:
    test    dword [rcx + ha_quic_pth.flags], PF_TELL_OK | PF_TELL_FAILED
    jnz     .done
    add     rcx, HA_QUIC_PATH_SIZE
    dec     edx
    jnz     .slot
    xor     eax, eax
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_path_wants - whether a slot has path frames owed: an answer to a PATH_CHALLENGE that came on
; it, or its own PATH_CHALLENGE. A path with no ID of the peer's sends nothing.
;   In: rbx the connection, edi the slot. Out: eax 1 or 0. Clobbers rcx, rdx.
; -----------------------------------------------------------------------------
global ha_quic_path_wants:function hidden (ha_quic_path_wants.end - ha_quic_path_wants)
align 16
ha_quic_path_wants:
    QSLOT   rcx, rdi
    xor     eax, eax
    test    dword [rcx + ha_quic_pth.flags], PF_CHALLENGE_OWED
    jnz     .yes
    movzx   edx, byte [rbx + ha_quic_conn.response_count]
.response:
    test    edx, edx
    jz      .done
    dec     edx
    mov     rcx, rdx
    shl     rcx, 4
    cmp     [rbx + ha_quic_conn.responses + rcx + 8], rdi
    jne     .response
.yes:
    mov     eax, 1
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_path_frames - a packet's path frames for a slot (a 1-RTT packet: the active path's after its
; ACK, or another path's alone): every PATH_RESPONSE owed on it, oldest first (each answered once:
; 8.2.2-4), then its PATH_CHALLENGE when owed (sent again later: .challenge_at, the wait doubling) -
; each whole or left for the next packet. On the active path an answer brings a PING, so the packet
; is non-probing (9.3.3-5). esi's bit 8 says the datagram reaches 1,200 octets: a challenge in it
; validates the MTU too (PF_EXPANDED; else a second validation follows: 8.2.1-6).
;   In: rbx the connection, rdi the cursor, r13 the end, esi the slot | (1 << 8 when the datagram is
;   expanded). Out: rdi past what was written; eax 1 when anything was. Clobbers rax, rcx, rdx, rsi,
;   r8, r9, r10, r11.
; -----------------------------------------------------------------------------
global ha_quic_path_frames:function hidden (ha_quic_path_frames.end - ha_quic_path_frames)
align 16
ha_quic_path_frames:
    movzx   r8d, sil                        ; the slot
    mov     r11d, esi                       ; (bit 8: expanded)
    xor     r9d, r9d                        ; written
    xor     r10d, r10d                      ; the queue's read index
    xor     edx, edx                        ; its write index (answered entries leave it)
.response:
    cmp     r10b, [rbx + ha_quic_conn.response_count]
    jae     .responded
    mov     rcx, r10
    shl     rcx, 4
    cmp     [rbx + ha_quic_conn.responses + rcx + 8], r8
    jne     .keep
    lea     rax, [rdi + 9]
    cmp     rax, r13
    ja      .keep                           ; no room: it waits for the next packet
    mov     byte [rdi], HTTPASM_QUIC_FRAME_PATH_RESPONSE
    mov     rax, [rbx + ha_quic_conn.responses + rcx]
    mov     [rdi + 1], rax
    add     rdi, 9
    or      r9d, 1
    inc     r10d
    jmp     .response
.keep:
    mov     rax, [rbx + ha_quic_conn.responses + rcx]
    mov     rsi, [rbx + ha_quic_conn.responses + rcx + 8]
    mov     rcx, rdx
    shl     rcx, 4
    mov     [rbx + ha_quic_conn.responses + rcx], rax
    mov     [rbx + ha_quic_conn.responses + rcx + 8], rsi
    inc     edx
    inc     r10d
    jmp     .response
.responded:
    mov     [rbx + ha_quic_conn.response_count], dl
    ; An answer on the active path: a PING too, so the reply is no probing packet (9.3.3-5).
    test    r9d, r9d
    jz      .challenge
    cmp     r8b, [rbx + ha_quic_conn.active]
    jne     .challenge
    cmp     rdi, r13
    jae     .challenge
    mov     byte [rdi], HTTPASM_QUIC_FRAME_PING
    inc     rdi
.challenge:
    imul    r10d, r8d, HA_QUIC_PATH_SIZE
    lea     r10, [rbx + ha_quic_conn.paths + r10]
    test    dword [r10 + ha_quic_pth.flags], PF_CHALLENGE_OWED
    jz      .done
    lea     rax, [rdi + 9]
    cmp     rax, r13
    ja      .done
    mov     byte [rdi], HTTPASM_QUIC_FRAME_PATH_CHALLENGE
    mov     rax, [r10 + ha_quic_pth.challenge]
    mov     [rdi + 1], rax
    add     rdi, 9
    or      r9d, 1
    and     dword [r10 + ha_quic_pth.flags], ~PF_CHALLENGE_OWED
    test    r11d, 1 << 8
    jz      .timed
    or      dword [r10 + ha_quic_pth.flags], PF_EXPANDED
.timed:
    mov     rax, [r10 + ha_quic_pth.challenge_gap]
    mov     rcx, rax
    add     rax, [rbx + ha_quic_conn.now]
    mov     [r10 + ha_quic_pth.challenge_at], rax
    add     rcx, rcx
    mov     [r10 + ha_quic_pth.challenge_gap], rcx
.done:
    mov     eax, r9d
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_path_room - how many octets a slot's next datagram may hold: its PLPMTU, and - a path the
; peer's datagrams made, not validated yet - what is left of three times what came on it (8.1-4#1,
; 9.3.1).
;   In: rbx the connection, edi the slot. Out: rax the octets (0: nothing may go). Clobbers rcx.
; -----------------------------------------------------------------------------
global ha_quic_path_room:function hidden (ha_quic_path_room.end - ha_quic_path_room)
align 16
ha_quic_path_room:
    QSLOT   rcx, rdi
    mov     eax, [rcx + ha_quic_pth.mtu]
    test    dword [rcx + ha_quic_pth.flags], PF_VALIDATED
    jnz     .done
    test    dword [rcx + ha_quic_pth.flags], PF_INBOUND
    jz      .done
    push    rdx
    mov     rdx, [rcx + ha_quic_pth.received]
    lea     rdx, [rdx + rdx * 2]
    sub     rdx, [rcx + ha_quic_pth.sent]
    jbe     .spent
    cmp     rdx, rax
    jae     .limited
    mov     rax, rdx
.limited:
    pop     rdx
    ret
.spent:
    xor     eax, eax
    pop     rdx
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_path_sent - a datagram went on a slot: counted while the slot is limited (a path the peer
; made, not validated), and its peer ID marked as sent with (its token now a reset's: 10.3.1-3).
;   In: rbx the connection, edi the slot, rsi the datagram's octets. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
global ha_quic_path_sent:function hidden (ha_quic_path_sent.end - ha_quic_path_sent)
align 16
ha_quic_path_sent:
    QSLOT   rcx, rdi
    mov     eax, [rcx + ha_quic_pth.flags]
    and     eax, PF_INBOUND | PF_VALIDATED
    cmp     eax, PF_INBOUND
    jne     .peer
    add     [rcx + ha_quic_pth.sent], rsi
.peer:
    movzx   eax, byte [rcx + ha_quic_pth.peer_id]
    test    eax, eax
    jz      .done
    dec     eax
    imul    eax, eax, HA_QUIC_ID_SIZE
    or      byte [rbx + ha_quic_conn.peer_ids + rax + ha_quic_peerid.flags], PI_SENT
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_path_left - after a datagram went on a path other than the active one: a path let go with
; answers owed (PF_LEAVING) is freed once none is left (its ID was released when it was let go).
;   In: rbx the connection, edi the slot. Clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
global ha_quic_path_left:function hidden (ha_quic_path_left.end - ha_quic_path_left)
align 16
ha_quic_path_left:
    imul    eax, edi, HA_QUIC_PATH_SIZE
    test    dword [rbx + ha_quic_conn.paths + rax + ha_quic_pth.flags], PF_LEAVING
    jz      .done
    push    rax
    call    ha_quic_path_wants              ; (edi kept; clobbers rcx, rdx)
    pop     rcx
    test    eax, eax
    jnz     .done                           ; (more answers than one packet held: the next call's)
    mov     dword [rbx + ha_quic_conn.paths + rcx + ha_quic_pth.flags], 0
    mov     byte [rbx + ha_quic_conn.paths + rcx + ha_quic_pth.peer_id], 0
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_path_sendable - whether a slot can carry packets now: in use, not failed or abandoned, and -
; once the handshake is confirmed - with an ID of the peer's (a path without one waits for a
; NEW_CONNECTION_ID: 9.3-2; before confirmation the active path sends to .dcid as the handshake set
; it).
;   In: rbx the connection, edi the slot. Out: eax 1 or 0. Clobbers rcx.
; -----------------------------------------------------------------------------
global ha_quic_path_sendable:function hidden (ha_quic_path_sendable.end - ha_quic_path_sendable)
align 16
ha_quic_path_sendable:
    QSLOT   rcx, rdi
    xor     eax, eax
    test    dword [rcx + ha_quic_pth.flags], PF_TELL_FAILED | PF_ABANDONED
    jnz     .done
    test    dword [rcx + ha_quic_pth.flags], PF_USED
    jz      .done
    cmp     byte [rcx + ha_quic_pth.peer_id], 0
    jne     .yes
    test    dword [rbx + ha_quic_conn.flags], QF_CONFIRMED
    jnz     .done
    cmp     dil, [rbx + ha_quic_conn.active]
    jne     .done
.yes:
    mov     eax, 1
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_path_dest - where a slot's packets go: the peer ID's octets and length (the active path's
; .dcid, which equals its ID's once the handshake gave one, and before that is the handshake's).
;   In: rbx the connection, edi the slot. Out: rsi the ID, ecx its octets. Clobbers rax.
; -----------------------------------------------------------------------------
global ha_quic_path_dest:function hidden (ha_quic_path_dest.end - ha_quic_path_dest)
align 16
ha_quic_path_dest:
    cmp     dil, [rbx + ha_quic_conn.active]
    je      .active
    imul    eax, edi, HA_QUIC_PATH_SIZE
    movzx   eax, byte [rbx + ha_quic_conn.paths + rax + ha_quic_pth.peer_id]
    dec     eax                             ; (sendable: it has one)
    imul    eax, eax, HA_QUIC_ID_SIZE
    lea     rsi, [rbx + ha_quic_conn.peer_ids + rax + ha_quic_peerid.cid]
    movzx   ecx, byte [rbx + ha_quic_conn.peer_ids + rax + ha_quic_peerid.length]
    ret
.active:
    lea     rsi, [rbx + ha_quic_conn.dcid]
    movzx   ecx, byte [rbx + ha_quic_conn.dcid_length]
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_path_label - a slot's IPv6 flow label for its current peer ID (RFC 9000 9.7, RFC 6437):
; the first octets of HMAC-SHA-256 of the ID under the connection's .flow_key, 20 bits, never 0 -
; remade when the slot's ID changed since (.label_for), so a new ID - a new path - gives a label
; unrelated to the last (9.7-2). 0 for an IPv4 path.
;   In: rbx the connection, edi the slot. Out: eax the label. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_path_label:function hidden (ha_quic_path_label.end - ha_quic_path_label)
align 16
ha_quic_path_label:
    push    r12
    push    r13
    sub     rsp, 24                         ; the MAC's first 16 octets
    mov     r13d, edi
    QSLOT   r12, r13
    xor     eax, eax
    cmp     word [r12 + ha_quic_pth.addr + httpasm_quic_path.remote + httpasm_quic_address.family], 10
    jne     .out                            ; IPv4: no label
    movzx   eax, byte [r12 + ha_quic_pth.peer_id]
    inc     eax
    cmp     al, [r12 + ha_quic_pth.label_for]
    je      .kept
    mov     [r12 + ha_quic_pth.label_for], al
    mov     edi, r13d
    call    ha_quic_path_dest
    mov     rdx, rsi
    lea     rdi, [rbx + ha_quic_conn.flow_key]
    mov     esi, 16
    mov     r8, rsp
    call    httpasm_quic_reset_token        ; (HMAC-SHA-256 under the key, its first 16 octets)
    mov     eax, [rsp]
    and     eax, 0xFFFFF
    jnz     .labelled
    inc     eax                             ; (0 means "no label": never that)
.labelled:
    mov     [r12 + ha_quic_pth.flow_label], eax
.kept:
    mov     eax, [r12 + ha_quic_pth.flow_label]
.out:
    add     rsp, 24
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_pmtu_max - a slot's MAX_PLPMTU: the configured link MTU less the IP and UDP headers (IPv4's
; 28, IPv6's 48), no more than the peer's max_udp_payload_size once known (1,200 before: 14.2), and
; 1,200 at least (config_init keeps the MTU at 1,280 or more).
;   In: rbx the connection, rdi the slot. Out: eax the octets. Clobbers rcx.
; -----------------------------------------------------------------------------
align 16
ha_quic_pmtu_max:
    mov     rcx, [rbx + ha_quic_conn.config]
    mov     eax, [rcx + httpasm_quic_config.mtu]
    sub     eax, QP_IPV6_HEADERS
    cmp     word [rdi + ha_quic_pth.addr + httpasm_quic_path.remote + httpasm_quic_address.family], 2
    jne     .peer
    add     eax, QP_IPV6_HEADERS - QP_IPV4_HEADERS
.peer:
    mov     ecx, HTTPASM_QUIC_MIN_DATAGRAM
    test    dword [rbx + ha_quic_conn.flags], QF_PEER_PARAMS
    jz      .capped
    mov     rcx, [rbx + ha_quic_conn.peer + httpasm_quic_params.max_udp_payload_size]
.capped:
    cmp     rax, rcx
    jbe     .floor
    mov     eax, ecx                        ; (the peer's: 1,200 at least, by its reader)
.floor:
    cmp     eax, HTTPASM_QUIC_MIN_DATAGRAM
    jae     .done
    mov     eax, HTTPASM_QUIC_MIN_DATAGRAM
.done:
    ret

; -----------------------------------------------------------------------------
; ha_quic_pmtu_start - DPLPMTUD on a slot that is (or becomes) the active path, once the handshake
; completed (14.3.1) and its BASE_PLPMTU holds (PF_MTU_OK): SEARCHING toward MAX_PLPMTU, the first
; probe due now - or SEARCH_COMPLETE at once when the PLPMTU is within a step of it already (a link
; MTU of 1,228 on IPv4: nothing to search, and no timer). A slot not ready stays as it is.
;   In: rbx the connection, rdi the slot. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
global ha_quic_pmtu_start:function hidden (ha_quic_pmtu_start.end - ha_quic_pmtu_start)
align 16
ha_quic_pmtu_start:
    test    dword [rbx + ha_quic_conn.flags], QF_COMPLETE
    jz      .done
    test    dword [rdi + ha_quic_pth.flags], PF_MTU_OK
    jz      .done
    cmp     byte [rdi + ha_quic_pth.mtu_state], MS_DISABLED
    jne     .done                           ; (searching or complete already)
    call    ha_quic_pmtu_max
    mov     [rdi + ha_quic_pth.mtu_max], eax
    mov     [rdi + ha_quic_pth.mtu_hi], eax
    mov     byte [rdi + ha_quic_pth.probe_count], 0
    mov     dword [rdi + ha_quic_pth.probed], 0
    sub     eax, [rdi + ha_quic_pth.mtu]
    cmp     eax, HA_QUIC_PMTU_STEP
    jl      ha_quic_pmtu_complete
    mov     rcx, [rbx + ha_quic_conn.now]
    mov     [rdi + ha_quic_pth.probe_at], rcx
    mov     byte [rdi + ha_quic_pth.mtu_state], MS_SEARCHING
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_pmtu_complete - a slot's search ends (SEARCH_COMPLETE): its PMTU_RAISE_TIMER (600 s: RFC
; 8899 5.1.1) set when MAX_PLPMTU lies a step or more above the PLPMTU - a later search may find
; what this one did not - else none (UINT64_MAX: the PLPMTU is as large as it can be).
;   In: rbx the connection, rdi the slot. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
align 16
ha_quic_pmtu_complete:
    mov     byte [rdi + ha_quic_pth.mtu_state], MS_COMPLETE
    mov     rcx, -1
    mov     eax, [rdi + ha_quic_pth.mtu_max]
    sub     eax, [rdi + ha_quic_pth.mtu]
    cmp     eax, HA_QUIC_PMTU_STEP
    jl      .timed
    mov     rcx, [rbx + ha_quic_conn.now]
    add     rcx, HA_QUIC_RAISE_TIME
.timed:
    mov     [rdi + ha_quic_pth.probe_at], rcx
    ret

; -----------------------------------------------------------------------------
; ha_quic_pmtu_due - the size of the DPLPMTUD probe the active path may send now, or 0: SEARCHING, no
; probe in flight, its time come, and data sent since the last probe (an idle connection probes
; nothing: RFC8899-4.3-6#1). The size: MAX_PLPMTU while no probe of this search failed (the common
; path carries the link's MTU), else the middle of what is left; a range under HA_QUIC_PMTU_STEP ends
; the search here (SEARCH_COMPLETE).
;   In: rbx the connection. Out: eax the size or 0. Clobbers rcx, rdx.
; -----------------------------------------------------------------------------
global ha_quic_pmtu_due:function hidden (ha_quic_pmtu_due.end - ha_quic_pmtu_due)
align 16
ha_quic_pmtu_due:
    QPATH   rcx
    xor     eax, eax
    cmp     byte [rcx + ha_quic_pth.mtu_state], MS_SEARCHING
    jne     .done
    cmp     dword [rcx + ha_quic_pth.probed], 0
    jne     .done
    mov     rdx, [rbx + ha_quic_conn.now]
    cmp     rdx, [rcx + ha_quic_pth.probe_at]
    jb      .done
    cmp     byte [rbx + ha_quic_conn.pmtu_data], 0
    je      .done
    mov     eax, [rcx + ha_quic_pth.mtu_hi]
    mov     edx, eax
    sub     edx, [rcx + ha_quic_pth.mtu]
    cmp     edx, HA_QUIC_PMTU_STEP
    jl      .complete
    cmp     eax, [rcx + ha_quic_pth.mtu_max]
    je      .done                           ; no failure yet: MAX_PLPMTU itself
    shr     edx, 1                          ; the middle, rounded up past the PLPMTU
    inc     edx
    mov     eax, [rcx + ha_quic_pth.mtu]
    add     eax, edx
.done:
    ret
.complete:
    push    rdi
    mov     rdi, rcx
    call    ha_quic_pmtu_complete
    pop     rdi
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_pmtu_sent - a DPLPMTUD probe went on the active path: in flight (PROBED_SIZE) with its
; packet number, its PROBE_TIMER the larger of 1 second (RFC8899-5.1.1-2.2.1#1: never less) and three
; PTOs (an acknowledgment comes within one: a longer wait only slows a search that QUIC's own
; acknowledgments already pace), the data mark cleared.
;   In: rbx the connection, rdx the packet number, ecx its size. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
global ha_quic_pmtu_sent:function hidden (ha_quic_pmtu_sent.end - ha_quic_pmtu_sent)
align 16
ha_quic_pmtu_sent:
    push    r12
    QPATH   r12
    mov     [r12 + ha_quic_pth.probed], ecx
    mov     [r12 + ha_quic_pth.probe_pn], rdx
    mov     byte [rbx + ha_quic_conn.pmtu_data], 0
    call    ha_quic_pto
    lea     rax, [rax + rax * 2]
    cmp     rax, HA_QUIC_PROBE_FLOOR
    jae     .timer
    mov     eax, HA_QUIC_PROBE_FLOOR
.timer:
    add     rax, [rbx + ha_quic_conn.now]
    mov     [r12 + ha_quic_pth.probe_at], rax
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_pmtu_acked - a DPLPMTUD probe acknowledged (its record released): the path carries its size,
; so the PLPMTU rises to it (RFC 8899 5.2) - even a probe whose timer ran out first; the one in flight
; clears PROBE_COUNT and the next probe may go now; reaching the search's top ends it. A probe whose
; path is gone, or whose slot another path took since (the epoch moved on), proves nothing. (A late
; answer above the search's top raises the top with the PLPMTU, keeping the range's ends in order; a
; top left below would read the same - no range left, here, in ha_quic_pmtu_due and at a failure,
; which sets the top anew - so the order is kept for its own sake.)
;   In: rbx the connection, r8 the probe's record (.slot, .size, .pn). Clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
global ha_quic_pmtu_acked:function hidden (ha_quic_pmtu_acked.end - ha_quic_pmtu_acked)
align 16
ha_quic_pmtu_acked:
    movzx   eax, byte [r8 + ha_quic_record.slot]
    mov     edx, eax
    and     eax, HTTPASM_QUIC_PATHS - 1     ; the slot
    shr     edx, 2                          ; its epoch when the probe went
    QSLOT   rcx, rax
    test    dword [rcx + ha_quic_pth.flags], PF_USED
    jz      .done                           ; (the path is gone)
    cmp     dl, [rcx + ha_quic_pth.epoch]
    jne     .done                           ; (the slot holds another path now)
    movzx   eax, word [r8 + ha_quic_record.size]
    cmp     eax, [rcx + ha_quic_pth.mtu]
    jbe     .flight
    mov     [rcx + ha_quic_pth.mtu], eax
    cmp     eax, [rcx + ha_quic_pth.mtu_hi]
    jbe     .flight
    mov     [rcx + ha_quic_pth.mtu_hi], eax ; (a late answer above a size taken as failed)
.flight:
    mov     rdx, [r8 + ha_quic_record.pn]
    cmp     dword [rcx + ha_quic_pth.probed], 0
    je      .top
    cmp     rdx, [rcx + ha_quic_pth.probe_pn]
    jne     .top
    mov     dword [rcx + ha_quic_pth.probed], 0
    mov     byte [rcx + ha_quic_pth.probe_count], 0
    mov     rdx, [rbx + ha_quic_conn.now]
    mov     [rcx + ha_quic_pth.probe_at], rdx
.top:
    cmp     byte [rcx + ha_quic_pth.mtu_state], MS_SEARCHING
    jne     .done
    mov     eax, [rcx + ha_quic_pth.mtu]
    cmp     eax, [rcx + ha_quic_pth.mtu_hi]
    jb      .done
    cmp     dword [rcx + ha_quic_pth.probed], 0
    jne     .done
    push    rdi
    mov     rdi, rcx
    call    ha_quic_pmtu_complete
    pop     rdi
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_pmtu_black_hole - (5e) the second probe timeout in a row (quic_loss.asm's ha_quic_loss_expire):
; nothing of ours acknowledged for that long reads, on an active path whose PLPMTU is above BASE_PLPMTU,
; as a black hole - the path no longer carries the datagrams DPLPMTUD confirmed (RFC 8899 4.3's third
; indicator, excessive loss of data sent at one size; 3-5.3: robust to a path change since its last
; confirmation). The PLPMTU returns to BASE_PLPMTU (5.2's "black hole detected"; 4.6.2-6.6.1.1: "to avoid
; unnecessary packet loss when a black hole is encountered"), so the probes the timeout owes, and
; everything after, go at 1,200 octets and get through. The search starts again below the size that
; vanished - its top that size less 1, so it never probes the lost size first -, its first probe a
; PROBE_TIMER away (the path just lost a stretch), and a probe in flight is forgotten as a probe of this
; search (its record keeps QR_PROBE: its loss says nothing; a late acknowledgment still proves its size,
; as any probe's does). A path at BASE_PLPMTU already is left as it is: there is no smaller size (5.2's
; ERROR state is a dead path to QUIC). A false alarm - two timeouts from loss alone, on a path that still
; carries the PLPMTU - costs the larger datagrams until the search finds them again (in idle time: probes
; never hold data back).
;   In: rbx the connection. Clobbers rcx, rdx.
; -----------------------------------------------------------------------------
global ha_quic_pmtu_black_hole:function hidden (ha_quic_pmtu_black_hole.end - ha_quic_pmtu_black_hole)
align 16
ha_quic_pmtu_black_hole:
    QPATH   rcx
    mov     edx, [rcx + ha_quic_pth.mtu]
    cmp     edx, HTTPASM_QUIC_MIN_DATAGRAM
    jbe     .done                           ; (BASE_PLPMTU: nothing smaller to fall to)
    dec     edx
    mov     [rcx + ha_quic_pth.mtu_hi], edx ; the search's top: under the size that vanished
    mov     dword [rcx + ha_quic_pth.mtu], HTTPASM_QUIC_MIN_DATAGRAM
    mov     dword [rcx + ha_quic_pth.probed], 0
    mov     byte [rcx + ha_quic_pth.probe_count], 0
    mov     byte [rcx + ha_quic_pth.mtu_state], MS_SEARCHING
    mov     rdx, [rbx + ha_quic_conn.now]
    add     rdx, HA_QUIC_PROBE_FLOOR
    mov     [rcx + ha_quic_pth.probe_at], rdx
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_preferred_start - a client's move toward the server's preferred address, once the handshake
; is confirmed (9.6.1-3), when the configuration asks (HTTPASM_QUIC_CF_PREFERRED) and the server gave
; one for the active path's family (an all-zero address and port is none: 18.2-4.32.1; 9.6.3-5) that is
; no loopback address ((M4 step 12a) RFC 9000 21.5.6-2: a preferred_address - a server's, or one an
; attacker forged into its parameters - could aim the client at a service on its own host): a
; path from our local address to it, sending with the ID the parameter gave (sequence 1: 9.6.1),
; validated; it becomes active when it answers (ha_quic_path_validated). Its one caller is a client's
; HANDSHAKE_DONE that confirms the handshake (quic_recv.asm: a repeat confirms nothing, so this runs
; once a connection).
;   In: rbx the connection (a client's). Out: eax 0 or -error (the random source failed). Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_preferred_start:function hidden (ha_quic_preferred_start.end - ha_quic_preferred_start)
align 16
ha_quic_preferred_start:
    push    r12
    push    r13
    sub     rsp, httpasm_quic_path_size + 8         ; the path (48), 16-aligned with two pushes
    xor     eax, eax
    mov     rcx, [rbx + ha_quic_conn.config]
    test    dword [rcx + httpasm_quic_config.flags], HTTPASM_QUIC_CF_PREFERRED
    jz      .out
    test    qword [rbx + ha_quic_conn.peer + httpasm_quic_params.present], 1 << HTTPASM_QUIC_TP_PREFERRED_ADDRESS
    jz      .out
    ; The path: our active local address, the preferred address of the same family.
    QPATH   r12
    lea     rdi, [rsp]
    lea     rsi, [r12 + ha_quic_pth.addr]
    mov     ecx, httpasm_quic_path_size
    rep     movsb
    lea     r13, [rsp + httpasm_quic_path.remote]
    xor     eax, eax
    mov     [r13 + httpasm_quic_address.scope_id], eax
    mov     [r13 + httpasm_quic_address.address], rax
    mov     [r13 + httpasm_quic_address.address + 8], rax
    cmp     word [r13 + httpasm_quic_address.family], 2
    jne     .ipv6
    mov     eax, [rbx + ha_quic_conn.peer + httpasm_quic_params.preferred_ipv4]
    mov     [r13 + httpasm_quic_address.address], eax
    movzx   ecx, word [rbx + ha_quic_conn.peer + httpasm_quic_params.preferred_ipv4_port]
    jmp     .ported
.ipv6:
    movdqu  xmm0, [rbx + ha_quic_conn.peer + httpasm_quic_params.preferred_ipv6]
    movdqu  [r13 + httpasm_quic_address.address], xmm0
    movzx   ecx, word [rbx + ha_quic_conn.peer + httpasm_quic_params.preferred_ipv6_port]
.ported:
    mov     [r13 + httpasm_quic_address.port], cx
    ; None of this family: all zero.
    mov     rax, [r13 + httpasm_quic_address.address]
    or      rax, [r13 + httpasm_quic_address.address + 8]
    or      rax, rcx
    jz      .none
    mov     rdi, r13
    call    qp_loopback
    test    eax, eax
    jnz     .none                           ; (M4 step 12a) the client's own host: refused (21.5.6-2)
    call    ha_quic_path_slot
    cmp     eax, HA_QUIC_NONE
    je      .none
    mov     r12d, eax
    QSLOT   rdi, r12
    mov     rsi, rsp
    mov     edx, PF_PREFERRED
    call    ha_quic_path_init
    ; Its ID: sequence 1, the parameter's (taken: no other path gets it).
    lea     rcx, [rbx + ha_quic_conn.peer_ids]
    xor     eax, eax
.id:
    test    byte [rcx + ha_quic_peerid.flags], PI_USED
    jz      .id_next
    cmp     qword [rcx + ha_quic_peerid.seq], 1
    je      .id_found
.id_next:
    add     rcx, HA_QUIC_ID_SIZE
    inc     eax
    cmp     eax, HA_QUIC_PEER_IDS
    jb      .id
    jmp     .unusable                       ; (retired meanwhile by a Retire Prior To: no move)
.id_found:
    test    byte [rcx + ha_quic_peerid.flags], PI_TAKEN | PI_RETIRE | PI_RETIRING
    jnz     .unusable
    or      byte [rcx + ha_quic_peerid.flags], PI_TAKEN
    inc     eax
    QSLOT   rdi, r12
    mov     [rdi + ha_quic_pth.peer_id], al
    call    ha_quic_path_validate
    jmp     .out
.unusable:
    QSLOT   rdi, r12
    mov     dword [rdi + ha_quic_pth.flags], 0
.none:
    xor     eax, eax
.out:
    add     rsp, httpasm_quic_path_size + 8
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; qp_loopback - (M4 step 12a) whether an address is one of a host's own loopback addresses: IPv4's
; 127.0.0.0/8; IPv6's ::1, or an IPv4-mapped one of 127.0.0.0/8 (::ffff:127.0.0.0/104, which a dual-stack
; socket sends to 127.0.0.0/8). Family 2 is IPv4 and any other IPv6 (as the rest of this file reads
; them); the IPv6 test is branch-free - one answer from three comparisons.
;   In: rdi the address (httpasm_quic_address). Out: eax 1 or 0. A leaf: clobbers rcx, rdx, r8.
; -----------------------------------------------------------------------------
align 16
qp_loopback:
    xor     eax, eax
    cmp     word [rdi + httpasm_quic_address.family], 2
    jne     .six
    cmp     byte [rdi + httpasm_quic_address.address], 127
    sete    al
    ret
.six:
    ; Octets 8-15 as a little-endian qword: ::1 is 0x01 << 56; ::ffff:127.x.y.z has octets 8-12 at
    ; 00 00 ff ff 7f, its low 40 bits 0x7fffff0000 - with octets 0-7 zero for both.
    mov     rcx, [rdi + httpasm_quic_address.address + 8]
    mov     rdx, 0x0100000000000000
    cmp     rcx, rdx
    sete    al                              ; ::1
    mov     rdx, 0xffffffffff
    and     rcx, rdx
    mov     rdx, 0x7fffff0000
    cmp     rcx, rdx
    sete    r8b                             ; ::ffff:127.0.0.0/104
    or      al, r8b
    xor     ecx, ecx
    cmp     qword [rdi + httpasm_quic_address.address], 0
    cmovne  eax, ecx                        ; (octets 0-7 not all zero: neither)
    ret

; -----------------------------------------------------------------------------
; ha_quic_call_path - httpasm_quic_probe's and _migrate's common checks and slot (the file's header):
; a client's connection, connected with the handshake confirmed (9-2), the server not on zero-length
; IDs (9.5-7), and the path not from a new local address after the server's disable_active_migration
; (9-3#1, 18.2-4.30.1 - held stricter than the rule, which names the handshake's server address: no
; new local address toward any; a client that moved to the server's preferred address is free of it,
; ha_quic_path_validated clearing QF_NO_MIGRATION); its slot - the one it has, or a new one with an
; unused ID of the server's (9.5-3) - or none. A path the client left receive-only (the server's
; original address after the move to its preferred one: PF_ABANDONED, no ID) is made again, a new
; path with a new ID. Accepted, the call's time becomes the connection's:
; the validation it starts times its challenges and its end from it (a connection idle for a while
; would otherwise date them from its last call, and abandon them before any answer could come).
;   In: rdi the connection, rsi the path, rdx now (microseconds, the caller's clock). Out: rbx the
;   connection; eax the slot, or HA_QUIC_NONE (refuse); edx how the slot came, for
;   ha_quic_path_unmake: 0 found as it was, 1 made in a free (or reclaimed) slot, 2 a path left
;   receive-only made again. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_call_path:
    push    r12
    push    r13
    sub     rsp, 8
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, rdx                        ; now, until the checks pass
    test    r12, r12
    jz      .refused
    cmp     dword [rbx + ha_quic_conn.state], QC_CONNECTED
    jne     .refused
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jnz     .refused
    test    dword [rbx + ha_quic_conn.flags], QF_CONFIRMED
    jz      .refused
    cmp     byte [rbx + ha_quic_conn.dcid_length], 0
    je      .refused
    test    dword [rbx + ha_quic_conn.flags], QF_NO_MIGRATION
    jz      .find
    QPATH   rdi
    lea     rsi, [r12 + httpasm_quic_path.local]
    add     rdi, ha_quic_pth.addr + httpasm_quic_path.local
    call    ha_quic_address_equal
    jne     .refused                        ; a new local address the server disabled
.find:
    mov     [rbx + ha_quic_conn.now], r13
    mov     rsi, r12
    call    ha_quic_path_find
    xor     edx, edx
    cmp     eax, HA_QUIC_NONE
    je      .make
    mov     r13d, eax
    QSLOT   rcx, r13
    test    dword [rcx + ha_quic_pth.flags], PF_ABANDONED
    jz      .out                            ; (eax the slot found, edx 0)
    ; Left receive-only: made again - and a failed draw after makes it receive-only again (2), so
    ; the server's original address still brings what the server sends from there (9.6.2-2).
    mov     dword [rsp], 2
    jmp     .take
.make:
    call    ha_quic_path_slot
    cmp     eax, HA_QUIC_NONE
    je      .refused
    mov     r13d, eax
    mov     dword [rsp], 1                  ; (a failed draw frees it again)
.take:
    call    ha_quic_peer_take
    test    eax, eax
    jz      .refused                        ; no unused ID of the server's (the slot stays as it was:
                                            ; free, or receive-only)
    push    rax
    sub     rsp, 8
    QSLOT   rdi, r13
    mov     rsi, r12
    mov     edx, PF_PROBE
    call    ha_quic_path_init
    add     rsp, 8
    pop     rax
    QSLOT   rdi, r13
    mov     [rdi + ha_quic_pth.peer_id], al
    mov     eax, r13d
    mov     edx, [rsp]                      ; 1 made, 2 made again (the pad slot: the pushes above
                                            ; were undone)
    jmp     .out
.refused:
    mov     eax, HA_QUIC_NONE
.out:
    add     rsp, 8
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; int httpasm_quic_probe(httpasm_quic_connection *c, const httpasm_quic_path *path, uint64_t now)
;   A client validates a path without moving to it (httpasm.h; RFC 9000 9.1-1): PATH_CHALLENGE frames
;   go on it; PATH_VALIDATED tells the outcome. Returns 0, or -1 (ha_quic_call_path's refusals; the
;   active path itself).
; -----------------------------------------------------------------------------
global httpasm_quic_probe:function (httpasm_quic_probe.end - httpasm_quic_probe)
align 16
httpasm_quic_probe:
    push    rbx
    push    r12
    push    r13
    call    ha_quic_call_path
    cmp     eax, HA_QUIC_NONE
    je      .refused
    cmp     al, [rbx + ha_quic_conn.active]
    je      .refused                        ; (nothing to probe: it carries the connection)
    mov     r12d, eax
    mov     r13d, edx                       ; how the slot came (ha_quic_path_unmake's)
    QSLOT   rdi, r12
    xor     eax, eax
    test    dword [rdi + ha_quic_pth.flags], PF_VALIDATED | PF_CHALLENGING
    jnz     .out                            ; validated, or being validated, already
    call    ha_quic_path_validate
    test    eax, eax
    jz      .out
    mov     edi, r12d                       ; (the draw failed: the slot goes back as it came)
    mov     esi, r13d
    call    ha_quic_path_unmake
.refused:
    mov     eax, -1
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_quic_migrate(httpasm_quic_connection *c, const httpasm_quic_path *path, uint64_t now)
;   A client moves to a path (httpasm.h; RFC 9000 9.2): active now, with an unused ID of the server's;
;   the RTT estimate starts again; a path not validated yet is validated, and its failure moves back
;   (MIGRATED with EF_REVERTED). Returns 0 (the active path already: nothing to do), or -1
;   (ha_quic_call_path's refusals).
; -----------------------------------------------------------------------------
global httpasm_quic_migrate:function (httpasm_quic_migrate.end - httpasm_quic_migrate)
align 16
httpasm_quic_migrate:
    push    rbx
    push    r12
    push    r13
    call    ha_quic_call_path
    cmp     eax, HA_QUIC_NONE
    je      .refused
    mov     r12d, eax
    mov     r13d, edx                       ; how the slot came (ha_quic_path_unmake's)
    cmp     al, [rbx + ha_quic_conn.active]
    je      .moved                          ; (the active path already: nothing to do)
    ; A path validated in full moves at once; one being validated keeps its validation; any other is
    ; validated first, so a failed draw leaves the connection where it was (the slot goes back as it
    ; came).
    QSLOT   rdi, r12
    mov     eax, [rdi + ha_quic_pth.flags]
    and     eax, PF_VALIDATED | PF_MTU_OK
    cmp     eax, PF_VALIDATED | PF_MTU_OK
    je      .switch
    test    dword [rdi + ha_quic_pth.flags], PF_CHALLENGING
    jnz     .switch
    call    ha_quic_path_validate
    test    eax, eax
    jz      .switch
    mov     edi, r12d
    mov     esi, r13d
    call    ha_quic_path_unmake
    jmp     .refused
.switch:
    mov     esi, r12d
    xor     edx, edx                        ; (our own move: no EF flag - so no poke, and with the
                                            ; new path challenging or validated no draw: it cannot
                                            ; fail)
    call    ha_quic_path_switch
    ; (M4 step 12a) A validation of the server's preferred address under way goes on from here (RFC
    ; 9000 9.6.3-1).
    call    qp_preferred_follows
.moved:
    xor     eax, eax
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.refused:
    mov     eax, -1
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; qp_preferred_follows - (M4 step 12a) the client moved (httpasm_quic_migrate) while its validation of the
; server's preferred address (HTTPASM_QUIC_CF_PREFERRED's path: PF_PREFERRED, challenging, not validated)
; runs from another local address: that path is made again from the active path's local address - the
; same preferred address, the same ID of the server's (sequence 1) - and validated afresh, so both the
; original address (the move's own validation) and the preferred one are validated from the new address
; at once (RFC 9000 9.6.3-1). Answered, the preferred path is moved to and the move's path, validated or
; not, is left - a validated path needs no way back (ha_quic_path_switch): 9.6.3-2#1's abandon and migrate.
; Unanswered, the client stays where it moved (9.6.3-2#2's MAY). The fresh challenge's data is new: a late
; answer to one from the address left validates nothing. A random draw that fails gives the preferred
; address up - the slot freed, its ID retired (its first challenges carried it from the address left, so
; no later path may: 9.5-3) - as when it never answers (ha_quic_path_failed retires it too).
; A path of the preferred address made from where the client now is - this very move to it, or none
; pending - changes nothing.
;   In: rbx the connection. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qp_preferred_follows:
    push    r12
    push    r13
    sub     rsp, httpasm_quic_path_size + 8         ; the path (48), 16-aligned with two pushes
    xor     r12d, r12d
.find:
    cmp     r12d, HTTPASM_QUIC_PATHS
    jae     .out
    QSLOT   r13, r12
    mov     eax, [r13 + ha_quic_pth.flags]
    ; (Mutation testing: leaving PF_VALIDATED out of the mask survives as equivalent - a preferred path's
    ; validation ends its challenge, and the client moves there at once: no validated preferred path is
    ; challenged again while the client is elsewhere.)
    and     eax, PF_PREFERRED | PF_CHALLENGING | PF_VALIDATED
    cmp     eax, PF_PREFERRED | PF_CHALLENGING
    je      .found
    inc     r12d
    jmp     .find
.found:
    QPATH   rsi
    lea     rsi, [rsi + ha_quic_pth.addr + httpasm_quic_path.local]
    lea     rdi, [r13 + ha_quic_pth.addr + httpasm_quic_path.local]
    call    ha_quic_address_equal
    je      .out                            ; validated from here already
    ; The path: our active local address, the preferred address.
    QPATH   rsi
    lea     rsi, [rsi + ha_quic_pth.addr + httpasm_quic_path.local]
    mov     rdi, rsp
    mov     ecx, httpasm_quic_address_size
    rep     movsb
    lea     rsi, [r13 + ha_quic_pth.addr + httpasm_quic_path.remote]
    lea     rdi, [rsp + httpasm_quic_path.remote]
    mov     ecx, httpasm_quic_address_size
    rep     movsb
    movzx   eax, byte [r13 + ha_quic_pth.peer_id]
    mov     [rsp + httpasm_quic_path_size], eax     ; (its ID, in the frame's spare octets: init zeroes it)
    mov     rdi, r13
    mov     rsi, rsp
    mov     edx, PF_PREFERRED
    call    ha_quic_path_init
    mov     eax, [rsp + httpasm_quic_path_size]
    mov     [r13 + ha_quic_pth.peer_id], al
    mov     rdi, r13
    call    ha_quic_path_validate
    test    eax, eax
    jz      .out
    ; The draw failed: the preferred address given up. Its ID went with the first validation's challenges, from
    ; the address the client left, so no other path may carry it (9.5-3): retired (5.1.2-3: no other path holds
    ; it) - never untaken for another path to take - and the slot freed.
    movzx   eax, byte [r13 + ha_quic_pth.peer_id]
    mov     edx, r12d
    call    ha_quic_peer_release            ; (rax, rcx, r8)
    mov     dword [r13 + ha_quic_pth.flags], 0
    mov     byte [r13 + ha_quic_pth.peer_id], 0
.out:
    add     rsp, httpasm_quic_path_size + 8
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ha_quic_path_unmake - a slot httpasm_quic_probe or _migrate made, given back when its validation's
; random draw failed: free again - or, a path left receive-only that the call made again, receive-only
; again (PF_ABANDONED, no ID: it still takes what the server sends from its original address) - its
; ID of the peer's untaken (no packet went with it, so another path taking it later links nothing:
; 9.5-3). A slot the call found, not made, stays as it was.
;   In: rbx the connection, edi the slot, esi how ha_quic_call_path had it (0 found, 1 made, 2 made
;   again from a path left receive-only). Clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
align 16
ha_quic_path_unmake:
    test    esi, esi
    jz      .done
    QSLOT   rcx, rdi
    movzx   eax, byte [rcx + ha_quic_pth.peer_id]
    xor     edx, edx                        ; made: free
    cmp     esi, 2
    jne     .flags
    mov     edx, PF_USED | PF_ABANDONED     ; made again: receive-only as before (its addresses the
                                            ; ones ha_quic_path_find matched it by)
.flags:
    mov     [rcx + ha_quic_pth.flags], edx
    mov     byte [rcx + ha_quic_pth.peer_id], 0
    dec     eax                             ; (call_path gives every slot it makes an ID)
    imul    eax, eax, HA_QUIC_ID_SIZE
    and     byte [rbx + ha_quic_conn.peer_ids + rax + ha_quic_peerid.flags], ~PI_TAKEN
.done:
    ret

; -----------------------------------------------------------------------------
; size_t httpasm_quic_max_datagram(const httpasm_quic_connection *c)
;   The largest datagram the active path carries now: DPLPMTUD's PLPMTU (RFC 8899 4.4's MPS; 1,200
;   until a probe raises it).
; -----------------------------------------------------------------------------
global httpasm_quic_max_datagram:function (httpasm_quic_max_datagram.end - httpasm_quic_max_datagram)
align 16
httpasm_quic_max_datagram:
    movzx   eax, byte [rdi + ha_quic_conn.active]
    imul    eax, eax, HA_QUIC_PATH_SIZE
    mov     eax, [rdi + ha_quic_conn.paths + rax + ha_quic_pth.mtu]
    ret
.end:
