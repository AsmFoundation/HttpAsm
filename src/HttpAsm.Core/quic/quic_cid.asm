; =============================================================================
; quic/quic_cid.asm - the QUIC connection's connection IDs (M4 step 4c; RFC 9000 5.1, 9.5, 10.3,
; 19.15, 19.16).
;
; Ours (.our_ids, HTTPASM_QUIC_IDS_MAX entries): sequence 0 is the handshake's (.scid), 1 a server's
; preferred address's when it offers one (its transport parameters carry it, so no frame does), and
; the rest are issued by the report pass once the handshake is confirmed (no other path can be used
; before: 9-2) - up to the peer's active_connection_id_limit, config.ids and the table - and again
; each time the peer retires one (5.1.1-6#1). Each is drawn by ha_quic_cid_draw: random octets, the
; first four steering the configuration's worker when it asks (docs/DESIGN.md, M4's datapath: f = M'
; x ((worker << S) | r) mod 2^32, which the classic BPF program maps back with (f x M) >> S, while
; to an observer without M the IDs of one connection look unrelated: 5.1-4#1), distinct from every ID
; of ours in use (5.1-4#2). Its stateless reset token is HMAC-SHA-256 of the ID under the static key
; (10.3.2) - random for a client given none, which never sends a reset anyway. The caller learns each
; ID from a NEW_ID event before any frame gives it to the peer: a server's driver routes the datagrams
; carrying it to this connection, so the peer can never address one the driver does not know.
; A RETIRE_CONNECTION_ID frees one (RETIRED_ID tells the caller; the entry's octets stay until the
; next call, which the event points at).
;
; The peer's (.peer_ids, three times the limit we advertise): its handshake ID (sequence 0, with the
; server's stateless_reset_token on a client), a server's preferred address's (sequence 1), and what
; its NEW_CONNECTION_ID frames give, under 19.15's rules: none to an endpoint it has send to a
; zero-length ID (19.15-6#2); a frame repeated whole ignored (19.15-7), one that reuses a number, an ID
; or a token a PROTOCOL_VIOLATION (19.15-8, 10.3.2-6#2); a larger Retire Prior To retires every ID
; below it before the new one is added (5.1.2-5, 19.15-10), and a new one below it is retired at once
; (19.15-11); more active IDs than our limit, or no entry left to hold one,
; CONNECTION_ID_LIMIT_ERROR (5.1.1-5, 5.1.2-6#4). A number seen before whose ID is gone was retired
; and forgotten: a late repeat of its frame changes nothing. A path takes an unused ID (9.5-3,
; 9.5-4#1) that no other path ever gets; when no path uses one any more it is retired (5.1.2-3). A
; retired ID's RETIRE_CONNECTION_ID is owed, then sent and held until acknowledged, then forgotten
; (5.1.2-6#1). Only the tokens of IDs we sent with and did not retire are matched against a datagram
; that does not open (10.3.1-3).
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "quic/conn.inc"

extern httpasm_quic_reset_token
extern httpasm_quic_reset_token_equal
extern ha_quic_random
extern ha_quic_event_data
extern ha_quic_sframe_add
extern ha_quic_varint_put
extern ha_quic_paths_ids
extern ha_quic_fail

section .rodata
; Both entries are HA_QUIC_ID_SIZE octets (the walks below step by it): either difference negative
; stops the build ("TIMES value is negative"), equal emits nothing.
    times ha_quic_ourid_size - HA_QUIC_ID_SIZE db 0
    times HA_QUIC_ID_SIZE - ha_quic_ourid_size db 0
    times ha_quic_peerid_size - HA_QUIC_ID_SIZE db 0
    times HA_QUIC_ID_SIZE - ha_quic_peerid_size db 0

section .text

; -----------------------------------------------------------------------------
; ha_quic_cid_draw - one of our connection IDs from a configuration alone (a connection's IDs, and a
; stateless Retry's): config->cid_length random octets; with steering (config->steer), the first four
; replaced by f = M' x ((worker << S) | r) mod 2^32 in network order, r the drawn ones' low S bits -
; so the cBPF program's (f x M) >> S names the worker, and the rest of f is as random as r.
;   In: rdi the configuration (checked by httpasm_quic_config_init: cid_length 4 or more when it
;   steers, worker below 2^(32 - S), steer_inverse set), rsi out (cid_length octets). Out: eax 0,
;   or -1 when the random source failed. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_cid_draw:function hidden (ha_quic_cid_draw.end - ha_quic_cid_draw)
align 16
ha_quic_cid_draw:
    push    r12
    push    r13
    sub     rsp, 8                          ; (16-aligned at the random source's call)
    mov     r12, rdi                        ; the configuration
    mov     r13, rsi                        ; out
    mov     edx, [r12 + httpasm_quic_config.cid_length]
    mov     rdi, [r12 + httpasm_quic_config.random_context]
    call    [r12 + httpasm_quic_config.random]
    test    eax, eax
    jnz     .failed
    mov     eax, [r12 + httpasm_quic_config.steer]
    test    eax, eax
    jz      .done                           ; no steering: every octet random
    movzx   ecx, word [r12 + httpasm_quic_config.steer_shift]
    mov     eax, [r13]
    bswap   eax                             ; (big-endian: the cBPF's ld reads it so)
    mov     edx, 1
    shl     edx, cl
    dec     edx                             ; 2^S - 1 (S at most 31: no wrap)
    and     eax, edx                        ; r
    movzx   edx, word [r12 + httpasm_quic_config.worker]
    shl     edx, cl                         ; (the worker is below 2^(32 - S): it fits)
    or      eax, edx
    imul    eax, [r12 + httpasm_quic_config.steer_inverse]
    bswap   eax
    mov     [r13], eax
    ; (public by design: the ID goes on the wire in the header of every packet sent to it - its
    ; callers compare it, a Retry's with the client's original ID; what stays secret is M, and only
    ; the multiply above touches it. The constant-time check marks M' secret: tests/native/ct.c.)
    HA_DECLASSIFY_MEM r13, 4
.done:
    xor     eax, eax
.out:
    add     rsp, 8
    pop     r13
    pop     r12
    ret
.failed:
    mov     eax, -1
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; ha_quic_our_token - an ID of ours' stateless reset token: HMAC-SHA-256 of the ID under the
; configuration's static key (RFC 9000 10.3.2: any instance with the key makes it again for a
; connection it lost) - or, for a client given no key, 16 random octets (it never sends a reset; the
; token only fills NEW_CONNECTION_ID's field, and random ones are distinct as 10.3.2-6#1 asks).
;   In: rbx the connection, rdi the entry (its ID and length set). Out: eax 0, or
;   -HTTPASM_QUIC_INTERNAL_ERROR when the random source failed. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_our_token:
    push    r12
    mov     r12, rdi
    mov     rax, [rbx + ha_quic_conn.config]
    mov     rdi, [rax + httpasm_quic_config.reset_key]
    test    rdi, rdi
    jz      .random
    mov     esi, 32
    lea     rdx, [r12 + ha_quic_ourid.cid]
    movzx   ecx, byte [r12 + ha_quic_ourid.length]
    lea     r8, [r12 + ha_quic_ourid.token]
    call    httpasm_quic_reset_token
    xor     eax, eax
    pop     r12
    ret
.random:
    lea     rsi, [r12 + ha_quic_ourid.token]
    mov     edx, 16
    call    ha_quic_random                  ; (0, or -HTTPASM_QUIC_INTERNAL_ERROR)
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ha_quic_our_issue - an ID of ours into a free entry: the next sequence number (5.1.1-2: each new
; one 1 more), an ID drawn until it differs from every one of ours still held - in use, or retired
; and spent this call (RFC9000-5.1-4#2: never the same ID twice; one retired and forgotten earlier
; could come again only by 64 random bits meeting, 2^-64 a pair) - and its token.
;   In: rbx the connection, rdi the entry (free). Out: eax 0, or -HTTPASM_QUIC_INTERNAL_ERROR (the
;   random source failed, or four draws in a row clashed: a source that broken would not be trusted
;   with keys either). The entry's flags are OI_USED; the caller adds what is owed. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_our_issue:
    push    r12
    push    r13
    push    r14
    mov     r12, rdi
    mov     r13d, 4                         ; draws allowed
.draw:
    mov     rdi, [rbx + ha_quic_conn.config]
    lea     rsi, [r12 + ha_quic_ourid.cid]
    call    ha_quic_cid_draw
    test    eax, eax
    jnz     .internal
    mov     rax, [rbx + ha_quic_conn.config]
    mov     r14d, [rax + httpasm_quic_config.cid_length]
    lea     r8, [rbx + ha_quic_conn.our_ids]
    xor     r9d, r9d
.clash:
    cmp     r8, r12
    je      .clash_next                     ; (this entry: free)
    cmp     byte [r8 + ha_quic_ourid.flags], 0
    je      .clash_next
    cmp     r14b, [r8 + ha_quic_ourid.length]
    jne     .clash_next
    lea     rsi, [r12 + ha_quic_ourid.cid]
    lea     rdi, [r8 + ha_quic_ourid.cid]
    mov     ecx, r14d
    repe    cmpsb
    je      .again
.clash_next:
    add     r8, HA_QUIC_ID_SIZE
    inc     r9d
    cmp     r9d, HA_QUIC_OUR_IDS
    jb      .clash
    mov     rax, [rbx + ha_quic_conn.our_next]
    mov     [r12 + ha_quic_ourid.seq], rax
    inc     rax
    mov     [rbx + ha_quic_conn.our_next], rax
    mov     [r12 + ha_quic_ourid.length], r14b
    mov     byte [r12 + ha_quic_ourid.flags], OI_USED
    mov     rdi, r12
    call    ha_quic_our_token
    jmp     .out
.again:
    dec     r13d
    jnz     .draw
.internal:
    mov     eax, -HTTPASM_QUIC_INTERNAL_ERROR
.out:
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ha_quic_ids_start - our IDs at a connection's start: sequence 0 the handshake's (.scid, which the
; caller drew with ha_quic_cid_draw) with its token - a server's, which its transport parameters
; carry (a client sends no token for its handshake ID: 18.2's stateless_reset_token is a server's,
; so a client's stays zero and draws nothing: the random source's order at a start is the IDs' and
; the handshake's) - and - a server offering a preferred address (its parameters' present bit) -
; sequence 1, whose ID and token its transport parameters carry (ha_quic_params_encode reads them
; here): told to the caller by the first receive or expire, given to the peer by no frame (OI_PARAM).
;   In: rbx the connection (.scid, .scid_length set). Out: eax 0 or -HTTPASM_QUIC_INTERNAL_ERROR.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_ids_start:function hidden (ha_quic_ids_start.end - ha_quic_ids_start)
align 16
ha_quic_ids_start:
    push    r12
    lea     r12, [rbx + ha_quic_conn.our_ids]
    mov     qword [r12 + ha_quic_ourid.seq], 0
    movzx   ecx, byte [rbx + ha_quic_conn.scid_length]
    mov     [r12 + ha_quic_ourid.length], cl
    lea     rsi, [rbx + ha_quic_conn.scid]
    lea     rdi, [r12 + ha_quic_ourid.cid]
    rep     movsb
    mov     byte [r12 + ha_quic_ourid.flags], OI_USED
    mov     qword [rbx + ha_quic_conn.our_next], 1
    mov     dword [rbx + ha_quic_conn.our_count], 1
    xor     eax, eax
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jz      .out                            ; (a client's token: zero, never sent)
    mov     rdi, r12
    call    ha_quic_our_token
    test    eax, eax
    jnz     .out
    mov     rcx, [rbx + ha_quic_conn.config]
    test    qword [rcx + httpasm_quic_config.params + httpasm_quic_params.present], 1 << HTTPASM_QUIC_TP_PREFERRED_ADDRESS
    jz      .out                            ; (eax still 0)
    lea     rdi, [r12 + HA_QUIC_ID_SIZE]
    call    ha_quic_our_issue
    test    eax, eax
    jnz     .out
    or      byte [r12 + HA_QUIC_ID_SIZE + ha_quic_ourid.flags], OI_TELL | OI_PARAM
    inc     dword [rbx + ha_quic_conn.our_count]
.out:
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_id_ours - whether a Destination Connection ID is one of ours in use (issued and not
; retired: 5.1.1-3 - accepted until the peer retires it, and not after); .rx_id names its entry.
;   In: rbx the connection, rsi the ID, ecx its octets. Out: ZF set when it is ours. Keeps rsi and
;   rcx (the caller may try the server's original IDs next); clobbers rax, rdx, rdi, r8.
; -----------------------------------------------------------------------------
global ha_quic_id_ours:function hidden (ha_quic_id_ours.end - ha_quic_id_ours)
align 16
ha_quic_id_ours:
    lea     r8, [rbx + ha_quic_conn.our_ids]
    xor     edx, edx
.entry:
    mov     al, [r8 + ha_quic_ourid.flags]
    and     al, OI_USED | OI_RETIRED | OI_SPENT
    cmp     al, OI_USED
    jne     .next
    cmp     cl, [r8 + ha_quic_ourid.length]
    jne     .next
    push    rsi
    push    rcx
    lea     rdi, [r8 + ha_quic_ourid.cid]
    repe    cmpsb
    pop     rcx
    pop     rsi
    je      .found
.next:
    add     r8, HA_QUIC_ID_SIZE
    inc     edx
    cmp     edx, HA_QUIC_OUR_IDS
    jb      .entry
    cmp     esp, 0                          ; (clears ZF: esp is never 0)
    ret
.found:
    mov     [rbx + ha_quic_conn.rx_id], dl  ; (a mov keeps repe cmpsb's ZF)
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_peer_first - the peer's handshake ID (sequence 0, now in .dcid) into its table's first
; entry: seen, given to the active path (the handshake's), and sent with. A client calls it at the
; server's first packet (its Source ID: 7.2-8#1), a server at accept (the client's Source ID).
; Nothing else is in the table yet, so the first entry is free - and stays sequence 0's until it
; is retired: ha_quic_peer_token0 relies on it.
;   In: rbx the connection (.dcid, .dcid_length set). Clobbers rax, rcx, rsi, rdi.
; -----------------------------------------------------------------------------
global ha_quic_peer_first:function hidden (ha_quic_peer_first.end - ha_quic_peer_first)
align 16
ha_quic_peer_first:
    lea     rax, [rbx + ha_quic_conn.peer_ids]
    mov     qword [rax + ha_quic_peerid.seq], 0
    movzx   ecx, byte [rbx + ha_quic_conn.dcid_length]
    mov     [rax + ha_quic_peerid.length], cl
    mov     byte [rax + ha_quic_peerid.flags], PI_USED | PI_TAKEN | PI_SENT
    lea     rsi, [rbx + ha_quic_conn.dcid]
    lea     rdi, [rax + ha_quic_peerid.cid]
    rep     movsb
    mov     qword [rbx + ha_quic_conn.peer_seen], 1
    mov     qword [rbx + ha_quic_conn.peer_seen_top], 1
    QPATH   rax
    mov     byte [rax + ha_quic_pth.peer_id], 1
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_peer_token0 - a server's stateless_reset_token (its transport parameters, read by a
; client): sequence 0's token, the first entry's (ha_quic_peer_first).
;   In: rbx the connection, rsi the token's 16 octets. Clobbers rax, xmm0.
; -----------------------------------------------------------------------------
global ha_quic_peer_token0:function hidden (ha_quic_peer_token0.end - ha_quic_peer_token0)
align 16
ha_quic_peer_token0:
    lea     rax, [rbx + ha_quic_conn.peer_ids]
    movdqu  xmm0, [rsi]
    movdqu  [rax + ha_quic_peerid.token], xmm0
    or      byte [rax + ha_quic_peerid.flags], PI_TOKEN
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_peer_preferred - a server's preferred_address (read by a client): its ID as sequence 1
; with its token (9.6.1: an ID ready for the move, usable on any path: 9.6.3-6). A server whose own
; ID is zero-length may offer none (18.2-4.38.1#1, #3), and the parameter's ID or token may not be
; sequence 0's again (19.15-8, 10.3.2-6#1 in the parameters' form): TRANSPORT_PARAMETER_ERROR.
;   In: rbx the connection (sequence 0 the first entry), rsi the server's parameters (preferred
;   address present). Out: eax 0 or -HTTPASM_QUIC_TRANSPORT_PARAMETER_ERROR. Clobbers rax, rcx,
;   rdx, rsi, rdi, xmm0, xmm1.
; -----------------------------------------------------------------------------
global ha_quic_peer_preferred:function hidden (ha_quic_peer_preferred.end - ha_quic_peer_preferred)
align 16
ha_quic_peer_preferred:
    lea     rdx, [rbx + ha_quic_conn.peer_ids]
    cmp     byte [rdx + ha_quic_peerid.length], 0
    je      .refused                        ; a zero-length ID's server offers none
    ; Not sequence 0's ID again.
    movzx   ecx, byte [rsi + httpasm_quic_params.preferred_cid_length]
    cmp     cl, [rdx + ha_quic_peerid.length]
    jne     .other_id
    push    rsi
    lea     rsi, [rsi + httpasm_quic_params.preferred_cid]
    lea     rdi, [rdx + ha_quic_peerid.cid]
    repe    cmpsb
    pop     rsi
    je      .refused
.other_id:
    ; Not its token again (when sequence 0 has one: the server's stateless_reset_token).
    test    byte [rdx + ha_quic_peerid.flags], PI_TOKEN
    jz      .add
    movdqu  xmm0, [rsi + httpasm_quic_params.preferred_token]
    movdqu  xmm1, [rdx + ha_quic_peerid.token]
    pcmpeqb xmm0, xmm1
    pmovmskb eax, xmm0
    cmp     eax, 0xFFFF
    je      .refused
.add:
    lea     rdi, [rdx + HA_QUIC_ID_SIZE]   ; (the second entry: nothing else is held yet)
    mov     qword [rdi + ha_quic_peerid.seq], 1
    movdqu  xmm0, [rsi + httpasm_quic_params.preferred_token]
    movdqu  [rdi + ha_quic_peerid.token], xmm0
    movzx   ecx, byte [rsi + httpasm_quic_params.preferred_cid_length]
    mov     [rdi + ha_quic_peerid.length], cl
    mov     byte [rdi + ha_quic_peerid.flags], PI_USED | PI_TOKEN
    lea     rsi, [rsi + httpasm_quic_params.preferred_cid]
    lea     rdi, [rdi + ha_quic_peerid.cid]
    rep     movsb
    mov     qword [rbx + ha_quic_conn.peer_seen], 3     ; sequence numbers 1 and 0
    mov     qword [rbx + ha_quic_conn.peer_seen_top], 2
    xor     eax, eax
    ret
.refused:
    mov     eax, -HTTPASM_QUIC_TRANSPORT_PARAMETER_ERROR
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_new_id_in - a NEW_CONNECTION_ID frame (19.15; the file's header has the rules).
;   In: rbx the connection, rdx the frame (v1 its Sequence Number, v2 its Retire Prior To,
;   data/length the ID with its 16-octet token right after: httpasm_quic_frame_read checked the ID's
;   length, 1-20, and that Retire Prior To is not past the number). Out: eax 0, or
;   -HTTPASM_QUIC_PROTOCOL_VIOLATION, -HTTPASM_QUIC_CONNECTION_ID_LIMIT_ERROR. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_new_id_in:function hidden (ha_quic_new_id_in.end - ha_quic_new_id_in)
align 16
ha_quic_new_id_in:
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    mov     r12, rdx                        ; the frame
    ; We send to a zero-length ID: the peer may give us none (19.15-6#2) - its IDs are all of the
    ; length its first one had, so the active path's tells.
    cmp     byte [rbx + ha_quic_conn.dcid_length], 0
    je      .violation
    mov     r13, [r12 + httpasm_quic_frame.v1]      ; its number
    ; ---- Against every ID held: the same frame again is nothing (19.15-7); one that reuses a held
    ; number for another ID or token, a held ID under another number, or a held token for another ID
    ; is a PROTOCOL_VIOLATION (19.15-8, 10.3.2-6#2).
    lea     r15, [rbx + ha_quic_conn.peer_ids]
    mov     ebp, HA_QUIC_PEER_IDS
.held:
    test    byte [r15 + ha_quic_peerid.flags], PI_USED
    jz      .held_next
    call    .same_id
    jne     .other_id
    cmp     r13, [r15 + ha_quic_peerid.seq]
    jne     .violation                      ; its ID under another number
    test    byte [r15 + ha_quic_peerid.flags], PI_TOKEN
    jz      .violation                      ; (a held ID without a token: sequence 0 of a server's
                                            ; client, which no frame numbers 0 again)
    call    .same_token
    jne     .violation                      ; its ID with another token
    jmp     .nothing                        ; the frame again
.other_id:
    cmp     r13, [r15 + ha_quic_peerid.seq]
    je      .violation                      ; its number for another ID
    test    byte [r15 + ha_quic_peerid.flags], PI_TOKEN
    jz      .held_next
    call    .same_token
    je      .violation                      ; another ID's token
.held_next:
    add     r15, HA_QUIC_ID_SIZE
    dec     ebp
    jnz     .held
    ; ---- A number seen before and held no more: its ID was retired and forgotten. A late repeat of
    ; its frame changes nothing (taking it again would bring back an ID the peer considers retired).
    mov     rax, r13
    call    .seen
    jc      .nothing
    ; ---- Retire Prior To: only an increase counts (19.15-10). Every ID below it is retired before
    ; the new one is added (5.1.2-5); the paths that used them take others below.
    mov     r14, [r12 + httpasm_quic_frame.v2]
    cmp     r14, [rbx + ha_quic_conn.peer_rpt]
    jbe     .add
    mov     [rbx + ha_quic_conn.peer_rpt], r14
    lea     r15, [rbx + ha_quic_conn.peer_ids]
    mov     ebp, HA_QUIC_PEER_IDS
.retire:
    mov     al, [r15 + ha_quic_peerid.flags]
    test    al, PI_USED
    jz      .retire_next
    test    al, PI_RETIRE | PI_RETIRING
    jnz     .retire_next
    cmp     [r15 + ha_quic_peerid.seq], r14
    jae     .retire_next
    or      byte [r15 + ha_quic_peerid.flags], PI_RETIRE
    mov     byte [rbx + ha_quic_conn.ids_owed], 1   ; (step 10: its RETIRE_CONNECTION_ID owed - conn.inc)
.retire_next:
    add     r15, HA_QUIC_ID_SIZE
    dec     ebp
    jnz     .retire
.add:
    ; ---- The new ID into a free entry - retired at once when below Retire Prior To (19.15-11): it
    ; is held only for its RETIRE_CONNECTION_ID. The entries are three times the limit we advertise
    ; (the first ones of the table): every ID it lets be active and twice that retiring (5.1.2-6#2).
    ; None free: CONNECTION_ID_LIMIT_ERROR (5.1.2-6#4).
    lea     r15, [rbx + ha_quic_conn.peer_ids]
    mov     rax, [rbx + ha_quic_conn.config]
    mov     ebp, [rax + httpasm_quic_config.params + httpasm_quic_params.active_connection_id_limit]
    lea     ebp, [rbp + rbp * 2]            ; (config_init kept the limit at 8 at most: 24, the table)
.free:
    cmp     byte [r15 + ha_quic_peerid.flags], 0
    je      .found
    add     r15, HA_QUIC_ID_SIZE
    dec     ebp
    jnz     .free
    jmp     .limit
.found:
    mov     rax, r13
    call    .mark_seen
    mov     [r15 + ha_quic_peerid.seq], r13
    mov     rsi, [r12 + httpasm_quic_frame.data]
    mov     rcx, [r12 + httpasm_quic_frame.length]
    mov     [r15 + ha_quic_peerid.length], cl
    lea     rdi, [r15 + ha_quic_peerid.cid]
    rep     movsb                           ; (rsi now at the token, right after the ID)
    movdqu  xmm0, [rsi]
    movdqu  [r15 + ha_quic_peerid.token], xmm0
    mov     al, PI_USED | PI_TOKEN
    cmp     r13, [rbx + ha_quic_conn.peer_rpt]
    jae     .flagged
    or      al, PI_RETIRE
    mov     byte [rbx + ha_quic_conn.ids_owed], 1   ; (step 10: retired at once - its frame owed)
.flagged:
    mov     [r15 + ha_quic_peerid.flags], al
    ; ---- More active IDs than our active_connection_id_limit: CONNECTION_ID_LIMIT_ERROR (5.1.1-5).
    xor     ecx, ecx
    lea     r15, [rbx + ha_quic_conn.peer_ids]
    mov     ebp, HA_QUIC_PEER_IDS
.count:
    mov     al, [r15 + ha_quic_peerid.flags]
    and     al, PI_USED | PI_RETIRE | PI_RETIRING
    cmp     al, PI_USED
    jne     .count_next
    inc     ecx
.count_next:
    add     r15, HA_QUIC_ID_SIZE
    dec     ebp
    jnz     .count
    mov     rax, [rbx + ha_quic_conn.config]
    cmp     rcx, [rax + httpasm_quic_config.params + httpasm_quic_params.active_connection_id_limit]
    ja      .limit
    ; ---- Paths whose ID was retired, and paths that waited for one, take an unused one.
    call    ha_quic_paths_ids
.nothing:
    xor     eax, eax
.out:
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret
.violation:
    mov     eax, -HTTPASM_QUIC_PROTOCOL_VIOLATION
    jmp     .out
.limit:
    mov     eax, -HTTPASM_QUIC_CONNECTION_ID_LIMIT_ERROR
    jmp     .out

; .same_id: ZF set when the frame's (r12) ID is entry r15's. Clobbers rcx, rsi, rdi.
.same_id:
    mov     rcx, [r12 + httpasm_quic_frame.length]
    cmp     cl, [r15 + ha_quic_peerid.length]
    jne     .same_id_done
    mov     rsi, [r12 + httpasm_quic_frame.data]
    lea     rdi, [r15 + ha_quic_peerid.cid]
    repe    cmpsb                           ; (1-20 octets: never 0, so ZF is the compare's)
.same_id_done:
    ret

; .same_token: ZF set when the frame's token is entry r15's. The peer's tokens are no secret of
; ours (we only match datagrams against them, in constant time: ha_quic_reset_match), so a plain
; compare. Clobbers rax, xmm0, xmm1.
.same_token:
    mov     rax, [r12 + httpasm_quic_frame.data]
    add     rax, [r12 + httpasm_quic_frame.length]
    movdqu  xmm0, [rax]
    movdqu  xmm1, [r15 + ha_quic_peerid.token]
    pcmpeqb xmm0, xmm1
    pmovmskb eax, xmm0
    cmp     eax, 0xFFFF
    ret

; .seen: CF set when sequence number rax was seen (or lies 64 or more below the largest seen: those
; count as seen - the peer gives no new ID that far behind its others). Clobbers rcx, rdx.
.seen:
    mov     rcx, [rbx + ha_quic_conn.peer_seen_top]
    cmp     rax, rcx
    jae     .unseen                         ; at or past the top: new
    sub     rcx, rax
    dec     rcx                             ; its distance below the largest
    ; (At exactly 64 the bt below would answer alike - a register bt takes its offset mod 64, bit 0,
    ; the largest's, always set - so the bound is the window's rule written out, not an outcome.)
    cmp     rcx, 64
    jae     .seen_far
    mov     rdx, [rbx + ha_quic_conn.peer_seen]
    bt      rdx, rcx                        ; (CF: its bit)
    ret
.seen_far:
    stc
    ret
.unseen:
    clc
    ret

; .mark_seen: sequence number rax marked seen (.seen answered no). Clobbers rcx, rdx.
.mark_seen:
    mov     rcx, [rbx + ha_quic_conn.peer_seen_top]
    cmp     rax, rcx
    jb      .mark_below
    lea     rdx, [rax + 1]
    mov     [rbx + ha_quic_conn.peer_seen_top], rdx
    sub     rdx, rcx                        ; the window moves up this far (1 at least)
    mov     rcx, rdx
    mov     rdx, [rbx + ha_quic_conn.peer_seen]
    cmp     rcx, 64
    jb      .slide
    xor     edx, edx                        ; (a shift by 64 or more would wrap its count)
    jmp     .slid
.slide:
    shl     rdx, cl
.slid:
    or      rdx, 1                          ; the new largest
    mov     [rbx + ha_quic_conn.peer_seen], rdx
    ret
.mark_below:
    sub     rcx, rax
    dec     rcx                             ; (below 64: .seen saw it in the window)
    mov     rdx, [rbx + ha_quic_conn.peer_seen]
    bts     rdx, rcx
    mov     [rbx + ha_quic_conn.peer_seen], rdx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_retire_id_in - a RETIRE_CONNECTION_ID frame (19.16): a number we never issued is a
; PROTOCOL_VIOLATION (19.16-7), and so is the number of the ID the packet carrying it was sent to
; (19.16-8#2: the peer may not retire the ID it addresses in the same packet); one retired already is
; nothing; else the ID is retired - told to the caller (RETIRED_ID) unless it never was (its NEW_ID
; still waiting: no frame gave it out either, and no route was made) - and the report pass issues
; another (5.1.1-6#1).
;   In: rbx the connection (.rx_id the packet's Destination ID's entry), rdx the frame (v1 the
;   number). Out: eax 0 or -HTTPASM_QUIC_PROTOCOL_VIOLATION. Clobbers rax, rcx, rdx, r8.
; -----------------------------------------------------------------------------
global ha_quic_retire_id_in:function hidden (ha_quic_retire_id_in.end - ha_quic_retire_id_in)
align 16
ha_quic_retire_id_in:
    mov     rax, [rdx + httpasm_quic_frame.v1]
    cmp     rax, [rbx + ha_quic_conn.our_next]
    jae     .violation                      ; never issued
    movzx   ecx, byte [rbx + ha_quic_conn.rx_id]
    cmp     ecx, HA_QUIC_NONE
    je      .find                           ; (a guard, never an index: only Initial and 0-RTT packets
                                            ; reach a server addressed to an ID not in its table, the
                                            ; client's original one, and neither carries this frame -
                                            ; RFC 9000 12.4, 12.5)
    imul    ecx, ecx, HA_QUIC_ID_SIZE
    cmp     rax, [rbx + ha_quic_conn.our_ids + rcx + ha_quic_ourid.seq]
    je      .violation                      ; the ID this packet was sent to
.find:
    lea     rcx, [rbx + ha_quic_conn.our_ids]
    mov     edx, HA_QUIC_OUR_IDS
.entry:
    mov     r8b, [rcx + ha_quic_ourid.flags]
    and     r8b, OI_USED | OI_RETIRED
    cmp     r8b, OI_USED
    jne     .next
    cmp     rax, [rcx + ha_quic_ourid.seq]
    je      .retire
.next:
    add     rcx, HA_QUIC_ID_SIZE
    dec     edx
    jnz     .entry
    xor     eax, eax                        ; retired already
    ret
.retire:
    dec     dword [rbx + ha_quic_conn.our_count]
    test    byte [rcx + ha_quic_ourid.flags], OI_TELL
    jz      .tell
    mov     byte [rcx + ha_quic_ourid.flags], 0     ; never told: gone quietly
    xor     eax, eax
    ret
.tell:
    mov     byte [rcx + ha_quic_ourid.flags], OI_USED | OI_RETIRED  ; (nothing more owed for it)
    xor     eax, eax
    ret
.violation:
    mov     eax, -HTTPASM_QUIC_PROTOCOL_VIOLATION
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_ids_target - how many of our IDs should be in use now: none before the handshake is
; confirmed - no path but the handshake's can be used before (RFC 9000 9-2), and a server's 0.5-RTT
; packets would spend first-flight octets, under the amplification limit, on IDs nobody may use yet
; - or once the connection closes; else config.ids (normalized: 1-8) capped by the peer's
; active_connection_id_limit (5.1.1-4#2: never more).
;   In: rdi the connection. Out: eax the target. Clobbers rcx.
; -----------------------------------------------------------------------------
align 16
ha_quic_ids_target:
    xor     eax, eax
    ; (Once closing nothing calls this - ha_quic_report and ha_quic_pending leave at their first test
    ; - so the state test states the rule above rather than steering any call made today.)
    cmp     dword [rdi + ha_quic_conn.state], QC_CLOSING
    jae     .done
    test    dword [rdi + ha_quic_conn.flags], QF_CONFIRMED
    jz      .done
    test    dword [rdi + ha_quic_conn.flags], QF_PEER_PARAMS
    jz      .done                           ; (confirmed implies them: kept as the guard it states)
    cmp     qword [rdi + ha_quic_conn.keys_tx + HTTPASM_QUIC_APPLICATION * 8], 0
    je      .done
    mov     rcx, [rdi + ha_quic_conn.config]
    mov     eax, [rcx + httpasm_quic_config.ids]
    mov     rcx, [rdi + ha_quic_conn.peer + httpasm_quic_params.active_connection_id_limit]
    cmp     rcx, rax
    jae     .done
    mov     eax, ecx                        ; (the peer's limit is 2 at least: 18.2)
.done:
    ret

; -----------------------------------------------------------------------------
; ha_quic_ids_report - the report pass's IDs (quic_stream.asm's ha_quic_report calls it after the
; streams' news): each retired ID's RETIRED_ID (the entry then spent: freed at the next call, since
; the event points at its octets), each issued ID's NEW_ID - after which its NEW_CONNECTION_ID is
; owed, unless the transport parameters carried it (OI_PARAM) - and new IDs while fewer than the
; target are in use, each told as it is made. Stops at the first event that finds no room: the rest
; waits (httpasm_quic_deadline answers 0 meanwhile: ha_quic_ids_pending). A random source that fails
; to draw an ID closes the connection (INTERNAL_ERROR): as anywhere else it is needed.
;   In: rbx the connection (the call's array set). Out: CF set when the array filled. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_ids_report:function hidden (ha_quic_ids_report.end - ha_quic_ids_report)
align 16
ha_quic_ids_report:
    push    r12
    push    r13
    sub     rsp, 8                          ; (16-aligned at the calls)
    lea     r12, [rbx + ha_quic_conn.our_ids]
    mov     r13d, HA_QUIC_OUR_IDS
.retired:
    test    byte [r12 + ha_quic_ourid.flags], OI_RETIRED
    jz      .retired_next
    mov     esi, HTTPASM_QUIC_EVENT_RETIRED_ID
    call    .tell
    jc      .out
    mov     byte [r12 + ha_quic_ourid.flags], OI_SPENT
.retired_next:
    add     r12, HA_QUIC_ID_SIZE
    dec     r13d
    jnz     .retired
    lea     r12, [rbx + ha_quic_conn.our_ids]
    mov     r13d, HA_QUIC_OUR_IDS
.issued:
    test    byte [r12 + ha_quic_ourid.flags], OI_TELL
    jz      .issued_next
    call    .told
    jc      .out
.issued_next:
    add     r12, HA_QUIC_ID_SIZE
    dec     r13d
    jnz     .issued
.top:
    mov     rdi, rbx
    call    ha_quic_ids_target
    cmp     [rbx + ha_quic_conn.our_count], eax
    jae     .done
    lea     r12, [rbx + ha_quic_conn.our_ids]
    mov     r13d, HA_QUIC_OUR_IDS
.free:
    cmp     byte [r12 + ha_quic_ourid.flags], 0
    je      .issue
    add     r12, HA_QUIC_ID_SIZE
    dec     r13d
    jnz     .free
    jmp     .done                           ; (every entry used or spent: the next call frees the
                                            ; spent ones and goes on)
.issue:
    mov     rdi, r12
    call    ha_quic_our_issue
    test    eax, eax
    jnz     .failed
    or      byte [r12 + ha_quic_ourid.flags], OI_TELL
    inc     dword [rbx + ha_quic_conn.our_count]
    call    .told
    jc      .out
    jmp     .top
.failed:
    mov     byte [r12 + ha_quic_ourid.flags], 0
    neg     eax
    mov     esi, eax
    xor     edx, edx
    call    ha_quic_fail
.done:
    clc
.out:
    lea     rsp, [rsp + 8]                  ; (lea keeps CF, the answer: an add would clear it)
    pop     r13
    pop     r12
    ret

; .told: NEW_ID for entry r12 (OI_TELL), then its frame owed unless OI_PARAM. CF set when the array
; is full (OI_TELL kept: told next time). Clobbers the caller-saved registers.
.told:
    mov     esi, HTTPASM_QUIC_EVENT_NEW_ID
    call    .tell
    jc      .told_out
    mov     al, [r12 + ha_quic_ourid.flags]
    and     al, ~OI_TELL
    test    al, OI_PARAM
    jnz     .told_set
    or      al, OI_OWED
    mov     byte [rbx + ha_quic_conn.ids_owed], 1   ; (step 10: its NEW_CONNECTION_ID owed - conn.inc)
.told_set:
    mov     [r12 + ha_quic_ourid.flags], al
    clc
.told_out:
    ret

; .tell: event esi for entry r12 - a its number, data/length its ID - in a slot below the reserve.
; CF set when there is none. Clobbers the caller-saved registers.
.tell:
    mov     rcx, [r12 + ha_quic_ourid.seq]
    xor     edx, edx
    xor     r8d, r8d
    lea     r9, [r12 + ha_quic_ourid.cid]
    movzx   eax, byte [r12 + ha_quic_ourid.length]
    push    rax                             ; length (the seventh)
    call    ha_quic_event_data
    pop     rax                             ; (pop keeps CF)
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_ids_pending - whether the report pass has IDs to tell or to issue (an earlier array had no
; room, or an entry spent this call frees at the next): httpasm_quic_deadline answers 0 then. An entry
; still to be told retired (OI_RETIRED) always leaves .our_count under the target as well - each
; retirement takes one off, and the report pass issues nothing before every RETIRED_ID went - so the
; count answers yes for it too; the flag is tested as what the entry itself still owes.
;   In: rdi the connection. Out: eax 1 or 0. Clobbers rcx, rdx.
; -----------------------------------------------------------------------------
global ha_quic_ids_pending:function hidden (ha_quic_ids_pending.end - ha_quic_ids_pending)
align 16
ha_quic_ids_pending:
    lea     rcx, [rdi + ha_quic_conn.our_ids]
    mov     edx, HA_QUIC_OUR_IDS
.entry:
    test    byte [rcx + ha_quic_ourid.flags], OI_TELL | OI_RETIRED
    jnz     .yes
    add     rcx, HA_QUIC_ID_SIZE
    dec     edx
    jnz     .entry
    call    ha_quic_ids_target
    cmp     [rdi + ha_quic_conn.our_count], eax
    jb      .yes
    xor     eax, eax
    ret
.yes:
    mov     eax, 1
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_ids_reclaim - the entries spent by the last call's RETIRED_ID events freed (their octets
; were the events' data: valid until this call).
;   In: rbx the connection. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
global ha_quic_ids_reclaim:function hidden (ha_quic_ids_reclaim.end - ha_quic_ids_reclaim)
align 16
ha_quic_ids_reclaim:
    lea     rax, [rbx + ha_quic_conn.our_ids]
    mov     ecx, HA_QUIC_OUR_IDS
.entry:
    cmp     byte [rax + ha_quic_ourid.flags], OI_SPENT
    jne     .next
    mov     byte [rax + ha_quic_ourid.flags], 0
.next:
    add     rax, HA_QUIC_ID_SIZE
    dec     ecx
    jnz     .entry
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_ids_wants - whether a NEW_CONNECTION_ID or RETIRE_CONNECTION_ID is owed (quic_flow.asm's
; ha_quic_flow_wants asks: either is ack-eliciting). (M4 step 10) .ids_owed 0 answers 0 at once - no
; flag was set since the last scan that found none; a scan that finds none clears it. The scan ran for
; every packet before: about 200 instructions a packet in the flagship's profile.
;   In: rbx the connection. Out: eax 1 or 0. Clobbers rcx, rdx.
; -----------------------------------------------------------------------------
global ha_quic_ids_wants:function hidden (ha_quic_ids_wants.end - ha_quic_ids_wants)
align 16
ha_quic_ids_wants:
    xor     eax, eax
    cmp     byte [rbx + ha_quic_conn.ids_owed], 0
    je      .none                           ; nothing set since the last scan found none
    lea     rcx, [rbx + ha_quic_conn.our_ids]
    mov     edx, HA_QUIC_OUR_IDS
.ours:
    mov     al, [rcx + ha_quic_ourid.flags]
    and     al, OI_OWED | OI_TELL
    cmp     al, OI_OWED
    je      .yes
    add     rcx, HA_QUIC_ID_SIZE
    dec     edx
    jnz     .ours
    lea     rcx, [rbx + ha_quic_conn.peer_ids]
    mov     edx, HA_QUIC_PEER_IDS
.theirs:
    test    byte [rcx + ha_quic_peerid.flags], PI_RETIRE
    jnz     .yes
    add     rcx, HA_QUIC_ID_SIZE
    dec     edx
    jnz     .theirs
    ; None owed: the hint goes until a site sets a flag again (a frame written since the hint was set
    ; cleared its own flag, so this is where a hint ends).
    mov     byte [rbx + ha_quic_conn.ids_owed], 0
    xor     eax, eax
.none:
    ret
.yes:
    mov     eax, 1
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_ids_out - the NEW_CONNECTION_ID frames owed (Retire Prior To always 0: our IDs never need
; retiring early, so 5.1.2-7's update never happens) and the RETIRE_CONNECTION_ID frames owed, each
; written whole or left for the next packet, each recorded (SK_NEW_ID, SK_RETIRE_ID) for its
; acknowledgment and, from step 5, its loss. quic_flow.asm's ha_quic_flow_out calls it first, so
; its records lie in the packet's run. A RETIRE_CONNECTION_ID never names the ID the packet goes to
; (19.16-8#1): an ID is retired only once no path - the active one included - uses it. (M4 step 10)
; With .ids_owed 0 nothing is owed: no frame, at once, rather than both tables walked for every packet.
;   In: rbx the connection, rdi the cursor, r13 the end. Out: rdi past what was written, eax the
;   frame records made. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_ids_out:function hidden (ha_quic_ids_out.end - ha_quic_ids_out)
align 16
ha_quic_ids_out:
    xor     eax, eax                        ; no record made
    cmp     byte [rbx + ha_quic_conn.ids_owed], 0
    jne     .owed
    ret                                     ; (rdi untouched: nothing written)
.owed:
    push    r12
    push    r14
    push    r15
    xor     r15d, r15d                      ; records made
    lea     r12, [rbx + ha_quic_conn.our_ids]
    mov     r14d, HA_QUIC_OUR_IDS
.ours:
    mov     al, [r12 + ha_quic_ourid.flags]
    and     al, OI_OWED | OI_TELL
    cmp     al, OI_OWED
    jne     .ours_next
    mov     eax, [rbx + ha_quic_conn.sframe_mask]
    cmp     [rbx + ha_quic_conn.sframe_count], eax
    ja      .done                           ; no record left (count > mask): the rest goes later
    ; Its octets: type, number, Retire Prior To (one), the length (one), the ID, the token.
    mov     rax, [r12 + ha_quic_ourid.seq]
    call    .size
    movzx   edx, byte [r12 + ha_quic_ourid.length]
    lea     rax, [rcx + rdx + 1 + 1 + 1 + 16]
    mov     rcx, r13
    sub     rcx, rdi
    cmp     rax, rcx
    ja      .done                           ; not in this packet
    mov     byte [rdi], HTTPASM_QUIC_FRAME_NEW_CONNECTION_ID
    inc     rdi
    mov     rax, [r12 + ha_quic_ourid.seq]
    call    ha_quic_varint_put              ; (measured: it fits)
    mov     byte [rdi], 0                   ; Retire Prior To
    movzx   ecx, byte [r12 + ha_quic_ourid.length]
    mov     [rdi + 1], cl
    add     rdi, 2
    lea     rsi, [r12 + ha_quic_ourid.cid]
    rep     movsb
    movdqu  xmm0, [r12 + ha_quic_ourid.token]
    movdqu  [rdi], xmm0
    add     rdi, 16
    and     byte [r12 + ha_quic_ourid.flags], ~OI_OWED
    mov     rsi, [r12 + ha_quic_ourid.seq]
    xor     edx, edx
    xor     ecx, ecx
    mov     r8d, SK_NEW_ID
    xor     r9d, r9d
    call    ha_quic_sframe_add
    inc     r15d
.ours_next:
    add     r12, HA_QUIC_ID_SIZE
    dec     r14d
    jnz     .ours
    lea     r12, [rbx + ha_quic_conn.peer_ids]
    mov     r14d, HA_QUIC_PEER_IDS
.theirs:
    test    byte [r12 + ha_quic_peerid.flags], PI_RETIRE
    jz      .theirs_next
    mov     eax, [rbx + ha_quic_conn.sframe_mask]
    cmp     [rbx + ha_quic_conn.sframe_count], eax
    ja      .done                           ; (count > mask: the ring full)
    mov     rax, [r12 + ha_quic_peerid.seq]
    call    .size
    inc     ecx                             ; (the type)
    mov     rax, r13
    sub     rax, rdi
    cmp     rcx, rax
    ja      .done
    mov     byte [rdi], HTTPASM_QUIC_FRAME_RETIRE_CONNECTION_ID
    inc     rdi
    mov     rax, [r12 + ha_quic_peerid.seq]
    call    ha_quic_varint_put
    mov     al, [r12 + ha_quic_peerid.flags]
    and     al, ~PI_RETIRE
    or      al, PI_RETIRING
    mov     [r12 + ha_quic_peerid.flags], al
    mov     rsi, [r12 + ha_quic_peerid.seq]
    xor     edx, edx
    xor     ecx, ecx
    mov     r8d, SK_RETIRE_ID
    xor     r9d, r9d
    call    ha_quic_sframe_add
    inc     r15d
.theirs_next:
    add     r12, HA_QUIC_ID_SIZE
    dec     r14d
    jnz     .theirs
.done:
    mov     eax, r15d
    pop     r15
    pop     r14
    pop     r12
    ret

; .size: ecx = rax's variable-length integer octets (1, 2, 4, 8). Clobbers nothing else.
.size:
    mov     ecx, 1
    cmp     rax, 63
    jbe     .sized
    mov     ecx, 2
    cmp     rax, 16383
    jbe     .sized
    mov     ecx, 4
    cmp     rax, 0x3FFFFFFF
    jbe     .sized
    mov     ecx, 8
.sized:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_ids_acked - a RETIRE_CONNECTION_ID acknowledged (its frame record released): the peer has
; the retirement, so the entry is forgotten (5.1.2-6#1). Its number stays seen (.peer_seen): a late
; repeat of its NEW_CONNECTION_ID does not bring it back.
;   In: rbx the connection, rsi the number retired. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
global ha_quic_ids_acked:function hidden (ha_quic_ids_acked.end - ha_quic_ids_acked)
align 16
ha_quic_ids_acked:
    lea     rax, [rbx + ha_quic_conn.peer_ids]
    mov     ecx, HA_QUIC_PEER_IDS
.entry:
    test    byte [rax + ha_quic_peerid.flags], PI_RETIRING
    jz      .next
    cmp     rsi, [rax + ha_quic_peerid.seq]
    jne     .next
    mov     byte [rax + ha_quic_peerid.flags], 0
    ret
.next:
    add     rax, HA_QUIC_ID_SIZE
    dec     ecx
    jnz     .entry
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_ids_lost - (5a) a NEW_CONNECTION_ID or RETIRE_CONNECTION_ID whose packet was declared lost or
; reclaimed by a PTO (quic_flow.asm's ha_quic_frames_lost), owed again (RFC 9000 13.3: "New connection
; IDs are sent in NEW_CONNECTION_ID frames and retransmitted if the packet containing them is lost";
; "Retired connection IDs are sent in RETIRE_CONNECTION_ID frames and retransmitted if the packet
; containing them is lost"): our ID while it is ours and the peer has not retired it (an entry gone, or
; OI_RETIRED, means the peer had it and let it go - nothing to send); the retirement while it is not
; acknowledged (PI_RETIRING: the entry is forgotten once one is - ha_quic_ids_acked). The frame sent again
; is the same: our ID's entry and the retired number do not change.
;   In: rbx the connection, rsi the sequence number, r8d the kind (SK_NEW_ID or SK_RETIRE_ID). Clobbers
;   rax, rcx.
; -----------------------------------------------------------------------------
global ha_quic_ids_lost:function hidden (ha_quic_ids_lost.end - ha_quic_ids_lost)
align 16
ha_quic_ids_lost:
    cmp     r8d, SK_NEW_ID
    jne     .retired
    lea     rax, [rbx + ha_quic_conn.our_ids]
    mov     ecx, HA_QUIC_OUR_IDS
.ours:
    test    byte [rax + ha_quic_ourid.flags], OI_USED
    jz      .ours_next
    cmp     rsi, [rax + ha_quic_ourid.seq]
    jne     .ours_next
    ; (OI_RETIRED lives within the call that took the RETIRE_CONNECTION_ID alone: that call's report pass
    ; writes the entry's flags whole as OI_SPENT, so an OI_OWED set beside it - mutation testing's CI2 -
    ; reaches a writer only when the RETIRED_ID event found the array full and waits: a rare path.)
    test    byte [rax + ha_quic_ourid.flags], OI_RETIRED
    jnz     .done                           ; the peer retired it: it had it
    or      byte [rax + ha_quic_ourid.flags], OI_OWED
    mov     byte [rbx + ha_quic_conn.ids_owed], 1   ; (step 10: owed again - conn.inc)
    ret
.ours_next:
    add     rax, HA_QUIC_ID_SIZE
    dec     ecx
    jnz     .ours
    ret
.retired:
    lea     rax, [rbx + ha_quic_conn.peer_ids]
    mov     ecx, HA_QUIC_PEER_IDS
.theirs:
    test    byte [rax + ha_quic_peerid.flags], PI_RETIRING
    jz      .theirs_next
    cmp     rsi, [rax + ha_quic_peerid.seq]
    jne     .theirs_next
    mov     cl, [rax + ha_quic_peerid.flags]
    and     cl, ~PI_RETIRING
    or      cl, PI_RETIRE
    mov     [rax + ha_quic_peerid.flags], cl
    mov     byte [rbx + ha_quic_conn.ids_owed], 1   ; (step 10: owed again - conn.inc)
    ret
.theirs_next:
    add     rax, HA_QUIC_ID_SIZE
    dec     ecx
    jnz     .theirs
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_reset_match - whether a datagram that opened no packet ends in a stateless reset token of
; the peer's (10.3.1): the tokens of its IDs we sent with and did not retire alone (10.3.1-3), each
; compared in constant time (httpasm_quic_reset_token_equal: 10.3.1-4), every one of them whatever
; an earlier one answered.
;   In: rbx the connection, rdi the datagram's last 16 octets. Out: eax 1 or 0. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_reset_match:function hidden (ha_quic_reset_match.end - ha_quic_reset_match)
align 16
ha_quic_reset_match:
    push    r12
    push    r13
    push    r14
    mov     r12, rdi
    lea     r13, [rbx + ha_quic_conn.peer_ids]
    mov     r14d, HA_QUIC_PEER_IDS
    xor     r9d, r9d                        ; the answer (the compare is a leaf: r9 survives it)
.entry:
    mov     al, [r13 + ha_quic_peerid.flags]
    and     al, PI_USED | PI_TOKEN | PI_SENT | PI_RETIRE | PI_RETIRING
    cmp     al, PI_USED | PI_TOKEN | PI_SENT
    jne     .next
    mov     rdi, r12
    lea     rsi, [r13 + ha_quic_peerid.token]
    call    httpasm_quic_reset_token_equal
    or      r9d, eax
.next:
    add     r13, HA_QUIC_ID_SIZE
    dec     r14d
    jnz     .entry
    mov     eax, r9d
    pop     r14
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_peer_take - an unused ID of the peer's for a path (9.5-3, 9.5-4#1: a new path never sends
; with an ID another path used): held, not retired, never given to a path. It is marked taken.
;   In: rbx the connection. Out: eax its entry + 1, or 0 when there is none (the path sends nothing
;   until a NEW_CONNECTION_ID brings one: 9.3-2). Clobbers rcx, rdx.
; -----------------------------------------------------------------------------
global ha_quic_peer_take:function hidden (ha_quic_peer_take.end - ha_quic_peer_take)
align 16
ha_quic_peer_take:
    lea     rcx, [rbx + ha_quic_conn.peer_ids]
    xor     eax, eax
.entry:
    mov     dl, [rcx + ha_quic_peerid.flags]
    and     dl, PI_USED | PI_TAKEN | PI_RETIRE | PI_RETIRING
    cmp     dl, PI_USED
    je      .found
    add     rcx, HA_QUIC_ID_SIZE
    inc     eax
    cmp     eax, HA_QUIC_PEER_IDS
    jb      .entry
    xor     eax, eax
    ret
.found:
    or      byte [rcx + ha_quic_peerid.flags], PI_TAKEN
    inc     eax
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_peer_release - a path stops using its ID: retired (5.1.2-3) unless another path uses it
; too (a NAT rebinding's new path shares its old one's: 9.5-4#2) or it is retired already. A path
; leaving (PF_LEAVING: its last answers to send) is no user: it sends them before any retirement
; goes, each call serving other paths first. (An ID retired already is left as it is - its frame is
; owed or sent once: a second PI_RETIRE on a retiring entry would send another. Paths renew retired
; IDs as they are retired, so only a slot that keeps one - a path let go whose ID was shared then and
; retired since by a Retire Prior To, its slot taken again before its last answers went - releases
; one twice.)
;   In: rbx the connection, eax the ID's entry + 1 (0: none - nothing to do), edx the slot letting go
;   of it (not counted among its users). Clobbers rax, rcx, r8.
; -----------------------------------------------------------------------------
global ha_quic_peer_release:function hidden (ha_quic_peer_release.end - ha_quic_peer_release)
align 16
ha_quic_peer_release:
    test    eax, eax
    jz      .done
    lea     r8, [rbx + ha_quic_conn.paths]
    xor     ecx, ecx
.path:
    cmp     ecx, edx
    je      .path_next
    test    dword [r8 + ha_quic_pth.flags], PF_USED
    jz      .path_next
    test    dword [r8 + ha_quic_pth.flags], PF_LEAVING
    jnz     .path_next
    cmp     [r8 + ha_quic_pth.peer_id], al
    je      .done                           ; still another path's
.path_next:
    add     r8, HA_QUIC_PATH_SIZE
    inc     ecx
    cmp     ecx, HTTPASM_QUIC_PATHS
    jb      .path
    dec     eax
    imul    eax, eax, HA_QUIC_ID_SIZE
    lea     rax, [rbx + ha_quic_conn.peer_ids + rax]
    test    byte [rax + ha_quic_peerid.flags], PI_RETIRE | PI_RETIRING
    jnz     .done
    or      byte [rax + ha_quic_peerid.flags], PI_RETIRE
    mov     byte [rbx + ha_quic_conn.ids_owed], 1   ; (step 10: its RETIRE_CONNECTION_ID owed - conn.inc)
.done:
    ret
.end:
