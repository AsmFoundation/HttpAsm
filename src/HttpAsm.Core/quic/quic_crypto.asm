; =============================================================================
; quic/quic_crypto.asm - the QUIC connection's CRYPTO streams, its TLS pump and its keys (M4 step
; 4a-2; RFC 9000 7, 19.6; RFC 9001 4, 5).
;
; TLS speaks to QUIC in byte streams, one per encryption level (RFC 9001 4.1.3). Inbound, a
; CRYPTO frame's octets that continue a level's stream go to httpasm_tls13_quic_receive at once,
; in place in the datagram; octets that come early wait in the level's ring (include/quic/conn.inc)
; until what precedes them arrives; octets already taken are dropped. Outbound, every chunk TLS
; queues is copied into the level's send area - QUIC keeps it until it is acknowledged, TLS's own
; output span is freed at once - and every secret TLS has made is turned into a packet protection
; key under the connection's version (ha_quic_pump, after every TLS call).
;
; A server holds its Initial stream whole until the first ClientHello is complete: the hello's
; version_information picks the version (RFC 9368 2.3) and our transport parameters must name it
; before TLS builds EncryptedExtensions, which it does in the very call that takes the hello
; (ha_quic_hello_taken, quic/quic_conn.asm, runs between).
;
; Keys: a server reads 1-RTT packets only once the handshake completes (RFC9001-5.7-2): TLS makes
; the client's 1-RTT secret with its own Finished and gives it out behind the client's, and the pump
; installs it only after QF_COMPLETE. (Mutation testing: either lock alone holds, so the pump's look
; can go and nothing changes. With both gone a request reaches its handler before its client has shown
; that it is the one who shook hands: tests/native/buffers.c sees that.) 0-RTT keys are made under the
; client's original version (RFC9369-4.1-9: never the negotiated one); every other level under the
; connection's version as it stands when TLS makes the secret - after a compatible switch, the new one.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "quic/conn.inc"

extern httpasm_quic_initial_secrets
extern httpasm_quic_key_init
extern httpasm_tls13_quic_receive
extern httpasm_tls13_quic_output
extern httpasm_tls13_quic_output_done
extern httpasm_tls13_quic_secret
extern httpasm_tls13_quic_discard
extern ha_quic_loss_forget
extern ha_quic_connected
extern ha_quic_ticket
extern ha_quic_hello_taken
extern ha_quic_peer_params
extern ha_quic_ku_install

section .rodata
align 4
; The secrets the pump turns into keys: { level, write, slot } for a client, then for a server.
; A server's 1-RTT read key is last in its table so .secrets can stop before it until the
; handshake completes.
qc_client_keys:
    db  HTTPASM_QUIC_EARLY, 1, KS_EARLY, 0
    db  HTTPASM_QUIC_HANDSHAKE, 0, KS_HANDSHAKE_RX, 0
    db  HTTPASM_QUIC_HANDSHAKE, 1, KS_HANDSHAKE_TX, 0
    db  HTTPASM_QUIC_APPLICATION, 1, KS_APP_TX, 0
    db  HTTPASM_QUIC_APPLICATION, 0, KS_APP_RX, 0
qc_server_keys:
    db  HTTPASM_QUIC_EARLY, 0, KS_EARLY, 0
    db  HTTPASM_QUIC_HANDSHAKE, 0, KS_HANDSHAKE_RX, 0
    db  HTTPASM_QUIC_HANDSHAKE, 1, KS_HANDSHAKE_TX, 0
    db  HTTPASM_QUIC_APPLICATION, 1, KS_APP_TX, 0
    db  HTTPASM_QUIC_APPLICATION, 0, KS_APP_RX, 0
QC_KEY_ROWS         equ 5

; A level's packet number space (its CRYPTO stream's index) and back: Initial 0, 0-RTT none,
; Handshake 1, 1-RTT 2.
qc_level_space:
    db  QS_INITIAL, 0xff, QS_HANDSHAKE, QS_APPLICATION
qc_space_level:
    db  HTTPASM_QUIC_INITIAL, HTTPASM_QUIC_HANDSHAKE, HTTPASM_QUIC_APPLICATION, 0

section .text

; -----------------------------------------------------------------------------
; ha_quic_initial_keys - the Initial keys for a version from a Destination Connection ID (RFC
; 9001 5.2; RFC 9369 3.3.1's salt): client_initial_secret and server_initial_secret from the
; ID, each made a key under the version's labels - a client writes with the client's, reads with
; the server's; a server the other way round.
;   In: rbx the connection, esi the version, rdx the ID, ecx its octets, r8 the read key to fill
;   (0: none), r9 the write key (0: none).
;   Out: eax 0, or -HTTPASM_QUIC_INTERNAL_ERROR (a version other than 1 and 2, or an ID past 20
;   octets: the callers never ask). The secrets are wiped from the stack before returning.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_initial_keys:function hidden (ha_quic_initial_keys.end - ha_quic_initial_keys)
align 16
ha_quic_initial_keys:
    push    r12
    push    r13
    push    r14
    sub     rsp, 64                         ; client_initial_secret, server_initial_secret
    mov     r12, r8
    mov     r13, r9
    mov     r14d, esi
    mov     edi, esi
    mov     rsi, rdx
    mov     edx, ecx
    mov     rcx, rsp
    lea     r8, [rsp + 32]
    call    httpasm_quic_initial_secrets
    test    eax, eax
    jnz     .failed
    test    r12, r12
    jz      .write
    mov     rdi, r12
    mov     esi, r14d
    mov     edx, HTTPASM_TLS_AES_128_GCM_SHA256
    lea     rcx, [rsp + 32]                 ; a client reads with the server's secret
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jz      .read_secret
    mov     rcx, rsp                        ; a server reads with the client's
.read_secret:
    call    httpasm_quic_key_init
    test    eax, eax
    jnz     .failed
.write:
    test    r13, r13
    jz      .done
    mov     rdi, r13
    mov     esi, r14d
    mov     edx, HTTPASM_TLS_AES_128_GCM_SHA256
    mov     rcx, rsp                        ; a client writes with its own
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jz      .write_secret
    lea     rcx, [rsp + 32]
.write_secret:
    call    httpasm_quic_key_init
    test    eax, eax
    jnz     .failed
.done:
    xor     eax, eax
.out:
    pxor    xmm0, xmm0                      ; the secrets go (they make every Initial key)
    movdqu  [rsp], xmm0
    movdqu  [rsp + 16], xmm0
    movdqu  [rsp + 32], xmm0
    movdqu  [rsp + 48], xmm0
    add     rsp, 64
    pop     r14
    pop     r13
    pop     r12
    ret
.failed:
    mov     eax, -HTTPASM_QUIC_INTERNAL_ERROR
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; ha_quic_pump - after every TLS call: TLS's queued chunks copied into the levels' send areas
; (QUIC keeps them until acknowledged; TLS's span is freed at once), then every secret TLS has
; that QUIC has not turned into a key yet, turned into one (the table above; a server's 1-RTT read
; key only once QF_COMPLETE, RFC9001-5.7-2).
;   In: rbx the connection. Out: eax 0, or -HTTPASM_QUIC_INTERNAL_ERROR (a chunk with no room - the
;   send areas are sized from TLS's own output span, so a sizing fault - or a key TLS's secret
;   could not make). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_pump:function hidden (ha_quic_pump.end - ha_quic_pump)
align 16
ha_quic_pump:
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 72                         ; [rsp] level, [rsp+8] octets, [rsp+16] suite,
                                            ; [rsp+24..72) a secret
.chunk:
    lea     rdi, [rbx + ha_quic_conn.tls]
    mov     rsi, rsp
    lea     rdx, [rsp + 8]
    call    httpasm_tls13_quic_output
    test    rax, rax
    jz      .secrets
    mov     r12, rax                        ; the chunk's octets
    mov     ecx, [rsp]                      ; its level
    cmp     ecx, HTTPASM_QUIC_APPLICATION
    ja      .internal
    lea     rdx, [rel qc_level_space]
    movzx   ecx, byte [rdx + rcx]
    cmp     ecx, QS_COUNT
    jae     .internal                       ; 0-RTT carries no CRYPTO data
    imul    ecx, ecx, ha_quic_crypto_size
    lea     r13, [rbx + ha_quic_conn.crypto + rcx]
    mov     rax, [r13 + ha_quic_crypto.send_length]
    lea     rdx, [rax + r12]
    cmp     rdx, [r13 + ha_quic_crypto.send_capacity]
    ja      .internal
    mov     rdi, [r13 + ha_quic_crypto.send]
    add     rdi, rax
    mov     rsi, [rsp + 8]
    mov     rcx, r12
    rep     movsb
    add     [r13 + ha_quic_crypto.send_length], r12
    lea     rdi, [rbx + ha_quic_conn.tls]
    mov     rsi, r12
    call    httpasm_tls13_quic_output_done
    jmp     .chunk

.secrets:
    lea     r12, [rel qc_client_keys]
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jz      .rows
    lea     r12, [rel qc_server_keys]
.rows:
    xor     r13d, r13d                      ; the row
.row:
    cmp     r13d, QC_KEY_ROWS
    jae     .done
    movzx   r14d, byte [r12 + r13 * 4]      ; the level
    movzx   r15d, byte [r12 + r13 * 4 + 1]  ; write
    ; A server's 1-RTT read key waits for the handshake's end (its row is the last).
    cmp     r13d, QC_KEY_ROWS - 1
    jne     .not_held
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jz      .not_held
    test    dword [rbx + ha_quic_conn.flags], QF_COMPLETE
    jz      .done
.not_held:
    lea     rax, [rbx + ha_quic_conn.keys_rx + r14 * 8]
    lea     rcx, [rbx + ha_quic_conn.keys_tx + r14 * 8]
    test    r15d, r15d
    cmovnz  rax, rcx
    cmp     qword [rax], 0
    jne     .next_row                       ; installed already
    lea     rdi, [rbx + ha_quic_conn.tls]
    mov     esi, r14d
    mov     edx, r15d
    lea     rcx, [rsp + 24]
    lea     r8, [rsp + 16]
    call    httpasm_tls13_quic_secret
    test    eax, eax
    jle     .next_row                       ; not there yet
    movzx   eax, byte [r12 + r13 * 4 + 2]   ; the slot: one of the connection's own, or of its handshake's (QKEY's place, or QKEY_HS's)
    mov     rdi, [rbx + ha_quic_conn.key_slots]
    cmp     eax, HA_QUIC_KEYS_OWN
    jb      .slot
    sub     eax, HA_QUIC_KEYS_OWN
    mov     rdi, [rbx + ha_quic_conn.handshake]
.slot:
    imul    eax, eax, httpasm_quic_key_size
    add     rdi, rax
    mov     esi, [rbx + ha_quic_conn.version]
    cmp     r14d, HTTPASM_QUIC_EARLY
    jne     .version_chosen
    mov     esi, [rbx + ha_quic_conn.original_version]  ; 0-RTT: the original version's labels
.version_chosen:
    mov     edx, [rsp + 16]
    lea     rcx, [rsp + 24]
    push    rdi
    sub     rsp, 8
    call    httpasm_quic_key_init
    add     rsp, 8
    pop     rdi
    test    eax, eax
    jnz     .internal
    lea     rax, [rbx + ha_quic_conn.keys_rx + r14 * 8]
    lea     rcx, [rbx + ha_quic_conn.keys_tx + r14 * 8]
    test    r15d, r15d
    cmovnz  rax, rcx
    mov     [rax], rdi                      ; installed
    ; (4d) A 1-RTT key: its secret kept for the key updates - TLS discards its own with the
    ; handshake - and the next generation made from it at once, before any packet can ask for it
    ; (RFC 9001 6.3-1, 9.5-3; quic/quic_rekey.asm).
    cmp     r14d, HTTPASM_QUIC_APPLICATION
    jne     .next_row
    mov     esi, r15d
    lea     rdx, [rsp + 24]
    call    ha_quic_ku_install
    test    eax, eax
    jnz     .internal
    ; (M4 step 12a) A client's 1-RTT write key installed: its 0-RTT key has no use from here (RFC 9001
    ; 4.9.3-2 - what its 0-RTT packets carried goes again in 1-RTT packets if lost), discarded with
    ; TLS's secret, so this loop's 0-RTT row finds nothing to make again.
    ; (Mutation testing: discarding at the 1-RTT read key too survives as equivalent - a client makes its
    ; two 1-RTT keys in the same pump, from the same Finished, and sends nothing between them.)
    test    r15d, r15d
    jz      .next_row
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jnz     .next_row
    call    ha_quic_early_discard
.next_row:
    inc     r13d
    jmp     .row
.done:
    xor     eax, eax
.out:
    pxor    xmm0, xmm0                      ; no secret stays on the stack
    movdqu  [rsp + 24], xmm0
    movdqu  [rsp + 40], xmm0
    movdqu  [rsp + 56], xmm0
    add     rsp, 72
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret
.internal:
    mov     eax, -HTTPASM_QUIC_INTERNAL_ERROR
    jmp     .out
.end:


; -----------------------------------------------------------------------------
; ha_quic_crypto_in - a CRYPTO frame's octets into its level's stream (RFC 9000 19.6, 7.5).
;   In: rbx the connection, esi the packet number space (0 Initial, 1 Handshake, 2 1-RTT), rdx
;   the frame (httpasm_quic_frame: v1 the offset, data/length the octets - writable: TLS reads
;   messages in place). What continues the stream goes to TLS now; what comes early waits in the
;   ring (CRYPTO_BUFFER_EXCEEDED when it lies past the ring's room, RFC9000-7.5-2's choice); what
;   TLS took already is dropped (a retransmission). A server's Initial stream is held whole until
;   its first ClientHello is complete (the file's header).
;   Out: eax 0, or -error: TLS's failure (its event's QUIC code: CRYPTO_ERROR + the alert,
;   PROTOCOL_VIOLATION, TRANSPORT_PARAMETER_ERROR), CRYPTO_BUFFER_EXCEEDED, or what
;   ha_quic_connected / ha_quic_hello_taken answer. Clobbers the caller-saved registers.
;   The frame (B = rsp in the body, 16-aligned): [B] the frame's data, [B+8..40) TLS's event
;   (kind +8, alert +12, data +16, length +24, flags +32).
; -----------------------------------------------------------------------------
global ha_quic_crypto_in:function hidden (ha_quic_crypto_in.end - ha_quic_crypto_in)
align 16
ha_quic_crypto_in:
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    sub     rsp, 48
    mov     r13d, esi                       ; the space
    imul    eax, esi, ha_quic_crypto_size
    lea     r12, [rbx + ha_quic_conn.crypto + rax]
    mov     r14, [rdx + httpasm_quic_frame.v1]      ; the offset
    mov     r15, [rdx + httpasm_quic_frame.length]
    mov     rax, [rdx + httpasm_quic_frame.data]
    mov     [rsp], rax
    test    r13d, r13d
    jnz     .stream
    mov     eax, [rbx + ha_quic_conn.flags]
    and     eax, QF_SERVER | QF_HELLO_TAKEN
    cmp     eax, QF_SERVER
    je      .hold                           ; a server's Initial stream before the hello is taken
.stream:
    mov     rbp, [r12 + ha_quic_crypto.recv_offset]
    lea     rax, [r14 + r15]                ; the frame's end
    cmp     rax, rbp
    jbe     .ok                             ; all taken already
    cmp     r14, rbp
    ja      .early
    ; It continues the stream: the octets past what TLS took go to TLS now, from the datagram.
    mov     rdi, [rsp]
    mov     rcx, rbp
    sub     rcx, r14                        ; what TLS has of it already
    add     rdi, rcx
    mov     rsi, r15
    sub     rsi, rcx
    cmp     [r12 + ha_quic_crypto.held_end], rbp
    jbe     .direct                         ; nothing waits in the ring: no bit to clear
    call    .clear                          ; (any copy of these octets in the ring is stale now)
.direct:
    call    .deliver
    test    eax, eax
    jnz     .out
    jmp     .drain

.early:
    ; Past the stream's end: into the ring, within its room past the next octet TLS takes.
    lea     rax, [r14 + r15]
    sub     rax, rbp
    cmp     rax, [r12 + ha_quic_crypto.room]
    ja      .exceeded
    call    .store
    jmp     .ok

.hold:
    ; A server's Initial stream before the ClientHello is taken: every octet into the ring at its
    ; offset; once the hello is complete from offset 0, it is read (ha_quic_hello_taken picks the
    ; version and writes our parameters) and given to TLS whole.
    xor     ebp, ebp                        ; (recv_offset is 0 until the hello is taken)
    lea     rax, [r14 + r15]
    cmp     rax, [r12 + ha_quic_crypto.room]
    ja      .exceeded                       ; a hello larger than the room
    call    .store
    call    .run                            ; rax = the octets held from offset 0
    cmp     rax, 4
    jb      .ok
    mov     rdx, [r12 + ha_quic_crypto.ring]
    movzx   ecx, byte [rdx + 1]             ; the message's 24-bit length
    shl     ecx, 16
    movzx   esi, word [rdx + 2]
    rol     si, 8
    or      ecx, esi
    add     rcx, 4                          ; and its header
    cmp     rcx, [r12 + ha_quic_crypto.room]
    ja      .exceeded
    cmp     rax, rcx
    jb      .ok                             ; not all of it yet
    mov     r15, rcx
    mov     rdi, rdx
    mov     rsi, rcx
    call    ha_quic_hello_taken
    test    eax, eax
    jnz     .out
    or      dword [rbx + ha_quic_conn.flags], QF_HELLO_TAKEN
    mov     rdi, [r12 + ha_quic_crypto.ring]
    mov     rsi, r15
    call    .clear
    call    .deliver
    test    eax, eax
    jnz     .out
    ; The client's transport parameters, which TLS read with the hello, checked now (RFC 9000 7.3,
    ; 18.2: TRANSPORT_PARAMETER_ERROR before anything of ours goes out) - and its grease_quic_bit
    ; noted, so our packets from here on may clear the bit (RFC 9287 3: the client accepts it).
    call    ha_quic_peer_params
    test    eax, eax
    jnz     .out
    ; (on into .drain: what came after the hello)

.drain:
    ; What waits in the ring right after the stream's end goes to TLS, a run at a time.
    mov     rbp, [r12 + ha_quic_crypto.recv_offset]
    cmp     [r12 + ha_quic_crypto.held_end], rbp
    jbe     .ok                             ; nothing waits
    call    .run
    test    rax, rax
    jz      .ok
    mov     rsi, rax
    mov     rcx, [r12 + ha_quic_crypto.room]
    dec     rcx
    and     rcx, rbp
    mov     rdi, [r12 + ha_quic_crypto.ring]
    add     rdi, rcx
    call    .clear
    call    .deliver
    test    eax, eax
    jnz     .out
    jmp     .drain

.ok:
    xor     eax, eax
.out:
    add     rsp, 48
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret
.exceeded:
    mov     eax, -HTTPASM_QUIC_CRYPTO_BUFFER_EXCEEDED
    jmp     .out

; .deliver: rdi the octets, rsi their count, to TLS at the space's level; recv_offset moved on;
; TLS's event handled; the pump run. eax 0 or -error. Called from the body (rsp = B): inside, after
; its one push, rsp = B - 16, 16-aligned for TLS's call.
.deliver:
    test    rsi, rsi
    jz      .delivered
    push    rsi
    lea     rax, [rel qc_space_level]
    movzx   eax, byte [rax + r13]
    mov     rdx, rdi
    mov     rcx, rsi
    lea     rdi, [rbx + ha_quic_conn.tls]
    mov     esi, eax
    lea     r8, [rsp + 16 + 8]              ; the event: B + 8
    call    httpasm_tls13_quic_receive
    pop     rsi
    test    rax, rax
    js      .tls_failed
    add     [r12 + ha_quic_crypto.recv_offset], rsi
    ; rsp = B - 8 here: the event's kind at B + 8.
    mov     eax, [rsp + 8 + 8]
    cmp     eax, HTTPASM_TLS_EVENT_CONNECTED
    je      .connected
    cmp     eax, HTTPASM_TLS_EVENT_TICKET
    je      .ticket
.pumped:
    jmp     ha_quic_pump                    ; (a tail call: its eax goes to .deliver's caller)
.connected:
    mov     edx, [rsp + 8 + 32]             ; the event's flags (B + 32)
    sub     rsp, 8                          ; (16-aligned for the call)
    call    ha_quic_connected
    add     rsp, 8
    test    eax, eax
    jnz     .delivered_out
    jmp     .pumped
.ticket:
    mov     rdx, [rsp + 8 + 24]             ; the event's length (B + 24): how many tickets
    sub     rsp, 8
    call    ha_quic_ticket
    add     rsp, 8
    jmp     .pumped
.tls_failed:
    mov     eax, [rsp + 8 + 12]             ; the event's alert (B + 12): the QUIC code to close with
    neg     eax
    ret
.delivered:
    xor     eax, eax
.delivered_out:
    ret

; .store: the frame's octets ([B] data, r14 offset, r15 count) into the ring at their offsets,
; their bits set, .held_end moved up. Called from the body (rsp = B - 8 inside).
.store:
    mov     r8, [r12 + ha_quic_crypto.ring]
    mov     r9, [r12 + ha_quic_crypto.map]
    mov     r10, [r12 + ha_quic_crypto.room]
    dec     r10                             ; the mask
    mov     rsi, [rsp + 8]                  ; the data (B)
    mov     rdx, r14                        ; the offset
    mov     rcx, r15
.store_octet:
    test    rcx, rcx
    jz      .stored
    mov     rax, rdx
    and     rax, r10
    movzx   r11d, byte [rsi]
    mov     [r8 + rax], r11b
    bts     [r9], rax
    inc     rsi
    inc     rdx
    dec     rcx
    jmp     .store_octet
.stored:
    cmp     rdx, [r12 + ha_quic_crypto.held_end]
    jbe     .store_done
    mov     [r12 + ha_quic_crypto.held_end], rdx
.store_done:
    ret

; .run: rax = the octets held in the ring from stream offset rbp on, not past the ring's end (a
; run that wraps comes in two).
.run:
    mov     r8, [r12 + ha_quic_crypto.map]
    mov     r10, [r12 + ha_quic_crypto.room]
    lea     r9, [r10 - 1]
    and     r9, rbp                         ; the ring index
    xor     eax, eax
.run_octet:
    lea     rcx, [r9 + rax]
    cmp     rcx, r10
    jae     .run_done
    bt      [r8], rcx
    jnc     .run_done
    inc     rax
    jmp     .run_octet
.run_done:
    ret

; .clear: the ring bits of rsi octets from stream offset rbp cleared (they are TLS's now). Keeps
; rdi and rsi.
.clear:
    mov     r8, [r12 + ha_quic_crypto.map]
    mov     r10, [r12 + ha_quic_crypto.room]
    mov     rcx, rsi
    cmp     rcx, r10
    jbe     .clear_count
    mov     rcx, r10                        ; (more than the ring holds: every bit once)
.clear_count:
    dec     r10
    mov     rdx, rbp
.clear_octet:
    test    rcx, rcx
    jz      .cleared
    mov     rax, rdx
    and     rax, r10
    btr     [r8], rax
    inc     rdx
    dec     rcx
    jmp     .clear_octet
.cleared:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_discard - a packet number space's keys discarded (RFC 9001 4.9): its read and write keys
; wiped and forgotten (an Initial space's original-version read key too), TLS told to forget its
; secrets for the level, the space marked SF_DISCARDED - nothing more is sent or taken in it, and
; the acknowledgments it owed go with it; (5a) and its recovery state (RFC 9002 6.4: its packets out
; of the bytes in flight, its timers reset, the PTO's backoff too - quic_loss.asm's
; ha_quic_loss_forget).
;   In: rbx the connection, esi the space (QS_INITIAL or QS_HANDSHAKE). Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
global ha_quic_discard:function hidden (ha_quic_discard.end - ha_quic_discard)
align 16
ha_quic_discard:
    push    r12
    push    r13
    sub     rsp, 8
    imul    eax, esi, ha_quic_space_size
    lea     r13, [rbx + ha_quic_conn.spaces + rax]
    lea     rcx, [rel qc_space_level]
    movzx   r12d, byte [rcx + rsi]          ; the level
    test    dword [r13 + ha_quic_space.flags], SF_DISCARDED
    jnz     .done
    or      dword [r13 + ha_quic_space.flags], SF_DISCARDED
    and     dword [r13 + ha_quic_space.flags], ~SF_ACK_NOW
    mov     dword [r13 + ha_quic_space.ack_eliciting], 0
    mov     qword [r13 + ha_quic_space.ack_deadline], 0
    call    ha_quic_loss_forget             ; (5a; esi the space still)
    mov     rdi, [rbx + ha_quic_conn.keys_rx + r12 * 8]
    call    .wipe
    mov     qword [rbx + ha_quic_conn.keys_rx + r12 * 8], 0
    mov     rdi, [rbx + ha_quic_conn.keys_tx + r12 * 8]
    call    .wipe
    mov     qword [rbx + ha_quic_conn.keys_tx + r12 * 8], 0
    cmp     r12d, HTTPASM_QUIC_INITIAL
    jne     .tls
    QKEY_HS rdi, KS_INITIAL_OLD_RX          ; (and the original version's Initial read key)
    call    .wipe
    and     dword [rbx + ha_quic_conn.flags], ~QF_OLD_INITIAL
    jmp     .done                           ; (TLS keeps no Initial secret)
.tls:
    lea     rdi, [rbx + ha_quic_conn.tls]
    mov     esi, r12d
    call    httpasm_tls13_quic_discard
.done:
    add     rsp, 8
    pop     r13
    pop     r12
    ret

; .wipe: the key at rdi (0: none) zeroed whole.
.wipe:
    test    rdi, rdi
    jz      .wiped
    xor     eax, eax
    mov     ecx, httpasm_quic_key_size
    rep     stosb
.wiped:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_early_discard - (M4 step 12a) the 0-RTT keys discarded (RFC 9001 4.9.3): KS_EARLY - a
; client's to write, a server's to read - wiped and forgotten both ways, and TLS told to forget its
; 0-RTT secrets (httpasm_tls13_quic_discard), so the pump makes no key again and a 0-RTT packet that
; comes after is dropped unopened (ha_quic_packet's .hold: the hello taken, no key can come). A
; client's once it installs its 1-RTT write key (4.9.3-2: no use after that moment); a server's at
; its first 1-RTT packet (4.9.3-3#1's MAY, which holds 3#3's MUST - within three PTOs - to its
; earliest moment: a 0-RTT packet reordered past that packet is not opened, its frames sent again in
; 1-RTT by the client's recovery - 3#2's MAY to keep the key a while not taken). Nothing when no
; 0-RTT key is installed (none was made, or it went already).
;   In: rbx the connection. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_early_discard:function hidden (ha_quic_early_discard.end - ha_quic_early_discard)
align 16
ha_quic_early_discard:
    sub     rsp, 8                          ; (16-aligned for the call)
    mov     rax, [rbx + ha_quic_conn.keys_rx + HTTPASM_QUIC_EARLY * 8]
    or      rax, [rbx + ha_quic_conn.keys_tx + HTTPASM_QUIC_EARLY * 8]
    jz      .done                           ; none installed: nothing to wipe or tell
    QKEY_HS rdi, KS_EARLY
    xor     eax, eax
    mov     ecx, httpasm_quic_key_size
    rep     stosb
    mov     qword [rbx + ha_quic_conn.keys_rx + HTTPASM_QUIC_EARLY * 8], 0
    mov     qword [rbx + ha_quic_conn.keys_tx + HTTPASM_QUIC_EARLY * 8], 0
    lea     rdi, [rbx + ha_quic_conn.tls]
    mov     esi, HTTPASM_QUIC_EARLY
    call    httpasm_tls13_quic_discard
.done:
    add     rsp, 8
    ret
.end:
