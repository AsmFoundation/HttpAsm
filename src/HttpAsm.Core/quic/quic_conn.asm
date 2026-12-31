; =============================================================================
; quic/quic_conn.asm - the QUIC connection's calls (M4 step 4a-2; RFC 9000 5-8, 10, 17, 18; RFC
; 9001; RFC 9368; RFC 9369): the configuration, a client's connect, a server's accept, our
; transport parameters, the TLS engine's answers (complete, tickets, the server's first hello),
; the close, and the small queries. The receive path is quic/quic_recv.asm's, the send path
; quic/quic_send.asm's; include/quic/conn.inc has the layout and the shared contracts.
;
; Memory: httpasm_quic_config_init measures and ha_quic_layout carves with the same walk, so the
; two can never disagree - TLS's memory, the keys, our encoded parameters, the version list, a
; client's remembered parameters and token, the CRYPTO send areas (Initial and Handshake each TLS's
; whole output span: a flight fits; 1-RTT the tickets' room), the CRYPTO rings (a server's Initial
; one large enough for TLS's largest message: it holds the first ClientHello whole), the received
; ranges and the sent records, the held packets, and (4b) the stream slots with their segment
; rings, the ID index, the reassembly pool and its chunks, the frame records, the DATAGRAM queue.
;
; Tokens (RFC 9000 8.1.2-8.1.4): a server seals what it needs to know again with
; httpasm_quic_token_seal under config->token_key, the client's address as associated data (a
; Retry's with its port: the same 5-tuple returns; a NEW_TOKEN's without it: a later connection's
; port is new) - its kind (1 Retry, 2 NEW_TOKEN), the version (RFC 9369 5-2: a token is good only
; for the version it came from), the time it was made, and a Retry's original and Retry connection
; IDs (7.3's transport parameters need them, and only the token remembers them). (5d) A NEW_TOKEN token
; of a server with HTTPASM_QUIC_CF_RESUME also carries what the connection observed of the client's
; path, when it is worth saving (quic/quic_resume.asm's ha_quic_cr_token), and one that carries it arms
; Careful Resume at accept (ha_quic_cr_arm): 13 octets of content plain, 47 with an observation - no
; other length is ours.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "quic/conn.inc"

extern httpasm_quic_params_write
extern httpasm_quic_params_read
extern httpasm_quic_header
extern httpasm_quic_retry
extern httpasm_tls13_replay_check       ; (M4 step 12a) NEW_TOKEN tokens claimed once
extern httpasm_quic_initial_secrets      ; (M4 step 12a) the stateless refusal's keys
extern httpasm_quic_key_init
extern httpasm_quic_seal
extern httpasm_quic_reset_token
extern httpasm_quic_token_seal
extern httpasm_quic_token_open
extern httpasm_tls13_quic_server_init
extern httpasm_tls13_quic_client_init
extern httpasm_tls13_quic_params
extern httpasm_tls13_quic_version
extern httpasm_tls13_alpn
extern httpasm_tls13_session_save
extern httpasm_tls13_wipe
extern httpasm_tls13_give_tickets
extern ha_quic_initial_keys
extern ha_quic_pump
extern ha_quic_discard
extern ha_tls_settle
extern ha_quic_loss_expire
extern ha_quic_cc_start
extern ha_quic_datagram
extern ha_quic_streams_setup
extern ha_quic_peer_limits
extern ha_quic_early_limits
extern ha_quic_early_check
extern ha_quic_early_rejected
extern ha_quic_pending
extern ha_quic_reclaim
extern ha_quic_pool_settle
extern ha_quic_report
extern ha_quic_cid_draw
extern ha_quic_ids_start
extern ha_quic_peer_first
extern ha_quic_peer_token0
extern ha_quic_peer_preferred
extern ha_quic_paths_setup
extern ha_quic_paths_key
extern ha_quic_paths_expire
extern ha_quic_paths_deadline
extern ha_quic_pmtu_start
extern ha_quic_pto
extern ha_quic_ku_deadline
extern ha_quic_ku_expire
extern ha_quic_blocked_again             ; (M4 step 12a) quic_flow.asm: BLOCKED frames owed again
extern ha_quic_cr_arm
extern ha_quic_cr_token

QT_FRAME            equ 128         ; ha_quic_token_in's frame: the address (20) at 0, the token (83) at 32
QS_SESSION_MAGIC    equ 0x314E5351  ; "QSN1" as a little-endian dword: a QUIC session's trailer
QC_RESUME_LIFE      equ 300000000   ; (5d) config.resume_lifetime's default, us: five minutes (RFC 9959
                                    ; 4.3.1-3 quotes RFC 7661's bound on an unvalidated window's life)
QC_DAY              equ 86400000000 ; microseconds
QC_RETRY_LIFE       equ 10000000
QA_TOKEN            equ httpasm_quic_header_view_size       ; in accept's frame: what ha_quic_token_in answered (a dword)
QA_PROVEN           equ httpasm_quic_header_view_size + 4   ; whether its caller has the address proven first (a dword: not 0)
QA_LENT             equ httpasm_quic_header_view_size + 8   ; the handshake's part of the memory, or 0
QA_FRAME            equ httpasm_quic_header_view_size + 16  ; accept's frame: with six pushes, 16-aligned

section .bss
align 16
; (nothing: every connection's state is its own)

section .rodata
; The connection's layout is exactly the size httpasm.h gives callers (HTTPASM_QUIC_CONNECTION_SIZE):
; either difference negative stops the build ("TIMES value is negative"), equal emits nothing.
    times ha_quic_conn_size - HTTPASM_QUIC_CONNECTION_SIZE db 0
    times HTTPASM_QUIC_CONNECTION_SIZE - ha_quic_conn_size db 0

section .text

; -----------------------------------------------------------------------------
; ha_quic_pow2 - rax = the smallest power of two at or above rax (rax >= 1). Clobbers rcx.
; -----------------------------------------------------------------------------
align 16
ha_quic_pow2:
    lea     rcx, [rax - 1]
    bsr     rcx, rcx
    jz      .one                            ; rax was 1 (rcx 0: bsr leaves ZF)
    inc     ecx
    mov     eax, 1
    shl     rax, cl
    ret
.one:
    mov     eax, 1
    ret

; -----------------------------------------------------------------------------
; ha_quic_layout - the walk that measures a connection's memory and carves it, in two parts: what the connection needs for as
; long as it lives, and what its handshake alone does. (2026-12-27: a connection lives for minutes and its handshake for a round
; trip, and the second part is 100 KiB of its 270. Our own server lends it to a connection from its worker's buffers: ha_quic_accept_lent.
; Whoever calls httpasm_quic_connect or _accept gives one block that holds both, config->memory octets.)
;   In: rdi the configuration (checked), rsi the memory (0: measure only), rdx the handshake's part (0: it lies behind the
;   other, in the same block), rbx the connection when carving. Out: rax the octets of both parts, rdx of them the first's (each region
;   16-aligned). When carving it
;   sets the connection's pointers: the key slots, the token, the close's reason
;   (QC_REASON_MAX octets), the CRYPTO streams' areas, rings and rooms, the received ranges, the
;   sent rings with their capacities, and (4b) the ID index (.stream_hash, .hash_mask; the pool's free map right behind it:
;   ha_quic_pool_home), the stream slots (.streams, .slot_count; their segment rings after them), the
;   pool (.pool_own; its chunks right behind it), the frame
;   records, the DATAGRAM queue (.dgram, .dgram_room); and in the handshake's part (.handshake: its keys, then TLS's memory at
;   HA_QUIC_TLS_AT) the parameters' area, the version list, the remembered parameters, the held packets' slots.
;   The first part begins with what every connection writes, side by side: its keys and TLS's room, the 1-RTT ring's map, the ranges,
;   the index and the free map share five pages with the connection itself. The rest is touched as it is used.
;   Clobbers rcx, r8-r11.
; -----------------------------------------------------------------------------
global ha_quic_layout:function hidden (ha_quic_layout.end - ha_quic_layout)
align 16
ha_quic_layout:
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    mov     r12, rdi                        ; the configuration
    mov     r13, rsi                        ; the memory (0: measure)
    mov     r15, rdx                        ; the handshake's part, or 0
    ; Its own keys, first in the memory, and behind them the room that TLS moves into.
    test    r13, r13
    jz      .keys
    mov     [rbx + ha_quic_conn.key_slots], r13
.keys:
    mov     r14d, HA_QUIC_KEYS_OWN * httpasm_quic_key_size + HA_QUIC_TLS_ROOM   ; the walk's offset
    ; The 1-RTT CRYPTO stream: its ring's map here, a bit an octet, and the ring behind the records below.
    mov     r9d, [r12 + httpasm_quic_config.crypto_room]
    mov     ebp, r9d                        ; (kept for the ring)
    shr     r9d, 3
    test    r13, r13
    jz      .map
    lea     rax, [r13 + r14]
    mov     [rbx + ha_quic_conn.crypto + QS_APPLICATION * ha_quic_crypto_size + ha_quic_crypto.map], rax
    mov     [rbx + ha_quic_conn.crypto + QS_APPLICATION * ha_quic_crypto_size + ha_quic_crypto.room], rbp
.map:
    lea     r14, [r14 + r9 + 15]
    and     r14, -16
    ; The 1-RTT packets' received ranges.
    test    r13, r13
    jz      .ranges
    lea     rax, [r13 + r14]
    mov     [rbx + ha_quic_conn.spaces + QS_APPLICATION * ha_quic_space_size + ha_quic_space.ranges], rax
    mov     dword [rbx + ha_quic_conn.spaces + QS_APPLICATION * ha_quic_space_size + ha_quic_space.range_capacity], HA_QUIC_RANGES
.ranges:
    add     r14, HA_QUIC_RANGES * 16
    ; (4b) The stream slots - the peer's bidi and uni ones (our initial_max_streams_*), then ours -: how many, for the
    ; ID index, which comes first: dwords, a power of two at least twice the slots (probes stay short, an empty
    ; entry always ends one).
    mov     r8, [r12 + httpasm_quic_config.params + httpasm_quic_params.initial_max_streams_bidi]
    add     r8, [r12 + httpasm_quic_config.params + httpasm_quic_params.initial_max_streams_uni]
    mov     eax, [r12 + httpasm_quic_config.streams]
    add     r8, rax                         ; the slots (config_init bounded them)
    lea     rax, [r8 + r8]
    call    ha_quic_pow2
    test    r13, r13
    jz      .index
    lea     rcx, [r13 + r14]
    mov     [rbx + ha_quic_conn.stream_hash], rcx
    lea     ecx, [rax - 1]
    mov     [rbx + ha_quic_conn.hash_mask], ecx
    ; The home's bits (quic_stream.asm's ha_quic_stream_find): the ID times the golden ratio's
    ; product, bits 32 and up for an index of up to 2^HA_QUIC_HASH_LOW_BITS entries - sequential IDs
    ; of a kind land in distinct entries there - and its top bits above, where bits 32 and up
    ; cluster (measured for windows of sequential IDs at half load: 1.00-1.32 probes a lookup both
    ; ways up to 8,192 entries, then 1.14 / 1.68 / 2.78 / 5.01 against the top bits' 1.00-1.35 at
    ; 16,384 to 131,072 - scratch hash_window.py of M4 step 4b).
    bsf     ecx, eax                        ; log2 of the entries (a power of two)
    mov     edx, 32
    cmp     ecx, HA_QUIC_HASH_LOW_BITS
    jbe     .shift_chosen
    mov     edx, 64
    sub     edx, ecx
.shift_chosen:
    mov     [rbx + ha_quic_conn.hash_shift], edx
.index:
    shl     rax, 2
    add     rax, 15
    and     rax, -16
    add     r14, rax
    ; The reassembly pool's free map: a bit a chunk, in whole qwords.
    mov     eax, [r12 + httpasm_quic_config.reassembly]
    shr     eax, 8                          ; (a chunk per HTTPASM_QUIC_POOL_BLOCK)
    add     eax, 63
    shr     eax, 6
    lea     r14, [r14 + rax * 8 + 15]
    and     r14, -16
    ; The 1-RTT packets' sent records, as many as the flight that the caller sized (5e).
    mov     eax, [r12 + httpasm_quic_config.flight]
    test    r13, r13
    jz      .records
    lea     rcx, [r13 + r14]
    mov     [rbx + ha_quic_conn.spaces + QS_APPLICATION * ha_quic_space_size + ha_quic_space.sent], rcx
    mov     [rbx + ha_quic_conn.spaces + QS_APPLICATION * ha_quic_space_size + ha_quic_space.sent_capacity], eax
.records:
    shl     rax, HA_QUIC_RECORD_SHIFT
    add     r14, rax
    ; The stream slots, and their segment rings right after them (ha_quic_stream_new finds slot i's there).
    test    r13, r13
    jz      .slots
    lea     rax, [r13 + r14]
    mov     [rbx + ha_quic_conn.streams], rax
    mov     [rbx + ha_quic_conn.slot_count], r8d
.slots:
    mov     rax, r8
    shl     rax, HA_QUIC_STREAM_SHIFT       ; (512 octets a slot since 5a: conn.inc)
    add     r14, rax
    mov     eax, [r12 + httpasm_quic_config.segments]
    shl     rax, 4                          ; (16 octets a segment)
    imul    rax, r8
    add     rax, 15
    and     rax, -16
    add     r14, rax
    ; The frame records - (5e) the next power of two at or above twice config.flight: each packet in
    ; flight takes a record per frame of ours it carries, and the ring's indexes are masked.
    mov     ecx, [r12 + httpasm_quic_config.flight]
    lea     ecx, [rcx * 2 - 1]
    bsr     ecx, ecx
    mov     eax, 2
    shl     eax, cl                         ; 2^(bsr(2 flight - 1) + 1): 512 for 256
    test    r13, r13
    jz      .sframes
    lea     rcx, [r13 + r14]
    mov     [rbx + ha_quic_conn.sframes], rcx
    lea     ecx, [rax - 1]
    mov     [rbx + ha_quic_conn.sframe_mask], ecx
.sframes:
    imul    rax, rax, ha_quic_sframe_size
    add     r14, rax
    ; What few connections touch: the 1-RTT CRYPTO stream's octets to send (the tickets' room), a client's token, the
    ; close's reason, the 1-RTT CRYPTO ring, the reassembly pool's blocks with a chunk record for each, the DATAGRAM queue.
    test    r13, r13
    jz      .rare
    lea     rcx, [r13 + r14]
    mov     [rbx + ha_quic_conn.crypto + QS_APPLICATION * ha_quic_crypto_size + ha_quic_crypto.send], rcx
    mov     qword [rbx + ha_quic_conn.crypto + QS_APPLICATION * ha_quic_crypto_size + ha_quic_crypto.send_capacity], HA_QUIC_TICKET_ROOM
    add     rcx, (HA_QUIC_TICKET_ROOM + 15) & -16
    mov     [rbx + ha_quic_conn.token], rcx
    add     rcx, HTTPASM_QUIC_TOKEN_MAX
    mov     [rbx + ha_quic_conn.reason], rcx
    add     rcx, QC_REASON_MAX
    mov     [rbx + ha_quic_conn.crypto + QS_APPLICATION * ha_quic_crypto_size + ha_quic_crypto.ring], rcx
.rare:
    lea     r14, [r14 + rbp + ((HA_QUIC_TICKET_ROOM + 15) & -16) + HTTPASM_QUIC_TOKEN_MAX + QC_REASON_MAX + 15]
    and     r14, -16
    mov     eax, [r12 + httpasm_quic_config.reassembly]
    test    r13, r13
    jz      .pool
    lea     rcx, [r13 + r14]
    mov     [rbx + ha_quic_conn.pool_own], rcx
.pool:
    add     r14, rax
    shr     eax, 8
    shl     eax, 5                          ; (32 octets a chunk record)
    add     r14, rax
    mov     eax, [r12 + httpasm_quic_config.datagram_room]
    test    r13, r13
    jz      .datagrams
    lea     rcx, [r13 + r14]
    mov     [rbx + ha_quic_conn.dgram], rcx
    mov     [rbx + ha_quic_conn.dgram_room], eax
.datagrams:
    add     rax, 15
    and     rax, -16
    add     r14, rax
    push    r14                             ; the first part's octets
    ; The handshake's part, where it was lent or behind the other: its keys, then TLS's memory (the caller's region for
    ; httpasm_tls13_quic_*_init), sized by the role's own
    ; configuration: the other role's pointer is null (config_init refuses both set).
    test    r13, r13
    jz      .part
    add     r13, r14
    test    r15, r15
    cmovnz  r13, r15
    mov     [rbx + ha_quic_conn.handshake], r13
.part:
    test    dword [r12 + httpasm_quic_config.flags], HTTPASM_QUIC_CF_SERVER
    jnz     .server_tls
    mov     r8, [r12 + httpasm_quic_config.tls_client]
    mov     r9, [r8 + httpasm_tls13_client_config.memory]
    mov     r10, [r8 + httpasm_tls13_client_config.output_min]
    jmp     .tls
.server_tls:
    mov     r8, [r12 + httpasm_quic_config.tls_server]
    mov     r9, [r8 + httpasm_tls13_server_config.memory]
    mov     r10, [r8 + httpasm_tls13_server_config.output_min]
.tls:
    mov     r11, r10                        ; TLS's output span: each CRYPTO send area's size
    lea     r14, [r9 + HA_QUIC_TLS_AT + 15]
    and     r14, -16
    ; Our encoded parameters (TLS keeps the pointer), the version list, the remembered parameters.
    test    r13, r13
    jz      .params
    lea     rax, [r13 + r14]
    mov     [rbx + ha_quic_conn.params], rax
    lea     rax, [r13 + r14 + HTTPASM_TLS_QUIC_PARAMS_MAX]
    mov     [rbx + ha_quic_conn.version_list], rax
    lea     rax, [r13 + r14 + HTTPASM_TLS_QUIC_PARAMS_MAX + 16]
    mov     [rbx + ha_quic_conn.remembered], rax
.params:
    add     r14, 2 * HTTPASM_TLS_QUIC_PARAMS_MAX + 16
    ; The Initial and the Handshake CRYPTO streams, each: its octets to send (TLS's output span), its ring - crypto_room
    ; (a power of two), a server's Initial one large enough for its TLS's largest message too - and the ring's map; then the level's
    ; received ranges and sent records.
    xor     ecx, ecx
.level:
    test    r13, r13
    jz      .send
    imul    r8d, ecx, ha_quic_crypto_size
    lea     r9, [r13 + r14]
    mov     [rbx + ha_quic_conn.crypto + r8 + ha_quic_crypto.send], r9
    mov     [rbx + ha_quic_conn.crypto + r8 + ha_quic_crypto.send_capacity], r11
.send:
    lea     r14, [r14 + r11 + 15]
    and     r14, -16
    mov     eax, [r12 + httpasm_quic_config.crypto_room]
    test    ecx, ecx
    jnz     .ring_size
    test    dword [r12 + httpasm_quic_config.flags], HTTPASM_QUIC_CF_SERVER
    jz      .ring_size
    mov     r8, [r12 + httpasm_quic_config.tls_server]
    mov     r9d, [r8 + httpasm_tls13_server_config.max_message]
    test    r9d, r9d
    jnz     .hold
    mov     r9d, HTTPASM_TLS_MESSAGE_DEFAULT
.hold:
    cmp     r9, rax
    jbe     .ring_size
    push    rcx
    lea     rax, [r9 + 4]                   ; (the message and its header)
    call    ha_quic_pow2
    pop     rcx
.ring_size:
    test    r13, r13
    jz      .ring_next
    imul    r8d, ecx, ha_quic_crypto_size
    lea     r9, [r13 + r14]
    mov     [rbx + ha_quic_conn.crypto + r8 + ha_quic_crypto.ring], r9
    add     r9, rax                         ; (the map follows the ring)
    mov     [rbx + ha_quic_conn.crypto + r8 + ha_quic_crypto.map], r9
    mov     [rbx + ha_quic_conn.crypto + r8 + ha_quic_crypto.room], rax
.ring_next:
    mov     r9, rax
    shr     r9, 3                           ; the map: a bit an octet
    add     rax, r9
    add     rax, 15
    and     rax, -16
    add     r14, rax
    mov     eax, HA_QUIC_SENT_INITIAL
    test    ecx, ecx
    jz      .sent_size
    mov     eax, HA_QUIC_SENT_HANDSHAKE
.sent_size:
    test    r13, r13
    jz      .level_next
    imul    r8d, ecx, ha_quic_space_size
    lea     r9, [r13 + r14]
    mov     [rbx + ha_quic_conn.spaces + r8 + ha_quic_space.ranges], r9
    mov     dword [rbx + ha_quic_conn.spaces + r8 + ha_quic_space.range_capacity], HA_QUIC_RANGES
    add     r9, HA_QUIC_RANGES * 16
    mov     [rbx + ha_quic_conn.spaces + r8 + ha_quic_space.sent], r9
    mov     [rbx + ha_quic_conn.spaces + r8 + ha_quic_space.sent_capacity], eax
.level_next:
    shl     eax, HA_QUIC_RECORD_SHIFT
    lea     r14, [r14 + rax + HA_QUIC_RANGES * 16]
    inc     ecx
    cmp     ecx, QS_APPLICATION
    jb      .level
    ; The held packets' slots (their lengths zeroed by ha_quic_setup: every one free).
    test    r13, r13
    jz      .held
    lea     rax, [r13 + r14]
    mov     [rbx + ha_quic_conn.held], rax
.held:
    add     r14, HA_QUIC_HELD * HA_QUIC_HELD_SLOT
    pop     rdx                             ; the first part's octets,
    lea     rax, [r14 + rdx]                ; and both
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_quic_config_init(httpasm_quic_config *config)
;   Checks a configuration and fills config->memory (httpasm.h says what is refused); normalizes
;   it in place: cid_length 0 becomes 8, an all-zero version list v1 alone, a client's version 0
;   v1, crypto_room 0 4,096 and any other room the next power of two, and the parameters absent
;   from params take their defaults' values (max_udp_payload_size 65527, ack_delay_exponent 3,
;   max_ack_delay 25, active_connection_id_limit 2), their present bits left clear; (4c) ids 0
;   becomes 4, mtu 0 1,500, steer_inverse M's inverse (0 without steering), and a preferred
;   address's ID length cid_length (each connection makes its own ID); (5b) cc 0 the controller the
;   default stands for; (5c) slow_start 0 the controller's own; (5d) resume_lifetime 0 five minutes;
;   (5e) flight 0 256. (7c) A server's application context is judged (its length, its pointer)
;   and taken from the parameters' room. Returns 0 or -1.
; -----------------------------------------------------------------------------
global httpasm_quic_config_init:function (httpasm_quic_config_init.end - httpasm_quic_config_init)
align 16
httpasm_quic_config_init:
    push    rbx
    push    r12
    sub     rsp, HTTPASM_TLS_QUIC_PARAMS_MAX + 8    ; a scratch encoding of the caller's parameters
    mov     r12, rdi
    mov     eax, [r12 + httpasm_quic_config.flags]
    test    eax, ~HTTPASM_QUIC_CF_KNOWN
    jnz     .refused
    ; (5b) The congestion controller: one the library has (0, the default, becomes the one it stands for -
    ; (5e) CUBIC: the network simulator's grid of 2,592 runs scored it 0.986 of each cell's best with
    ; HyStart++, NewReno 0.857 - DESIGN.md's 5e has the numbers).
    mov     ecx, [r12 + httpasm_quic_config.cc]
    cmp     ecx, HTTPASM_QUIC_CC_LAST
    ja      .refused
    test    ecx, ecx
    jnz     .controller
    mov     ecx, HTTPASM_QUIC_CC_CUBIC
    mov     [r12 + httpasm_quic_config.cc], ecx
.controller:
    ; (5c) The slow start: one the library has; 0 becomes the controller's own - HyStart++ for CUBIC
    ; (RFC 9438 4.10-1#2: it SHOULD), RFC 9002 7.3.1's for NewReno (its own document's) - (5e) each
    ; controller measured best with its own. (ecx: the controller as just normalized.)
    mov     edx, [r12 + httpasm_quic_config.slow_start]
    cmp     edx, HTTPASM_QUIC_SLOW_START_LAST
    ja      .refused
    test    edx, edx
    jnz     .slow_start
    mov     edx, HTTPASM_QUIC_SLOW_START_STANDARD
    cmp     ecx, HTTPASM_QUIC_CC_CUBIC
    jne     .slow_start_own
    mov     edx, HTTPASM_QUIC_SLOW_START_HYSTART
.slow_start_own:
    mov     [r12 + httpasm_quic_config.slow_start], edx
.slow_start:
    ; (5d) Careful Resume (RFC 9959): a server's, its observations riding in its NEW_TOKEN tokens (a token
    ; key) and a claims register keeping one connection at a time per client and server address on a set
    ; (3.2-6.2.1). The Lifetime 0 becomes five minutes, flag or not.
    cmp     qword [r12 + httpasm_quic_config.resume_lifetime], 0
    jne     .resume_life
    mov     qword [r12 + httpasm_quic_config.resume_lifetime], QC_RESUME_LIFE
.resume_life:
    ; An address that has to be proven (HTTPASM_QUIC_CF_RETRY) is a client's, and what proves it a token under the key.
    test    eax, HTTPASM_QUIC_CF_RESUME | HTTPASM_QUIC_CF_RETRY
    jz      .tokens_checked
    test    eax, HTTPASM_QUIC_CF_SERVER
    jz      .refused
    cmp     qword [r12 + httpasm_quic_config.token_key], 0
    je      .refused
    test    eax, HTTPASM_QUIC_CF_RESUME
    jz      .tokens_checked
    cmp     qword [r12 + httpasm_quic_config.resume_claims], 0
    je      .refused
.tokens_checked:
    ; The role's TLS configuration, with HTTPASM_TLS_QUIC, and not the other's.
    test    eax, HTTPASM_QUIC_CF_SERVER
    jz      .client
    mov     rcx, [r12 + httpasm_quic_config.tls_server]
    test    rcx, rcx
    jz      .refused
    cmp     qword [r12 + httpasm_quic_config.tls_client], 0
    jne     .refused
    test    dword [rcx + httpasm_tls13_server_config.flags], HTTPASM_TLS_QUIC
    jz      .refused
    cmp     qword [r12 + httpasm_quic_config.reset_key], 0
    je      .refused                        ; a server resets with its static key (10.3.2)
    jmp     .ids
.client:
    mov     rcx, [r12 + httpasm_quic_config.tls_client]
    test    rcx, rcx
    jz      .refused
    cmp     qword [r12 + httpasm_quic_config.tls_server], 0
    jne     .refused
    test    dword [rcx + httpasm_tls13_client_config.flags], HTTPASM_TLS_QUIC
    jz      .refused
.ids:
    mov     eax, [r12 + httpasm_quic_config.cid_length]
    test    eax, eax
    jnz     .id_length
    mov     eax, HTTPASM_QUIC_DEFAULT_CID
    mov     [r12 + httpasm_quic_config.cid_length], eax
.id_length:
    cmp     eax, HTTPASM_QUIC_CID_MAX
    ja      .refused
    cmp     qword [r12 + httpasm_quic_config.random], 0
    je      .refused
    ; (4c) Worker steering: M odd (an inverse exists mod 2^32 only then), S 1-31, the worker below
    ; 2^(32 - S) (the cBPF program's (f x M) >> S can name no larger one), and IDs of 4 octets at
    ; least (f is their first four); M's inverse by Newton's iteration (x = x (2 - M x), each step
    ; doubling the correct low bits from the 3 that x = M gives an odd M: four steps reach 48 - 6, 12,
    ; 24, 48 - past the 32 the inverse needs).
    mov     eax, [r12 + httpasm_quic_config.steer]
    test    eax, eax
    jz      .unsteered
    test    eax, 1
    jz      .refused
    movzx   ecx, word [r12 + httpasm_quic_config.steer_shift]
    test    ecx, ecx
    jz      .refused
    cmp     ecx, 31
    ja      .refused
    movzx   edx, word [r12 + httpasm_quic_config.worker]
    shl     rdx, cl
    shr     rdx, 32
    jnz     .refused                        ; worker << S past 32 bits
    cmp     dword [r12 + httpasm_quic_config.cid_length], 4
    jb      .refused
    mov     ecx, eax                        ; x = M
    mov     r8d, 4
.newton:
    mov     edx, eax
    imul    edx, ecx                        ; M x
    neg     edx
    add     edx, 2                          ; 2 - M x
    imul    ecx, edx
    dec     r8d
    jnz     .newton
    mov     [r12 + httpasm_quic_config.steer_inverse], ecx
    jmp     .steered
.unsteered:
    mov     dword [r12 + httpasm_quic_config.steer_inverse], 0
.steered:
    ; (4c) The IDs we issue (0: 4; HTTPASM_QUIC_IDS_MAX at most) and the link MTU (0: 1,500; at least
    ; 1,228, which carries a 1,200-octet datagram in IPv4; at most 65,535).
    mov     eax, [r12 + httpasm_quic_config.ids]
    test    eax, eax
    jnz     .ids_given
    mov     eax, HTTPASM_QUIC_DEFAULT_IDS
    mov     [r12 + httpasm_quic_config.ids], eax
.ids_given:
    cmp     eax, HTTPASM_QUIC_IDS_MAX
    ja      .refused
    mov     eax, [r12 + httpasm_quic_config.mtu]
    test    eax, eax
    jnz     .mtu_given
    mov     eax, HTTPASM_QUIC_DEFAULT_MTU
    mov     [r12 + httpasm_quic_config.mtu], eax
.mtu_given:
    cmp     eax, HTTPASM_QUIC_MTU_MIN
    jb      .refused
    cmp     eax, 65535
    ja      .refused
    ; (M5's client, C4h) What a stream's window may grow to (0: it does not).
    cmp     qword [r12 + httpasm_quic_config.window_most], HA_QUIC_WINDOW_MOST
    ja      .refused
    ; (4c) A preferred_address's ID and token are each connection's own (sequence 1: ha_quic_ids_start
    ; makes them); its length stands in here so the writer below judges the rest of it.
    test    qword [r12 + httpasm_quic_config.params + httpasm_quic_params.present], 1 << HTTPASM_QUIC_TP_PREFERRED_ADDRESS
    jz      .preferred_done
    mov     eax, [r12 + httpasm_quic_config.cid_length]
    mov     [r12 + httpasm_quic_config.params + httpasm_quic_params.preferred_cid_length], al
.preferred_done:
    ; The versions: 1 and 2 only, each once, 0 ending the list (all 0: v1 alone).
    cmp     dword [r12 + httpasm_quic_config.versions], 0
    jne     .versions
    mov     dword [r12 + httpasm_quic_config.versions], HTTPASM_QUIC_V1
.versions:
    xor     ecx, ecx
    xor     edx, edx                        ; versions seen: bit 0 v1, bit 1 v2
    xor     r8d, r8d                        ; 1 once the list ended
.version:
    cmp     ecx, HTTPASM_QUIC_VERSIONS_MAX
    jae     .versions_done
    mov     eax, [r12 + httpasm_quic_config.versions + rcx * 4]
    test    eax, eax
    jnz     .version_named
    mov     r8d, 1
    jmp     .version_next
.version_named:
    test    r8d, r8d
    jnz     .refused                        ; a version after the list's end
    mov     r9d, 1
    cmp     eax, HTTPASM_QUIC_V1
    je      .version_bit
    mov     r9d, 2
    cmp     eax, HTTPASM_QUIC_V2
    jne     .refused                        ; a version the library does not speak
.version_bit:
    test    edx, r9d
    jnz     .refused                        ; twice
    or      edx, r9d
.version_next:
    inc     ecx
    jmp     .version
.versions_done:
    test    dword [r12 + httpasm_quic_config.flags], HTTPASM_QUIC_CF_SERVER
    jnz     .room
    mov     eax, [r12 + httpasm_quic_config.version]
    test    eax, eax
    jnz     .first_version
    mov     eax, HTTPASM_QUIC_V1
    mov     [r12 + httpasm_quic_config.version], eax
.first_version:
    mov     r9d, 1
    cmp     eax, HTTPASM_QUIC_V1
    je      .first_listed
    mov     r9d, 2
    cmp     eax, HTTPASM_QUIC_V2
    jne     .refused
.first_listed:
    test    edx, r9d
    jz      .refused                        ; the first flight's version must be among them
.room:
    mov     eax, [r12 + httpasm_quic_config.crypto_room]
    test    eax, eax
    jnz     .room_given
    mov     eax, HTTPASM_QUIC_CRYPTO_ROOM_MIN
.room_given:
    cmp     eax, HTTPASM_QUIC_CRYPTO_ROOM_MIN
    jb      .refused
    cmp     eax, 1 << 24
    ja      .refused                        ; (no handshake needs more; a size the walk can hold)
    call    ha_quic_pow2
    mov     [r12 + httpasm_quic_config.crypto_room], eax
    ; (M4 step 7c) The application's part of a server's 0-RTT context (HTTP/3's settings): its length
    ; HTTPASM_QUIC_CONTEXT_MAX at most, never without its octets, and a server's alone - a client
    ; sends no context, so one set there would be ignored, which an unknown flag is refused for too.
    ; Its octets come out of the parameters' room just below (the context: they, the versions, it).
    mov     ecx, HTTPASM_TLS_QUIC_PARAMS_MAX - 4 * HTTPASM_QUIC_VERSIONS_MAX
    mov     eax, [r12 + httpasm_quic_config.context_length]
    test    eax, eax
    jz      .context_judged
    cmp     qword [r12 + httpasm_quic_config.context], 0
    je      .refused
    test    dword [r12 + httpasm_quic_config.flags], HTTPASM_QUIC_CF_SERVER
    jz      .refused
    cmp     eax, HTTPASM_QUIC_CONTEXT_MAX
    ja      .refused
    sub     ecx, eax
.context_judged:
    ; Our parameters must be what we may send as this role, within the room every later write of
    ; them has: a server's accept encodes them as its 0-RTT context's start, in
    ; HTTPASM_TLS_QUIC_PARAMS_MAX less the version list the context goes on with (4 octets a
    ; version) and the application's part after that (ecx, from above). Judged by the full 2,048
    ; instead, parameters of 2,033 to 2,048 octets (a long version_information of the caller's)
    ; passed here and failed every accept.
    lea     rdi, [r12 + httpasm_quic_config.params]
    mov     esi, [r12 + httpasm_quic_config.flags]
    and     esi, HTTPASM_QUIC_CF_SERVER
    mov     rdx, rsp
    call    httpasm_quic_params_write
    test    rax, rax
    js      .refused
    ; An absent parameter means its default to the peer (18.2), so ours that are absent take the
    ; defaults here: what the connection uses itself - the exponent its ACK Delay is sent in, the
    ; max_ack_delay its ACKs keep - is then what the peer assumes. (A zero left in an absent
    ; ack_delay_exponent would send delays the peer reads 8 times too long.)
    mov     rax, [r12 + httpasm_quic_config.params + httpasm_quic_params.present]
    bt      rax, HTTPASM_QUIC_TP_MAX_UDP_PAYLOAD
    jc      .udp_given
    mov     qword [r12 + httpasm_quic_config.params + httpasm_quic_params.max_udp_payload_size], HTTPASM_QUIC_TP_DEFAULT_MAX_UDP
.udp_given:
    bt      rax, HTTPASM_QUIC_TP_ACK_DELAY_EXPONENT
    jc      .exponent_given
    mov     qword [r12 + httpasm_quic_config.params + httpasm_quic_params.ack_delay_exponent], HTTPASM_QUIC_TP_DEFAULT_ACK_EXPONENT
.exponent_given:
    bt      rax, HTTPASM_QUIC_TP_MAX_ACK_DELAY
    jc      .delay_given
    mov     qword [r12 + httpasm_quic_config.params + httpasm_quic_params.max_ack_delay], HTTPASM_QUIC_TP_DEFAULT_ACK_DELAY
.delay_given:
    bt      rax, HTTPASM_QUIC_TP_CID_LIMIT
    jc      .limit_given
    mov     qword [r12 + httpasm_quic_config.params + httpasm_quic_params.active_connection_id_limit], HTTPASM_QUIC_TP_DEFAULT_CID_LIMIT
.limit_given:
    ; (4c) We hold as many of the peer's IDs as our limit lets it give (and twice that retiring):
    ; HTTPASM_QUIC_IDS_MAX at most.
    cmp     qword [r12 + httpasm_quic_config.params + httpasm_quic_params.active_connection_id_limit], HTTPASM_QUIC_IDS_MAX
    ja      .refused
    ; (5e) The flight: the Application space's packets in flight at once - its sent records - 0
    ; becoming 256; 16 at least (the initial window's ten datagrams and the probes beside them),
    ; 65,536 at most (the frame ring's indexes within 17 bits).
    mov     eax, [r12 + httpasm_quic_config.flight]
    test    eax, eax
    jnz     .flight_given
    mov     eax, HTTPASM_QUIC_DEFAULT_FLIGHT
    mov     [r12 + httpasm_quic_config.flight], eax
.flight_given:
    cmp     eax, HTTPASM_QUIC_FLIGHT_MIN
    jb      .refused
    cmp     eax, HTTPASM_QUIC_FLIGHT_MAX
    ja      .refused
    ; (4b) The streams: ours open at once (0: 16), the writes each keeps (0: 8; 4,096 at most), the
    ; reassembly pool (0: 32,768; up to whole blocks; 64 MiB at most), the DATAGRAM queue (0: 4,096
    ; when we take DATAGRAM frames - an endpoint that does likely sends them too - else none; 16 MiB at
    ; most); and every slot together - the peer's (what our parameters let it open) and ours - within
    ; HTTPASM_QUIC_SLOTS_MAX, so the index's dwords and the slots' arithmetic cannot overflow.
    mov     eax, [r12 + httpasm_quic_config.streams]
    test    eax, eax
    jnz     .streams_given
    mov     eax, HTTPASM_QUIC_DEFAULT_STREAMS
    mov     [r12 + httpasm_quic_config.streams], eax
.streams_given:
    mov     rcx, [r12 + httpasm_quic_config.params + httpasm_quic_params.initial_max_streams_bidi]
    cmp     rcx, HTTPASM_QUIC_SLOTS_MAX
    ja      .refused
    mov     rdx, [r12 + httpasm_quic_config.params + httpasm_quic_params.initial_max_streams_uni]
    cmp     rdx, HTTPASM_QUIC_SLOTS_MAX
    ja      .refused
    add     rcx, rdx
    add     rcx, rax
    cmp     rcx, HTTPASM_QUIC_SLOTS_MAX
    ja      .refused
    mov     eax, [r12 + httpasm_quic_config.segments]
    test    eax, eax
    jnz     .segments_given
    mov     eax, HTTPASM_QUIC_DEFAULT_SEGMENTS
    mov     [r12 + httpasm_quic_config.segments], eax
.segments_given:
    cmp     eax, 4096
    ja      .refused
    mov     eax, [r12 + httpasm_quic_config.reassembly]
    test    eax, eax
    jnz     .pool_given
    mov     eax, HTTPASM_QUIC_DEFAULT_POOL
.pool_given:
    cmp     eax, 1 << 26
    ja      .refused
    add     eax, HTTPASM_QUIC_POOL_BLOCK - 1
    and     eax, -HTTPASM_QUIC_POOL_BLOCK
    mov     [r12 + httpasm_quic_config.reassembly], eax
    mov     eax, [r12 + httpasm_quic_config.datagram_room]
    test    eax, eax
    jnz     .datagrams_given
    cmp     qword [r12 + httpasm_quic_config.params + httpasm_quic_params.max_datagram_frame_size], 0
    je      .datagrams_given
    mov     eax, HTTPASM_QUIC_DEFAULT_DATAGRAMS
    mov     [r12 + httpasm_quic_config.datagram_room], eax
.datagrams_given:
    cmp     eax, 1 << 24
    ja      .refused
    mov     rdi, r12
    xor     esi, esi
    call    ha_quic_layout
    mov     [r12 + httpasm_quic_config.memory], rax
    xor     eax, eax
.done:
    add     rsp, HTTPASM_TLS_QUIC_PARAMS_MAX + 8
    pop     r12
    pop     rbx
    ret
.refused:
    mov     eax, -1
    jmp     .done
.end:

; -----------------------------------------------------------------------------
; ha_quic_setup - a connection's common start: its octets zeroed, the configuration, the memory
; carved (the parts that must start at zero zeroed: the caller's memory need not be), the time and
; (4c) the path - slot 0 - kept, every space's numbers at "none", the greased QUIC Bit's state and
; the flow labels' key drawn, (5b) the congestion controller started.
;   In: rbx the connection, rdi the configuration, rsi the memory, rdx its octets, rcx the path,
;   r8 now, r9 the handshake's part of the memory where it is a block of its own (ha_quic_accept_lent: rdx is not looked at then),
;   or 0. Out: eax 0, or -1 when the memory is too small or the random source fails (the
;   connection's octets zeroed, or carved and unused). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_setup:function hidden (ha_quic_setup.end - ha_quic_setup)
align 16
ha_quic_setup:
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 8
    mov     r12, rdi
    mov     r13, rsi
    mov     r14, rdx
    mov     r15, rcx
    mov     [rsp], r8
    mov     rdi, rbx
    xor     eax, eax
    mov     ecx, ha_quic_conn_size
    rep     stosb
    test    r9, r9
    jnz     .room                           ; two blocks: whoever lends one measured both (ha_quic_layout)
    cmp     r14, [r12 + httpasm_quic_config.memory]
    jb      .small
    test    r13, r13
    jz      .small
.room:
    mov     [rbx + ha_quic_conn.config], r12
    mov     [rbx + ha_quic_conn.memory], r13
    mov     rax, [rsp]
    mov     [rbx + ha_quic_conn.now], rax
    mov     rdi, r12
    mov     rsi, r13
    mov     rdx, r9
    call    ha_quic_layout
    ; The caller's memory comes as the caller left it: what must start at zero is zeroed here -
    ; each CRYPTO ring's map (no octet waits in it) and each held packet slot's length (free).
    xor     r8d, r8d
.maps:
    imul    edx, r8d, ha_quic_crypto_size
    mov     rdi, [rbx + ha_quic_conn.crypto + rdx + ha_quic_crypto.map]
    mov     rcx, [rbx + ha_quic_conn.crypto + rdx + ha_quic_crypto.room]
    shr     rcx, 3                          ; a bit an octet
    xor     eax, eax
    rep     stosb
    inc     r8d
    cmp     r8d, QS_COUNT
    jb      .maps
    mov     rdi, [rbx + ha_quic_conn.held]
    mov     ecx, HA_QUIC_HELD
.slots:
    mov     qword [rdi], 0
    add     rdi, HA_QUIC_HELD_SLOT
    dec     ecx
    jnz     .slots
    mov     ecx, QS_COUNT
    lea     rdx, [rbx + ha_quic_conn.spaces]
.spaces:
    mov     qword [rdx + ha_quic_space.largest_acked], -1
    mov     qword [rdx + ha_quic_space.largest_sent], -1
    mov     qword [rdx + ha_quic_space.largest_received], -1
    add     rdx, ha_quic_space_size
    dec     ecx
    jnz     .spaces
    call    ha_quic_streams_setup           ; (4b) the slots free, the index empty, our limits
    ; The greased QUIC Bit's state (RFC 9287 3: unpredictable per packet): eight octets of the
    ; random source - its first draw - never zero (xorshift's one fixed point). A source that fails
    ; fails the connection here, before anything was drawn for its IDs.
    lea     rsi, [rbx + ha_quic_conn.grease_state]
    mov     edx, 8
    call    ha_quic_random
    test    eax, eax
    jnz     .small
    or      qword [rbx + ha_quic_conn.grease_state], 1
    ; (4c) The path it starts on, slot 0 and active (nothing drawn: the IDs come next).
    mov     rsi, r15
    call    ha_quic_paths_setup
    ; (5b) The congestion controller config_init named, at its initial values for that path (RFC 9002
    ; B.3) - the path's PLPMTU, 1,200 octets until DPLPMTUD raises it, sizes the initial window.
    mov     eax, [r12 + httpasm_quic_config.cc]
    mov     [rbx + ha_quic_conn.cc_algorithm], al
    mov     eax, [r12 + httpasm_quic_config.slow_start]     ; (5c) and its slow start
    mov     [rbx + ha_quic_conn.cc_slow_start], al
    QPATH   rdi
    call    ha_quic_cc_start
    ; (4d) The idle timer from the start: our max_idle_timeout alone until the peer's parameters
    ; come (RFC 9000 10.1) - a handshake that stalls ends the same way.
    mov     rax, [r12 + httpasm_quic_config.params + httpasm_quic_params.max_idle_timeout]
    call    ha_quic_idle_us
    mov     [rbx + ha_quic_conn.idle_timeout], rax
    mov     rax, [rbx + ha_quic_conn.now]
    mov     [rbx + ha_quic_conn.idle_from], rax
    mov     dword [rbx + ha_quic_conn.state], QC_HANDSHAKE
    xor     eax, eax
.done:
    add     rsp, 8
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret
.small:
    mov     eax, -1
    jmp     .done
.end:

; -----------------------------------------------------------------------------
; ha_quic_random - rdx octets of the configuration's random source into rsi.
;   In: rbx the connection. Out: eax 0, or -HTTPASM_QUIC_INTERNAL_ERROR when the source fails.
;   Clobbers the caller-saved registers. (Called with rsp 16-aligned less 8, as from a call.)
; -----------------------------------------------------------------------------
global ha_quic_random:function hidden (ha_quic_random.end - ha_quic_random)
align 16
ha_quic_random:
    sub     rsp, 8
    mov     rax, [rbx + ha_quic_conn.config]
    mov     rdi, [rax + httpasm_quic_config.random_context]
    call    [rax + httpasm_quic_config.random]
    add     rsp, 8
    test    eax, eax
    jnz     .failed
    ret
.failed:
    mov     eax, -HTTPASM_QUIC_INTERNAL_ERROR
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_params_encode - our transport parameters, as the connection sends them, into its
; parameters' area (TLS reads them from there when it builds its hello or EncryptedExtensions):
; the configuration's, plus initial_source_connection_id (our ID, 7.3), version_information (the
; version in use as Chosen, the configuration's list as Available: RFC 9368 3), grease_quic_bit
; when configured (RFC 9287 3), and a server's original_destination_connection_id, its
; retry_source_connection_id after a Retry (7.3), its stateless_reset_token for our ID (10.3) and
; (4c) a preferred_address's ID and token, ours of sequence 1.
;   In: rbx the connection. Out: eax 0, or -HTTPASM_QUIC_INTERNAL_ERROR (no room: the
;   configuration's own parameters were measured at config_init). Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
global ha_quic_params_encode:function hidden (ha_quic_params_encode.end - ha_quic_params_encode)
align 16
ha_quic_params_encode:
    push    r12
    sub     rsp, httpasm_quic_params_size + 16           ; (16-aligned at the calls)
    mov     r12, [rbx + ha_quic_conn.config]
    mov     rdi, rsp
    lea     rsi, [r12 + httpasm_quic_config.params]
    mov     ecx, httpasm_quic_params_size
    rep     movsb
    ; initial_source_connection_id: our ID.
    movzx   ecx, byte [rbx + ha_quic_conn.scid_length]
    mov     [rsp + httpasm_quic_params.initial_scid_length], cl
    lea     rsi, [rbx + ha_quic_conn.scid]
    lea     rdi, [rsp + httpasm_quic_params.initial_scid]
    rep     movsb
    or      qword [rsp + httpasm_quic_params.present], 1 << HTTPASM_QUIC_TP_INITIAL_SCID
    ; version_information: the version in use, and the configuration's list in network order.
    mov     eax, [rbx + ha_quic_conn.version]
    mov     [rsp + httpasm_quic_params.chosen_version], eax
    mov     rdi, [rbx + ha_quic_conn.version_list]
    mov     [rsp + httpasm_quic_params.available_versions], rdi
    xor     ecx, ecx
.list:
    cmp     ecx, HTTPASM_QUIC_VERSIONS_MAX
    jae     .listed
    mov     eax, [r12 + httpasm_quic_config.versions + rcx * 4]
    test    eax, eax
    jz      .listed
    bswap   eax
    mov     [rdi + rcx * 4], eax
    inc     ecx
    jmp     .list
.listed:
    mov     [rsp + httpasm_quic_params.available_count], ecx
    or      qword [rsp + httpasm_quic_params.present], 1 << HTTPASM_QUIC_TP_VERSION_INFORMATION
    test    dword [r12 + httpasm_quic_config.flags], HTTPASM_QUIC_CF_GREASE_BIT
    jz      .server
    bts     qword [rsp + httpasm_quic_params.present], HTTPASM_QUIC_TP_GREASE_BIT
.server:
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jz      .write
    movzx   ecx, byte [rbx + ha_quic_conn.odcid_length]
    mov     [rsp + httpasm_quic_params.original_dcid_length], cl
    lea     rsi, [rbx + ha_quic_conn.odcid]
    lea     rdi, [rsp + httpasm_quic_params.original_dcid]
    rep     movsb
    or      qword [rsp + httpasm_quic_params.present], 1 << HTTPASM_QUIC_TP_ORIGINAL_DCID
    movdqu  xmm0, [rbx + ha_quic_conn.our_ids + ha_quic_ourid.token]    ; (sequence 0's: 4c)
    movdqu  [rsp + httpasm_quic_params.stateless_reset_token], xmm0
    or      qword [rsp + httpasm_quic_params.present], 1 << HTTPASM_QUIC_TP_RESET_TOKEN
    ; (4c) A preferred address: the addresses the configuration's, its ID and token this connection's
    ; sequence 1 (ha_quic_ids_start made them).
    test    qword [rsp + httpasm_quic_params.present], 1 << HTTPASM_QUIC_TP_PREFERRED_ADDRESS
    jz      .preferred_done
    lea     rsi, [rbx + ha_quic_conn.our_ids + HA_QUIC_ID_SIZE]
    movzx   ecx, byte [rsi + ha_quic_ourid.length]
    mov     [rsp + httpasm_quic_params.preferred_cid_length], cl
    movdqu  xmm0, [rsi + ha_quic_ourid.token]
    movdqu  [rsp + httpasm_quic_params.preferred_token], xmm0
    lea     rdi, [rsp + httpasm_quic_params.preferred_cid]
    add     rsi, ha_quic_ourid.cid
    rep     movsb
.preferred_done:
    movzx   ecx, byte [rbx + ha_quic_conn.rscid_length]
    test    dword [rbx + ha_quic_conn.flags], QF_RETRIED
    jz      .write
    mov     [rsp + httpasm_quic_params.retry_scid_length], cl
    lea     rsi, [rbx + ha_quic_conn.rscid]
    lea     rdi, [rsp + httpasm_quic_params.retry_scid]
    rep     movsb
    or      qword [rsp + httpasm_quic_params.present], 1 << HTTPASM_QUIC_TP_RETRY_SCID
.write:
    mov     rdi, rsp
    mov     esi, [rbx + ha_quic_conn.flags]
    and     esi, QF_SERVER
    mov     rdx, [rbx + ha_quic_conn.params]
    mov     ecx, HTTPASM_TLS_QUIC_PARAMS_MAX
    call    httpasm_quic_params_write
    test    rax, rax
    js      .internal
    mov     [rbx + ha_quic_conn.params_length], rax
    xor     eax, eax
.done:
    add     rsp, httpasm_quic_params_size + 16
    pop     r12
    ret
.internal:
    mov     eax, -HTTPASM_QUIC_INTERNAL_ERROR
    jmp     .done
.end:

; -----------------------------------------------------------------------------
; int httpasm_quic_connect(httpasm_quic_connection *c, const httpasm_quic_config *config,
;                          uint8_t *memory, size_t length, const httpasm_quic_path *path,
;                          const httpasm_tls13_client_options *tls, uint64_t now)
;   A client connection (httpasm.h): its IDs drawn - ours of config->cid_length octets, the
;   server's first of 8 random octets (RFC9000-7.2-3: "at least 8 bytes", unpredictable) -, the
;   first flight's version, its Initial keys from that ID, a session httpasm_quic_session_save
;   wrote split into TLS's part and the server's remembered parameters (one from another version
;   is not used: RFC9369-5-1), TLS started with our parameters, its ClientHello moved into the
;   Initial stream. Returns 0 or -1.
; -----------------------------------------------------------------------------
global httpasm_quic_connect:function (httpasm_quic_connect.end - httpasm_quic_connect)
align 16
httpasm_quic_connect:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     rbx, rdi
    mov     r12, rsi                        ; the configuration
    mov     r13, r9                         ; the TLS options
    mov     rax, [rsp + 5 * 8 + 8]          ; now (the seventh argument)
    test    dword [r12 + httpasm_quic_config.flags], HTTPASM_QUIC_CF_SERVER
    jnz     .refused_early
    mov     rdi, r12
    mov     rsi, rdx                        ; memory
    mov     rdx, rcx                        ; length
    mov     rcx, r8                         ; the path
    mov     r8, rax
    xor     r9d, r9d                        ; (one block for both parts of it)
    call    ha_quic_setup
    test    eax, eax
    jnz     .refused
    mov     eax, [r12 + httpasm_quic_config.version]
    mov     [rbx + ha_quic_conn.version], eax
    mov     [rbx + ha_quic_conn.original_version], eax
    ; Our ID (4c: drawn as every ID of ours is, the table's sequence 0) and the server's first one.
    mov     eax, [r12 + httpasm_quic_config.cid_length]
    mov     [rbx + ha_quic_conn.scid_length], al
    mov     rdi, r12
    lea     rsi, [rbx + ha_quic_conn.scid]
    call    ha_quic_cid_draw
    test    eax, eax
    jnz     .refused
    call    ha_quic_ids_start
    test    eax, eax
    jnz     .refused
    mov     byte [rbx + ha_quic_conn.dcid_length], 8
    mov     byte [rbx + ha_quic_conn.odcid_length], 8
    lea     rsi, [rbx + ha_quic_conn.dcid]
    mov     edx, 8
    call    ha_quic_random
    test    eax, eax
    jnz     .refused
    mov     rax, [rbx + ha_quic_conn.dcid]
    mov     [rbx + ha_quic_conn.odcid], rax
    call    ha_quic_paths_key               ; (4c) the flow labels' key: after the IDs' draws
    test    eax, eax
    jnz     .refused
    ; The Initial keys from it (RFC 9001 5.2).
    mov     esi, [rbx + ha_quic_conn.version]
    lea     rdx, [rbx + ha_quic_conn.dcid]
    mov     ecx, 8
    QKEY_HS r8, KS_INITIAL_RX
    QKEY_HS r9, KS_INITIAL_TX
    call    ha_quic_initial_keys
    test    eax, eax
    jnz     .refused
    QKEY_HS rax, KS_INITIAL_RX
    mov     [rbx + ha_quic_conn.keys_rx + HTTPASM_QUIC_INITIAL * 8], rax
    QKEY_HS rax, KS_INITIAL_TX
    mov     [rbx + ha_quic_conn.keys_tx + HTTPASM_QUIC_INITIAL * 8], rax
    ; TLS's options: the caller's, a QUIC session's trailer split off.
    xor     r14d, r14d                      ; the options TLS gets (0: none)
    test    r13, r13
    jz      .params
    lea     rdi, [rbx + ha_quic_conn.tls_options]
    mov     rsi, r13
    mov     ecx, httpasm_tls13_client_options_size
    rep     movsb
    lea     r14, [rbx + ha_quic_conn.tls_options]
    call    ha_quic_session_split
.params:
    call    ha_quic_params_encode
    test    eax, eax
    jnz     .refused
    ; TLS, in its part of the memory.
    lea     rdi, [rbx + ha_quic_conn.tls]
    mov     rsi, [r12 + httpasm_quic_config.tls_client]
    mov     rdx, [rbx + ha_quic_conn.handshake]
    add     rdx, HA_QUIC_TLS_AT
    mov     rcx, [rsi + httpasm_tls13_client_config.memory]
    mov     r8, r14
    mov     r9, [rbx + ha_quic_conn.params]
    sub     rsp, 8                          ; (16-aligned at the call with the seventh pushed)
    push    qword [rbx + ha_quic_conn.params_length]    ; params_length, the seventh argument
    call    httpasm_tls13_quic_client_init
    add     rsp, 16
    test    eax, eax
    jnz     .refused
    test    r14, r14
    jz      .pump
    test    dword [r14 + httpasm_tls13_client_options.flags], HTTPASM_TLS_RESUME_EARLY_DATA
    jz      .pump
    cmp     qword [r14 + httpasm_tls13_client_options.session], 0
    je      .pump
    or      dword [rbx + ha_quic_conn.flags], QF_EARLY
.pump:
    call    ha_quic_pump                    ; the ClientHello into the Initial stream; a 0-RTT key
    test    eax, eax
    jnz     .refused
    ; (4b) 0-RTT is offered when TLS made its key (a session that allows it); then the remembered
    ; parameters are the limits until the server's own come (RFC 9000 7.4.1).
    test    dword [rbx + ha_quic_conn.flags], QF_EARLY
    jz      .started
    cmp     qword [rbx + ha_quic_conn.keys_tx + HTTPASM_QUIC_EARLY * 8], 0
    jne     .early
    and     dword [rbx + ha_quic_conn.flags], ~QF_EARLY
    jmp     .started
.early:
    call    ha_quic_early_limits
.started:
    xor     eax, eax
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.refused:
    call    ha_quic_scrub
.refused_early:
    mov     eax, -1
    jmp     .done
.end:

; -----------------------------------------------------------------------------
; ha_quic_session_split - a client's options' session, when it ends in a QUIC session's trailer
; (httpasm_quic_session_save: TLS's session, the server's encoded parameters, their 2-octet
; length, the 4-octet version, "QSN1"), split: TLS gets its own part; the parameters are copied
; to the connection's remembered area. A session from another version than the first flight's is
; dropped whole (RFC9369-5-1); one without the trailer goes to TLS as it is.
;   In: rbx the connection (its .tls_options a copy of the caller's). Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_session_split:
    mov     rsi, [rbx + ha_quic_conn.tls_options + httpasm_tls13_client_options.session]
    mov     rcx, [rbx + ha_quic_conn.tls_options + httpasm_tls13_client_options.session_length]
    test    rsi, rsi
    jz      .done
    cmp     rcx, 10
    jb      .done
    cmp     dword [rsi + rcx - 4], QS_SESSION_MAGIC
    jne     .done
    mov     eax, [rsi + rcx - 8]
    bswap   eax                             ; the version it came from
    cmp     eax, [rbx + ha_quic_conn.original_version]
    jne     .drop
    movzx   edx, word [rsi + rcx - 10]
    rol     dx, 8                           ; the parameters' octets
    cmp     edx, HTTPASM_TLS_QUIC_PARAMS_MAX
    ja      .drop
    lea     rax, [rdx + 10]
    cmp     rax, rcx
    ja      .drop
    sub     rcx, rax                        ; TLS's part
    mov     [rbx + ha_quic_conn.tls_options + httpasm_tls13_client_options.session_length], rcx
    lea     rsi, [rsi + rcx]                ; the parameters
    mov     rdi, [rbx + ha_quic_conn.remembered]
    mov     [rbx + ha_quic_conn.remembered_length], rdx
    mov     rcx, rdx
    rep     movsb
.done:
    ret
.drop:
    mov     qword [rbx + ha_quic_conn.tls_options + httpasm_tls13_client_options.session], 0
    mov     qword [rbx + ha_quic_conn.tls_options + httpasm_tls13_client_options.session_length], 0
    and     dword [rbx + ha_quic_conn.tls_options + httpasm_tls13_client_options.flags], ~HTTPASM_TLS_RESUME_EARLY_DATA
    ret

; -----------------------------------------------------------------------------
; int httpasm_quic_accept(httpasm_quic_connection *c, const httpasm_quic_config *config,
;                         uint8_t *memory, size_t length, const uint8_t *datagram, size_t size,
;                         const httpasm_quic_path *path, uint32_t ecn, uint64_t now)
;   A server connection from a client's first datagram (httpasm.h). The first packet must be an
;   Initial in a version the configuration accepts, in a datagram of 1,200 octets or more
;   (RFC9000-14.1-4#1: smaller ones are discarded), its Destination Connection ID of 8 octets or
;   more (7.2-3) - or a shorter one our Retry gave, which its valid Retry token names; else -1,
;   nothing kept. Its token, when there is one, is opened (ha_quic_token_in). (2026-12-30) Where the
;   address has to be proven first - the configuration's HTTPASM_QUIC_CF_RETRY, or the driver's word
;   (ha_quic_accept_lent) - and no token has proven it: -3, nothing kept, before a key is made.
;   Then our ID drawn and its reset token made, the Initial keys from the packet's Destination
;   Connection ID, our parameters encoded, TLS started (the early-data context: the configuration's
;   own parameters and version list, stable across its connections), and the datagram taken as
;   httpasm_quic_receive takes it. Returns 0, -1 - also when no Initial in it opened, and what was made for it is undone then -,
;   -2 (closing already), or -3.
; -----------------------------------------------------------------------------
global httpasm_quic_accept:function (httpasm_quic_accept.end - httpasm_quic_accept)
align 16
httpasm_quic_accept:
    xor     r10d, r10d                      ; the memory is one block,
    xor     r11d, r11d                      ; and whether the address must be proven the configuration's word alone
.given:                                     ; (ha_quic_accept_lent comes in here)
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    sub     rsp, QA_FRAME                        ; the header view, then the token's answer, r11d and r10
    mov     [rsp + QA_LENT], r10
    mov     [rsp + QA_PROVEN], r11d
    mov     rbx, rdi
    mov     r12, rsi                        ; the configuration
    mov     r13, rdx                        ; memory
    mov     r14, rcx                        ; length
    mov     r15, r8                         ; the datagram
    mov     rbp, r9                         ; its size
    test    dword [r12 + httpasm_quic_config.flags], HTTPASM_QUIC_CF_SERVER
    jz      .refused_early
    cmp     rbp, HTTPASM_QUIC_MIN_INITIAL
    jb      .refused_early
    mov     rdi, r15
    mov     rsi, rbp
    mov     edx, [r12 + httpasm_quic_config.cid_length]
    mov     rcx, rsp
    call    httpasm_quic_header
    test    eax, eax
    jnz     .refused_early
    cmp     byte [rsp + httpasm_quic_header_view.type], HTTPASM_QUIC_PACKET_INITIAL
    jne     .refused_early
    ; The client's own first Destination ID is 8 octets at least (7.2-3#1); a shorter one can only be
    ; the ID our Retry gave it (our cid_length), which its token must name (checked below).
    cmp     byte [rsp + httpasm_quic_header_view.dcid_length], 8
    jae     .id_length
    cmp     qword [rsp + httpasm_quic_header_view.token_length], 0
    je      .refused_early
.id_length:
    mov     eax, [rsp + httpasm_quic_header_view.version]
    xor     ecx, ecx
.accepted:
    cmp     ecx, HTTPASM_QUIC_VERSIONS_MAX
    jae     .refused_early
    cmp     [r12 + httpasm_quic_config.versions + rcx * 4], eax
    je      .version_accepted
    inc     ecx
    jmp     .accepted
.version_accepted:
    mov     rdi, r12
    mov     rsi, r13
    mov     rdx, r14
    mov     rcx, [rsp + QA_FRAME + 6 * 8 + 8]     ; the path (seventh)
    mov     r8, [rsp + QA_FRAME + 6 * 8 + 24]     ; now (ninth)
    mov     r9, [rsp + QA_LENT]
    call    ha_quic_setup
    test    eax, eax
    jnz     .refused_early
    ; (5b) The datagram's ECN mark (the eighth): its packets count it as httpasm_quic_receive's do - the
    ; client's first Initial went marked ECT(0) when its path test began, and the counts our first ACK
    ; reports must hold it, or the client's validation fails (RFC 9000 13.4.2.1).
    mov     eax, [rsp + QA_FRAME + 6 * 8 + 16]
    and     eax, 3
    mov     [rbx + ha_quic_conn.rx_ecn], al
    or      dword [rbx + ha_quic_conn.flags], QF_SERVER
    mov     eax, [rsp + httpasm_quic_header_view.version]
    mov     [rbx + ha_quic_conn.version], eax
    mov     [rbx + ha_quic_conn.original_version], eax
    ; The client's IDs: its Destination ID is the original one (unless a Retry's token names
    ; another), its Source ID the one we address and the one its parameters must name (7.3).
    movzx   ecx, byte [rsp + httpasm_quic_header_view.dcid_length]
    mov     [rbx + ha_quic_conn.odcid_length], cl
    mov     rsi, [rsp + httpasm_quic_header_view.dcid]
    lea     rdi, [rbx + ha_quic_conn.odcid]
    rep     movsb
    movzx   ecx, byte [rsp + httpasm_quic_header_view.scid_length]
    mov     [rbx + ha_quic_conn.iscid_length], cl
    mov     [rbx + ha_quic_conn.dcid_length], cl
    mov     rsi, [rsp + httpasm_quic_header_view.scid]
    lea     rdi, [rbx + ha_quic_conn.iscid]
    push    rsi
    push    rcx
    rep     movsb
    pop     rcx
    pop     rsi
    lea     rdi, [rbx + ha_quic_conn.dcid]
    rep     movsb
    call    ha_quic_peer_first              ; (4c) the client's sequence 0, the first path's
    ; A token: a Retry's validates the address and names the original IDs; a NEW_TOKEN's validates
    ; the address; an invalid Retry token closes the connection (INVALID_TOKEN, RFC9000-8.1.2-5).
    mov     rdi, rsp
    call    ha_quic_token_in
    mov     [rsp + QA_TOKEN], eax           ; (its answer: 0, or -INVALID_TOKEN)
    ; A Destination ID under 8 octets stands only as our Retry's own, named by its token; an invalid
    ; Retry token is answered below (INVALID_TOKEN), anything else is no connection.
    test    eax, eax
    jnz     .id_checked
    cmp     byte [rsp + httpasm_quic_header_view.dcid_length], 8
    jae     .id_stands
    test    dword [rbx + ha_quic_conn.flags], QF_RETRIED
    jz      .refused
.id_stands:
    ; (2026-12-30) An address that has to be proven, and nothing here has proven it: as a client without a token, for its caller to ask
    ; for one (RFC 9000 8.1.3-10#2). Until then such a client was served unvalidated, so any octet in the token field went past a server
    ; that asked every client for a Retry. Before the draws, the keys and TLS: whoever invents addresses is to cost no more than this look.
    mov     ecx, [r12 + httpasm_quic_config.flags]
    and     ecx, HTTPASM_QUIC_CF_RETRY
    or      ecx, [rsp + QA_PROVEN]
    jz      .id_checked
    test    dword [rbx + ha_quic_conn.paths + ha_quic_pth.flags], PF_VALIDATED  ; (slot 0: the path it came on)
    jz      .unproven
.id_checked:
    ; Our ID (4c: steered to this configuration's worker when it asks) and its stateless reset token,
    ; with a preferred address's ID and token when we offer one: the table's sequences 0 and 1.
    mov     eax, [r12 + httpasm_quic_config.cid_length]
    mov     [rbx + ha_quic_conn.scid_length], al
    mov     rdi, r12
    lea     rsi, [rbx + ha_quic_conn.scid]
    call    ha_quic_cid_draw
    test    eax, eax
    jnz     .refused
    call    ha_quic_ids_start
    test    eax, eax
    jnz     .refused
    call    ha_quic_paths_key               ; (4c) the flow labels' key: after the IDs' draws
    test    eax, eax
    jnz     .refused
    ; The Initial keys from the packet's Destination ID (after a Retry, the one the Retry named).
    mov     esi, [rbx + ha_quic_conn.version]
    mov     rdx, [rsp + httpasm_quic_header_view.dcid]
    movzx   ecx, byte [rsp + httpasm_quic_header_view.dcid_length]
    QKEY_HS r8, KS_INITIAL_RX
    QKEY_HS r9, KS_INITIAL_TX
    call    ha_quic_initial_keys
    test    eax, eax
    jnz     .refused
    QKEY_HS rax, KS_INITIAL_RX
    mov     [rbx + ha_quic_conn.keys_rx + HTTPASM_QUIC_INITIAL * 8], rax
    QKEY_HS rax, KS_INITIAL_TX
    mov     [rbx + ha_quic_conn.keys_tx + HTTPASM_QUIC_INITIAL * 8], rax
    call    ha_quic_params_encode
    test    eax, eax
    jnz     .refused
    ; TLS, its early-data context the configuration's own parameters (stable across connections:
    ; what 0-RTT relies on, RFC 9000 7.4.1), its version list, and (M4 step 7c) the application's
    ; part (its settings: RFC 9114 7.2.4.2) - config_init kept the three within the area's
    ; HTTPASM_TLS_QUIC_PARAMS_MAX octets, the parameters' room less the other two.
    lea     rdi, [r12 + httpasm_quic_config.params]
    mov     esi, 1
    mov     rdx, [rbx + ha_quic_conn.version_list]
    add     rdx, 16                         ; (the remembered area: a server keeps none)
    mov     ecx, HTTPASM_TLS_QUIC_PARAMS_MAX - 16
    call    httpasm_quic_params_write
    test    rax, rax
    js      .refused
    mov     r14, rax                        ; the context's octets: the parameters, then the list
    mov     rdi, [rbx + ha_quic_conn.version_list]
    lea     rdi, [rdi + 16 + rax]
    lea     rsi, [r12 + httpasm_quic_config.versions]
    mov     ecx, 4 * HTTPASM_QUIC_VERSIONS_MAX
    rep     movsb
    add     r14, 4 * HTTPASM_QUIC_VERSIONS_MAX
    mov     ecx, [r12 + httpasm_quic_config.context_length]
    mov     rsi, [r12 + httpasm_quic_config.context]
    add     r14, rcx
    rep     movsb                           ; (rdi past the versions; 0 octets copy nothing)
    lea     rdi, [rbx + ha_quic_conn.tls]
    mov     rsi, [r12 + httpasm_quic_config.tls_server]
    mov     rdx, [rbx + ha_quic_conn.handshake]
    add     rdx, HA_QUIC_TLS_AT
    mov     rcx, [rsi + httpasm_tls13_server_config.memory]
    mov     r8, [rbx + ha_quic_conn.params]
    mov     r9, [rbx + ha_quic_conn.params_length]
    mov     rax, [rbx + ha_quic_conn.version_list]
    add     rax, 16
    push    r14                             ; context_length (the eighth)
    push    rax                             ; context (the seventh)
    call    httpasm_tls13_quic_server_init
    add     rsp, 16
    test    eax, eax
    jnz     .refused
    ; An invalid Retry token: close at once with INVALID_TOKEN (its CONNECTION_CLOSE answers).
    mov     eax, [rsp + QA_TOKEN]
    test    eax, eax
    jz      .take
    neg     eax
    mov     esi, eax
    xor     edx, edx
    call    ha_quic_fail
    mov     eax, -2
    jmp     .done
.take:
    mov     rdi, r15
    mov     rsi, rbp
    mov     rdx, [rsp + QA_FRAME + 6 * 8 + 8]     ; the path
    xor     ecx, ecx                        ; (no events)
    xor     r8d, r8d
    call    ha_quic_datagram
    mov     eax, -2
    cmp     dword [rbx + ha_quic_conn.state], QC_CLOSING
    jae     .done                           ; closing (or worse) already
    ; No Initial in it opened: 1,200 octets that only look like a client's first. (2026-12-28) No connection, and all that was made for it
    ; undone (RFC 9000 5.2-6#2, 5.2.2-7). Until then each had one until the idle timeout: noise from any address, a thousand datagrams of it,
    ; took every place that a server's worker has for connections.
    cmp     qword [rbx + ha_quic_conn.spaces + QS_INITIAL * ha_quic_space_size + ha_quic_space.largest_received], 0
    jl      .refused
    xor     eax, eax
.done:
    add     rsp, QA_FRAME
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.unproven:
    call    ha_quic_scrub
    mov     eax, -3
    jmp     .done
.refused:
    call    ha_quic_scrub
.refused_early:
    mov     eax, -1
    jmp     .done
.end:

; -----------------------------------------------------------------------------
; ha_quic_accept_lent - httpasm_quic_accept with the memory in two blocks: the connection's own part, and its handshake's, which
; comes back when the handshake is over (ha_quic_handshake_over) or the connection is (httpasm_quic_wipe). For our server's driver, whose workers
; lend one such block to one handshake after another: a connection then has the 100 KiB for a round trip and not for its life.
;   In: httpasm_quic_accept's arguments, but rdx the first part's memory (ha_quic_layout's rdx octets; rcx is not looked at), r10
;   the handshake's (the rest of ha_quic_layout's rax), 16-aligned, whatever is in it, and r11d not 0 where this client's address has to be
;   proven first, as HTTPASM_QUIC_CF_RETRY has every client's: the driver goes by the handshakes that it holds. Out: as httpasm_quic_accept.
;   After -1 and -3 both blocks are the caller's again, wiped where anything secret was written.
; -----------------------------------------------------------------------------
global ha_quic_accept_lent:function hidden (ha_quic_accept_lent.end - ha_quic_accept_lent)
align 16
ha_quic_accept_lent:
    jmp     httpasm_quic_accept.given
.end:

; -----------------------------------------------------------------------------
; ha_quic_handshake_over - a server connection's handshake memory, once nothing in it is needed any more: the connection is connected, which
; for a server says that both levels of the handshake are discarded (RFC 9001 4.9.1, 4.9.2) and no packet waits for a key; no 0-RTT key is there (a client's
; 0-RTT packets may come after its handshake, 4.9.3); and TLS has moved what it still needs into its room behind the connection's own keys
; (ha_tls_settle: not while a certificate of the client's is there to be read, tickets are owed or output waits). What it held is wiped. The pointers
; into it are 0 from here on: code that would still follow one stops there instead of reading somebody else's handshake.
;   Footgun: events of the last call may point into it (stream data that came in a packet that waited for its key). Ask when they were acted on.
;   In: rdi the connection, which has that memory still (nothing here looks: the driver asks while .lent says so, and no more). Out: rax the
;   memory, its lender's again (ha_quic_accept_lent's r10), or 0: still needed - ask again after the next datagram. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_handshake_over:function hidden (ha_quic_handshake_over.end - ha_quic_handshake_over)
align 16
ha_quic_handshake_over:
    push    rbx
    mov     rbx, rdi
    ; (One that ends keeps it until then: where a packet that had waited for its key made it fail, others may wait behind it, and the
    ; next datagram goes through them.)
    cmp     dword [rbx + ha_quic_conn.state], QC_CONNECTED
    jne     .kept
    cmp     qword [rbx + ha_quic_conn.keys_rx + HTTPASM_QUIC_EARLY * 8], 0
    jne     .kept
    lea     rdi, [rbx + ha_quic_conn.tls]
    mov     rsi, [rbx + ha_quic_conn.key_slots]
    add     rsi, HA_QUIC_KEYS_OWN * httpasm_quic_key_size
    mov     edx, HA_QUIC_TLS_ROOM
    call    ha_tls_settle
    test    eax, eax
    jnz     .kept
    call    ha_quic_handshake_wipe
    xor     ecx, ecx
    mov     [rbx + ha_quic_conn.params], rcx
    mov     [rbx + ha_quic_conn.params_length], rcx
    mov     [rbx + ha_quic_conn.version_list], rcx
    mov     [rbx + ha_quic_conn.remembered], rcx
    mov     [rbx + ha_quic_conn.held], rcx
    mov     edx, QS_HANDSHAKE               ; the two levels' areas, the later one first
.level:
    imul    eax, edx, ha_quic_crypto_size
    mov     [rbx + ha_quic_conn.crypto + rax + ha_quic_crypto.send], rcx
    mov     [rbx + ha_quic_conn.crypto + rax + ha_quic_crypto.ring], rcx
    mov     [rbx + ha_quic_conn.crypto + rax + ha_quic_crypto.map], rcx
    imul    eax, edx, ha_quic_space_size
    mov     [rbx + ha_quic_conn.spaces + rax + ha_quic_space.ranges], rcx
    mov     [rbx + ha_quic_conn.spaces + rax + ha_quic_space.sent], rcx
    dec     edx
    jns     .level
    mov     rax, [rbx + ha_quic_conn.handshake]
    mov     [rbx + ha_quic_conn.handshake], rcx
    pop     rbx
    ret
.kept:
    xor     eax, eax
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_token_in - a server's look at a client's Initial token (RFC 9000 8.1.3, 8.1.4): opened
; under the configuration's token key with the client's address; a Retry token (its kind, the
; version of this Initial - RFC9369-5-2 -, made within config->retry_lifetime, and naming as its
; Retry ID the Destination ID this Initial carries) validates the address, sets QF_RETRIED and
; gives the original and Retry IDs; a NEW_TOKEN token (its kind, the version, within
; config->token_lifetime) validates the address. An empty token, or a NEW_TOKEN token that fails,
; changes nothing (8.1.3: proceed as without one); a Retry token that fails answers INVALID_TOKEN
; (8.1.2-5's SHOULD: the client takes no second Retry, so waiting would only stall it). (5d) A
; NEW_TOKEN token's content is exactly 13 octets, or 47 with an observation (no other length is ours);
; one with an observation that validated the address goes on to Careful Resume (quic_resume.asm's
; ha_quic_cr_arm: armed when the configuration resumes and the set holds).
;   In: rbx the connection (its .odcid set from the packet), rdi the packet's header view. Out: eax
;   0, or -HTTPASM_QUIC_INVALID_TOKEN. Clobbers the caller-saved registers. (M4 step 12a) With a
;   claims register (config.token_claims) a NEW_TOKEN token validates once (8.1.4-5#3).
; -----------------------------------------------------------------------------
align 16
ha_quic_token_in:
    push    r12
    push    r13
    push    r14
    sub     rsp, QT_FRAME                   ; [rsp] the address, [rsp+32] a copy of the token
                                            ; (opened in place); 16-aligned with three pushes
    mov     r12, rdi
    mov     r13, [rbx + ha_quic_conn.config]
    mov     rcx, [r12 + httpasm_quic_header_view.token_length]
    test    rcx, rcx
    jz      .none
    cmp     qword [r13 + httpasm_quic_config.token_key], 0
    je      .unknown                        ; no key: no token of ours can be told
    cmp     rcx, QT_TOKEN_MAX
    ja      .unknown                        ; longer than ours: another server's
    mov     r14, rcx
    mov     rsi, [r12 + httpasm_quic_header_view.token]
    lea     rdi, [rsp + 32]
    rep     movsb
    ; Opened with the address and port first (a Retry's), then the address alone (a NEW_TOKEN's).
    mov     rdi, rsp
    mov     esi, 1
    call    ha_quic_token_address
    mov     rdi, [r13 + httpasm_quic_config.token_key]
    mov     rsi, rsp
    mov     edx, 20
    lea     rcx, [rsp + 32]
    mov     r8, r14
    call    httpasm_quic_token_open
    test    rax, rax
    jns     .opened
    ; (a failed open zeroed the content: copy the token again for the second try)
    mov     rsi, [r12 + httpasm_quic_header_view.token]
    lea     rdi, [rsp + 32]
    mov     rcx, r14
    rep     movsb
    mov     rdi, rsp
    xor     esi, esi
    call    ha_quic_token_address
    mov     rdi, [r13 + httpasm_quic_config.token_key]
    mov     rsi, rsp
    mov     edx, 18
    lea     rcx, [rsp + 32]
    mov     r8, r14
    call    httpasm_quic_token_open
    test    rax, rax
    js      .unknown
    cmp     byte [rsp + 32 + QT_NONCE], QT_NEW_TOKEN
    jne     .unknown                        ; (a Retry token from another port: not ours to take)
.opened:
    ; rax = the content's octets, at rsp + 32 + 12: kind, version, time, then a Retry's IDs. Each
    ; kind fails its own way: a NEW_TOKEN token that does not hold - another version's (RFC9369-5-2),
    ; one from a later time than ours, an old one - leaves the client unvalidated, as without a
    ; token (8.1.3-10#2: it may be an honest client's from an earlier connection); a Retry token
    ; that does not hold answers INVALID_TOKEN (8.1.2-5).
    lea     r8, [rsp + 32 + QT_NONCE]
    cmp     rax, 1 + 4 + 8
    jb      .unknown
    cmp     byte [r8], QT_RETRY
    je      .retry
    cmp     byte [r8], QT_NEW_TOKEN
    jne     .unknown
    cmp     rax, QT_PLAIN                   ; (5d) plain, or with an observation (rax kept to the end)
    je      .new_token
    cmp     rax, QT_RESUME
    jne     .unknown
.new_token:
    mov     ecx, [r8 + 1]
    cmp     ecx, [rbx + ha_quic_conn.version]
    jne     .unknown                        ; from another version (RFC9369-5-2)
    mov     rdx, [rbx + ha_quic_conn.now]
    sub     rdx, [r8 + 5]                   ; its age
    jb      .unknown                        ; made later than our now: not by this clock
    mov     rcx, [r13 + httpasm_quic_config.token_lifetime]
    test    rcx, rcx
    jnz     .life
    mov     rcx, QC_DAY
.life:
    cmp     rdx, rcx
    ja      .unknown                        ; too old: as without a token
    ; (M4 step 12a) Taken once with a claims register (config.token_claims; RFC 9000 8.1.4-5#3): the token's
    ; tag - verified, so only its sealing made it - claimed as of the time the token was made, both times in
    ; the filter's milliseconds; one seen before, or one the filter cannot judge (stale, a full line, its
    ; first generation), leaves the client unvalidated, as a token that does not hold.
    mov     rdi, [r13 + httpasm_quic_config.token_claims]
    test    rdi, rdi
    jz      .claimed
    push    rax                             ; the content's octets (the observation's test below)
    push    r8                              ; the content (Careful Resume's arming)
    mov     rax, [rbx + ha_quic_conn.now]
    xor     edx, edx
    mov     ecx, 1000
    div     rcx
    push    rax                             ; now, ms
    mov     rax, [r8 + 5]
    xor     edx, edx
    div     rcx
    mov     rcx, rax                        ; when it was made, ms
    pop     r8                              ; now, ms
    ; (Mutation testing: any other 16 octets of the sealed copy survive as an equivalent key - each seal's
    ; octets differ wherever they are read; the tag is taken because only the token key can make it.)
    lea     rsi, [rsp + r14 + 16 + 32 - 16] ; the tag: the copy's last 16 octets (two pushes above it)
    mov     edx, 16
    call    httpasm_tls13_replay_check
    pop     r8
    pop     rcx
    test    eax, eax
    jnz     .unknown                        ; seen before (or not to be judged): as without a token
    mov     rax, rcx
.claimed:
    or      dword [rbx + ha_quic_conn.paths + ha_quic_pth.flags], PF_VALIDATED  ; (slot 0: the first path)
    ; (5d) Only an observation's content goes on to the arming: a plain one's 13 octets stop here - past them lie
    ; its tag and the frame's stale octets, which ha_quic_cr_arm would read as a set. (Mutation testing's X9 drops
    ; this test and survives - rare: the stale octets would have to hold this server's family and address, as a
    ; token with an observation opened in this frame just before, nothing deeper since, would leave them.)
    cmp     rax, QT_RESUME
    jne     .none
    call    ha_quic_cr_arm                  ; (5d: r8 the content; the caller-saved registers)
    jmp     .none
.retry:
    mov     ecx, [r8 + 1]
    cmp     ecx, [rbx + ha_quic_conn.version]
    jne     .bad                            ; from another version (RFC9369-5-2, 4.1-2#3)
    mov     rdx, [rbx + ha_quic_conn.now]
    sub     rdx, [r8 + 5]                   ; its age
    jb      .bad                            ; made later than our now: not by this clock
    mov     rcx, [r13 + httpasm_quic_config.retry_lifetime]
    test    rcx, rcx
    jnz     .retry_life
    mov     ecx, QC_RETRY_LIFE
.retry_life:
    cmp     rdx, rcx
    ja      .bad
    ; The original ID, then the Retry's ID, which this Initial's Destination ID must be.
    movzx   ecx, byte [r8 + 13]
    cmp     ecx, HTTPASM_QUIC_CID_MAX
    ja      .bad
    lea     rsi, [r8 + 14]
    movzx   edx, byte [rsi + rcx]           ; the Retry ID's octets
    cmp     edx, HTTPASM_QUIC_CID_MAX
    ja      .bad
    lea     r9, [rcx + rdx + 1 + 4 + 8 + 1 + 1]
    cmp     rax, r9
    jne     .bad                            ; not exactly its fields
    movzx   r9d, byte [r12 + httpasm_quic_header_view.dcid_length]
    cmp     r9d, edx
    jne     .bad
    push    rsi
    push    rcx
    lea     rsi, [rsi + rcx + 1]            ; the Retry ID
    mov     rdi, [r12 + httpasm_quic_header_view.dcid]
    mov     ecx, edx
    repe    cmpsb
    pop     rcx
    pop     rsi
    jne     .bad
    mov     [rbx + ha_quic_conn.odcid_length], cl
    lea     rdi, [rbx + ha_quic_conn.odcid]
    push    rsi
    push    rcx
    rep     movsb
    pop     rcx
    pop     rsi
    lea     rsi, [rsi + rcx + 1]
    mov     [rbx + ha_quic_conn.rscid_length], dl
    lea     rdi, [rbx + ha_quic_conn.rscid]
    mov     ecx, edx
    rep     movsb
    or      dword [rbx + ha_quic_conn.flags], QF_RETRIED
    or      dword [rbx + ha_quic_conn.paths + ha_quic_pth.flags], PF_VALIDATED  ; (slot 0: the first path)
.none:
.unknown:
    xor     eax, eax
    jmp     .out
.bad:
    mov     eax, -HTTPASM_QUIC_INVALID_TOKEN
.out:
    mov     r8d, eax                        ; (the answer, kept across the wipe)
    lea     rdi, [rsp + 32]                 ; the opened token's content goes: nothing of it need
    xor     eax, eax                        ; stay on the stack
    mov     ecx, QT_TOKEN_MAX
    rep     stosb
    mov     eax, r8d
    add     rsp, QT_FRAME
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ha_quic_token_address - the address a token is bound to, at rdi: the remote address's family (2
; octets), then - esi 1, a Retry's - its port (2), then its 16 octets: 20 octets with the port, 18
; without. The remote address is the active path's (4c: after a migration, the client's new one -
; the NEW_TOKEN 9.3-7 asks for is bound to it). In: rbx the connection. Clobbers rax, rcx, rdx, rsi.
; -----------------------------------------------------------------------------
align 16
ha_quic_token_address:
    QPATH   rdx
    movzx   eax, word [rdx + ha_quic_pth.addr + httpasm_quic_path.remote + httpasm_address.family]
    mov     [rdi], ax
    lea     rcx, [rdi + 2]
    test    esi, esi
    jz      .address
    movzx   eax, word [rdx + ha_quic_pth.addr + httpasm_quic_path.remote + httpasm_address.port]
    mov     [rcx], ax
    add     rcx, 2
.address:
    movdqu  xmm0, [rdx + ha_quic_pth.addr + httpasm_quic_path.remote + httpasm_address.address]
    movdqu  [rcx], xmm0
    ret

; -----------------------------------------------------------------------------
; ha_quic_token_make - a NEW_TOKEN token for this connection's client (RFC 9000 8.1.3): kind 2,
; the version, the time - and (5d) the connection's observation when it has one worth saving
; (quic_resume.asm's ha_quic_cr_token: saved_cwnd, saved_rtt, our own address; the token's time is
; the observation's) -, sealed under the token key with the client's address (its port left out).
;   In: rbx the connection (a server with a token key), rdi out (QT_TOKEN_MAX octets of room).
;   Out: rax its octets, or -1 when the random source or the seal fails. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
global ha_quic_token_make:function hidden (ha_quic_token_make.end - ha_quic_token_make)
align 16
ha_quic_token_make:
    push    r12
    push    r13
    sub     rsp, 88                         ; [rsp] the nonce (12), [rsp+16] the content (13, 47
                                            ; with an observation), [rsp+64] the address (18)
    mov     r12, rdi
    mov     rsi, rsp
    mov     edx, QT_NONCE
    call    ha_quic_random
    test    eax, eax
    jnz     .failed
    mov     byte [rsp + 16], QT_NEW_TOKEN
    mov     eax, [rbx + ha_quic_conn.version]
    mov     [rsp + 17], eax
    mov     rax, [rbx + ha_quic_conn.now]
    mov     [rsp + 21], rax
    lea     rdi, [rsp + 16 + QT_PLAIN]
    call    ha_quic_cr_token                ; (5d) rax: 0, or the observation's 34 octets
    lea     r13, [rax + QT_PLAIN]           ; the content's octets
    lea     rdi, [rsp + 64]
    xor     esi, esi
    call    ha_quic_token_address
    mov     rax, [rbx + ha_quic_conn.config]
    mov     rdi, [rax + httpasm_quic_config.token_key]
    mov     rsi, rsp
    lea     rdx, [rsp + 64]
    mov     ecx, 18
    lea     r8, [rsp + 16]
    mov     r9, r13
    push    QT_TOKEN_MAX
    push    r12
    call    httpasm_quic_token_seal
    add     rsp, 16
    jmp     .done
.failed:
    mov     rax, -1
.done:
    add     rsp, 88
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_quic_send_retry(const httpasm_quic_config *config,
;                                 const httpasm_quic_header_view *received,
;                                 const httpasm_quic_path *path, uint64_t now, uint8_t *out,
;                                 size_t capacity)
;   A server's stateless Retry (httpasm.h): a fresh ID of config->cid_length octets, a token (kind
;   1, the packet's version, now, the client's original Destination ID and our new ID) sealed with
;   the client's address and port, the Retry built around them. Returns its octets, or -1 for a
;   client configuration, no token key, a received packet that is no Initial or whose Destination ID
;   is under 8 octets (7.2-3#1: no client's first Initial; accept refuses it too) or past 20, no
;   path, a random source that fails, or no room.
; -----------------------------------------------------------------------------
global httpasm_quic_send_retry:function (httpasm_quic_send_retry.end - httpasm_quic_send_retry)
align 16
httpasm_quic_send_retry:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    sub     rsp, 200                        ; [0] nonce 12, [16] content 55, [80] address 20,
                                            ; [104] the new ID 20, [128] the token 83
    mov     r12, rdi                        ; config
    mov     r13, rsi                        ; received
    mov     r14, rdx                        ; path
    mov     r15, rcx                        ; now
    mov     rbp, r8                         ; out
    mov     [rsp + 192], r9                 ; capacity
    test    dword [r12 + httpasm_quic_config.flags], HTTPASM_QUIC_CF_SERVER
    jz      .refused
    cmp     qword [r12 + httpasm_quic_config.token_key], 0
    je      .refused
    cmp     byte [r13 + httpasm_quic_header_view.type], HTTPASM_QUIC_PACKET_INITIAL
    jne     .refused
    movzx   eax, byte [r13 + httpasm_quic_header_view.dcid_length]
    cmp     eax, 8
    jb      .refused                        ; no client's first Initial (7.2-3#1): accept refuses it too
    cmp     eax, HTTPASM_QUIC_CID_MAX
    ja      .refused
    test    r14, r14
    jz      .refused
    ; The nonce, from the random source, and the new ID - (4c) drawn as every ID of ours is,
    ; steered to this configuration's worker when it asks, so the client's next Initial, sent to
    ; it, comes back to a worker that knows the token's key.
    mov     rdi, [r12 + httpasm_quic_config.random_context]
    mov     rsi, rsp
    mov     edx, QT_NONCE
    call    [r12 + httpasm_quic_config.random]
    test    eax, eax
    jnz     .refused
    mov     rdi, r12
    lea     rsi, [rsp + 104]
    call    ha_quic_cid_draw
    test    eax, eax
    jnz     .refused
    ; The content: kind, version, time, the original ID, the new ID.
    mov     byte [rsp + 16], QT_RETRY
    mov     eax, [r13 + httpasm_quic_header_view.version]
    mov     [rsp + 17], eax
    mov     [rsp + 21], r15
    movzx   ecx, byte [r13 + httpasm_quic_header_view.dcid_length]
    mov     [rsp + 29], cl
    lea     rdi, [rsp + 30]
    mov     rsi, [r13 + httpasm_quic_header_view.dcid]
    rep     movsb
    mov     eax, [r12 + httpasm_quic_config.cid_length]
    mov     [rdi], al
    inc     rdi
    lea     rsi, [rsp + 104]
    mov     ecx, eax
    rep     movsb
    lea     rbx, [rsp + 16]
    sub     rdi, rbx                        ; the content's octets
    mov     rbx, rdi
    ; The address: family, port, octets.
    movzx   eax, word [r14 + httpasm_quic_path.remote + httpasm_address.family]
    mov     [rsp + 80], ax
    movzx   eax, word [r14 + httpasm_quic_path.remote + httpasm_address.port]
    mov     [rsp + 82], ax
    movdqu  xmm0, [r14 + httpasm_quic_path.remote + httpasm_address.address]
    movdqu  [rsp + 84], xmm0
    mov     rdi, [r12 + httpasm_quic_config.token_key]
    mov     rsi, rsp
    lea     rdx, [rsp + 80]
    mov     ecx, 20
    lea     r8, [rsp + 16]
    mov     r9, rbx
    lea     rax, [rsp + 128]
    push    QT_TOKEN_MAX
    push    rax
    call    httpasm_quic_token_seal
    add     rsp, 16
    test    rax, rax
    js      .refused
    ; The Retry around it.
    mov     rdi, r13
    lea     rsi, [rsp + 104]
    mov     edx, [r12 + httpasm_quic_config.cid_length]
    lea     rcx, [rsp + 128]
    mov     r8, rax
    mov     r9, rbp
    mov     rax, [rsp + 192]                ; capacity
    sub     rsp, 8                          ; (16-aligned at the call with the seventh pushed)
    push    rax                             ; capacity, the seventh argument, at [rsp]
    call    httpasm_quic_retry
    add     rsp, 16
    jmp     .done
.refused:
    mov     rax, -1
.done:
    add     rsp, 200
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_quic_send_refusal(const httpasm_quic_config *config,
;                                   const httpasm_quic_header_view *received, uint8_t *out,
;                                   size_t capacity)
;   (M4 step 12a) A server's stateless refusal of a new connection (httpasm.h; RFC 9000 5.2.2-5): an
;   Initial packet to the client's Source ID from a fresh ID of ours (config->cid_length, drawn as every
;   ID of ours is), in the received packet's version, sealed under the server's Initial key of the
;   client's Destination ID (RFC 9001 5.2: anyone's to make - nothing here is a secret), carrying
;   CONNECTION_CLOSE (0x1c) with CONNECTION_REFUSED, no frame type and no reason. It elicits nothing,
;   so it is not expanded to 1,200 octets (14.1-1 asks that of ack-eliciting Initials alone): 31 to 71
;   octets against the 1,200 at least of the Initial it answers - never an amplifier. Returns its octets,
;   or -1: a client configuration, a received packet that is no Initial, a Destination ID under 8
;   octets (7.2-3#1: no client's first Initial) or past 20, a version whose Initial keys we cannot make
;   (neither 1 nor 2), a random source that fails, or no room.
; -----------------------------------------------------------------------------
QR_SECRETS          equ 0                   ; client_initial_secret, server_initial_secret (32 each)
QR_ID               equ 64                  ; our fresh ID (20 at most)
QR_KEY              equ 96                  ; the server's Initial key: 16-aligned (the AEAD's key in it)
QR_FRAME            equ ((QR_KEY + httpasm_quic_key_size + 15) & ~15) + 8   ; six pushes and this: aligned
global httpasm_quic_send_refusal:function (httpasm_quic_send_refusal.end - httpasm_quic_send_refusal)
align 16
httpasm_quic_send_refusal:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    sub     rsp, QR_FRAME
    mov     r12, rdi                        ; config
    mov     r13, rsi                        ; received
    mov     rbp, rdx                        ; out
    mov     r14, rcx                        ; capacity
    test    dword [r12 + httpasm_quic_config.flags], HTTPASM_QUIC_CF_SERVER
    jz      .refused
    cmp     byte [r13 + httpasm_quic_header_view.type], HTTPASM_QUIC_PACKET_INITIAL
    jne     .refused
    movzx   eax, byte [r13 + httpasm_quic_header_view.dcid_length]
    cmp     eax, 8
    jb      .refused                        ; no client's first Initial (7.2-3#1) - one past 20 octets
                                            ; (17.2) the Initial secrets refuse below
    ; The room: 11 octets of header with the IDs (first octet, version, two lengths, the empty token's
    ; length, the 2-octet Length, the 1-octet number), the 4-octet CONNECTION_CLOSE, the 16-octet tag.
    movzx   r15d, byte [r13 + httpasm_quic_header_view.scid_length]
    add     r15d, [r12 + httpasm_quic_config.cid_length]
    add     r15d, 11                        ; the header's octets
    lea     eax, [r15 + 4 + 16]
    cmp     rax, r14
    ja      .refused
    ; The keys: the server's Initial secret (RFC 9001 5.2) in the received version - 1 or 2 alone.
    mov     edi, [r13 + httpasm_quic_header_view.version]
    mov     rsi, [r13 + httpasm_quic_header_view.dcid]
    movzx   edx, byte [r13 + httpasm_quic_header_view.dcid_length]
    lea     rcx, [rsp + QR_SECRETS]
    lea     r8, [rsp + QR_SECRETS + 32]
    call    httpasm_quic_initial_secrets
    test    eax, eax
    jnz     .refused
    lea     rdi, [rsp + QR_KEY]
    mov     esi, [r13 + httpasm_quic_header_view.version]
    mov     edx, HTTPASM_TLS_AES_128_GCM_SHA256
    lea     rcx, [rsp + QR_SECRETS + 32]
    call    httpasm_quic_key_init           ; (no failure: its version passed the secrets' check, its suite known)
    ; Our ID, drawn as the connection's would be (steered to this worker when the configuration asks).
    mov     rdi, r12
    lea     rsi, [rsp + QR_ID]
    call    ha_quic_cid_draw
    test    eax, eax
    jnz     .refused
    ; The header: long, Initial (v1's type bits 0b00, v2's 0b01: RFC 9369 3.2), a 1-octet number.
    mov     byte [rbp], 0xC0
    cmp     dword [r13 + httpasm_quic_header_view.version], HTTPASM_QUIC_V2
    jne     .typed
    mov     byte [rbp], 0xD0
.typed:
    mov     eax, [r13 + httpasm_quic_header_view.version]
    bswap   eax
    mov     [rbp + 1], eax
    lea     rdi, [rbp + 5]
    movzx   ecx, byte [r13 + httpasm_quic_header_view.scid_length]
    mov     [rdi], cl                       ; the client's Source ID, our Destination
    inc     rdi
    mov     rsi, [r13 + httpasm_quic_header_view.scid]
    rep     movsb
    mov     ecx, [r12 + httpasm_quic_config.cid_length]
    mov     [rdi], cl                       ; our fresh ID
    inc     rdi
    lea     rsi, [rsp + QR_ID]
    rep     movsb
    mov     dword [rdi], 0x00154000         ; the token's length 0; Length 0x4015 (2 octets: the number's 1,
                                            ; the frame's 4 and the tag's 16); the number, 0
    ; CONNECTION_CLOSE 0x1c: CONNECTION_REFUSED, frame type 0, no reason.
    mov     dword [rdi + 4], (HTTPASM_QUIC_CONNECTION_REFUSED << 8) | 0x1c
    lea     rdi, [rsp + QR_KEY]
    mov     rsi, rbp
    mov     edx, r15d
    mov     ecx, 4
    xor     r8d, r8d
    call    httpasm_quic_seal               ; (no failure: the number's and the frame's 5 octets give the
    jmp     .done                           ; sample, and a fresh key has sealed nothing) - the packet's octets
.refused:
    mov     rax, -1
.done:
    add     rsp, QR_FRAME
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_event - an event into the current call's array. A call gives each kind once at most: a
; connection is CONNECTED and CLOSED once, and a later SESSION (its count the latest) or NEW_TOKEN
; (the client keeps the latest token) replaces the call's earlier one - so the four kinds fit
; HTTPASM_QUIC_EVENTS_MIN events, and a burst of tickets or NEW_TOKEN frames cannot push the CLOSED
; that follows them out of a full array. Dropped only when the array is smaller than their
; HTTPASM_QUIC_EVENTS_RESERVE slots, and CLOSED not even then: its callers owe it to the next call
; (QF_CLOSED_OWED) when the array has no room.
;   In: rbx the connection, esi the kind, edx the flags, rcx a, r8 b, r9 data, [rsp+8] length (a
;   seventh argument). Clobbers rax, rdi, r10, r11.
; -----------------------------------------------------------------------------
global ha_quic_event:function hidden (ha_quic_event.end - ha_quic_event)
align 16
ha_quic_event:
    mov     rax, [rbx + ha_quic_conn.event_count]
    mov     r10, [rbx + ha_quic_conn.events]
    xor     r11d, r11d
.same:
    cmp     r11, rax
    jae     .append
    cmp     [r10 + httpasm_quic_event.kind], esi
    je      .write                          ; this call's earlier one of the kind: replaced
    add     r10, httpasm_quic_event_size
    inc     r11
    jmp     .same
.append:
    cmp     rax, [rbx + ha_quic_conn.event_capacity]
    jae     .full
    inc     qword [rbx + ha_quic_conn.event_count]
.write:
    mov     [r10 + httpasm_quic_event.kind], esi
    mov     [r10 + httpasm_quic_event.flags], edx
    mov     [r10 + httpasm_quic_event.a], rcx
    mov     [r10 + httpasm_quic_event.b], r8
    mov     [r10 + httpasm_quic_event.data], r9
    mov     r11, [rsp + 8]
    mov     [r10 + httpasm_quic_event.length], r11
.full:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_fail - the connection closed by an error we found (RFC 9000 10.2, 11): CLOSING, our
; CONNECTION_CLOSE owed with the error and frame type, the CLOSED event given - or, (4d) in a call
; with no events array (httpasm_quic_send, which clears it: an AES-GCM limit's close) or (C4g) with a
; full one, owed to the next call's report pass (QF_CLOSED_OWED; ha_quic_closed_told). Only the first
; failure counts (a connection closing or closed keeps its first error). (Mutation testing: owed every
; time, nothing would show - the report pass is each call's last step, tells the debt first and nothing
; after it.)
;   In: rbx the connection, esi the error code (a transport error, or CRYPTO_ERROR + an alert), edx
;   the frame type that caused it (0: none). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_fail:function hidden (ha_quic_fail.end - ha_quic_fail)
align 16
ha_quic_fail:
    cmp     dword [rbx + ha_quic_conn.state], QC_CLOSING
    jae     .done
    mov     dword [rbx + ha_quic_conn.state], QC_CLOSING
    mov     [rbx + ha_quic_conn.error], rsi
    mov     [rbx + ha_quic_conn.error_frame], rdx
    mov     dword [rbx + ha_quic_conn.error_flags], 0
    mov     qword [rbx + ha_quic_conn.reason_length], 0 ; (our failures give no reason)
    or      dword [rbx + ha_quic_conn.flags], QF_CLOSE_OWED
    call    ha_quic_close_deadline
    mov     rax, [rbx + ha_quic_conn.event_count]
    cmp     rax, [rbx + ha_quic_conn.event_capacity]
    jb      .tell
    or      dword [rbx + ha_quic_conn.flags], QF_CLOSED_OWED
    jmp     .done
.tell:
    mov     rcx, [rbx + ha_quic_conn.error]
    mov     r8, [rbx + ha_quic_conn.error_frame]
    mov     esi, HTTPASM_QUIC_EVENT_CLOSED
    xor     edx, edx
    xor     r9d, r9d
    push    0                               ; length (the seventh)
    call    ha_quic_event
    add     rsp, 8
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_closed_told - (4d) the CLOSED event a failure in httpasm_quic_send owes (ha_quic_fail had no
; array to give it in), or (M5's client, C4g) a CONNECTION_CLOSE in a server's first datagram (ha_quic_drain, in
; httpasm_quic_accept, had none either), or either one's that found its array full, given now by the report pass:
; the connection's error, frame type and
; flags (a failure of ours has none), no reason (our failures give none; the peer's went with its datagram), the
; debt cleared - unless the array has no room left (a CLOSED fits the reserve of every array of
; HTTPASM_QUIC_EVENTS_MIN, so only a smaller one), when it stays owed.
;   In: rbx the connection (the call's array set). Out: CF set when it stays owed. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_closed_told:function hidden (ha_quic_closed_told.end - ha_quic_closed_told)
align 16
ha_quic_closed_told:
    mov     rax, [rbx + ha_quic_conn.event_count]
    cmp     rax, [rbx + ha_quic_conn.event_capacity]
    jae     .full
    and     dword [rbx + ha_quic_conn.flags], ~QF_CLOSED_OWED
    mov     rcx, [rbx + ha_quic_conn.error]
    mov     r8, [rbx + ha_quic_conn.error_frame]
    mov     esi, HTTPASM_QUIC_EVENT_CLOSED
    mov     edx, [rbx + ha_quic_conn.error_flags]
    xor     r9d, r9d
    push    0                               ; length (the seventh)
    call    ha_quic_event
    add     rsp, 8
    clc
    ret
.full:
    stc
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_numbers_spent - (M4 step 12a) a packet number space whose next number is 2^62 - 1
; (HA_QUIC_PN_END): RFC 9000 12.3-10#2 has the connection close without a CONNECTION_CLOSE or any other
; packet. It drains - nothing more is sent, the CONNECTION_CLOSE an earlier failure owes included; what
; comes is dropped - for three PTOs, then is closed. The CLOSED event (INTERNAL_ERROR, no frame type, no
; flags, no reason) is owed to the next call's report pass, as ha_quic_fail's in a call with no events
; array: its one caller, ha_quic_packet_out, runs inside httpasm_quic_send. A connection closing already
; keeps its own error and its closing period's end - a failure of ours has its CLOSED told or owed, the
; application's httpasm_quic_close gets none - and only drains: its CONNECTION_CLOSE is the packet that
; found the numbers spent.
;   In: rbx the connection, neither draining nor closed: every caller of ha_quic_packet_out asks for a
;   packet only before that (httpasm_quic_send sends nothing once draining; within its pass,
;   ha_quic_wants, ha_quic_alternate_out and the probe's send refuse a connection closing or past it,
;   the CONNECTION_CLOSE it owes aside - which this clears). Clobbers rax, rcx.
; -----------------------------------------------------------------------------
global ha_quic_numbers_spent:function hidden (ha_quic_numbers_spent.end - ha_quic_numbers_spent)
align 16
ha_quic_numbers_spent:
    mov     eax, [rbx + ha_quic_conn.state]
    mov     dword [rbx + ha_quic_conn.state], QC_DRAINING
    ; (Mutation testing: an equivalent mutant drops the debts' clear - a draining connection sends nothing,
    ; whatever it owes; they go so that no flag claims a debt that will never be paid.)
    and     dword [rbx + ha_quic_conn.flags], ~(QF_CLOSE_OWED | QF_PING_OWED)
    cmp     eax, QC_CLOSING
    je      .done                           ; (closing already: its error and its deadline stay)
    mov     qword [rbx + ha_quic_conn.error], HTTPASM_QUIC_INTERNAL_ERROR
    xor     eax, eax
    mov     [rbx + ha_quic_conn.error_frame], rax
    mov     [rbx + ha_quic_conn.error_flags], eax
    mov     [rbx + ha_quic_conn.reason_length], rax
    or      dword [rbx + ha_quic_conn.flags], QF_CLOSED_OWED
    jmp     ha_quic_close_deadline          ; (rax, rcx)
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_close_deadline - the closing or draining state's end: three times the current PTO
; (RFC9000-10.2-3): smoothed + max(4 rttvar, 1 ms) + the peer's max_ack_delay, from the RTT
; samples or, before any, RFC 9002 6.2.2's initial 333 ms.
;   In: rbx the connection. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
global ha_quic_close_deadline:function hidden (ha_quic_close_deadline.end - ha_quic_close_deadline)
align 16
ha_quic_close_deadline:
    mov     rax, 333000
    mov     rcx, 166500
    cmp     qword [rbx + ha_quic_conn.rtt_flags], 0
    je      .pto
    mov     rax, [rbx + ha_quic_conn.smoothed_rtt]
    mov     rcx, [rbx + ha_quic_conn.rttvar]
.pto:
    shl     rcx, 2
    cmp     rcx, 1000
    jae     .variance
    mov     ecx, 1000                       ; kGranularity
.variance:
    add     rax, rcx
    imul    rcx, [rbx + ha_quic_conn.peer + httpasm_quic_params.max_ack_delay], 1000
    add     rax, rcx
    lea     rax, [rax + rax * 2]            ; three PTOs
    add     rax, [rbx + ha_quic_conn.now]
    mov     [rbx + ha_quic_conn.close_deadline], rax
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_close_dated - a closing connection's first httpasm_quic_send or _expire (.now set): the period
; of an httpasm_quic_close, which has no clock, is counted from here (QF_CLOSE_UNDATED), once. The last
; call before a close may lie far behind it - a quiet connection's - and three PTOs from that one were over
; already: the closing state ended as it began, against RFC 9000 10.2-5, and where a timer's run came
; before the send, with its CONNECTION_CLOSE never sent, so that the peer heard nothing until its own
; timeouts. (httpasm_quic_receive leaves it to them: one of the two follows it, the deadline being past.)
;   In: rbx the connection, closing or draining. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
global ha_quic_close_dated:function hidden (ha_quic_close_dated.end - ha_quic_close_dated)
align 16
ha_quic_close_dated:
    test    dword [rbx + ha_quic_conn.flags], QF_CLOSE_UNDATED
    jz      .dated
    and     dword [rbx + ha_quic_conn.flags], ~QF_CLOSE_UNDATED
    jmp     ha_quic_close_deadline
.dated:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_drain - the peer ended the connection (its CONNECTION_CLOSE, or a stateless reset):
; DRAINING (RFC 9000 10.2.2: nothing more is sent), the CLOSED event with its error, frame type,
; flags and reason - or, in a server's first datagram (httpasm_quic_accept has no events array) or in a call
; whose array is full, owed to the next call's report pass (QF_CLOSED_OWED), without the reason, which goes with
; the datagram.
;   In: rbx the connection, rsi the error, rdx the frame type, ecx HTTPASM_QUIC_EF_* flags, r8 the
;   reason, r9 its octets. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_drain:function hidden (ha_quic_drain.end - ha_quic_drain)
align 16
ha_quic_drain:
    cmp     dword [rbx + ha_quic_conn.state], QC_DRAINING
    jae     .done
    push    r9
    push    r8
    push    rcx
    push    rdx
    push    rsi
    mov     eax, [rbx + ha_quic_conn.state]
    mov     dword [rbx + ha_quic_conn.state], QC_DRAINING
    and     dword [rbx + ha_quic_conn.flags], ~QF_CLOSE_OWED
    cmp     eax, QC_CLOSING
    je      .told                           ; (we had failed first: our event was given)
    call    ha_quic_close_deadline
    mov     rcx, [rsp]                      ; error
    mov     r8, [rsp + 8]                   ; frame type
    mov     edx, [rsp + 16]                 ; flags
    mov     rax, [rbx + ha_quic_conn.event_count]
    cmp     rax, [rbx + ha_quic_conn.event_capacity]
    jae     .owed
    mov     r9, [rsp + 24]                  ; reason
    mov     rax, [rsp + 32]                 ; its octets
    mov     esi, HTTPASM_QUIC_EVENT_CLOSED
    push    rax
    call    ha_quic_event
    add     rsp, 8
    jmp     .told
.owed:
    mov     [rbx + ha_quic_conn.error], rcx
    mov     [rbx + ha_quic_conn.error_frame], r8
    mov     [rbx + ha_quic_conn.error_flags], edx
    or      dword [rbx + ha_quic_conn.flags], QF_CLOSED_OWED
.told:
    add     rsp, 40
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_connected - TLS's handshake completed (RFC 9001 4.1.1): QF_COMPLETE; a client's
; peer parameters - authenticated now (RFC 9001 4.1.3) - checked (ha_quic_peer_params), and (4b) its
; 0-RTT's outcome acted on (ha_quic_early_check, ha_quic_early_rejected: EF_REJECTED); a server's
; handshake confirmed at once (4.1.2), its Handshake keys discarded (4.9.2), HANDSHAKE_DONE and, with
; a token key, a NEW_TOKEN owed; CONNECTED given with the protocol and the version.
;   In: rbx the connection, edx TLS's CONNECTED flags. Out: eax 0 or -error (the peer's parameters'
;   check). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_connected:function hidden (ha_quic_connected.end - ha_quic_connected)
align 16
ha_quic_connected:
    push    r12
    push    r13
    sub     rsp, 24
    mov     r12d, edx
    or      dword [rbx + ha_quic_conn.flags], QF_COMPLETE
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jnz     .server
    call    ha_quic_peer_params
    test    eax, eax
    jnz     .out
    ; (4b) 0-RTT's outcome: accepted - none of the server's limits below what it may have been used
    ; under; refused - every stream reset (RFC 9001 4.6.2).
    test    dword [rbx + ha_quic_conn.flags], QF_EARLY
    jz      .told
    test    r12d, HTTPASM_TLS_EVENT_EARLY_ACCEPTED
    jz      .refused_early
    call    ha_quic_early_check
    test    eax, eax
    jnz     .out
    jmp     .told
.refused_early:
    call    ha_quic_early_rejected
    jmp     .told
.server:
    or      dword [rbx + ha_quic_conn.flags], QF_CONFIRMED | QF_DONE_OWED
    mov     rax, [rbx + ha_quic_conn.config]
    cmp     qword [rax + httpasm_quic_config.token_key], 0
    je      .discard
    or      dword [rbx + ha_quic_conn.flags], QF_TOKEN_OWED
.discard:
    mov     esi, QS_HANDSHAKE
    call    ha_quic_discard
.told:
    mov     dword [rbx + ha_quic_conn.state], QC_CONNECTED
    or      dword [rbx + ha_quic_conn.flags], QF_CONNECTED_TOLD
    ; (4c) DPLPMTUD from the handshake's completion (RFC 9000 14.3.1), on the path it ran on.
    QPATH   rdi
    call    ha_quic_pmtu_start
    lea     rdi, [rbx + ha_quic_conn.tls]
    lea     rsi, [rsp]
    call    httpasm_tls13_alpn
    mov     [rbx + ha_quic_conn.alpn_length], rax
    mov     r9, [rsp]
    mov     [rbx + ha_quic_conn.alpn], r9
    xor     edx, edx
    test    r12d, HTTPASM_TLS_EVENT_RESUMED
    jz      .early
    or      edx, HTTPASM_QUIC_EF_RESUMED
.early:
    test    r12d, HTTPASM_TLS_EVENT_EARLY_ACCEPTED
    jz      .early_refused
    or      edx, HTTPASM_QUIC_EF_EARLY
    jmp     .event
.early_refused:
    ; (4b) A client's 0-RTT offered and refused: its streams were reset with it. (ecx, not eax: rax
    ; holds the protocol's length, the event's seventh argument below.)
    mov     ecx, [rbx + ha_quic_conn.flags]
    and     ecx, QF_SERVER | QF_EARLY
    cmp     ecx, QF_EARLY
    jne     .event
    or      edx, HTTPASM_QUIC_EF_REJECTED
.event:
    mov     esi, HTTPASM_QUIC_EVENT_CONNECTED
    mov     ecx, [rbx + ha_quic_conn.version]
    xor     r8d, r8d
    push    rax                             ; length (the seventh)
    call    ha_quic_event
    add     rsp, 8
    xor     eax, eax
.out:
    add     rsp, 24
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_ticket - a client's TLS took tickets: the SESSION event with their count.
;   In: rbx the connection, rdx the count. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_ticket:function hidden (ha_quic_ticket.end - ha_quic_ticket)
align 16
ha_quic_ticket:
    mov     [rbx + ha_quic_conn.tickets], edx
    mov     esi, HTTPASM_QUIC_EVENT_SESSION
    mov     rcx, rdx
    xor     edx, edx
    xor     r8d, r8d
    xor     r9d, r9d
    push    0
    call    ha_quic_event
    add     rsp, 8
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_hello_taken - a server's first ClientHello, complete, before TLS takes it (quic_crypto's
; hold): its quic_transport_parameters extension found and its version_information read; its
; Chosen Version must be the version in use (RFC9368-4-5: VERSION_NEGOTIATION_ERROR); then the
; version: the first of our accepted ones (our preference) among the client's Available Versions,
; versions 1 and 2 being compatible each way (RFC 9369 4) - when it is not the one in use, the
; connection switches (RFC 9368 2.3): our Initial write key re-made under it from the original
; Destination ID, the original Initial read key kept for what the client still sends in its first
; version (RFC9369-4.1-7#2), our parameters re-encoded naming it. A hello without the extension or
; without version_information keeps the version (RFC9368-4-7#1: a server MAY go on); one whose
; parameters do not parse is left to TLS and the check after it. Either way TLS learns the version
; (httpasm_tls13_quic_version) before it judges the hello's PSKs: a ticket issued under another
; version is not resumed (RFC9369-5-2).
;   In: rbx the connection, rdi the hello (4-octet header, then the body), rsi its octets.
;   Out: eax 0 or -error. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_hello_taken:function hidden (ha_quic_hello_taken.end - ha_quic_hello_taken)
align 16
ha_quic_hello_taken:
    push    r12
    push    r13
    push    r14
    sub     rsp, httpasm_quic_params_size + 16
    call    ha_quic_hello_extension          ; rax = the extension's value, rdx its octets (0: none)
    test    rax, rax
    jz      .keep
    mov     rdi, rax
    mov     rsi, rdx
    xor     edx, edx                        ; (sent by a client)
    mov     rcx, rsp
    call    httpasm_quic_params_read
    test    eax, eax
    jnz     .keep                           ; TLS's copy is checked after the hello (and fails then)
    test    qword [rsp + httpasm_quic_params.present], 1 << HTTPASM_QUIC_TP_VERSION_INFORMATION
    jz      .keep
    mov     eax, [rsp + httpasm_quic_params.chosen_version]
    cmp     eax, [rbx + ha_quic_conn.version]
    jne     .negotiation_error              ; not the version its Initial packets carry
    ; Our first accepted version among its available ones.
    mov     r12, [rbx + ha_quic_conn.config]
    xor     r13d, r13d
.ours:
    cmp     r13d, HTTPASM_QUIC_VERSIONS_MAX
    jae     .keep
    mov     r14d, [r12 + httpasm_quic_config.versions + r13 * 4]
    test    r14d, r14d
    jz      .keep
    mov     eax, r14d
    bswap   eax
    mov     rsi, [rsp + httpasm_quic_params.available_versions]
    mov     ecx, [rsp + httpasm_quic_params.available_count]
.theirs:
    test    ecx, ecx
    jz      .next_ours
    cmp     [rsi], eax
    je      .chosen
    add     rsi, 4
    dec     ecx
    jmp     .theirs
.next_ours:
    inc     r13d
    jmp     .ours
.chosen:
    cmp     r14d, [rbx + ha_quic_conn.version]
    je      .keep
    ; Switch: the original Initial read key moves to the old slot; new Initial keys from the
    ; original Destination ID under the new version.
    QKEY_HS rsi, KS_INITIAL_RX
    QKEY_HS rdi, KS_INITIAL_OLD_RX
    mov     ecx, httpasm_quic_key_size
    rep     movsb
    or      dword [rbx + ha_quic_conn.flags], QF_OLD_INITIAL | QF_SWITCHED
    mov     [rbx + ha_quic_conn.version], r14d
    mov     esi, r14d
    lea     rdx, [rbx + ha_quic_conn.odcid]
    movzx   ecx, byte [rbx + ha_quic_conn.odcid_length]
    test    dword [rbx + ha_quic_conn.flags], QF_RETRIED
    jz      .switch_keys
    lea     rdx, [rbx + ha_quic_conn.rscid]  ; (after a Retry the Initial keys came from its ID)
    movzx   ecx, byte [rbx + ha_quic_conn.rscid_length]
.switch_keys:
    QKEY_HS r8, KS_INITIAL_RX
    QKEY_HS r9, KS_INITIAL_TX
    call    ha_quic_initial_keys
    test    eax, eax
    jnz     .out
    call    ha_quic_params_encode
    test    eax, eax
    jnz     .out
.keep:
    ; TLS's tickets bound to the version the connection runs now (RFC9369-5-2: a ticket from
    ; another version is not resumed), before TLS takes the hello and walks its PSKs.
    lea     rdi, [rbx + ha_quic_conn.tls]
    mov     esi, [rbx + ha_quic_conn.version]
    call    httpasm_tls13_quic_version
    xor     eax, eax
.out:
    add     rsp, httpasm_quic_params_size + 16
    pop     r14
    pop     r13
    pop     r12
    ret
.negotiation_error:
    mov     eax, -HTTPASM_QUIC_VERSION_NEGOTIATION_ERROR
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; ha_quic_hello_extension - the quic_transport_parameters extension (0x39) in a ClientHello
; (RFC 9846 4.1.2; RFC 9001 8.2): rax its value, rdx its octets; rax 0 when the hello does not
; parse that far or does not carry it.
;   In: rdi the hello (its 4-octet header first), rsi its octets. Clobbers rcx, r8-r10.
; -----------------------------------------------------------------------------
align 16
ha_quic_hello_extension:
    lea     r8, [rdi + rsi]                 ; the end
    lea     r9, [rdi + 4 + 2 + 32]          ; past the header, legacy_version, random
    cmp     r9, r8
    jae     .none
    movzx   ecx, byte [r9]                  ; legacy_session_id
    lea     r9, [r9 + rcx + 1]
    lea     rcx, [r9 + 2]
    cmp     rcx, r8
    ja      .none
    movzx   ecx, word [r9]                  ; cipher_suites
    rol     cx, 8
    lea     r9, [r9 + rcx + 2]
    cmp     r9, r8
    jae     .none
    movzx   ecx, byte [r9]                  ; legacy_compression_methods
    lea     r9, [r9 + rcx + 1]
    lea     rcx, [r9 + 2]
    cmp     rcx, r8
    ja      .none
    movzx   ecx, word [r9]                  ; extensions
    rol     cx, 8
    add     r9, 2
    lea     r10, [r9 + rcx]
    cmp     r10, r8
    ja      .none
.extension:
    lea     rcx, [r9 + 4]
    cmp     rcx, r10
    ja      .none
    movzx   eax, word [r9]
    rol     ax, 8
    movzx   edx, word [r9 + 2]
    rol     dx, 8
    lea     rcx, [r9 + 4 + rdx]
    cmp     rcx, r10
    ja      .none
    cmp     eax, 0x39
    je      .found
    mov     r9, rcx
    jmp     .extension
.found:
    lea     rax, [r9 + 4]
    ret
.none:
    xor     eax, eax
    xor     edx, edx
    ret

; -----------------------------------------------------------------------------
; ha_quic_peer_params - the peer's transport parameters (TLS's copy) read and checked against the
; connection (RFC 9000 7.3, 7.4; RFC 9368 4; RFC 9287 3) - a server's as soon as TLS took the
; ClientHello (quic_crypto's hold), a client's once the handshake completed and authenticated
; them (ha_quic_connected; RFC 9001 4.1.3): read from the peer's role
; (TRANSPORT_PARAMETER_ERROR as httpasm_quic_params_read finds it); initial_source_connection_id
; present and the peer's first Source ID; a server's original_destination_connection_id present
; and the client's first Destination ID; retry_source_connection_id present exactly when a Retry
; came, and its ID (7.3-5: TRANSPORT_PARAMETER_ERROR); version_information (a server's, read by a
; client: its Chosen Version the version in use and among what the client offered - RFC9368-4-8,
; 4-13 -, VERSION_NEGOTIATION_ERROR; missing after a Version Negotiation, the same, 4-8#2 - (M4
; step 12a) unless that led to version 1, whose servers may not send it: then as if it named version 1
; alone, 8-1#1; after one, its Available Versions leading to the version taken, 4-9); the server's
; stateless reset token
; kept with its sequence 0 and (4c) its preferred address's ID as sequence 1; grease_quic_bit and
; (4c) disable_active_migration noted.
;   In: rbx the connection. Out: eax 0 or -error. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_peer_params:function hidden (ha_quic_peer_params.end - ha_quic_peer_params)
align 16
ha_quic_peer_params:
    push    r12
    sub     rsp, 16
    lea     rdi, [rbx + ha_quic_conn.tls]
    lea     rsi, [rsp]
    lea     rdx, [rsp + 8]
    call    httpasm_tls13_quic_params
    test    eax, eax
    jnz     .missing
    mov     rdi, [rsp]
    mov     rsi, [rsp + 8]
    mov     edx, [rbx + ha_quic_conn.flags]
    not     edx
    and     edx, QF_SERVER                  ; from_server: we are the client
    lea     rcx, [rbx + ha_quic_conn.peer]
    call    httpasm_quic_params_read
    test    eax, eax
    jnz     .out
    lea     r12, [rbx + ha_quic_conn.peer]
    ; initial_source_connection_id: present, and the ID its first packets carried.
    test    qword [r12 + httpasm_quic_params.present], 1 << HTTPASM_QUIC_TP_INITIAL_SCID
    jz      .missing
    movzx   ecx, byte [r12 + httpasm_quic_params.initial_scid_length]
    cmp     cl, [rbx + ha_quic_conn.iscid_length]
    jne     .mismatch
    lea     rsi, [r12 + httpasm_quic_params.initial_scid]
    lea     rdi, [rbx + ha_quic_conn.iscid]
    repe    cmpsb
    jne     .mismatch
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jnz     .checked
    ; A server's: original_destination_connection_id the client's first Destination ID.
    test    qword [r12 + httpasm_quic_params.present], 1 << HTTPASM_QUIC_TP_ORIGINAL_DCID
    jz      .missing
    movzx   ecx, byte [r12 + httpasm_quic_params.original_dcid_length]
    cmp     cl, [rbx + ha_quic_conn.odcid_length]
    jne     .mismatch
    lea     rsi, [r12 + httpasm_quic_params.original_dcid]
    lea     rdi, [rbx + ha_quic_conn.odcid]
    repe    cmpsb
    jne     .mismatch
    ; retry_source_connection_id exactly when a Retry came, and its ID.
    mov     eax, [rbx + ha_quic_conn.flags]
    test    eax, QF_RETRIED
    jnz     .retried
    test    qword [r12 + httpasm_quic_params.present], 1 << HTTPASM_QUIC_TP_RETRY_SCID
    jnz     .mismatch
    jmp     .versions
.retried:
    test    qword [r12 + httpasm_quic_params.present], 1 << HTTPASM_QUIC_TP_RETRY_SCID
    jz      .missing
    movzx   ecx, byte [r12 + httpasm_quic_params.retry_scid_length]
    cmp     cl, [rbx + ha_quic_conn.rscid_length]
    jne     .mismatch
    lea     rsi, [r12 + httpasm_quic_params.retry_scid]
    lea     rdi, [rbx + ha_quic_conn.rscid]
    repe    cmpsb
    jne     .mismatch
.versions:
    ; version_information: the Chosen Version the version in use, and one we offered.
    test    qword [r12 + httpasm_quic_params.present], 1 << HTTPASM_QUIC_TP_VERSION_INFORMATION
    jnz     .version_given
    test    dword [rbx + ha_quic_conn.flags], QF_NEGOTIATED
    jz      .token
    ; After a Version Negotiation it must come (RFC9368-4-7#2) - but for version 1, which a server of RFC
    ; 9000 alone speaks without it: (M4 step 12a) a new attempt in version 1 goes on as if the server
    ; named version 1 its Chosen Version and its one Available Version (RFC9368-8-1#1), which passes
    ; every check below - version 1 is the version in use, one we offered (ha_quic_vn_in took it from
    ; our list), and the first of ours among those Available Versions.
    cmp     dword [rbx + ha_quic_conn.version], HTTPASM_QUIC_V1
    jne     .negotiation_error
    jmp     .token
.version_given:
    mov     eax, [r12 + httpasm_quic_params.chosen_version]
    cmp     eax, [rbx + ha_quic_conn.version]
    jne     .negotiation_error
    mov     rcx, [rbx + ha_quic_conn.config]
    xor     edx, edx
.offered:
    cmp     edx, HTTPASM_QUIC_VERSIONS_MAX
    jae     .negotiation_error
    cmp     [rcx + httpasm_quic_config.versions + rdx * 4], eax
    je      .downgrade
    inc     edx
    jmp     .offered
.downgrade:
    ; After acting on a Version Negotiation (RFC9368-4-9), the server's Available Versions must lead
    ; to the version we took from it - the first of ours, in our order, among them, as ha_quic_vn_in
    ; picks - or a forged Version Negotiation led us somewhere the server never meant: an empty
    ; list or another pick is VERSION_NEGOTIATION_ERROR.
    test    dword [rbx + ha_quic_conn.flags], QF_NEGOTIATED
    jz      .token
    mov     r8d, [r12 + httpasm_quic_params.available_count]
    test    r8d, r8d
    jz      .negotiation_error
    mov     r9, [r12 + httpasm_quic_params.available_versions]
    xor     edx, edx
.ours:
    cmp     edx, HTTPASM_QUIC_VERSIONS_MAX
    jae     .negotiation_error              ; none of ours among them
    mov     eax, [rcx + httpasm_quic_config.versions + rdx * 4]
    test    eax, eax
    jz      .negotiation_error              ; (our list's end)
    bswap   eax                             ; (theirs are in network order)
    xor     r10d, r10d
.theirs:
    cmp     r10d, r8d
    jae     .ours_next
    cmp     [r9 + r10 * 4], eax
    je      .picked
    inc     r10d
    jmp     .theirs
.ours_next:
    inc     edx
    jmp     .ours
.picked:
    bswap   eax
    cmp     eax, [rbx + ha_quic_conn.version]
    jne     .negotiation_error              ; we would have picked another
.token:
    ; (4c) The server's stateless_reset_token is its sequence 0's; its preferred_address gives
    ; sequence 1 (ha_quic_peer_preferred judges it: 18.2-4.38.1#3).
    test    qword [r12 + httpasm_quic_params.present], 1 << HTTPASM_QUIC_TP_RESET_TOKEN
    jz      .preferred
    lea     rsi, [r12 + httpasm_quic_params.stateless_reset_token]
    call    ha_quic_peer_token0
.preferred:
    test    qword [r12 + httpasm_quic_params.present], 1 << HTTPASM_QUIC_TP_PREFERRED_ADDRESS
    jz      .checked
    mov     rsi, r12
    call    ha_quic_peer_preferred
    test    eax, eax
    jnz     .out
.checked:
    ; (4c) disable_active_migration: we move to no new local address (9-3#1; a client's own moves).
    test    qword [r12 + httpasm_quic_params.present], 1 << HTTPASM_QUIC_TP_DISABLE_MIGRATION
    jz      .migration_done
    or      dword [rbx + ha_quic_conn.flags], QF_NO_MIGRATION
.migration_done:
    ; grease_quic_bit from the peer: our QUIC bit unpredictable from now on (RFC 9287 3.1's SHOULD), whether or not we
    ; advertised it ourselves - that only says whether we take the peer's bit at 0 (quic_recv.asm). (M4 step 12a:
    ; greasing waited for our own HTTPASM_QUIC_CF_GREASE_BIT too, which nothing set by default - so a peer that asked
    ; for it never got it.)
    bt      qword [r12 + httpasm_quic_params.present], HTTPASM_QUIC_TP_GREASE_BIT
    jnc     .grease_done
    or      dword [rbx + ha_quic_conn.flags], QF_PEER_GREASES | QF_GREASE
.grease_done:
    ; (4d) The idle timeout both announced: the smaller of the non-zero ones (RFC 9000 10.1) - ours
    ; stays when the peer's is 0, the peer's is taken when ours is.
    mov     rax, [r12 + httpasm_quic_params.max_idle_timeout]
    call    ha_quic_idle_us
    test    rax, rax
    jz      .idle_done
    mov     rcx, [rbx + ha_quic_conn.idle_timeout]
    test    rcx, rcx
    jz      .idle_peer
    cmp     rax, rcx
    jae     .idle_done
.idle_peer:
    mov     [rbx + ha_quic_conn.idle_timeout], rax
.idle_done:
    or      dword [rbx + ha_quic_conn.flags], QF_PEER_PARAMS
    call    ha_quic_peer_limits             ; (4b) what we may send, open and how large a DATAGRAM
    xor     eax, eax
.out:
    add     rsp, 16
    pop     r12
    ret
.missing:
.mismatch:
    mov     eax, -HTTPASM_QUIC_TRANSPORT_PARAMETER_ERROR
    jmp     .out
.negotiation_error:
    mov     eax, -HTTPASM_QUIC_VERSION_NEGOTIATION_ERROR
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; int httpasm_quic_close(httpasm_quic_connection *c, uint64_t error, int application,
;                        const uint8_t *reason, size_t length)
;   Closes the connection with an error (httpasm.h). Returns 0, or -1 when closing or closed.
; -----------------------------------------------------------------------------
global httpasm_quic_close:function (httpasm_quic_close.end - httpasm_quic_close)
align 16
httpasm_quic_close:
    push    rbx
    mov     rbx, rdi
    cmp     dword [rbx + ha_quic_conn.state], QC_CLOSING
    jae     .refused
    mov     rax, rsi
    shr     rax, 62
    jnz     .refused                        ; an error no variable-length integer holds (16)
    mov     dword [rbx + ha_quic_conn.state], QC_CLOSING
    mov     [rbx + ha_quic_conn.error], rsi
    mov     qword [rbx + ha_quic_conn.error_frame], 0
    xor     eax, eax
    test    edx, edx
    setnz   al                              ; HTTPASM_QUIC_EF_APPLICATION
    mov     [rbx + ha_quic_conn.error_flags], eax
    ; The reason (none when its pointer is null), QC_REASON_MAX octets kept at most: a longer one
    ; is cut before the UTF-8 character the cut would split (19.19: UTF-8 text, for people).
    test    rcx, rcx
    jnz     .reason
    xor     r8d, r8d
.reason:
    cmp     r8, QC_REASON_MAX
    jbe     .kept
    mov     r8d, QC_REASON_MAX
.boundary:
    mov     al, [rcx + r8]                  ; the first octet left out
    and     al, 0xC0
    cmp     al, 0x80
    jne     .kept                           ; not a continuation: no character split
    dec     r8
    jnz     .boundary
.kept:
    mov     [rbx + ha_quic_conn.reason_length], r8
    mov     rsi, rcx
    mov     rdi, [rbx + ha_quic_conn.reason]
    mov     rcx, r8
    rep     movsb
    ; Its end, from the last call's time: past already on a quiet connection, so httpasm_quic_deadline has
    ; its caller call at once, and the next send or timer's run counts it from there.
    or      dword [rbx + ha_quic_conn.flags], QF_CLOSE_OWED | QF_CLOSE_UNDATED
    call    ha_quic_close_deadline
    xor     eax, eax
    pop     rbx
    ret
.refused:
    mov     eax, -1
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_quic_state(const httpasm_quic_connection *c): its state (HTTPASM_QUIC_STATE_*).
; size_t httpasm_quic_scid(const httpasm_quic_connection *c, const uint8_t **cid): our ID.
; -----------------------------------------------------------------------------
global httpasm_quic_state:function (httpasm_quic_state.end - httpasm_quic_state)
align 16
httpasm_quic_state:
    mov     eax, [rdi + ha_quic_conn.state]
    ret
.end:

global httpasm_quic_scid:function (httpasm_quic_scid.end - httpasm_quic_scid)
align 16
httpasm_quic_scid:
    lea     rax, [rdi + ha_quic_conn.scid]
    mov     [rsi], rax
    movzx   eax, byte [rdi + ha_quic_conn.scid_length]
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_path_now - the path that a connection is on (httpasm_quic_path: our address and the peer's), for our server's driver, whose programs ask from
; which address a request came. A connection may move (RFC 9000 9), and this is where its peer is now: the last address that a packet other than a probe
; came from, validated yet or not.
;   In: rdi the connection, rsi the path out (48 octets). A leaf: clobbers rax, rcx, xmm0.
; -----------------------------------------------------------------------------
global ha_quic_path_now:function hidden (ha_quic_path_now.end - ha_quic_path_now)
align 16
ha_quic_path_now:
    movzx   eax, byte [rdi + ha_quic_conn.active]
    imul    eax, eax, HA_QUIC_PATH_SIZE
    lea     rcx, [rdi + ha_quic_conn.paths + rax + ha_quic_pth.addr]
    movdqu  xmm0, [rcx]
    movdqu  [rsi], xmm0
    movdqu  xmm0, [rcx + 16]
    movdqu  [rsi + 16], xmm0
    movdqu  xmm0, [rcx + 32]
    movdqu  [rsi + 32], xmm0
    times -(httpasm_quic_path_size != 48) db 0  ; (the three moves above are the whole path)
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_tickets - a server connection whose client's certificate was judged by the program: the session tickets that TLS had held back until then
; (httpasm_tls13_hold_tickets) are made now, and go as CRYPTO data of the 1-RTT level with the next httpasm_quic_send, as they would have gone with the
; handshake's end.
;   In: rdi the connection, connected. Out: eax 0; or -1: TLS failed over them (its random source), and the connection is the caller's to close.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_tickets:function hidden (ha_quic_tickets.end - ha_quic_tickets)
align 16
ha_quic_tickets:
    push    rbx                             ; (aligned for the calls)
    mov     rbx, rdi
    lea     rdi, [rbx + ha_quic_conn.tls]
    call    httpasm_tls13_give_tickets
    test    eax, eax
    jnz     .failed
    call    ha_quic_pump                    ; (their room is the level's own: HA_QUIC_TICKET_ROOM, whenever they come)
    test    eax, eax
    jz      .done
.failed:
    mov     eax, -1
.done:
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_quic_set_token(httpasm_quic_connection *c, const uint8_t *token, size_t length)
;   A client's: the token its Initial packets carry (a NEW_TOKEN's from an earlier connection to
;   this server, RFC 9000 8.1.3), copied; before its first httpasm_quic_send. Returns 0, or -1 for
;   a server, a token past HTTPASM_QUIC_TOKEN_MAX, or a connection that sent already or has ended.
; -----------------------------------------------------------------------------
global httpasm_quic_set_token:function (httpasm_quic_set_token.end - httpasm_quic_set_token)
align 16
httpasm_quic_set_token:
    test    dword [rdi + ha_quic_conn.flags], QF_SERVER
    jnz     .refused
    cmp     rdx, HTTPASM_QUIC_TOKEN_MAX
    ja      .refused
    cmp     qword [rdi + ha_quic_conn.spaces + QS_INITIAL * ha_quic_space_size + ha_quic_space.next_pn], 0
    jne     .refused
    cmp     dword [rdi + ha_quic_conn.state], QC_HANDSHAKE
    jne     .refused                        ; (after a wipe it has no memory to put one in)
    push    rbx
    mov     rbx, rdi
    call    ha_quic_token_drop
    mov     [rbx + ha_quic_conn.token_length], rdx
    mov     rcx, rdx
    mov     rdi, [rbx + ha_quic_conn.token]
    rep     movsb
    pop     rbx
    xor     eax, eax
    ret
.refused:
    mov     eax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_token_drop - a client's token gone, its octets too: another one takes its place, or a new first flight has no use for it (it
; is of the version it was given in, RFC9369-5-1). So its room never holds more than .token_length octets of anybody's, and httpasm_quic_wipe
; may go by that: a shorter token over a longer one would leave the longer one's end for whoever has the memory next.
;   In: rbx the connection. Clobbers rax, rcx, rdi.
; -----------------------------------------------------------------------------
global ha_quic_token_drop:function hidden (ha_quic_token_drop.end - ha_quic_token_drop)
align 16
ha_quic_token_drop:
    xor     eax, eax
    mov     rdi, [rbx + ha_quic_conn.token]
    mov     rcx, [rbx + ha_quic_conn.token_length]
    mov     [rbx + ha_quic_conn.token_length], rax
    rep     stosb
    ret
.end:

; -----------------------------------------------------------------------------
; uint64_t httpasm_quic_deadline(const httpasm_quic_connection *c)
;   The earliest of: an ACK owed in the Application space (its max_ack_delay; one an expire made due
;   is none: the next send takes it), (4c) a path's timer -
;   a PATH_CHALLENGE to send again, a validation's end, a DPLPMTUD probe's PROBE_TIMER or the
;   PMTU_RAISE_TIMER -, (4d) the idle timeout's end and the previous read generation's (the key
;   update's), (M4 step 12a) a flow-control-blocked sender's BLOCKED frames said again (half the idle
;   timeout: ha_quic_blocked_at), (5a) the loss detection timer (a loss by time or the PTO: quic_loss.asm), (5b) the
;   pacer's time while it holds something back, the closing or draining state's end; 0 (4b) while
;   events wait to be told; UINT64_MAX for none (or closed).
; -----------------------------------------------------------------------------
global httpasm_quic_deadline:function (httpasm_quic_deadline.end - httpasm_quic_deadline)
align 16
httpasm_quic_deadline:
    mov     rax, -1
    cmp     dword [rdi + ha_quic_conn.state], QC_CLOSED
    je      .done
    call    ha_quic_pending                 ; (4b) events an earlier array had no room for: due now
    test    eax, eax
    jz      .timers
    xor     eax, eax
    ret
.timers:
    mov     rax, -1
    cmp     dword [rdi + ha_quic_conn.state], QC_CLOSING
    jb      .ack
    mov     rax, [rdi + ha_quic_conn.close_deadline]
    ret
.ack:
    ; (4c) The paths' timers first: validations and DPLPMTUD (UINT64_MAX for none).
    call    ha_quic_paths_deadline
    ; (4d) The previous read generation's end, and the idle timeout's (which reads the connection
    ; through rbx, the caller's: kept around it).
    call    ha_quic_ku_deadline
    push    rbx
    push    rax
    mov     rbx, rdi
    call    ha_quic_idle_end
    pop     rcx
    cmp     rax, rcx
    cmova   rax, rcx                        ; the earlier
    ; (M4 step 12a) A sender blocked by flow control saying so again (ha_quic_blocked_at).
    push    rax
    call    ha_quic_blocked_at
    pop     rcx
    cmp     rax, rcx
    cmova   rax, rcx                        ; the earlier
    pop     rbx
    ; (5a) The loss detection timer, as quic_loss.asm last armed it (0: none).
    mov     rcx, [rdi + ha_quic_conn.loss_timer]
    test    rcx, rcx
    jz      .lossless
    cmp     rcx, rax
    cmovb   rax, rcx
.lossless:
    ; (5b) The pacer's time, while it holds something back (quic_cc.asm): no timer of expire's - the
    ; send after it sends what the bucket then allows.
    test    byte [rdi + ha_quic_conn.cc_flags], CC_PACED
    jz      .unpaced
    mov     rcx, [rdi + ha_quic_conn.pace_next]
    cmp     rcx, rax
    cmovb   rax, rcx
.unpaced:
    mov     rcx, [rdi + ha_quic_conn.spaces + QS_APPLICATION * ha_quic_space_size + ha_quic_space.ack_deadline]
    test    rcx, rcx
    jz      .done
    ; (4c) An ACK expire made due already is no timer any more: the next send takes it - and while
    ; the active path waits for an ID of the peer's (9.3-2) no send can, so its passed deadline would
    ; have the caller expire again and again.
    test    dword [rdi + ha_quic_conn.spaces + QS_APPLICATION * ha_quic_space_size + ha_quic_space.flags], SF_ACK_NOW
    jnz     .done
    cmp     rcx, rax
    cmovb   rax, rcx
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_quic_expire(httpasm_quic_connection *c, uint64_t now,
;                             httpasm_quic_event *events, size_t capacity)
;   The timers due at now: (4d) the idle timeout's end first - the connection ends silently,
;   CLOSED told with EF_IDLE (RFC 9000 10.1) -, (4d) the previous read generation wiped after its
;   three PTOs, (5a) the loss detection timer (losses declared by time, or the PTO's probes owed:
;   quic_loss.asm's ha_quic_loss_expire), (M4 step 12a) a flow-control-blocked sender's BLOCKED frames
;   owed again (ha_quic_blocked_at), an owed ACK becomes due at once (httpasm_quic_send sends
;   it); (4c) the paths' timers (ha_quic_paths_expire); a closing or draining state that has run its
;   three PTOs ends,
;   CLOSED (its event given when a close we made has not told it - a peer's close told it already);
;   (4b) then the report pass, which tells what an earlier call's array had no room for. Returns the
;   events written; -1 when closed.
; -----------------------------------------------------------------------------
global httpasm_quic_expire:function (httpasm_quic_expire.end - httpasm_quic_expire)
align 16
httpasm_quic_expire:
    push    rbx
    mov     rbx, rdi
    mov     rax, -1
    cmp     dword [rbx + ha_quic_conn.state], QC_CLOSED
    je      .done
    mov     [rbx + ha_quic_conn.now], rsi
    mov     [rbx + ha_quic_conn.events], rdx
    mov     [rbx + ha_quic_conn.event_capacity], rcx
    mov     qword [rbx + ha_quic_conn.event_count], 0
    call    ha_quic_reclaim                 ; (4b) the blocks the last call's events pointed into
    cmp     dword [rbx + ha_quic_conn.state], QC_CLOSING
    jb      .ack
    call    ha_quic_close_dated             ; (rax, rcx: a close since the last call begins its period now)
    cmp     rsi, [rbx + ha_quic_conn.close_deadline]
    jb      .count
    mov     dword [rbx + ha_quic_conn.state], QC_CLOSED
    and     dword [rbx + ha_quic_conn.flags], ~QF_CLOSE_OWED
    jmp     .count
.ack:
    ; (4d) The idle timeout ran out: the connection ends at once, silently (RFC 9000 10.1).
    call    ha_quic_idle_end                ; (rsi, the time, kept: it clobbers rcx alone)
    cmp     [rbx + ha_quic_conn.now], rax
    jb      .awake
    call    ha_quic_idle_close
    jmp     .count
.awake:
    ; (4d) The previous read generation's three PTOs (quic_rekey.asm).
    call    ha_quic_ku_expire               ; (rsi kept: it clobbers rax, rcx, rdi)
    ; (5a) The loss detection timer, when due: its losses or its probes (quic_loss.asm).
    mov     rax, [rbx + ha_quic_conn.loss_timer]
    test    rax, rax
    jz      .acks
    cmp     rsi, rax
    jb      .acks
    call    ha_quic_loss_expire
    mov     rsi, [rbx + ha_quic_conn.now]   ; (the time again: the run clobbered it)
.acks:
    ; (M4 step 12a) A sender blocked by flow control says so again when nothing it sent is in flight
    ; (RFC 9000 4.1-10#2: quic_flow.asm's ha_quic_blocked_again owes the frames; the send takes them).
    call    ha_quic_blocked_at              ; (rcx)
    cmp     rsi, rax
    jb      .unblocked
    call    ha_quic_blocked_again
    mov     rsi, [rbx + ha_quic_conn.now]   ; (the time again: the walk clobbered it)
.unblocked:
    lea     rcx, [rbx + ha_quic_conn.spaces + QS_APPLICATION * ha_quic_space_size]
    mov     rax, [rcx + ha_quic_space.ack_deadline]
    test    rax, rax
    jz      .paths
    cmp     rsi, rax
    jb      .paths
    or      dword [rcx + ha_quic_space.flags], SF_ACK_NOW
.paths:
    ; (4c) The paths' timers: validations sent again or abandoned, DPLPMTUD's probe and raise timers.
    ; Only a random source that fails a draw fails here (a new validation's challenge, or a challenge
    ; sent again, each with data of its own: INTERNAL_ERROR).
    call    ha_quic_paths_expire
    test    eax, eax
    jz      .count
    neg     eax
    mov     esi, eax
    xor     edx, edx
    call    ha_quic_fail
.count:
    call    ha_quic_report                  ; (4b) what waited for room, and what came since
    mov     rax, [rbx + ha_quic_conn.event_count]
.done:
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_idle_us - a max_idle_timeout (milliseconds) in microseconds, held at 2^50 ms: a transport
; parameter may say up to 2^62 - 1, and the product must not wrap (2^50 ms is 35,000 years - no
; timeout in practice, so nothing is lost by the cap).
;   In: rax the milliseconds. Out: rax the microseconds. Clobbers rcx.
; -----------------------------------------------------------------------------
align 16
ha_quic_idle_us:
    mov     rcx, 1 << 50
    cmp     rax, rcx
    cmova   rax, rcx
    imul    rax, rax, 1000
    ret

; -----------------------------------------------------------------------------
; ha_quic_idle_end - when the idle timeout ends the connection (RFC 9000 10.1): the timer's start (the
; last packet taken, or the first ack-eliciting packet sent after it: 10.1-2) plus the effective
; timeout - the smaller of ours and the peer's non-zero max_idle_timeout - raised to three PTOs as
; they stand now (10.1-4: a timeout shorter than that would end connections a loss recovery could
; still save; the PTO moves, so it is taken here rather than once); UINT64_MAX with no timeout.
;   In: rbx the connection. Out: rax the time. Clobbers rcx.
; -----------------------------------------------------------------------------
global ha_quic_idle_end:function hidden (ha_quic_idle_end.end - ha_quic_idle_end)
align 16
ha_quic_idle_end:
    mov     rax, [rbx + ha_quic_conn.idle_timeout]
    test    rax, rax
    jz      .none
    push    rax
    call    ha_quic_pto                     ; (clobbers rcx alone)
    lea     rcx, [rax + rax * 2]
    pop     rax
    cmp     rax, rcx
    cmovb   rax, rcx                        ; three PTOs at least (10.1-4)
    add     rax, [rbx + ha_quic_conn.idle_from]
    ret
.none:
    mov     rax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; uint64_t httpasm_quic_idle_timeout(const httpasm_quic_connection *c)
;   (M5's client, C4a) The idle timeout in force (httpasm.h; RFC 9000 10.1): the smaller of the two sides' non-zero
;   max_idle_timeout - ours alone until the peer's parameters came -, in microseconds, or 0 when neither has one.
;   ha_quic_idle_end raises it to three PTOs as they stand when it is used, so a connection never ends sooner than this.
;   In: rdi. Out: rax. A leaf: clobbers nothing else.
; -----------------------------------------------------------------------------
global httpasm_quic_idle_timeout:function (httpasm_quic_idle_timeout.end - httpasm_quic_idle_timeout)
align 16
httpasm_quic_idle_timeout:
    mov     rax, [rdi + ha_quic_conn.idle_timeout]
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_blocked_at - (M4 step 12a) when a sender blocked by flow control says so again (RFC 9000
; 4.1-10#2): half the idle timeout - as ha_quic_idle_end has it, three PTOs at least - after the idle
; timer's start, while a BLOCKED frame went (QF_BLOCKED_TOLD) and nothing ack-eliciting is in flight in
; any space: the peer hears from us, and its acknowledgment restarts our timer, well before either side's
; idle timeout. UINT64_MAX otherwise - nothing told, something in flight (its acknowledgment or loss
; recovery keeps the connection), or no idle timeout at all (nothing to keep it from). The state is not
; asked: its two callers ask only before closing (httpasm_quic_deadline and httpasm_quic_expire take a
; closing connection's end alone), and before the handshake completes a BLOCKED frame told always leaves
; something in flight - a client's 0-RTT packets until 1-RTT ones acknowledge them, after the handshake;
; a server's 1-RTT packets until the client's Finished lets it read their acknowledgments (RFC 9001 5.7).
;   In: rbx the connection. Out: rax the time. Clobbers rcx.
; -----------------------------------------------------------------------------
global ha_quic_blocked_at:function hidden (ha_quic_blocked_at.end - ha_quic_blocked_at)
align 16
ha_quic_blocked_at:
    mov     rax, -1
    test    dword [rbx + ha_quic_conn.flags], QF_BLOCKED_TOLD
    jz      .out
    mov     ecx, [rbx + ha_quic_conn.eliciting_count]
    or      ecx, [rbx + ha_quic_conn.eliciting_count + 4]
    or      ecx, [rbx + ha_quic_conn.eliciting_count + 8]
    jnz     .out
    call    ha_quic_idle_end                ; (rcx)
    ; (Mutation testing: an equivalent mutant in practice drops the next check - the time made from UINT64_MAX is
    ; then about 2^63 microseconds, 292,000 years on, which no deadline reaches; the check keeps "none" exact.)
    cmp     rax, -1
    je      .out                            ; (no idle timeout: nothing ends the connection)
    sub     rax, [rbx + ha_quic_conn.idle_from]
    shr     rax, 1
    add     rax, [rbx + ha_quic_conn.idle_from]
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_idle_close - the idle timeout's end (RFC 9000 10.1: "silently closed and its state
; discarded"): CLOSED at once - no CONNECTION_CLOSE, no closing or draining period - and the CLOSED
; event, EF_IDLE, error 0 and frame type 0. The connection's memory is the caller's to wipe then.
;   In: rbx the connection. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_idle_close:
    mov     dword [rbx + ha_quic_conn.state], QC_CLOSED
    ; (The flags cleared next leave no debt standing on a closed connection; no caller could see one -
    ; every call refuses a closed connection before it reads a flag: an equivalent mutant.)
    and     dword [rbx + ha_quic_conn.flags], ~(QF_CLOSE_OWED | QF_PING_OWED)
    mov     esi, HTTPASM_QUIC_EVENT_CLOSED
    mov     edx, HTTPASM_QUIC_EF_IDLE
    xor     ecx, ecx                        ; no error
    xor     r8d, r8d                        ; no frame type
    xor     r9d, r9d                        ; no reason
    push    0                               ; its octets (the seventh; rsp 16-aligned at the call)
    call    ha_quic_event
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; int httpasm_quic_ping(httpasm_quic_connection *c)
;   A PING owed in the next 1-RTT packet (httpasm.h; RFC 9000 10.1.1, 10.1.2). Returns 0, or -1 when
;   not connected (the handshake not complete, closing, or closed).
; -----------------------------------------------------------------------------
global httpasm_quic_ping:function (httpasm_quic_ping.end - httpasm_quic_ping)
align 16
httpasm_quic_ping:
    cmp     dword [rdi + ha_quic_conn.state], QC_CONNECTED
    jne     .refused
    or      dword [rdi + ha_quic_conn.flags], QF_PING_OWED
    xor     eax, eax
    ret
.refused:
    mov     eax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_quic_session_save(const httpasm_quic_connection *c, size_t index, uint8_t *out,
;                                   size_t capacity)
;   A client's ticket `index` (httpasm.h): TLS's session, then the server's parameters as they
;   came, their 2-octet length, the version (4 octets), "QSN1". Returns its octets, or -1.
;   Footgun (7c): the ticket's octets are TLS's pending entry's, read where they came - often the
;   datagram the SESSION event's receive was given - so the caller saves at the event, before
;   it reuses that datagram's memory (the tests' harness once saved after it, and resumed with
;   another allocation's octets for a ticket).
; -----------------------------------------------------------------------------
global httpasm_quic_session_save:function (httpasm_quic_session_save.end - httpasm_quic_session_save)
align 16
httpasm_quic_session_save:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 16
    mov     rbx, rdi
    mov     r12, rdx                        ; out
    mov     r13, rcx                        ; capacity
    mov     r14, rsi                        ; the index
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jnz     .refused
    lea     rdi, [rbx + ha_quic_conn.tls]
    lea     rsi, [rsp]                      ; [rsp] the server's parameters, [rsp+8] their octets
    lea     rdx, [rsp + 8]
    call    httpasm_tls13_quic_params
    test    eax, eax
    jnz     .refused                        ; no server parameters: no session to keep
    lea     rdi, [rbx + ha_quic_conn.tls]
    mov     rsi, r14
    mov     rdx, r12
    mov     rcx, r13
    call    httpasm_tls13_session_save
    test    rax, rax
    jle     .refused                        ; 0: no such ticket; minus: no room (TLS's answers)
    mov     r14, rax                        ; TLS's octets
    mov     r15, [rsp + 8]                  ; the parameters' octets
    lea     rax, [r14 + r15 + 10]
    cmp     rax, r13
    ja      .refused
    lea     rdi, [r12 + r14]
    mov     rsi, [rsp]
    mov     rcx, r15
    rep     movsb
    mov     eax, r15d
    rol     ax, 8
    mov     [rdi], ax
    mov     eax, [rbx + ha_quic_conn.version]
    bswap   eax
    mov     [rdi + 2], eax
    mov     dword [rdi + 6], QS_SESSION_MAGIC
    lea     rax, [r14 + r15 + 10]
    jmp     .done
.refused:
    mov     rax, -1
.done:
    add     rsp, 16
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_scrub - a connection that could not start: its keys, TLS's state and the memory it was
; given wiped, CLOSED.
;   In: rbx the connection. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_scrub:
    sub     rsp, 8
    mov     rdi, rbx
    call    httpasm_quic_wipe
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; ha_quic_crypto_wipe - what a CRYPTO stream kept: the octets it had to send, and those of its ring that ever waited there. For the wipes
; below, and for a first flight that begins again (ha_quic_restart): it goes by the stream's lengths, so whoever sets one of them back asks first.
;   In: rdx = the stream (ha_quic_crypto). Out: rax = 0. Clobbers rcx, rdi.
; -----------------------------------------------------------------------------
global ha_quic_crypto_wipe:function hidden (ha_quic_crypto_wipe.end - ha_quic_crypto_wipe)
align 16
ha_quic_crypto_wipe:
    xor     eax, eax
    mov     rdi, [rdx + ha_quic_crypto.send]
    mov     rcx, [rdx + ha_quic_crypto.send_length]
    rep     stosb
    mov     rdi, [rdx + ha_quic_crypto.ring]
    mov     rcx, [rdx + ha_quic_crypto.held_end]    ; (an offset lies in the ring at itself, until they go round)
    cmp     rcx, [rdx + ha_quic_crypto.room]
    cmova   rcx, [rdx + ha_quic_crypto.room]
    rep     stosb
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_handshake_wipe - what the handshake's part of the memory held, but for TLS's memory, which is TLS's to wipe: the keys, both
; levels' CRYPTO octets, our parameters and those remembered, the packets that waited for a key.
;   In: rbx = the connection (.handshake not 0). Clobbers rax, rcx, rdx, rdi.
; -----------------------------------------------------------------------------
align 16
ha_quic_handshake_wipe:
    xor     eax, eax
    mov     rdi, [rbx + ha_quic_conn.handshake]
    mov     ecx, (HA_QUIC_KEYS - HA_QUIC_KEYS_OWN) * httpasm_quic_key_size
    rep     stosb
    mov     rdi, [rbx + ha_quic_conn.params]
    mov     rcx, [rbx + ha_quic_conn.params_length]
    rep     stosb
    mov     rdi, [rbx + ha_quic_conn.remembered]
    mov     rcx, [rbx + ha_quic_conn.remembered_length]
    rep     stosb
    test    dword [rbx + ha_quic_conn.flags], QF_HELD
    jz      .crypto
    mov     rdi, [rbx + ha_quic_conn.held]
    mov     ecx, HA_QUIC_HELD * HA_QUIC_HELD_SLOT
    rep     stosb
.crypto:
    lea     rdx, [rbx + ha_quic_conn.crypto + QS_INITIAL * ha_quic_crypto_size]
    call    ha_quic_crypto_wipe
    lea     rdx, [rbx + ha_quic_conn.crypto + QS_HANDSHAKE * ha_quic_crypto_size]
    jmp     ha_quic_crypto_wipe             ; (a tail call)

; -----------------------------------------------------------------------------
; void httpasm_quic_wipe(httpasm_quic_connection *c)
;   Wipes the connection's secrets: TLS's (httpasm_tls13_wipe), its keys, and what the memory it was given kept of anybody's data - CRYPTO
;   octets, packets that waited for a key, stream data that came out of order, datagrams to send, a token, the close's reason -, its own
;   octets; CLOSED. (C4g) What config.room gave goes back to it, unwiped: it held the application's data, not the connection's secrets.
;   (2026-12-28) What was written, and no more: the whole of the memory until then, 270 KiB for a connection that had written some thirty of
;   them, and the pages in between were made only to be zeroed. What stays behind are numbers - when packets went, how far a stream was -
;   and pointers to the caller's data.
; -----------------------------------------------------------------------------
global httpasm_quic_wipe:function (httpasm_quic_wipe.end - httpasm_quic_wipe)
align 16
httpasm_quic_wipe:
    push    rbx
    mov     rbx, rdi
    cmp     qword [rbx + ha_quic_conn.pool_grown], 0
    je      .roomless
    mov     dword [rbx + ha_quic_conn.pool_taken], 0    ; (whatever still waits in it)
    call    ha_quic_pool_settle
.roomless:
    lea     rdi, [rbx + ha_quic_conn.tls]
    call    httpasm_tls13_wipe
    cmp     qword [rbx + ha_quic_conn.memory], 0
    je      .own                            ; never carved, or wiped before
    xor     eax, eax
    mov     rdi, [rbx + ha_quic_conn.key_slots]
    mov     ecx, HA_QUIC_KEYS_OWN * httpasm_quic_key_size
    rep     stosb
    mov     rdi, [rbx + ha_quic_conn.token]
    mov     rcx, [rbx + ha_quic_conn.token_length]
    rep     stosb
    mov     rdi, [rbx + ha_quic_conn.reason]
    mov     rcx, [rbx + ha_quic_conn.reason_length]
    rep     stosb
    mov     rdi, [rbx + ha_quic_conn.pool_own]
    mov     ecx, [rbx + ha_quic_conn.pool_used]
    shl     ecx, 8                          ; (a chunk is a block of HTTPASM_QUIC_POOL_BLOCK octets)
    rep     stosb
    cmp     qword [rbx + ha_quic_conn.dgram_next], 0
    je      .datagrams                      ; none was ever queued
    mov     rdi, [rbx + ha_quic_conn.dgram]
    mov     ecx, [rbx + ha_quic_conn.dgram_room]
    rep     stosb
.datagrams:
    lea     rdx, [rbx + ha_quic_conn.crypto + QS_APPLICATION * ha_quic_crypto_size]
    call    ha_quic_crypto_wipe
    cmp     qword [rbx + ha_quic_conn.handshake], 0
    je      .own                            ; given back already (ha_quic_handshake_over)
    call    ha_quic_handshake_wipe
.own:
    mov     rdi, rbx
    xor     eax, eax
    mov     ecx, ha_quic_conn_size
    rep     stosb
    mov     dword [rbx + ha_quic_conn.state], QC_CLOSED
    pop     rbx
    ret
.end:
