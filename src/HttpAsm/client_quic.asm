; =============================================================================
; client_quic.asm - (M4 step 9) the C ABI client over QUIC: HTTP/3 (RFC 9114) on one of the core's QUIC connections
; (RFC 9000), blocking, driven by the calling thread through a connected UDP socket. httpasm_client_connect_quic makes
; it; client.asm's httpasm_client_send, _close, _limit, _tls and _session work on it as on the TCP clients (they hand
; a client whose .quic is set to this file: ha_qc_send, ha_qc_free).
;
; The connection (httpasm_client_connect_quic): a UDP socket connected to the server - the kernel then takes datagrams
; from the server's address and port alone, and reports an ICMP port unreachable for ours as ECONNREFUSED -, our
; transport parameters (a client's: room for the responses; the server's control and QPACK streams and some to spare;
; no bidirectional stream of the server's, which HTTP/3 never opens), QUIC version 1 first with version 2 offered
; (RFC 9368's compatible negotiation), the caller's TLS configuration (HTTPASM_TLS_QUIC, ALPN offering "h3"), and the
; handshake run to completion before the call returns. Then our control stream, SETTINGS first (RFC9114-6.2.1-2#1):
; SETTINGS_MAX_FIELD_SECTION_SIZE (the head HTTP/1.1's client reads, 64 KiB) and a reserved setting of random
; identifier and value (RFC 9114 7.2.4.1: a server must ignore what it does not know). No QPACK stream opens: our
; decoder's table is 0 octets - SETTINGS_QPACK_MAX_TABLE_CAPACITY's default - so the server's encoder may use the static
; table and literals alone, and our encoder uses the static table alone: RFC 9204 4.2 lets an endpoint skip each
; stream then, and neither would ever carry an instruction.
;
; The server's unidirectional streams (h3cuni) are read from their first octet by the core's reader (httpasm_h3_read,
; HTTPASM_H3_READ_FROM_SERVER): the control stream's SETTINGS (the field section limit our requests keep, RFC 9114
; 4.2.2), GOAWAY (its IDs never rising, RFC 9114 5.2; a request at or past it is not processed, so it fails as one safe
; to retry); the QPACK encoder stream fed to our decoder (whose empty table refuses any insertion), the QPACK decoder
; stream to our encoder (whose static table makes any acknowledgment an error). A push stream or a CANCEL_PUSH is
; H3_ID_ERROR (we never send MAX_PUSH_ID: RFC 9114 4.6), a second control or QPACK stream H3_STREAM_CREATION_ERROR, a
; critical stream's end or reset H3_CLOSED_CRITICAL_STREAM - each a connection error; a stream of another type is
; stopped (H3_STREAM_CREATION_ERROR) and forgotten.
;
; An exchange (qc_exchange: httpasm_client_send's one request with its body - ha_qc_send -, or (9b)
; httpasm_client_send_many's requests without bodies): every request opened in order on a new bidirectional stream as
; the server's limits allow (qc_open) - HEADERS (:method; :scheme, the request's or "https"; :authority, the request's
; or the connect's server_name; :path; content-length when there is a body or the method defines one; expect:
; 100-continue when asked; then the caller's fields lower-cased, RFC9114-4.2-2#1), QPACK-encoded against the static
; table, then DATA with the body, then the FIN: one block, the body copied into it, which the core reads until its FIN
; is acknowledged (.blocks) - and the call returns once every request settled. A request is held to the caller's field
; rules (ha_check_fields, HTTP/1.1's writer's), to HTTP/3's own request rules (httpasm_h3_request: the server's) and to
; the server's field section limit before anything goes: what a server would refuse is never sent. Each opened request
; is a slot (qcslot: the call's k-th stream is slot k): its response read through its own reader - interim heads (1xx)
; dropped, 101 malformed (HTTP/3 has no Upgrade); the final head held to the response rules (httpasm_h3_response); DATA
; within its content-length (none for HEAD, 204, 304); trailers (httpasm_h3_trailers); the FIN. Frames out of HTTP/3's
; order are a connection error (H3_FRAME_UNEXPECTED); a malformed response a stream error (H3_MESSAGE_ERROR): that
; request fails, the connection and the others go on. Each response keeps buffers of its own - its body, and a block per
; field section (its records, then its names and values, decoded in the client's scratch - fields and wbuf - and copied
; out) - so concurrent answers never share one; every pointer the caller gets points into them and stays valid until
; the next call on the client, which frees them (qc_release).
;
; (M4 step 12c) hq-interop: a TLS configuration offering "hq-interop" alone makes the client speak HTTP/0.9 over QUIC,
; the QUIC interop runner's protocol for every test case but its HTTP/3 one (QC_HQ, set at the connect, so a 0-RTT
; connect knows what its first flight carries; any other offer is HTTP/3's, as before - a configuration offering both
; still speaks HTTP/3 and refuses a server choosing hq-interop). No control or QPACK stream opens, and the server may
; open no unidirectional stream (initial_max_streams_uni 0). A request is "GET " + its target + CRLF on a stream of its
; own with the FIN (qc_open_hq) - what HTTP/0.9's line cannot carry (another method, a field, a body, an expectation, a
; target that is no absolute path of visible ASCII) is refused unsent - and its answer is the stream's octets up to the
; FIN, given as status 200, version 9 (HTTP/0.9 has no head); a reset fails it as an HTTP/3 request's. 0-RTT works as
; HTTP/3's: the connect opens the first request's stream instead of a control stream to learn whether the session's
; limits allow it (qclient.hq_stream), and GET is safe, so the first call's requests go in 0-RTT.
;
; Time: a QUIC connection's clock is CLOCK_MONOTONIC in microseconds (qc_clock_us). The connect's timeout_ms bounds
; the handshake, then each wait for the server - the time without a datagram from it, as SO_RCVTIMEO bounds a TCP
; client's reads; httpasm_client_limit's total_ms bounds a send as a whole. Footgun: between calls nothing runs the
; connection - what the server sends meanwhile waits in the socket, the acknowledgments owed wait for the next call -
; so a connection left idle past the idle timeout (30 s, or the server's shorter one) is over at the next send, which
; then fails with -ENOTCONN before anything is sent (safe to retry on a new connection).
;
; Registers: rbx the client (struc client, driver.inc), r12 its QUIC block (struc qclient, below) in every routine
; past the entry points; an event's handlers take it in r15 (qc_events' cursor).
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

extern ha_method_lookup                     ; the core's: (rdi = method, rsi = its octets) -> ax = HTTPASM_METHOD_*, 0
extern ha_tls_random                        ; random.asm: httpasm_tls_random, hidden - its address taken PC-relatively
extern ha_quic_room                         ; and httpasm_quic_room
extern ha_client_free                       ; client.asm: (rdi = client) the socket closed, its memory freed

SYS_connect         equ 42
SYS_poll            equ 7
SYS_clock_gettime   equ 228
CMSG_LEVEL          equ 8               ; (12c) struct cmsghdr, as udp.asm reads it: cmsg_len (8), cmsg_level, cmsg_type,
CMSG_TYPE           equ 12              ;   then the data
CMSG_DATA           equ 16
QC_CMSG             equ 64              ; (12c) the control room: one IP_TOS or IPV6_TCLASS message (24 octets) and room
POLLIN              equ 1
ENOTCONN            equ 107
ECONNRESET          equ 104
ECONNREFUSED        equ 111         ; an ICMP port unreachable for a datagram of ours: nothing listens there
ETIMEDOUT           equ 110
EPROTO              equ 71          ; the server broke a protocol's rules, or chose one this client does not speak

QC_EVENTS           equ 64          ; events one receive or expire reports at most (HTTPASM_QUIC_EVENTS_MIN at least)
QC_DATAGRAM         equ 65536       ; the receive room: any UDP datagram whole (65,507 octets over IPv4)
QC_OUT              equ 65536       ; httpasm_quic_send's room: a burst
QC_DRAIN            equ 64          ; datagrams taken in a row before what is owed for them goes out
QC_NAME             equ 256         ; the connect's server_name (253 octets at most: a DNS name)
QC_SECTION          equ 65536       ; a HEADERS frame's field section at most, gathered whole before it is decoded
QC_FIELD_SECTION    equ HC_FIELD_SECTION           ; our SETTINGS_MAX_FIELD_SECTION_SIZE: HTTP/1.1's head (64 KiB)
QC_SPACE            equ 2 * QC_FIELD_SECTION        ; wbuf: the head's decoded strings, then the trailers'
QC_HEAD_RECORDS     equ HA_H1_DEFAULT_MAX_FIELDS + 1 ; a head's records: :status and HTTP/1.1's 128 fields
QC_BUFFER           equ 16384       ; the body's room to start with (it grows as the body arrives)
QC_IDLE_MS          equ 30000       ; max_idle_timeout (RFC 9000 10.1)
QC_WINDOW           equ 16 << 20    ; initial_max_data: the connection's receive window
QC_STREAM_WINDOW    equ 4 << 20     ; initial_max_stream_data_bidi_local: each response's
QC_WINDOW_MOST      equ 16 << 20    ; (M5's client, C4h) config.window_most: what a response's window grows to
QC_UNI_WINDOW       equ 65536       ; initial_max_stream_data_uni: the server's control and QPACK streams
QC_STREAMS          equ 128         ; config.streams: our own streams open at once - the control stream and up to 127
                                    ; requests of an exchange in flight (the server's MAX_STREAMS is the other bound)
QC_PARAMS_PRESENT   equ (1 << HTTPASM_QUIC_TP_MAX_IDLE_TIMEOUT) | (1 << HTTPASM_QUIC_TP_MAX_DATA) | (1 << HTTPASM_QUIC_TP_BIDI_LOCAL) | (1 << HTTPASM_QUIC_TP_UNI) | (1 << HTTPASM_QUIC_TP_STREAMS_UNI)
QPACK_DECOMPRESSION_FAILED  equ 0x200   ; RFC 9204 6's error codes, on the wire as they are
QPACK_ENCODER_STREAM_ERROR  equ 0x201
QPACK_DECODER_STREAM_ERROR  equ 0x202
QUIC_NO_ERROR               equ 0x00    ; RFC 9000 20.1's transport error codes, on the wire as they are
QUIC_INTERNAL_ERROR         equ 0x01
QUIC_NO_APPLICATION_PROTOCOL equ HTTPASM_QUIC_CRYPTO_ERROR + 120    ; CRYPTO_ERROR + TLS's no_application_protocol

; The block's flags (h3c.flags: the shared part's word, M5's C4a; one bit of it is the shared code's, QC_FAILED).
QC_STARTED          equ 0x0001      ; httpasm_quic_connect took the connection: it is wiped at the end
QC_CONNECTED        equ 0x0002      ; CONNECTED came
QC_ENDED            equ 0x0004      ; the connection is over (CLOSED came, or the core answered -1)
QC_FAILED           equ HC_FAILED  ; we closed it (the server broke a rule; a protocol other than h3; a socket error)
QC_PROGRESS         equ 0x0010      ; a request settled, or a stream may open now (STREAMS, ACKED): an exchange's wait
                                    ; ends to open what it can and to count what is left
QC_REFUSED          equ 0x0040      ; the socket reported an ICMP error (ECONNREFUSED) since qc_run last looked
QC_REJECTED         equ 0x0080      ; (9c) the server refused our 0-RTT: every stream was reset, and the exchange in
                                    ; flight opens its requests again in 1-RTT (qc_rejected, qc_exchange)
QC_HQ               equ 0x0100      ; (M4 step 12c) hq-interop, not HTTP/3: the configuration offered it alone (this
                                    ; file's header) - set at the connect, never changed
QC_OVER             equ QC_ENDED | QC_FAILED    ; what ends every wait: no more comes on the connection

; A response's reading (qcslot.state).
QR_HEAD             equ 0           ; waiting for the final head (interim ones dropped)
QR_BODY             equ 1           ; the final head came: DATA, the trailers or the end may follow
QR_TRAILERS         equ 2           ; the trailers came: only the end may follow
QR_SECTION          equ 4           ; (or'ed) a HEADERS frame's section is being gathered into .section

; A request's block (malloc'd): its link and stream, then the octets the core reads until the FIN is acknowledged.
QB_NEXT             equ 0           ; the next block on qclient.blocks
QB_STREAM           equ 8           ; the stream it was written to
QB_SECRET           equ 16          ; (M5's client, C5) its request's own credentials are in it: the octets from its beginning to the
                                    ; section's end, wiped before it is freed (qc_block_gone); 0: none
QB_DATA             equ 40          ; HEADERS' head (written just before the section: 16 octets of room), the section

; One request of an exchange that opened its stream (qclient.slots: the call's k-th stream opened, first_stream + 4k,
; is slot k - the core gives a client's bidirectional streams in order and we open no others, so a stream's slot is
; found by arithmetic). Its buffers are the caller's answer until the next call on the client, which frees them.
struc qcslot
    .response:          resq 1      ; the caller's httpasm_client_response: its head written at the final head, its
                                    ; result at the outcome, the rest when the call ends
    .stream:            resq 1      ; the stream
    .body:              resq 1      ; the body's buffer (malloc'd, grown as DATA comes; 0 until some does)
    .body_length:       resq 1
    .body_cap:          resq 1
    .section:           resq 1      ; a HEADERS frame's section being gathered (malloc'd at its frame's length)
    .section_length:    resq 1
    .gathered:          resq 1
    .input:             resq 1      ; the response's octets so far (frames' payloads): max_response's count
    .head:              resq 1      ; the final head's block: its records, then its names' and values' octets
    .trailers:          resq 1      ; the trailers' block, likewise (0: none)
    .reader:            resb HTTPASM_H3_READER_SIZE
    .state:             resd 1      ; QR_*
    .head_records:      resd 1      ; the final head's records (:status and its fields)
    .trailer_records:   resd 1
    .method_id:         resd 1      ; the request's HTTPASM_METHOD_* (HEAD's answer has no content)
    .settled:           resd 1      ; 1 once the outcome is known (response->result)
    .interim:           resd 1      ; (C5) what the interim (1xx) heads came to so far, as SETTINGS_MAX_FIELD_SECTION_SIZE counts a section
endstruc

; The QUIC block (client.quic): everything the connection is, allocated 64-aligned and zeroed at the connect.
struc qclient
    .side:              resb h3c_size                       ; (M5's client, C4a) first: HTTP/3's client side, shared with
                                                            ; the upstream client (driver.inc's struc h3c), whose own
                                                            ; first member is the connection - httpasm_client_tls
                                                            ; answers its TLS state, the connection's first member
    .config:            resb httpasm_quic_config_size       ; ours: the connection keeps it by pointer
    .path:              resb httpasm_quic_path_size         ; our socket's address and the server's
    .burst:             resb httpasm_quic_burst_size        ; what httpasm_quic_send wrote
    .output:            resb httpasm_hpack_output_size      ; the QPACK decoder's output record
    .events:            resb QC_EVENTS * httpasm_quic_event_size
    .name:              resb QC_NAME                        ; the connect's server_name: the default :authority
    .memory:            resq 1      ; the connection's memory (config.memory octets)
    .qpack:             resq 1      ; the QPACK block (posix_memalign'd): the decoder, then the encoder
    .blocks:            resq 1      ; requests whose FIN is not acknowledged yet (QB_*), newest first
    .next_request:      resq 1      ; the stream the next request opens (0, 4, 8 ...: the core's order)
    .slots:             resq 1      ; the last exchange's requests that opened a stream (qcslot[], calloc'd), kept
                                    ; with their buffers until the next call (the caller's answers point into them)
    .slot_count:        resq 1      ; how many opened
    .first_stream:      resq 1      ; slot 0's stream
    .unsettled:         resq 1      ; opened slots whose outcome is not known yet
    .resume:            resq 1      ; (9c) the connect's session, copied (malloc'd; a secret: wiped before it is freed):
                                    ; TLS reads it again for a HelloRetryRequest's second hello, which may come after a
                                    ; 0-RTT connect returned
    .resume_length:     resq 1
    .hq_stream:         resq 1      ; (12c) hq-interop's 0-RTT probe: the first request's stream, opened by the connect
                                    ; and not used yet (-1: none - a full handshake's, or once a request took it)
    .clock_floor:       resq 1      ; (12e) what qc_clock_us reads at least (us): the last time it read, or the end of the last
                                    ; wait that ran out (qc_run) - how a clock the kernel will not read still moves (0: none yet)
    .name_length:       resd 1
    .error:             resd 1      ; the connection's end as the client's -errno (0 while it lives)
    .ecn_sent:          resd 1      ; (12c) the ECN codepoint the socket's IP_TOS / IPV6_TCLASS carries now (0: Not-ECT,
                                    ; the kernel's own default): qc_flush sets the burst's when it differs
    .cmsg:              resb QC_CMSG    ; (12c) a received datagram's control messages (its ECN mark)
    alignb 64
    .in:                resb QC_DATAGRAM    ; a datagram read (the core opens its packets in place)
    .out:               resb QC_OUT         ; a burst written; a session saved (qc_save_session's scratch)
endstruc

; httpasm_client_tls answers client.quic for a QUIC client: the block's start must be the connection's, whose first
; member is its TLS state. Checked when the file is assembled (client.asm's way: 0 while it holds, -1 refused).
[absolute 0]
    times (qclient.side == 0 && h3c.conn == 0) - 1 resb 1
__SECT__

; (12c) qc_request_data's hq-interop answer zeroes the caller's response head eight octets at a time: its size must be
; a multiple of 8 (checked as above).
[absolute 0]
    times (httpasm_response_head_size % 8 == 0) - 1 resb 1
__SECT__

section .rodata
s_method:           db ":method"
s_scheme:           db ":scheme"
s_authority:        db ":authority"
s_path:             db ":path"
s_https:            db "https"
s_content_length:   db "content-length"
s_expect:           db "expect"
s_100_continue:     db "100-continue"
s_hq_alpn:          db 10, "hq-interop" ; (12c) the ALPN list that selects HTTP/0.9: its one protocol, length first
align 8
qc_empty:           dq 0            ; an empty body's valid pointer (a response with no DATA)

section .text

; =============================================================================
; The connection
; =============================================================================

; -----------------------------------------------------------------------------
; httpasm_client *httpasm_client_connect_quic(const httpasm_address *address, uint32_t timeout_ms,
;     const httpasm_tls13_client_config *tls, const char *server_name, const uint8_t *session,
;     size_t session_length, int *error)
;   A client speaking HTTP/3 to the server at address (IPv4 or IPv6, its port in host order), over QUIC: the handshake
;   complete, ALPN "h3", our control stream written, before it returns (this file's header). tls: initialized by
;   httpasm_tls13_client_config_init with HTTPASM_TLS_QUIC and ALPN offering "h3" - kept by pointer: it outlives the
;   client; (M4 step 12c) or offering "hq-interop" alone: HTTP/0.9 over QUIC, the interop runner's (this file's
;   header). server_name: the server's DNS name, NUL-terminated (NULL: none): TLS's server_name, the identity a
;   validating configuration holds the server to, and every request's :authority unless it names its own. session: a
;   session httpasm_client_session gave an earlier QUIC client of this server (NULL: none) - one the engine cannot
;   offer (expired, made for another name) is dropped and the handshake goes on in full. timeout_ms bounds the
;   handshake and each later wait for the server (0: QUIC's idle timeout alone, 30 s of silence). NULL on failure with
;   *error (error may be NULL): -EINVAL (no address or configuration, one init did not fill, one the QUIC layer
;   refuses - no HTTPASM_TLS_QUIC -, a server_name past 253 octets), -EAFNOSUPPORT (a family other than AF_INET and
;   AF_INET6), -ENOMEM, the socket's -errno, -ETIMEDOUT (no handshake in time), -ECONNREFUSED (nothing listens at the
;   port - an ICMP error -, or no QUIC version in common), -ECONNRESET (the server closed, or reset statelessly),
;   -EPROTO (the server broke QUIC's rules, or chose a protocol other than h3), or the TLS failure, -(HTTPASM_ERROR_
;   TLS_ALERT + alert [+ HTTPASM_ERROR_TLS_PEER]) as httpasm_client_connect_tls reports it.
; -----------------------------------------------------------------------------
CQ_ADDRESS          equ 0       ; the server's sockaddr_in or sockaddr_in6 (28)
CQ_LOCAL            equ 32      ; getsockname's (28)
CQ_LENGTH           equ 60      ; its socklen_t, in and out
CQ_OPTION           equ 64      ; an int option
CQ_BLOCK            equ 72      ; posix_memalign's answer
CQ_OPTIONS          equ 80      ; httpasm_tls13_client_options (80)
CQ_NAME             equ 160     ; server_name
CQ_SESSION          equ 168     ; session (0 once dropped)
CQ_SESSION_LENGTH   equ 176
CQ_ERROR            equ 184     ; error: the seventh argument
CQ_DSIZE            equ 192     ; the QPACK decoder's octets, rounded up to its cache line
CQ_ESIZE            equ 200     ; the QPACK encoder's
CQ_FRAME            equ 216     ; six pushes + 216 + the return address: aligned
    times -(CQ_FRAME % 16 != 8) db 0    ; (48 + 8 + CQ_FRAME a multiple of 16: the calls aligned)

global httpasm_client_connect_quic:function (httpasm_client_connect_quic.end - httpasm_client_connect_quic)
align 16
httpasm_client_connect_quic:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, CQ_FRAME
    mov     r13, rdi                        ; address
    mov     r14d, esi                       ; timeout_ms
    mov     r15, rdx                        ; tls
    mov     [rsp + CQ_NAME], rcx
    mov     [rsp + CQ_SESSION], r8
    mov     [rsp + CQ_SESSION_LENGTH], r9
    mov     rax, [rsp + CQ_FRAME + 56]      ; the seventh argument, past six pushes and the return address
    mov     [rsp + CQ_ERROR], rax
    xor     ebx, ebx                        ; no client yet
    ; What the engine would refuse later is refused before anything is made.
    mov     ebp, -EINVAL
    test    r13, r13
    jz      .fail
    test    r15, r15
    jz      .fail
    cmp     qword [r15 + httpasm_tls13_client_config.memory], 0
    je      .fail                           ; init never filled it
    ; The server name's octets (NUL-terminated): a DNS name is 253 at most (RFC 6066 3), past which TLS would refuse
    ; it; an empty one is none.
    xor     ecx, ecx
    mov     rdi, [rsp + CQ_NAME]
    test    rdi, rdi
    jz      .named
.name_length:
    cmp     byte [rdi + rcx], 0
    je      .named
    inc     ecx
    cmp     ecx, HTTPASM_TLS_SERVER_NAME_MAX
    jbe     .name_length
    jmp     .fail
.named:
    mov     r12d, ecx                       ; (the name's octets, until r12 becomes the block)
    movzx   eax, word [r13 + httpasm_address.family]
    mov     ebp, -EAFNOSUPPORT
    cmp     eax, AF_INET
    je      .family_known
    cmp     eax, AF_INET6
    jne     .fail
.family_known:
    ; The client, no socket yet (calloc's 0 is a descriptor: its free would close it).
    mov     edi, 1
    mov     esi, client_size
    call    calloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     rbx, rax
    mov     dword [rbx + client.fd], -1
    mov     [rbx + client.timeout], r14d
    ; The QUIC block, 64-aligned (its buffers on their own cache lines) and zeroed whole.
    lea     rdi, [rsp + CQ_BLOCK]
    mov     esi, 64
    mov     edx, qclient_size
    call    posix_memalign wrt ..plt
    test    eax, eax
    jnz     .no_memory_client
    mov     rdx, [rsp + CQ_BLOCK]
    mov     rdi, rdx
    xor     eax, eax
    mov     ecx, qclient_size / 8
    rep     stosq
    mov     ecx, r12d                       ; the name's octets
    mov     r12, rdx
    mov     [rbx + client.quic], r12        ; the client's from here: its free frees it (ha_qc_free)
    mov     [r12 + qclient.name_length], ecx
    lea     rdi, [r12 + qclient.name]
    mov     rsi, [rsp + CQ_NAME]
    rep     movsb                           ; (none: rcx 0 moves nothing, a NULL name never read)
    ; (M5's client, C4a) What the shared code does with the server's errors and its GOAWAY is this client's.
    lea     rax, [rel qc_fail]
    mov     [r12 + h3c.fail], rax
    lea     rax, [rel qc_goaway_slots]
    mov     [r12 + h3c.away], rax
    mov     rax, -1
    mov     [r12 + h3c.control], rax
    mov     [r12 + h3c.peer_control], rax
    mov     [r12 + h3c.peer_encoder], rax
    mov     [r12 + h3c.peer_decoder], rax
    mov     [r12 + h3c.peer_field_limit], rax   ; unlimited until the server's SETTINGS say (RFC 9114 7.2.4.1)
    mov     [r12 + h3c.goaway], rax             ; no GOAWAY: every stream may still be processed
    mov     [r12 + qclient.hq_stream], rax          ; (12c) no probe stream yet
    ; (M4 step 12c) hq-interop when the configuration offers it alone - exactly its one-protocol list: QC_HQ from the
    ; start, so a 0-RTT connect knows what its first flight carries (a list offering more speaks HTTP/3, as before).
    cmp     dword [r15 + httpasm_tls13_client_config.alpn_length], 11
    jne     .protocol_known
    mov     rax, [r15 + httpasm_tls13_client_config.alpn]
    mov     rcx, [rax]
    cmp     rcx, [rel s_hq_alpn]
    jne     .protocol_known
    mov     ecx, [rax + 7]                  ; (octets 7-10: the last four, overlapping the first eight's end)
    cmp     ecx, [rel s_hq_alpn + 7]
    jne     .protocol_known
    or      dword [r12 + h3c.flags], QC_HQ
.protocol_known:
    ; The client's scratch: wbuf for a request's field list, then for a section's decoded names and values; fields for
    ; its records (each request's own blocks keep what it answers: qc_section_done). rbuf stays 0: every response's
    ; body has a buffer of its own (qcslot.body).
    mov     edi, QC_SPACE
    call    malloc wrt ..plt
    mov     [rbx + client.wbuf], rax
    mov     qword [rbx + client.wcap], QC_SPACE
    test    rax, rax
    jz      .no_memory_client
    mov     edi, HTTPASM_CLIENT_FIELDS * httpasm_field_size
    call    malloc wrt ..plt
    mov     [rbx + client.fields], rax
    test    rax, rax
    jz      .no_memory_client

    ; The socket: non-blocking (every wait is qc_run's poll, against the connection's timers).
    movzx   edi, word [r13 + httpasm_address.family]
    mov     esi, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC
    xor     edx, edx
    mov     eax, SYS_socket
    syscall
    test    eax, eax
    js      .failed_rax
    mov     [rbx + client.fd], eax
    ; Don't-fragment set and the kernel's path-MTU cache unused, as the server's sockets (udp.asm): the transport's
    ; DPLPMTUD sizes datagrams (RFC 8899), and a probe larger than the path fails whole rather than in pieces.
    mov     dword [rsp + CQ_OPTION], IP_PMTUDISC_PROBE  ; (IPV6_PMTUDISC_PROBE: the same value)
    mov     edi, eax
    mov     esi, IPPROTO_IP
    mov     edx, IP_MTU_DISCOVER
    cmp     word [r13 + httpasm_address.family], AF_INET6
    jne     .mtu
    mov     esi, IPPROTO_IPV6
    mov     edx, IPV6_MTU_DISCOVER
.mtu:
    lea     r10, [rsp + CQ_OPTION]
    mov     r8d, 4
    mov     eax, SYS_setsockopt
    syscall
    test    eax, eax
    js      .failed_rax
    ; (M4 step 12c) Each datagram's ECN mark handed over with it (IP_RECVTOS / IPV6_RECVTCLASS: qc_run reads it), so the
    ; acknowledgments count the marks (RFC 9000 13.4.1) and the server's ECN validation can pass. A kernel that refuses
    ; the option leaves every datagram Not-ECT to us: the server's validation then fails and it stops marking - ECN off,
    ; nothing else changed - so the refusal is not the connect's failure.
    mov     dword [rsp + CQ_OPTION], 1
    mov     edi, [rbx + client.fd]
    mov     esi, IPPROTO_IP
    mov     edx, IP_RECVTOS
    cmp     word [r13 + httpasm_address.family], AF_INET6
    jne     .recv_ecn
    mov     esi, IPPROTO_IPV6
    mov     edx, IPV6_RECVTCLASS
.recv_ecn:
    lea     r10, [rsp + CQ_OPTION]
    mov     r8d, 4
    mov     eax, SYS_setsockopt
    syscall
    mov     edi, [rbx + client.fd]
    call    ha_udp_room                     ; (C4g) room for what comes while the caller's thread is elsewhere
    ; The server's socket address.
    movzx   eax, word [r13 + httpasm_address.port]
    xchg    al, ah                          ; network order
    mov     [rsp + CQ_ADDRESS + 2], ax
    mov     edx, 16
    cmp     word [r13 + httpasm_address.family], AF_INET6
    je      .address6
    mov     word [rsp + CQ_ADDRESS], AF_INET
    mov     eax, [r13 + httpasm_address.address]
    mov     [rsp + CQ_ADDRESS + 4], eax
    mov     qword [rsp + CQ_ADDRESS + 8], 0
    jmp     .connect
.address6:
    mov     word [rsp + CQ_ADDRESS], AF_INET6
    mov     dword [rsp + CQ_ADDRESS + 4], 0 ; no flow information
    mov     rax, [r13 + httpasm_address.address]
    mov     [rsp + CQ_ADDRESS + 8], rax
    mov     rax, [r13 + httpasm_address.address + 8]
    mov     [rsp + CQ_ADDRESS + 16], rax
    mov     eax, [r13 + httpasm_address.scope_id]
    mov     [rsp + CQ_ADDRESS + 24], eax
    mov     edx, SOCKADDR_IN6_SIZE
.connect:
    ; Connected: datagrams come from the server's address and port alone (the kernel drops any other sender's), and an
    ; ICMP error for one of ours is the socket's next answer (ECONNREFUSED: nothing listens there).
    mov     edi, [rbx + client.fd]
    lea     rsi, [rsp + CQ_ADDRESS]
    mov     eax, SYS_connect
    syscall
    test    eax, eax
    js      .failed_rax
    mov     dword [rsp + CQ_LENGTH], SOCKADDR_IN6_SIZE
    mov     edi, [rbx + client.fd]
    lea     rsi, [rsp + CQ_LOCAL]
    lea     rdx, [rsp + CQ_LENGTH]
    mov     eax, SYS_getsockname
    syscall
    test    eax, eax
    js      .failed_rax
    ; The path: our socket's address and port (the route's choice), and the server's.
    movzx   eax, word [r13 + httpasm_address.family]
    mov     [r12 + qclient.path + httpasm_quic_path.local + httpasm_address.family], ax
    movzx   eax, word [rsp + CQ_LOCAL + 2]
    xchg    al, ah                          ; host order
    mov     [r12 + qclient.path + httpasm_quic_path.local + httpasm_address.port], ax
    cmp     word [r13 + httpasm_address.family], AF_INET6
    je      .local6
    mov     eax, [rsp + CQ_LOCAL + 4]
    mov     [r12 + qclient.path + httpasm_quic_path.local + httpasm_address.address], eax
    jmp     .remote
.local6:
    mov     rax, [rsp + CQ_LOCAL + 8]
    mov     [r12 + qclient.path + httpasm_quic_path.local + httpasm_address.address], rax
    mov     rax, [rsp + CQ_LOCAL + 16]
    mov     [r12 + qclient.path + httpasm_quic_path.local + httpasm_address.address + 8], rax
    mov     eax, [rsp + CQ_LOCAL + 24]
    mov     [r12 + qclient.path + httpasm_quic_path.local + httpasm_address.scope_id], eax
.remote:
    lea     rdi, [r12 + qclient.path + httpasm_quic_path.remote]
    mov     rsi, r13
    mov     ecx, httpasm_address_size
    rep     movsb

    ; Our configuration (this file's header says why each value).
    mov     [r12 + qclient.config + httpasm_quic_config.tls_client], r15
    lea     rax, [rel ha_tls_random]
    mov     [r12 + qclient.config + httpasm_quic_config.random], rax
    lea     rax, [rel ha_quic_room]
    mov     [r12 + qclient.config + httpasm_quic_config.room], rax
    mov     dword [r12 + qclient.config + httpasm_quic_config.versions], HTTPASM_QUIC_V1
    mov     dword [r12 + qclient.config + httpasm_quic_config.versions + 4], HTTPASM_QUIC_V2
    mov     dword [r12 + qclient.config + httpasm_quic_config.streams], QC_STREAMS
    mov     qword [r12 + qclient.config + httpasm_quic_config.window_most], QC_WINDOW_MOST
    lea     rdi, [r12 + qclient.config + httpasm_quic_config.params]
    mov     qword [rdi + httpasm_quic_params.max_idle_timeout], QC_IDLE_MS
    mov     qword [rdi + httpasm_quic_params.initial_max_data], QC_WINDOW
    mov     qword [rdi + httpasm_quic_params.initial_max_stream_data_bidi_local], QC_STREAM_WINDOW
    mov     qword [rdi + httpasm_quic_params.initial_max_stream_data_uni], QC_UNI_WINDOW
    mov     qword [rdi + httpasm_quic_params.initial_max_streams_uni], HC_UNIS
    test    dword [r12 + h3c.flags], QC_HQ
    jz      .uni_streams
    ; (12c) hq-interop has no unidirectional stream: the server may open none (one it tries is STREAM_LIMIT_ERROR).
    mov     qword [rdi + httpasm_quic_params.initial_max_streams_uni], 0
.uni_streams:
    mov     qword [rdi + httpasm_quic_params.present], QC_PARAMS_PRESENT
    lea     rdi, [r12 + qclient.config]
    call    httpasm_quic_config_init
    test    eax, eax
    jnz     .refused
    mov     rdi, [r12 + qclient.config + httpasm_quic_config.memory]
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory_client
    mov     [r12 + qclient.memory], rax
    ; QPACK: a decoder of 0 octets (no table: SETTINGS_QPACK_MAX_TABLE_CAPACITY's default, never blocked) and an
    ; encoder of the static table alone, in one block, each on its own cache lines.
    xor     edi, edi
    xor     esi, esi
    call    httpasm_qpack_decoder_size
    add     rax, 63
    and     rax, -64
    mov     [rsp + CQ_DSIZE], rax
    xor     edi, edi
    xor     esi, esi
    call    httpasm_qpack_encoder_size
    mov     [rsp + CQ_ESIZE], rax
    lea     rdi, [r12 + qclient.qpack]
    mov     esi, 64
    mov     rdx, [rsp + CQ_DSIZE]
    add     rdx, rax
    call    posix_memalign wrt ..plt
    test    eax, eax
    jnz     .no_memory_client               ; (its answer left 0: the free frees nothing)
    mov     rdi, [r12 + qclient.qpack]
    mov     [r12 + h3c.decoder], rdi
    mov     rsi, [rsp + CQ_DSIZE]
    lea     rax, [rdi + rsi]
    mov     [r12 + h3c.encoder], rax
    xor     edx, edx
    xor     ecx, ecx
    call    httpasm_qpack_decoder_init      ; (its own size and limits: it cannot refuse)
    mov     rdi, [r12 + h3c.encoder]
    mov     rsi, [rsp + CQ_ESIZE]
    xor     edx, edx
    xor     ecx, ecx
    mov     r8d, HTTPASM_QPACK_HUFFMAN      ; strings Huffman-coded where that is shorter
    call    httpasm_qpack_encoder_init      ; (likewise)

    ; (9c) The session, copied: TLS reads it again for a HelloRetryRequest's second hello, which may come after a 0-RTT
    ; connect returned - the caller's copy is theirs again by then.
    mov     rsi, [rsp + CQ_SESSION]
    test    rsi, rsi
    jz      .start
    mov     rdi, [rsp + CQ_SESSION_LENGTH]
    test    rdi, rdi
    jz      .start
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory_client
    mov     [r12 + qclient.resume], rax
    mov     rcx, [rsp + CQ_SESSION_LENGTH]
    mov     [r12 + qclient.resume_length], rcx
    mov     rdi, rax
    mov     rsi, [rsp + CQ_SESSION]
    rep     movsb
.start:
    ; TLS's options: the server name (the block's copy), the session (ours), and 0-RTT offered with it (the engine
    ; offers early data only when the session allows it).
    lea     rdi, [rsp + CQ_OPTIONS]
    xor     eax, eax
    mov     ecx, httpasm_tls13_client_options_size / 8
    rep     stosq
    mov     ecx, [r12 + qclient.name_length]
    test    ecx, ecx
    jz      .no_name
    lea     rax, [r12 + qclient.name]
    mov     [rsp + CQ_OPTIONS + httpasm_tls13_client_options.server_name], rax
    mov     [rsp + CQ_OPTIONS + httpasm_tls13_client_options.server_name_length], rcx
.no_name:
    mov     rax, [r12 + qclient.resume]
    test    rax, rax
    jz      .options_made
    mov     [rsp + CQ_OPTIONS + httpasm_tls13_client_options.session], rax
    mov     rax, [r12 + qclient.resume_length]
    mov     [rsp + CQ_OPTIONS + httpasm_tls13_client_options.session_length], rax
    mov     dword [rsp + CQ_OPTIONS + httpasm_tls13_client_options.flags], HTTPASM_TLS_RESUME_EARLY_DATA
.options_made:
    call    qc_clock_us
    lea     rdi, [r12 + h3c.conn]
    lea     rsi, [r12 + qclient.config]
    mov     rdx, [r12 + qclient.memory]
    mov     rcx, [r12 + qclient.config + httpasm_quic_config.memory]
    lea     r8, [r12 + qclient.path]
    lea     r9, [rsp + CQ_OPTIONS]
    sub     rsp, 8                          ; (16-aligned at the call with the seventh pushed)
    push    rax                             ; now, the seventh argument
    call    httpasm_quic_connect
    add     rsp, 16
    test    eax, eax
    jz      .started
    ; A session the engine cannot offer (expired, made for another name or version) fails the start: it is dropped -
    ; zeroed, a secret, before it is freed - and the handshake goes on in full, as the TCP client drops one
    ; (connect_tls's -2). Without one the refusal stands.
    mov     rdi, [r12 + qclient.resume]
    test    rdi, rdi
    jz      .refused
    mov     rcx, [r12 + qclient.resume_length]
    xor     eax, eax
    rep     stosb
    mov     rdi, [r12 + qclient.resume]
    call    free wrt ..plt
    xor     eax, eax
    mov     [r12 + qclient.resume], rax
    mov     [r12 + qclient.resume_length], rax
    jmp     .start
.started:
    or      dword [r12 + h3c.flags], QC_STARTED
    test    dword [r12 + h3c.flags], QC_HQ
    jnz     .hq_probe
    ; (9c) 0-RTT: our control stream opens at once when the connection knows stream limits before its handshake - the
    ; ones a 0-RTT session remembers (RFC 9000 7.4.1; a full handshake knows none yet). Then the connect returns now,
    ; its first flight and the control stream's 0-RTT packet sent: the first call's safe requests go in 0-RTT too, and
    ; the handshake completes while it runs (a failure of it fails that call).
    call    qc_open_control
    test    eax, eax
    jnz     .full
.early:
    call    qc_flush
    mov     dword [rbx + client.open], 1
    mov     rax, rbx
    jmp     .out
.hq_probe:
    ; (M4 step 12c) hq-interop has no control stream to learn the limits by: the first request's own stream is opened
    ; instead - again only within a 0-RTT session's remembered limits - and kept for that request (qc_open_hq takes it).
    ; Opened, the connect returns now as HTTP/3's does (nothing of the stream is sent until the request is written);
    ; not, the handshake first.
    lea     rdi, [r12 + h3c.conn]
    xor     esi, esi
    call    httpasm_quic_stream_open
    test    rax, rax
    js      .full
    mov     [r12 + qclient.hq_stream], rax
    jmp     .early
.full:
    ; The handshake within timeout_ms (0: QUIC's idle timeout alone bounds it).
    mov     rsi, -1
    test    r14d, r14d
    jz      .handshake
    call    qc_clock_us
    imul    rsi, r14, 1000                  ; (r14: the timeout, zero-extended)
    add     rsi, rax
.handshake:
    mov     edi, QC_CONNECTED
    call    qc_run
    mov     ebp, eax                        ; -ETIMEDOUT, or poll's -errno
    test    eax, eax
    jnz     .free_client
    mov     ebp, [r12 + qclient.error]
    test    dword [r12 + h3c.flags], QC_OVER
    jnz     .free_client                    ; the handshake failed, or the protocol is not h3: its error kept
    mov     dword [rbx + client.open], 1
    mov     rax, rbx
    jmp     .out
.refused:
    mov     ebp, -EINVAL
    jmp     .free_client
.failed_rax:
    mov     ebp, eax
    jmp     .free_client
.no_memory_client:
    mov     ebp, -ENOMEM
.free_client:
    mov     rdi, rbx
    call    ha_client_free                  ; (a connection started is closed and wiped there: ha_qc_free)
    jmp     .fail
.no_memory:
    mov     ebp, -ENOMEM
.fail:
    mov     rax, [rsp + CQ_ERROR]
    test    rax, rax
    jz      .null
    mov     [rax], ebp
.null:
    xor     eax, eax
.out:
    add     rsp, CQ_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_qc_free: (client.asm's free_client, before the socket closes) a QUIC client's block gone: a connection still open
;   closed with H3_NO_ERROR - an application's close (RFC 9114 5.2: the client is done) - its CONNECTION_CLOSE sent once,
;   best effort (the closing period is the server's to keep; nothing waits here); the connection's secrets wiped
;   (httpasm_quic_wipe: its keys, TLS's, the memory it was given); every buffer freed - the last exchange's answers
;   (qc_release), the requests' blocks the server never acknowledged whole -; the saved session - a secret - zeroed
;   before it is freed. A block whose
;   connection never started (a connect that failed before) is freed with nothing to close or wipe.
;   In: rdi = the client (client.quic set). Out: client.quic 0. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_qc_free:function hidden (ha_qc_free.end - ha_qc_free)
align 16
ha_qc_free:
    push    rbx
    push    r12
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + client.quic]
    test    dword [r12 + h3c.flags], QC_STARTED
    jz      .memory
    test    dword [r12 + h3c.flags], QC_ENDED
    jnz     .wipe
    lea     rdi, [r12 + h3c.conn]
    mov     esi, HTTPASM_H3_NO_ERROR
    mov     edx, 1                          ; an application's close
    xor     ecx, ecx
    xor     r8d, r8d
    call    httpasm_quic_close              ; (-1 when closing already: ours went, nothing more is said)
    call    qc_flush
.wipe:
    lea     rdi, [r12 + h3c.conn]
    call    httpasm_quic_wipe
.memory:
    call    qc_release                      ; the last exchange's answers: their bodies and blocks
    mov     rdi, [r12 + qclient.memory]
    call    free wrt ..plt
    mov     rdi, [r12 + qclient.qpack]
    call    free wrt ..plt
.blocks:
    mov     rdi, [r12 + qclient.blocks]
    test    rdi, rdi
    jz      .session
    mov     rax, [rdi + QB_NEXT]
    mov     [r12 + qclient.blocks], rax
    call    qc_block_gone
    jmp     .blocks
.session:
    call    qc_drop_session
    mov     rdi, [r12 + qclient.resume]     ; (9c) the connect's copy of a session: a secret too
    test    rdi, rdi
    jz      .block
    mov     rcx, [r12 + qclient.resume_length]
    xor     eax, eax
    rep     stosb
    mov     rdi, [r12 + qclient.resume]
    call    free wrt ..plt
.block:
    mov     rdi, r12
    call    free wrt ..plt
    mov     qword [rbx + client.quic], 0
    add     rsp, 8
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; qc_clock_us: rax = CLOCK_MONOTONIC in microseconds - the connection's clock (every receive, send and expire is given
;   it). The system call itself, as ha_clock_ms's (client.asm): no call, so any stack alignment will do; zeroed first, so
;   a call the kernel refuses (a seccomp filter) reads 0 rather than the stack's leftovers. (M4 step 12e) Never less
;   than the block's clock_floor - the end of the last of qc_run's waits that ran out: a clock that moves is past it
;   already (poll waited that long at least), and one the kernel will not read still moves by the waits that ran out,
;   so every deadline of the client's - each wait's, an exchange's, a key update's - ends in about its time. Without it
;   the fault sweep's lasting clock_gettime failure hung httpasm_client_update_keys for good: nothing but the clock ends
;   its rounds, nor qc_run under them, and a clock that reads 0 every time never gets there. (M5's client, C4g) Nor less
;   than it read last: one read refused between a wait's deadline and its length made that wait as long as the machine
;   had been up, for a deadline less 0 is the deadline (the sweep's call 315 of some 400, 2026-12-23).
;   In: r12 = the client's block. Clobbers rcx, rdx, rsi, rdi, r11 and the flags.
; -----------------------------------------------------------------------------
align 16
qc_clock_us:
    sub     rsp, 24                         ; a struct timespec
    xor     eax, eax
    mov     [rsp], rax
    mov     [rsp + 8], rax
    mov     edi, CLOCK_MONOTONIC
    mov     rsi, rsp
    mov     eax, SYS_clock_gettime
    syscall
    imul    rcx, [rsp], 1000000             ; seconds as microseconds
    mov     rax, [rsp + 8]                  ; nanoseconds
    xor     edx, edx
    mov     esi, 1000
    div     rsi
    add     rax, rcx
    cmp     rax, [r12 + qclient.clock_floor]
    cmovb   rax, [r12 + qclient.clock_floor]    ; (12e) never before the last wait that ran out, or the last read
    mov     [r12 + qclient.clock_floor], rax
    add     rsp, 24
    ret

; -----------------------------------------------------------------------------
; qc_flush: every burst the connection has due now (httpasm_quic_send until it answers 0, or -1 once closed), each
;   datagram of it sent on the connected socket. MSG_DONTWAIT: a full socket drops the datagram, as a network's full
;   queue would - the connection's recovery sends again what goes missing, and its pacer keeps bursts to what the path
;   carries; a datagram larger than the interface (EMSGSIZE: a DPLPMTUD probe past the link) is lost as the probe it
;   is; an interrupted send is made again; an ICMP error the kernel reports on the socket is noted (QC_REFUSED, for
;   qc_run to judge).
;   In: rbx = the client, r12 = its block; called with rsp 16-aligned. Keeps rbx, rbp, r12-r15. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qc_flush:
    push    r13
    push    r14
    push    r15                             ; three pushes: rsp aligned for the calls
.burst:
    call    qc_clock_us
    lea     rdi, [r12 + h3c.conn]
    lea     rsi, [r12 + qclient.out]
    mov     edx, QC_OUT
    mov     rcx, rax
    lea     r8, [r12 + qclient.burst]
    call    httpasm_quic_send
    test    rax, rax
    jle     .out                            ; nothing due (0), or closed (-1)
    mov     r13, rax                        ; the burst's octets
    xor     r14d, r14d                      ; the next datagram's offset
    ; (M4 step 12c) The burst's ECN codepoint on every datagram of it (ECT(0) while the core tests the path or found it
    ; capable, Not-ECT otherwise: RFC 9000 13.4.2) - the socket's IP_TOS / IPV6_TCLASS, set only when it changes, which
    ; is rare: once ECT(0) at the start, Not-ECT if validation fails.
    mov     eax, [r12 + qclient.burst + httpasm_quic_burst.ecn]
    cmp     eax, [r12 + qclient.ecn_sent]
    je      .datagram
    call    qc_set_ecn
.datagram:
    mov     r15, r13
    sub     r15, r14
    cmp     r15, [r12 + qclient.burst + httpasm_quic_burst.size]
    jbe     .send                           ; the last, possibly shorter
    mov     r15, [r12 + qclient.burst + httpasm_quic_burst.size]
.send:
    mov     edi, [rbx + client.fd]
    lea     rsi, [r12 + qclient.out]
    add     rsi, r14
    mov     rdx, r15
    mov     r10d, MSG_DONTWAIT
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_sendto
    syscall
    cmp     rax, -EINTR
    je      .send
    cmp     rax, -ECONNREFUSED
    jne     .sent
    or      dword [r12 + h3c.flags], QC_REFUSED
.sent:
    add     r14, r15
    cmp     r14, r13
    jb      .datagram
    jmp     .burst
.out:
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; qc_set_ecn: (M4 step 12c) the socket's ECN codepoint made eax's (HTTPASM_QUIC_ECN_*: IP_TOS's low bits over IPv4, its
;   DSCP 0; IPV6_TCLASS over IPv6) - qclient.ecn_sent then says it. A kernel that refuses it leaves the old codepoint
;   and ecn_sent as it was: the datagrams go as they did, and should that be Not-ECT where the core asked ECT(0), the
;   server's counts fail the core's ECN test and it asks for Not-ECT itself (RFC 9000 13.4.2: "a caller that cannot set
;   it sends Not-ECT", httpasm.h) - nothing is lost but ECN.
;   In: rbx, r12, eax = the codepoint; called with rsp 8 below a 16-aligned boundary (a call from an aligned frame).
;   A leaf but for the system call: clobbers rax, rcx, rdx, rsi, rdi, r8, r10, r11.
; -----------------------------------------------------------------------------
align 16
qc_set_ecn:
    sub     rsp, 8
    mov     [rsp], eax                      ; the option's int
    mov     edi, [rbx + client.fd]
    mov     esi, IPPROTO_IP
    mov     edx, IP_TOS
    cmp     word [r12 + qclient.path + httpasm_quic_path.remote + httpasm_address.family], AF_INET6
    jne     .set
    mov     esi, IPPROTO_IPV6
    mov     edx, IPV6_TCLASS
.set:
    mov     r10, rsp
    mov     r8d, 4
    mov     eax, SYS_setsockopt
    syscall
    test    eax, eax
    jnz     .out                            ; refused: the old codepoint stays (the header says why that is safe)
    mov     eax, [rsp]
    mov     [r12 + qclient.ecn_sent], eax
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; qc_run: drives the connection until a flag of edi's is set - or QC_ENDED or QC_FAILED, which end every wait: its
;   bursts sent (qc_flush), the server's datagrams taken as they come (up to QC_DRAIN in a row before what is owed for
;   them goes out), its timers run when due (httpasm_quic_expire; a deadline of 0 is events that waited), each call's
;   events handled (qc_events). The wait ends at rsi, the caller's deadline, or once the connect's timeout_ms passed
;   without a datagram from the server - whichever is nearer -, but only after one look at the socket: a deadline of 0
;   is one round that waits for nothing (the idle check before a send). An ICMP error the socket reported gives the
;   connection up before its handshake completed (-ECONNREFUSED: nothing listens at the server's port); after it, it
;   proves nothing the connection's own timers would not, and is ignored. A datagram the socket cannot hand over (ENOMEM
;   and the like) gives the connection up too: the socket stays readable, and polling again would spin.
;   In: rbx = the client, r12 = its block, edi = the flags that end the wait, rsi = the deadline (CLOCK_MONOTONIC us;
;   UINT64_MAX: none). Called with rsp 16-aligned.
;   Out: eax = 0 (a flag came: the caller reads which), -ETIMEDOUT (the deadline or the per-wait timeout passed first), or
;   poll's own -errno. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
RN_MASK             equ 0       ; the flags that end the wait
RN_POLLED           equ 4       ; 1 once the socket was looked at
RN_DEADLINE         equ 8       ; the caller's end (us)
RN_IDLE             equ 16      ; the per-wait timeout's end: timeout_ms after the last datagram (us; -1: none)
RN_BUDGET           equ 24      ; datagrams left to take in a row
RN_POLLFD           equ 32      ; struct pollfd (8)
RN_IOV              equ 48      ; (12c) struct iovec (16): the receive room
RN_MSG              equ 64      ; (12c) struct msghdr (56): recvmsg's, its control the block's .cmsg
RN_FRAME            equ 128     ; three pushes + 128 + the return address: aligned
    times -(RN_FRAME % 16 != 0) db 0    ; (24 + 8 + RN_FRAME a multiple of 16: the calls aligned)
MH_NAME             equ 0       ; struct msghdr's members (x86-64)
MH_NAMELEN          equ 8
MH_IOV              equ 16
MH_IOVLEN           equ 24
MH_CONTROL          equ 32
MH_CONTROLLEN       equ 40
MH_FLAGS            equ 48

align 16
qc_run:
    push    r13
    push    r14
    push    r15
    sub     rsp, RN_FRAME
    or      edi, QC_OVER
    mov     [rsp + RN_MASK], edi
    mov     dword [rsp + RN_POLLED], 0
    mov     [rsp + RN_DEADLINE], rsi
    call    qc_clock_us
    call    .idle_from
.top:
    call    qc_flush
    test    dword [r12 + h3c.flags], QC_REFUSED
    jz      .judge
    and     dword [r12 + h3c.flags], ~QC_REFUSED
    test    dword [r12 + h3c.flags], QC_CONNECTED
    jnz     .judge
    mov     edi, -ECONNREFUSED
    mov     esi, QUIC_NO_ERROR
    call    qc_abandon
.judge:
    mov     eax, [rsp + RN_MASK]
    test    [r12 + h3c.flags], eax
    jnz     .met
    call    qc_clock_us
    mov     r13, rax                        ; now
    lea     rdi, [r12 + h3c.conn]
    call    httpasm_quic_deadline
    mov     r14, rax                        ; the connection's next timer
    cmp     r14, r13
    ja      .wait_time
    ; A timer due, or events an earlier call's array had no room for (the deadline 0): run now.
    lea     rdi, [r12 + h3c.conn]
    mov     rsi, r13
    lea     rdx, [r12 + qclient.events]
    mov     ecx, QC_EVENTS
    call    httpasm_quic_expire
    call    .taken
    jmp     .top
.wait_time:
    ; The wait's end: the nearest of the caller's deadline and the per-wait timeout; past it, one look and no wait.
    mov     r15, [rsp + RN_DEADLINE]
    cmp     r15, [rsp + RN_IDLE]
    jbe     .end_known
    mov     r15, [rsp + RN_IDLE]
.end_known:
    xor     eax, eax                        ; poll's timeout for a look
    cmp     r13, r15
    jb      .until
    cmp     dword [rsp + RN_POLLED], 0
    jne     .timed_out
    jmp     .poll
.until:
    cmp     r14, r15
    jae     .timeout_ms
    mov     r15, r14                        ; the connection's timer is nearer
.timeout_ms:
    mov     rax, r15
    sub     rax, r13
    add     rax, 999                        ; rounded up: a timer is never run before it is due
    xor     edx, edx
    mov     ecx, 1000
    div     rcx
    mov     ecx, 0x7FFFFFFF
    cmp     rax, rcx
    cmova   rax, rcx                        ; (poll's timeout is an int)
.poll:
    mov     dword [rsp + RN_POLLED], 1
    mov     ecx, [rbx + client.fd]
    mov     [rsp + RN_POLLFD], ecx
    mov     dword [rsp + RN_POLLFD + 4], POLLIN ; events; revents 0
    lea     rdi, [rsp + RN_POLLFD]
    mov     esi, 1
    mov     edx, eax
    mov     eax, SYS_poll
    syscall
    cmp     rax, -EINTR
    je      .top                            ; a signal: the time left is measured again
    test    rax, rax
    js      .out                            ; poll's own failure: the wait ends with it
    jnz     .readable
    ; The time: the top runs what is due, or ends the wait. (M4 step 12e) First the clock's floor moves to this wait's
    ; end - now (r13) and the timeout poll waited out (edx: the system call keeps it) - so a clock the kernel will not
    ; read reaches the end all the same (qc_clock_us says why); a clock that moves is past it already.
    imul    rax, rdx, 1000                  ; (edx zero-extended by the mov above: rdx is the timeout in ms)
    add     rax, r13
    cmp     rax, [r12 + qclient.clock_floor]
    jbe     .top
    mov     [r12 + qclient.clock_floor], rax
    jmp     .top
.readable:
    mov     dword [rsp + RN_BUDGET], QC_DRAIN
.drain:
    ; (M4 step 12c) recvmsg, not recvfrom: the datagram and its control messages, its ECN mark among them (IP_TOS /
    ; IPV6_TCLASS, asked for at the connect). The message header is made again for each read: the kernel shortens
    ; msg_controllen to what it wrote.
    lea     rax, [r12 + qclient.in]
    mov     [rsp + RN_IOV], rax
    mov     qword [rsp + RN_IOV + 8], QC_DATAGRAM
    xor     eax, eax
    mov     [rsp + RN_MSG + MH_NAME], rax   ; (connected: no address wanted)
    mov     [rsp + RN_MSG + MH_NAMELEN], rax
    lea     rcx, [rsp + RN_IOV]
    mov     [rsp + RN_MSG + MH_IOV], rcx
    mov     qword [rsp + RN_MSG + MH_IOVLEN], 1
    lea     rcx, [r12 + qclient.cmsg]
    mov     [rsp + RN_MSG + MH_CONTROL], rcx
    mov     qword [rsp + RN_MSG + MH_CONTROLLEN], QC_CMSG
    mov     [rsp + RN_MSG + MH_FLAGS], rax
    mov     edi, [rbx + client.fd]
    lea     rsi, [rsp + RN_MSG]
    mov     edx, MSG_DONTWAIT
    mov     eax, SYS_recvmsg
    syscall
    cmp     rax, -EINTR
    je      .drain
    ; (Mutation testing's R10 went to .next here instead: the budget's other reads find nothing too and end at .top
    ; all the same, so only reads of nothing are added - no state, no event, no datagram differs: equivalent.)
    cmp     rax, -EAGAIN
    je      .top                            ; all taken
    cmp     rax, -ECONNREFUSED
    je      .icmp
    test    rax, rax
    js      .socket_failed
    jz      .next                           ; an empty datagram: no packet in it
    mov     r14, rax                        ; its octets
    ; (12c) Its ECN mark: the first IP_TOS (one octet) or IPV6_TCLASS (an int) among the control messages, its low two
    ; bits; none (a kernel that did not take the option) is Not-ECT. The walk stops at the control's end or at a header
    ; that claims less than itself (the kernel writes none such).
    xor     r15d, r15d
    lea     rsi, [r12 + qclient.cmsg]
    mov     rdx, [rsp + RN_MSG + MH_CONTROLLEN]
    add     rdx, rsi                        ; the control's end
.cmsg:
    lea     rax, [rsi + CMSG_DATA]
    cmp     rax, rdx
    ja      .marked                         ; no room for another header
    mov     rcx, [rsi]                      ; cmsg_len
    cmp     rcx, CMSG_DATA
    jb      .marked
    cmp     dword [rsi + CMSG_LEVEL], IPPROTO_IP
    jne     .mark6
    cmp     dword [rsi + CMSG_TYPE], IP_TOS
    jne     .next_cmsg
    movzx   r15d, byte [rsi + CMSG_DATA]    ; a received IP_TOS is one octet
    and     r15d, 3
    jmp     .marked
.mark6:
    cmp     dword [rsi + CMSG_LEVEL], IPPROTO_IPV6
    jne     .next_cmsg
    cmp     dword [rsi + CMSG_TYPE], IPV6_TCLASS
    jne     .next_cmsg
    mov     r15d, [rsi + CMSG_DATA]         ; an int
    and     r15d, 3
    jmp     .marked
.next_cmsg:
    ; (Never run, and mutation testing's E9 - the step without CMSG_ALIGN's rounding - equivalent: the socket asks for
    ; one receive option, IP_RECVTOS or IPV6_RECVTCLASS by its family, so the kernel writes one control message, the one
    ; sought, and the walk ends at it. Kept as CMSG_NXTHDR walks, for a kernel that adds one unasked: the coverage
    ; list's entries for this walk say so.)
    add     rcx, 7
    and     rcx, -8                         ; CMSG_ALIGN
    add     rsi, rcx
    jmp     .cmsg
.marked:
    call    qc_clock_us
    mov     r13, rax
    call    .idle_from                      ; the server is there: the per-wait timeout starts again
    lea     rdi, [r12 + h3c.conn]
    lea     rsi, [r12 + qclient.in]
    mov     rdx, r14
    xor     ecx, ecx                        ; the path: the active one's (the socket is connected to it)
    mov     r8d, r15d                       ; (12c) its ECN mark: counted, and echoed in our acknowledgments
    mov     r9, r13
    push    QC_EVENTS                       ; the eighth argument: the array's room
    lea     rax, [r12 + qclient.events]
    push    rax                             ; the seventh: the array (two pushes: still aligned)
    call    httpasm_quic_receive
    add     rsp, 16
    call    .taken
.next:
    dec     dword [rsp + RN_BUDGET]
    jnz     .drain
    jmp     .top
.icmp:
    or      dword [r12 + h3c.flags], QC_REFUSED
    jmp     .drain                          ; (told once: the next read finds the datagrams, or none)
.socket_failed:
    mov     edi, eax
    mov     esi, QUIC_INTERNAL_ERROR
    call    qc_abandon
    jmp     .top
.met:
    xor     eax, eax
    jmp     .out
.timed_out:
    mov     eax, -ETIMEDOUT
.out:
    add     rsp, RN_FRAME
    pop     r15
    pop     r14
    pop     r13
    ret
; .taken: rax = a receive's or an expire's answer - the events written, handled; or -1, the connection closed. A local
; routine (rsp 8 below qc_run's frame: 8 more aligns it for the calls).
.taken:
    sub     rsp, 8
    test    rax, rax
    js      .gone
    mov     rcx, rax
    call    qc_events
    add     rsp, 8
    ret
.gone:
    call    qc_gone
    add     rsp, 8
    ret
; .idle_from: rax = now (us): the per-wait timeout's end from now - timeout_ms later, or -1 without one. A local leaf
; (rsp 8 below qc_run's frame). Clobbers rcx.
.idle_from:
    mov     qword [rsp + 8 + RN_IDLE], -1
    mov     ecx, [rbx + client.timeout]
    test    ecx, ecx
    jz      .idle_none
    imul    rcx, rcx, 1000
    add     rcx, rax
    mov     [rsp + 8 + RN_IDLE], rcx
.idle_none:
    ret

; -----------------------------------------------------------------------------
; qc_events: the events one receive or expire wrote, each to its handler: CONNECTED (qc_connected), CLOSED (qc_closed),
;   SESSION (qc_save_session), STREAM - the server's unidirectional streams' (qc_uni_data), our request's (qc_request_
;   data) - each chunk's octets reported consumed at once (copied, read or dropped: flow control moves with use),
;   STREAM_RESET, STOP_SENDING, ACKED, STREAMS. After our own close (QC_FAILED) only CLOSED is read: nothing else can
;   matter to a connection that is over. NEW_TOKEN (the C ABI has no place for it yet), DATAGRAM (none advertised), and
;   the path and ID events (no migration is asked for) need nothing.
;   In: rbx = the client, r12 = its block, rcx = the events' count (at qclient.events). Called with rsp 16-aligned.
;   Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qc_events:
    push    r14
    push    r15
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    lea     r15, [r12 + qclient.events]
    imul    r14, rcx, httpasm_quic_event_size
    add     r14, r15                        ; the end
.next:
    cmp     r15, r14
    jae     .out
    mov     eax, [r15 + httpasm_quic_event.kind]
    cmp     eax, HTTPASM_QUIC_EVENT_CLOSED
    je      .closed
    test    dword [r12 + h3c.flags], QC_FAILED
    jnz     .skip
    cmp     eax, HTTPASM_QUIC_EVENT_STREAM
    je      .stream
    cmp     eax, HTTPASM_QUIC_EVENT_ACKED
    je      .acked
    cmp     eax, HTTPASM_QUIC_EVENT_STREAMS
    je      .credit
    cmp     eax, HTTPASM_QUIC_EVENT_CONNECTED
    je      .connected
    cmp     eax, HTTPASM_QUIC_EVENT_STREAM_RESET
    je      .reset
    cmp     eax, HTTPASM_QUIC_EVENT_STOP_SENDING
    je      .stop
    cmp     eax, HTTPASM_QUIC_EVENT_SESSION
    jne     .skip
    call    qc_save_session
    jmp     .skip
.closed:
    call    qc_closed
    jmp     .skip
.connected:
    call    qc_connected
    jmp     .skip
.credit:
    or      dword [r12 + h3c.flags], QC_PROGRESS    ; more streams may open: an exchange waiting for one goes on
    jmp     .skip
.acked:
    call    qc_acked
    jmp     .skip
.stream:
    mov     rax, [r15 + httpasm_quic_event.a]
    and     eax, 3
    cmp     eax, 3
    jne     .request_data
    call    qc_uni_data                     ; the server's unidirectional stream
    jmp     .consumed
.request_data:
    ; (Our own streams alone come here: the core refuses a bidirectional stream of the server's - initial_max_streams_
    ; bidi is 0 - and data on our unidirectional ones, which are send-only.)
    call    qc_request_data
.consumed:
    mov     rdx, [r15 + httpasm_quic_event.length]
    test    rdx, rdx
    jz      .skip
    lea     rdi, [r12 + h3c.conn]
    mov     rsi, [r15 + httpasm_quic_event.a]
    call    httpasm_quic_stream_consumed    ; (a stream stopped since: every octet counted already, nothing changes)
    jmp     .skip
.reset:
    mov     rax, [r15 + httpasm_quic_event.a]
    and     eax, 3
    cmp     eax, 3
    jne     .request_reset
    call    qc_uni_reset
    jmp     .skip
.request_reset:
    call    qc_request_reset
    jmp     .skip
.stop:
    mov     rax, [r15 + httpasm_quic_event.a]
    cmp     rax, [r12 + h3c.control]
    jne     .request_stopped
    ; Our control stream may not end (RFC 9114 6.2.1): the server's STOP_SENDING ends it.
    mov     edi, HTTPASM_H3_CLOSED_CRITICAL_STREAM
    call    qc_fail
    jmp     .skip
.request_stopped:
    call    qc_request_stopped
.skip:
    add     r15, httpasm_quic_event_size
    jmp     .next
.out:
    add     rsp, 8
    pop     r15
    pop     r14
    ret

; -----------------------------------------------------------------------------
; qc_connected: the handshake completed (CONNECTED, its data/length the protocol ALPN chose, its flags 0-RTT's outcome).
;   QC_CONNECTED first, so the connect's wait ends whatever follows (and QC_PROGRESS, so an exchange whose requests waited
;   for the handshake - those not safe to send in 0-RTT - opens them). The protocol must be "h3": another the
;   configuration offered is a connection error of no_application_protocol (0x0178: RFC9001-8.1-2#2, 8.1-3#4 - this
;   client cannot speak it), and the call that waits fails with -EPROTO, as the TCP client refuses a protocol other than
;   http/1.1. Then our control stream: opened now (qc_open_control) - unless it opened in 0-RTT already, when an
;   accepted 0-RTT (EF_EARLY) needs nothing more and a refused one (EF_REJECTED: the core reset every stream, RFC 9001
;   4.6.2) starts HTTP/3 over (qc_rejected). A server that allows us no unidirectional stream leaves HTTP/3 no control
;   stream (RFC 9114 6.2.1): H3_GENERAL_PROTOCOL_ERROR, as the server's engine answers a client that does the same
;   (h3.asm's ha_h3_open). (M4 step 12c) An hq-interop client (QC_HQ) takes "hq-interop" alone - the one protocol it
;   offered - and opens nothing: its refused 0-RTT starts the requests over (qc_rejected), as HTTP/3's.
;   In: rbx, r12, r15 = the event; called with rsp 16-aligned. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
qc_connected:
    sub     rsp, 8
    or      dword [r12 + h3c.flags], QC_CONNECTED | QC_PROGRESS
    test    dword [r12 + h3c.flags], QC_HQ
    jnz     .hq
    cmp     qword [r15 + httpasm_quic_event.length], 2
    jne     .not_h3
    mov     rax, [r15 + httpasm_quic_event.data]
    cmp     word [rax], 'h3'
    jne     .not_h3
    test    dword [r15 + httpasm_quic_event.flags], HTTPASM_QUIC_EF_REJECTED
    jz      .control
    call    qc_rejected                     ; everything HTTP/3 had on the connection starts again
.control:
    cmp     qword [r12 + h3c.control], -1
    jne     .out                            ; opened in 0-RTT, and the server took it (or qc_rejected opened it again)
    call    qc_open_control
    test    eax, eax
    jz      .out
    mov     edi, HTTPASM_H3_GENERAL_PROTOCOL_ERROR
    call    qc_fail
    jmp     .out
.hq:
    ; (12c) "hq-interop", ten octets (TLS holds the server to the protocols offered, so nothing else can come; checked
    ; all the same, as the h3 case is).
    cmp     qword [r15 + httpasm_quic_event.length], 10
    jne     .not_h3
    mov     rax, [r15 + httpasm_quic_event.data]
    mov     rcx, [rax]
    cmp     rcx, [rel s_hq_alpn + 1]
    jne     .not_h3
    movzx   ecx, word [rax + 8]
    cmp     cx, [rel s_hq_alpn + 9]
    jne     .not_h3
    test    dword [r15 + httpasm_quic_event.flags], HTTPASM_QUIC_EF_REJECTED
    jz      .out
    call    qc_rejected                     ; the requests sent in 0-RTT open again in 1-RTT
    jmp     .out
.not_h3:
    mov     edi, -EPROTO
    mov     esi, QUIC_NO_APPLICATION_PROTOCOL
    call    qc_abandon
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; qc_open_control: our control stream opened and its opening written - the stream's type, then SETTINGS: the field
;   section's limit, then a reserved setting (identifier 0x1f * N + 0x21 for a random 32-bit N, far below 2^62; value
;   random too: a fixed one would let a server learn to skip only it; a draw that fails leaves the zeros: 0x21 = 0 is
;   still reserved, and the setting has no meaning to protect). The opening is made once and kept in the block, which the
;   core reads until it is acknowledged - a rejected 0-RTT's new control stream carries the same octets. Before the
;   handshake the stream opens only within the limits a 0-RTT session remembers (RFC 9000 7.4.1): the connect's sign
;   that its requests may go in 0-RTT.
;   In: rbx, r12; called with rsp 16-aligned. Out: eax 0, or -1 (no unidirectional stream now: nothing done). Keeps rbx,
;   rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
CN_SETTINGS         equ 0       ; httpasm_h3_setting[2]
CN_RANDOM           equ 32      ; the reserved setting's random octets (8)
CN_FRAME            equ 40      ; the return address + 40: aligned for the calls

global ha_h3c_open_control:function hidden
align 16
ha_h3c_open_control:
qc_open_control:
    sub     rsp, CN_FRAME
    lea     rdi, [r12 + h3c.conn]
    mov     esi, 1
    call    httpasm_quic_stream_open
    test    rax, rax
    js      .none
    mov     [r12 + h3c.control], rax
    cmp     dword [r12 + h3c.opening_length], 0
    jne     .write
    mov     qword [rsp + CN_SETTINGS + httpasm_h3_setting.id], HTTPASM_H3_SETTING_MAX_FIELD_SECTION_SIZE
    mov     qword [rsp + CN_SETTINGS + httpasm_h3_setting.value], QC_FIELD_SECTION
    mov     qword [rsp + CN_RANDOM], 0
    lea     rdi, [rsp + CN_RANDOM]
    mov     esi, 8
    call    httpasm_random
    mov     eax, [rsp + CN_RANDOM]
    imul    rax, rax, 0x1f
    add     rax, 0x21
    mov     [rsp + CN_SETTINGS + httpasm_h3_setting_size + httpasm_h3_setting.id], rax
    mov     eax, [rsp + CN_RANDOM + 4]
    mov     [rsp + CN_SETTINGS + httpasm_h3_setting_size + httpasm_h3_setting.value], rax
    mov     byte [r12 + h3c.opening], HTTPASM_H3_STREAM_CONTROL
    lea     rdi, [r12 + h3c.opening + 1]
    mov     esi, HC_OPENING - 1
    lea     rdx, [rsp + CN_SETTINGS]
    mov     ecx, 2
    call    httpasm_h3_write_settings       ; (two valid identifiers, values below 2^62: 23 octets, it cannot refuse)
    inc     eax                             ; and the stream's type before it
    mov     [r12 + h3c.opening_length], eax
.write:
    lea     rdi, [r12 + h3c.conn]
    mov     rsi, [r12 + h3c.control]
    lea     rdx, [r12 + h3c.opening]
    mov     ecx, [r12 + h3c.opening_length]
    xor     r8d, r8d                        ; never a FIN: the control stream lasts as long as the connection
    call    httpasm_quic_stream_write       ; (a fresh stream takes its first write)
    xor     eax, eax
    jmp     .out
.none:
    mov     eax, -1
.out:
    add     rsp, CN_FRAME
    ret

; -----------------------------------------------------------------------------
; qc_rejected: the server refused our 0-RTT (CONNECTED's EF_REJECTED): the core reset every stream - its numbering
;   included, the buffers written to them the caller's again (httpasm.h, EF_REJECTED) - so HTTP/3 starts over, as RFC 9001 4.6.2
;   asks of a client ("reset the state of all streams, including application state bound to those streams"): every
;   request block freed, the stream numbering back at 0, the server's unidirectional streams forgotten (none of theirs
;   was read: 1-RTT data comes after the handshake), the QPACK streams' tails emptied, our control stream to be opened
;   again (qc_connected does, with the same octets), and QC_REJECTED for the exchange in flight, which opens its
;   requests again in 1-RTT from the first (QC_PROGRESS ends its wait).
;   In: rbx, r12; called with rsp 16-aligned. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qc_rejected:
    sub     rsp, 8
.blocks:
    mov     rdi, [r12 + qclient.blocks]
    test    rdi, rdi
    jz      .state
    mov     rax, [rdi + QB_NEXT]
    mov     [r12 + qclient.blocks], rax
    call    qc_block_gone
    jmp     .blocks
.state:
    xor     eax, eax
    mov     [r12 + qclient.next_request], rax
    mov     [r12 + h3c.enc_tail_length], eax
    mov     [r12 + h3c.dec_tail_length], eax
    lea     rdi, [r12 + h3c.unis]
    mov     ecx, HC_UNIS * h3cuni_size / 8
    rep     stosq                           ; every slot free (id 0)
    mov     rax, -1
    mov     [r12 + h3c.control], rax
    mov     [r12 + h3c.peer_control], rax
    mov     [r12 + h3c.peer_encoder], rax
    mov     [r12 + h3c.peer_decoder], rax
    mov     [r12 + qclient.hq_stream], rax          ; (12c) the probe stream was reset with the others
    or      dword [r12 + h3c.flags], QC_REJECTED | QC_PROGRESS
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; qc_closed: the connection ended (CLOSED: a its code, flags HTTPASM_QUIC_EF_*). QC_ENDED; and unless our own failure
;   named the end first (.error set), the end as the client's -errno: the idle timeout -ETIMEDOUT; a stateless reset
;   -ECONNRESET; no version in common (or a Retry or Version Negotiation a client may not accept) -ECONNREFUSED; TLS's
;   alert (CRYPTO_ERROR + alert, RFC 9001 4.8) -(HTTPASM_ERROR_TLS_ALERT + alert [+ HTTPASM_ERROR_TLS_PEER for the
;   server's]) - and the saved session forgotten, as the TCP client forgets a fatally failed connection's (RFC 9846 6:
;   its PSKs "SHOULD be discarded"); (C5) its HTTP/3's close the code, -(HTTPASM_ERROR_CONNECTION_ENDED + it: H3_NO_ERROR after a
;   GOAWAY too); the server's close otherwise -ECONNRESET; our core's own close -EPROTO (the server broke QUIC's rules).
;   In: rbx, r12, r15 = the event; called with rsp 16-aligned. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
qc_closed:
    sub     rsp, 8
    or      dword [r12 + h3c.flags], QC_ENDED
    ; (Mutation testing's CL5 dropped this jne: the CLOSED's end would replace the one our failure named. Rare, as
    ; tests/coverage/unreachable.tsv's entry for it says: our failure ends every wait, so a CLOSED after it is read only
    ; when the server's CONNECTION_CLOSE came in the very receive that held the packet we failed on.)
    cmp     dword [r12 + qclient.error], 0
    jne     .out
    mov     ecx, [r15 + httpasm_quic_event.flags]
    mov     edx, -ETIMEDOUT
    test    ecx, HTTPASM_QUIC_EF_IDLE
    jnz     .set
    mov     edx, -ECONNRESET
    test    ecx, HTTPASM_QUIC_EF_RESET
    jnz     .set
    mov     edx, -ECONNREFUSED
    test    ecx, HTTPASM_QUIC_EF_REFUSED
    jnz     .set
    mov     rax, [r15 + httpasm_quic_event.a]
    test    ecx, HTTPASM_QUIC_EF_APPLICATION
    jnz     .application                    ; the server's application closed it (ours names its end before)
    sub     rax, HTTPASM_QUIC_CRYPTO_ERROR
    cmp     rax, 0xFF
    ja      .transport
    ; TLS failed: its alert's code, as httpasm_client_connect_tls reports one.
    lea     edx, [rax + HTTPASM_ERROR_TLS_ALERT]
    lea     eax, [rdx + HTTPASM_ERROR_TLS_PEER]
    test    ecx, HTTPASM_QUIC_EF_PEER
    cmovnz  edx, eax                        ; the server's alert: it refused something of ours
    neg     edx
    mov     [r12 + qclient.error], edx
    call    qc_drop_session
    jmp     .out
.application:
    CODE_ERROR rax, HTTPASM_ERROR_CONNECTION_ENDED
    mov     edx, eax
    jmp     .set
.transport:
    mov     edx, -ECONNRESET
    test    ecx, HTTPASM_QUIC_EF_PEER
    jnz     .set                            ; the server closed it
    mov     edx, -EPROTO                    ; our core closed it: the server broke QUIC's rules
.set:
    mov     [r12 + qclient.error], edx
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; qc_gone: the core answered -1 - the connection closed already (a CLOSED event told it, or will not) -: QC_ENDED, and
;   -ECONNRESET as its end unless one was named. In: r12. A leaf.
; -----------------------------------------------------------------------------
align 16
qc_gone:
    or      dword [r12 + h3c.flags], QC_ENDED
    cmp     dword [r12 + qclient.error], 0
    jne     .out
    mov     dword [r12 + qclient.error], -ECONNRESET
.out:
    ret

; -----------------------------------------------------------------------------
; qc_fail: a connection error of HTTP/3's or QPACK's (RFC 9114 8; RFC 9204 6): the connection closes with the code as
;   an application's error (CONNECTION_CLOSE 0x1d) - its frame goes with the next qc_flush -, QC_FAILED ends every wait
;   and every event after it but CLOSED, and its end is the code for the client's calls, -(HTTPASM_ERROR_PROTOCOL + it: unless one
;   was named: the first stands, as the core's first close does).
;   In: rbx, r12, edi = the code; called with rsp 16-aligned. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
qc_fail:
    sub     rsp, 8
    or      dword [r12 + h3c.flags], QC_FAILED
    cmp     dword [r12 + qclient.error], 0
    jne     .close
    mov     eax, edi
    CODE_ERROR rax, HTTPASM_ERROR_PROTOCOL
    mov     [r12 + qclient.error], eax
.close:
    mov     esi, edi
    lea     rdi, [r12 + h3c.conn]
    mov     edx, 1                          ; an application's error
    xor     ecx, ecx                        ; no reason phrase
    xor     r8d, r8d
    call    httpasm_quic_close              ; (-1 when closing already: the first close stands)
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; qc_abandon: the client gives the connection up on its own - nothing listens (an ICMP error: NO_ERROR, nobody is
;   there to tell), a protocol it does not speak (no_application_protocol's 0x0178: RFC9001-8.1-3#4, the server's
;   choice is a connection error of the client's), a socket it cannot read (INTERNAL_ERROR: the fault is ours): closed
;   with that transport code, QC_FAILED, and edi as its end (unless one was named).
;   In: rbx, r12, edi = the end, a -errno, esi = the QUIC transport error code; called with rsp 16-aligned. Keeps rbx,
;   rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qc_abandon:
    sub     rsp, 8
    or      dword [r12 + h3c.flags], QC_FAILED
    cmp     dword [r12 + qclient.error], 0
    jne     .close
    mov     [r12 + qclient.error], edi
.close:
    lea     rdi, [r12 + h3c.conn]
    xor     edx, edx                        ; a transport's close (esi: its code)
    xor     ecx, ecx
    xor     r8d, r8d
    call    httpasm_quic_close
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; qc_goodbye: the client is done with the connection while it is sound - a request that asked to close
;   (HTTPASM_REQUEST_CLOSE), a server's GOAWAY that leaves the next request unprocessed: closed with H3_NO_ERROR (RFC
;   9114 5.2), its CONNECTION_CLOSE flushed at once, and the client takes no more requests (client.open 0: -ENOTCONN).
;   In: rbx, r12; called with rsp 16-aligned. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qc_goodbye:
    sub     rsp, 8
    mov     dword [rbx + client.open], 0
    lea     rdi, [r12 + h3c.conn]
    mov     esi, HTTPASM_H3_NO_ERROR
    mov     edx, 1
    xor     ecx, ecx
    xor     r8d, r8d
    call    httpasm_quic_close
    call    qc_flush
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; qc_save_session: tickets came (SESSION: a of them): the newest saved as the client's session (httpasm_quic_session_
;   save: TLS's session with the server's transport parameters and version - what 0-RTT must remember), replacing the
;   one before, which is zeroed before it is freed (a secret). Saved now: the ticket's octets live in the datagram the
;   event came from, gone with the next receive (httpasm.h's footgun). The block's .out is the scratch - only qc_flush
;   writes it, and never while events are handled - zeroed after (a PSK), the whole of it when the save is refused (how
;   far it wrote is not said); a session past its 64 KiB is not saved. Memory it cannot get keeps the session before.
;   In: rbx, r12, r15 = the event; called with rsp 16-aligned. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
qc_save_session:
    push    r13
    push    r14
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    lea     rdi, [r12 + h3c.conn]
    mov     rsi, [r15 + httpasm_quic_event.a]
    dec     rsi                             ; the newest
    lea     rdx, [r12 + qclient.out]
    mov     ecx, QC_OUT
    call    httpasm_quic_session_save
    mov     r13, rax
    test    rax, rax
    jg      .saved
    mov     r13d, QC_OUT
    jmp     .wipe
.saved:
    mov     rdi, rax
    call    malloc wrt ..plt
    test    rax, rax
    jz      .wipe
    mov     r14, rax
    mov     rdi, rax
    lea     rsi, [r12 + qclient.out]
    mov     rcx, r13
    rep     movsb
    ; (Mutation testing's S2 dropped this call: the session before would leak. Rare to meet: a session is saved per
    ; SESSION event, the core gives one a receive (a call's latest), and a server sends its tickets together right
    ; after the handshake - eight of ours fit one packet (the client fuzzer's refusing server sends eight) - so a second
    ; save on one connection takes a server that issues a ticket later in it, which TLS 1.3 allows (RFC 8446 4.6.1) and
    ; no server here does.)
    call    qc_drop_session                 ; the one before: zeroed, then freed
    mov     [rbx + client.session], r14
    mov     [rbx + client.session_length], r13
.wipe:
    lea     rdi, [r12 + qclient.out]
    xor     eax, eax
    mov     rcx, r13
    rep     stosb
    add     rsp, 8
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; qc_drop_session: the client's saved session forgotten - zeroed (the resumption PSK) before free sees it, and none
;   left: httpasm_client_session answers 0. In: rbx = the client; called with rsp 16-aligned. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qc_drop_session:
    mov     rdi, [rbx + client.session]
    test    rdi, rdi
    jz      .none
    mov     rcx, [rbx + client.session_length]
    xor     eax, eax
    rep     stosb
    mov     rdi, [rbx + client.session]
    sub     rsp, 8                          ; (the return address and 8: aligned for free)
    call    free wrt ..plt
    add     rsp, 8
    mov     qword [rbx + client.session], 0
    mov     qword [rbx + client.session_length], 0
.none:
    ret

; =============================================================================
; The server's unidirectional streams
; (M5's client, C4a: the upstream client's too - uh3.asm -, whose block holds the same part, struc h3c. Every routine here
; and qc_open_control take r12 = that part and leave rbx to its owner; what an error does is .fail's: qc_fail here.)
; =============================================================================

; -----------------------------------------------------------------------------
; qc_uni_find: the slot of the server's unidirectional stream rdi, or 0 when none holds it (rdi 0: the first free
;   slot - no stream of the server's is 0). In: r12, rdi. Out: rax. A leaf: clobbers rcx.
; -----------------------------------------------------------------------------
align 16
qc_uni_find:
    lea     rax, [r12 + h3c.unis]
    lea     rcx, [rax + HC_UNIS * h3cuni_size]
.next:
    cmp     [rax + h3cuni.id], rdi
    je      .out
    add     rax, h3cuni_size
    cmp     rax, rcx
    jb      .next
    xor     eax, eax
.out:
    ret

; -----------------------------------------------------------------------------
; qc_uni_data: octets on one of the server's unidirectional streams (a STREAM event): a new stream takes a free slot
;   and a reader (its first event), and its octets go through the reader - the type first (RFC 9114 6.2; qc_uni_type),
;   then the control stream's frames and settings (SETTINGS' values kept, its end handing the QPACK ones to our encoder;
;   GOAWAY), or a QPACK stream's instructions (qc_qpack_input) - and its FIN is judged: a critical stream's is a
;   connection error (the reader's H3_CLOSED_CRITICAL_STREAM), any other's frees the slot. A reader's error is a
;   connection error. The slots never run out: the server may open HC_UNIS unidirectional streams at once (our
;   initial_max_streams_uni, raised only as they end), and each holds a slot only while it lives.
;   GOAWAY (RFC 9114 5.2): its ID never rises (H3_ID_ERROR), and every request in flight at or past it will not be
;   processed - each fails at once with -EAGAIN (safe to retry, on another connection; qc_goaway_slots).
;   In: rbx, r12, r15 = the event; called with rsp 16-aligned. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
global ha_h3c_uni_data:function hidden
align 16
ha_h3c_uni_data:
qc_uni_data:
    push    rbp
    push    r13
    push    r14                             ; three pushes: aligned for the calls
    mov     rdi, [r15 + httpasm_quic_event.a]
    call    qc_uni_find
    test    rax, rax
    jnz     .known
    xor     edi, edi
    call    qc_uni_find                     ; a new stream: the first free slot
    test    rax, rax
    jz      .no_slot
    mov     r13, rax
    mov     rcx, [r15 + httpasm_quic_event.a]
    mov     [r13 + h3cuni.id], rcx
    mov     qword [r13 + h3cuni.type], -1
    lea     rdi, [r13 + h3cuni.reader]
    mov     esi, HTTPASM_H3_READ_UNI | HTTPASM_H3_READ_FROM_SERVER
    call    httpasm_h3_reader_init
    jmp     .input
.known:
    mov     r13, rax
.input:
    mov     r14, [r15 + httpasm_quic_event.data]
    mov     rbp, [r15 + httpasm_quic_event.length]
.read:
    lea     rdi, [r13 + h3cuni.reader]
    mov     rsi, r14
    mov     rdx, rbp
    lea     rcx, [r12 + h3c.h3event]
    call    httpasm_h3_read
    test    rax, rax
    js      .error
    add     r14, rax
    sub     rbp, rax
    mov     eax, [r12 + h3c.h3event + httpasm_h3_event.event]
    cmp     eax, HTTPASM_H3_EVENT_NONE
    je      .taken
    cmp     eax, HTTPASM_H3_EVENT_PAYLOAD
    je      .payload
    cmp     eax, HTTPASM_H3_EVENT_SETTING
    je      .setting
    cmp     eax, HTTPASM_H3_EVENT_FRAME
    je      .frame
    cmp     eax, HTTPASM_H3_EVENT_STREAM
    je      .type
    ; END: the control stream's SETTINGS whole (its one frame with an end here). Our encoder takes the QPACK settings:
    ; it uses the static table alone, so they bound nothing it does; once - the reader refuses a second SETTINGS.
    mov     rdi, [r12 + h3c.encoder]
    mov     rsi, [r12 + h3c.peer_table]
    mov     rdx, [r12 + h3c.peer_blocked]
    call    httpasm_qpack_encoder_settings
    or      dword [r12 + h3c.flags], HC_SETTLED     ; (C4e: for uh3.asm)
    jmp     .read
.type:
    mov     rsi, [r12 + h3c.h3event + httpasm_h3_event.type]
    call    qc_uni_type
    test    eax, eax
    jnz     .out                            ; stopped and forgotten: the rest is dropped
    jmp     .judged
.payload:
    mov     rsi, [r12 + h3c.h3event + httpasm_h3_event.data]
    mov     rdx, [r12 + h3c.h3event + httpasm_h3_event.size]
    xor     edi, edi                        ; the encoder stream's: our decoder takes them
    cmp     qword [r13 + h3cuni.type], HTTPASM_H3_STREAM_QPACK_ENCODER
    je      .qpack
    mov     edi, 1                          ; the decoder stream's: our encoder does
.qpack:
    call    qc_qpack_input
    jmp     .judged
.setting:
    mov     rdi, [r12 + h3c.h3event + httpasm_h3_event.id]
    mov     rsi, [r12 + h3c.h3event + httpasm_h3_event.value]
    cmp     rdi, HTTPASM_H3_SETTING_QPACK_MAX_TABLE_CAPACITY
    je      .table
    cmp     rdi, HTTPASM_H3_SETTING_MAX_FIELD_SECTION_SIZE
    je      .limit
    mov     [r12 + h3c.peer_blocked], rsi   ; HTTPASM_H3_SETTING_QPACK_BLOCKED_STREAMS (the reader reports three)
    jmp     .read
.table:
    mov     [r12 + h3c.peer_table], rsi
    jmp     .read
.limit:
    mov     [r12 + h3c.peer_field_limit], rsi
    or      dword [r12 + h3c.flags], HC_LIMITED     ; (C4e: for uh3.asm)
    jmp     .read
.frame:
    mov     rsi, [r12 + h3c.h3event + httpasm_h3_event.value]
    mov     rax, [r12 + h3c.h3event + httpasm_h3_event.type]
    cmp     rax, HTTPASM_H3_FRAME_GOAWAY
    je      .goaway
    cmp     rax, HTTPASM_H3_FRAME_SETTINGS
    je      .read                           ; its settings follow
    ; CANCEL_PUSH (the reader reports no other frame here: MAX_PUSH_ID from a server it refuses itself): we never sent
    ; MAX_PUSH_ID, so no push ID is within ours (RFC 9114 7.2.3).
    jmp     .id_error
.goaway:
    cmp     rsi, [r12 + h3c.goaway]
    ja      .id_error                       ; rising (RFC 9114 5.2)
    mov     [r12 + h3c.goaway], rsi
    call    [r12 + h3c.away]                ; the requests in flight at or past it
    jmp     .read
.judged:
    ; After a connection error nothing on these streams matters: the closing connection never uses their state again.
    ; (Mutation testing's U12 read on regardless: the stream's later instructions and frames then change only that
    ; unused state - a second failure names nothing, the first end standing - so it is equivalent; the stop is kept as
    ; it saves the work.)
    test    dword [r12 + h3c.flags], QC_FAILED
    jz      .read
    jmp     .out
.taken:
    test    dword [r15 + httpasm_quic_event.flags], HTTPASM_QUIC_EF_FIN
    jz      .out
    lea     rdi, [r13 + h3cuni.reader]
    call    httpasm_h3_reader_end
    test    eax, eax
    jnz     .error
    mov     qword [r13 + h3cuni.id], 0       ; ended cleanly: the slot is free
    jmp     .out
.no_slot:
    mov     edi, HTTPASM_H3_INTERNAL_ERROR
    call    [r12 + h3c.fail]
    jmp     .out
.id_error:
    mov     edi, HTTPASM_H3_ID_ERROR
    call    [r12 + h3c.fail]
    jmp     .out
.error:
    neg     eax                             ; the reader's -code: the code
    mov     edi, eax
    call    [r12 + h3c.fail]
.out:
    pop     r14
    pop     r13
    pop     rbp
    ret

; -----------------------------------------------------------------------------
; qc_uni_type: one of the server's unidirectional streams said its type. The control stream and each QPACK stream may
;   come once (a second: H3_STREAM_CREATION_ERROR, RFC 9114 6.2.1, RFC 9204 4.2); a push stream is H3_ID_ERROR (no
;   MAX_PUSH_ID of ours allowed one: RFC 9114 4.6); any other type - unknown or reserved (6.2.3) - is no error: its
;   reading is stopped with H3_STREAM_CREATION_ERROR (6.2-7) and the slot freed.
;   In: rbx, r12, r13 = the slot, rsi = the type; called with rsp 8 below 16-aligned. Out: eax 1 when the stream was
;   stopped and forgotten, else 0. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qc_uni_type:
    sub     rsp, 8
    mov     [r13 + h3cuni.type], rsi
    lea     rax, [r12 + h3c.peer_control]
    cmp     rsi, HTTPASM_H3_STREAM_CONTROL
    je      .critical
    lea     rax, [r12 + h3c.peer_encoder]
    cmp     rsi, HTTPASM_H3_STREAM_QPACK_ENCODER
    je      .critical
    lea     rax, [r12 + h3c.peer_decoder]
    cmp     rsi, HTTPASM_H3_STREAM_QPACK_DECODER
    je      .critical
    cmp     rsi, HTTPASM_H3_STREAM_PUSH
    je      .push
    lea     rdi, [r12 + h3c.conn]
    mov     rsi, [r13 + h3cuni.id]
    mov     edx, HTTPASM_H3_STREAM_CREATION_ERROR
    call    httpasm_quic_stream_stop
    mov     qword [r13 + h3cuni.id], 0
    mov     eax, 1
    jmp     .out
.critical:
    cmp     qword [rax], -1
    jne     .second
    mov     rcx, [r13 + h3cuni.id]
    mov     [rax], rcx
    xor     eax, eax
    jmp     .out
.second:
    mov     edi, HTTPASM_H3_STREAM_CREATION_ERROR
    call    [r12 + h3c.fail]
    xor     eax, eax
    jmp     .out
.push:
    mov     edi, HTTPASM_H3_ID_ERROR
    call    [r12 + h3c.fail]
    xor     eax, eax
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; qc_uni_reset: the server reset one of its unidirectional streams. A critical stream's reset is a connection error
;   (H3_CLOSED_CRITICAL_STREAM: RFC 9114 6.2.1, RFC 9204 4.2); any other's - one whose type had not come yet included -
;   frees the slot; one this side never saw an octet of holds none.
;   In: rbx, r12, r15 = the event; called with rsp 16-aligned. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
global ha_h3c_uni_reset:function hidden
align 16
ha_h3c_uni_reset:
qc_uni_reset:
    mov     rdi, [r15 + httpasm_quic_event.a]
    call    qc_uni_find
    test    rax, rax
    jz      .out
    ; A critical type: control (0), or QPACK's (2, 3) - a push stream (1) failed the connection when it said its type,
    ; and a stream of another type was stopped and forgotten then; -1, no type yet, is past them all unsigned.
    cmp     qword [rax + h3cuni.type], HTTPASM_H3_STREAM_QPACK_DECODER
    ja      .free
    mov     edi, HTTPASM_H3_CLOSED_CRITICAL_STREAM
    jmp     [r12 + h3c.fail]                ; (a tail call)
.free:
    mov     qword [rax + h3cuni.id], 0
.out:
    ret

; -----------------------------------------------------------------------------
; qc_qpack_input: octets of one of the server's QPACK streams, through that stream's tail: appended to it as room
;   allows, its whole instructions applied - the encoder stream's by our decoder (httpasm_qpack_decoder_feed: at a
;   table of 0 octets it takes a Set Dynamic Table Capacity of 0 and refuses everything else), the decoder stream's by
;   our encoder (httpasm_qpack_encoder_feed: with the static table alone, a Section Acknowledgment or an Insert Count
;   Increment is refused, a Stream Cancellation taken) - and an instruction not yet whole kept for what follows it. A
;   refusal is a connection error (QPACK_ENCODER_STREAM_ERROR, QPACK_DECODER_STREAM_ERROR: RFC 9204 4.2). The tail
;   never fills without an instruction taken - ours refuse one longer than 30 octets (the decoder at capacity 0) or 10
;   (the encoder's integers) before it is whole -, so a full tail the codec took nothing from is refused as well.
;   In: rbx, r12, edi = 0 (the encoder stream) or 1 (the decoder stream), rsi = the octets, rdx = their count (above 0);
;   called with rsp 16-aligned. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qc_qpack_input:
    push    rbp
    push    r13
    push    r14
    push    r15
    sub     rsp, 8                          ; four pushes + 8: aligned for the calls
    mov     ebp, edi
    mov     r14, rsi
    mov     r15, rdx
    lea     r13, [r12 + h3c.enc_tail]
    test    ebp, ebp
    jz      .round
    lea     r13, [r12 + h3c.dec_tail]
.round:
    ; As many of the new octets as the tail has room for.
    mov     eax, [r12 + h3c.enc_tail_length]
    test    ebp, ebp
    jz      .length
    mov     eax, [r12 + h3c.dec_tail_length]
.length:
    mov     ecx, HC_TAIL
    sub     ecx, eax
    cmp     rcx, r15
    jbe     .room
    mov     rcx, r15
.room:
    lea     rdi, [r13 + rax]
    mov     rsi, r14
    add     r14, rcx
    sub     r15, rcx
    add     eax, ecx
    mov     edx, eax                        ; the tail's octets now
    COPY_OCTETS
    mov     [rsp], edx
    ; The codec takes every whole instruction.
    mov     rsi, r13
    test    ebp, ebp
    jnz     .encoder
    mov     [r12 + h3c.enc_tail_length], edx
    mov     rdi, [r12 + h3c.decoder]
    call    httpasm_qpack_decoder_feed
    jmp     .fed
.encoder:
    mov     [r12 + h3c.dec_tail_length], edx
    mov     rdi, [r12 + h3c.encoder]
    call    httpasm_qpack_encoder_feed
.fed:
    test    rax, rax
    js      .refused
    mov     ecx, [rsp]                      ; the tail's octets
    jnz     .taken
    cmp     ecx, HC_TAIL
    je      .refused                        ; full, and no instruction whole in it: none is that long
.taken:
    ; The octets taken leave the tail; the rest moves to its start (a forward copy down: safe over the overlap).
    sub     ecx, eax
    test    ebp, ebp
    jnz     .decoder_tail
    mov     [r12 + h3c.enc_tail_length], ecx
    jmp     .move
.decoder_tail:
    mov     [r12 + h3c.dec_tail_length], ecx
.move:
    mov     rdi, r13
    lea     rsi, [r13 + rax]
    COPY_OCTETS
    test    r15, r15
    jnz     .round
    jmp     .out
.refused:
    mov     edi, QPACK_ENCODER_STREAM_ERROR
    mov     eax, QPACK_DECODER_STREAM_ERROR
    test    ebp, ebp
    cmovnz  edi, eax
    call    [r12 + h3c.fail]
.out:
    add     rsp, 8
    pop     r15
    pop     r14
    pop     r13
    pop     rbp
    ret

; =============================================================================
; The requests
; =============================================================================

; -----------------------------------------------------------------------------
; ha_qc_send: httpasm_client_send for a QUIC client (client.asm hands it over with the same arguments): an exchange of
;   one request and its body (qc_exchange), its answer the call's.
;   In: rdi = the client, rsi = the request, rdx = the body, rcx = its length, r8 = the response. Out: eax as
;   qc_exchange's. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_qc_send:function hidden (ha_qc_send.end - ha_qc_send)
align 16
ha_qc_send:
    mov     r9, r8                          ; the responses: this one
    mov     r8, rcx                         ; the body's length
    mov     rcx, rdx                        ; the body
    mov     edx, 1                          ; one request
    jmp     qc_exchange                     ; (a tail call: rdi and rsi as they came)
.end:

; -----------------------------------------------------------------------------
; int httpasm_client_send_many(httpasm_client *client, const httpasm_request *requests, size_t count,
;                              httpasm_client_response *responses)
;   (M4 step 9b) HTTP/3's concurrent requests: every request at once, one stream each, as the server's limits allow
;   (MAX_STREAMS: the rest open as earlier ones end), and the call returns once every one settled - its answer whole, or
;   its failure - or the time ends (httpasm_client_limit's total_ms: the whole call's; the connect's timeout_ms without a
;   datagram). Every request goes without content (the approved call carries none: a request with a body is
;   httpasm_client_send's; POST, PUT and PATCH go with content-length 0, and whatever has HTTPASM_REQUEST_CONTENT_LENGTH, as HTTP/1.1's framing has it). Each response is
;   what httpasm_client_send would have filled, its .result that call's answer for this request alone; the call returns
;   0 when every one was answered, else the first failure's answer in the requests' order. count 0 returns 0 and reads
;   nothing. Every pointer stays valid until the next call on the client.
;   In: rdi = the client (NULL: -EINVAL), rsi = the requests, rdx = their count, rcx = the responses (count of each).
;   Out: eax = 0, a request's failure, or -EINVAL / -EOPNOTSUPP (a client of HTTP/1.1: no streams to send them on).
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
EOPNOTSUPP          equ 95

global httpasm_client_send_many:function (httpasm_client_send_many.end - httpasm_client_send_many)
align 16
httpasm_client_send_many:
    mov     eax, -EINVAL
    test    rdi, rdi
    jz      .out
    mov     eax, -EOPNOTSUPP
    cmp     qword [rdi + client.quic], 0
    je      .out
    mov     r9, rcx                         ; the responses
    xor     ecx, ecx                        ; no body
    xor     r8d, r8d
    jmp     qc_exchange                     ; (a tail call: rdi, rsi, rdx as they came)
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_client_update_keys(httpasm_client *client)
;   (M4 step 12c) A QUIC client's key update (RFC 9001 6): from its next packet on the connection sends under the next
;   generation of 1-RTT keys, its Key Phase bit flipped, and the server answers in kind - what the QUIC interop runner's
;   keyupdate case asks of a client early in its transfer. The core refuses an update until the handshake is confirmed
;   (the server's HANDSHAKE_DONE, a round trip after the connect returned) and while an earlier update settles (no
;   packet of its generation acknowledged yet, or within three PTOs of the one that was: httpasm_quic_update_keys);
;   meanwhile the call runs the connection in rounds of UK_ROUND_US - taking what comes and sending what is owed,
;   nothing of its own - for up to the connect's timeout_ms (UK_DEFAULT_MS when that was 0). The update itself sends
;   nothing: the next call's packets carry it.
;   In: rdi = the client. Out: eax = 0; -EINVAL (NULL); -EOPNOTSUPP (not a QUIC client: TLS 1.3's KeyUpdate over TCP
;   is not this call's); -ENOTCONN (the connection was over before the call); the connection's end, as the client's
;   -errno (it ended while waiting: later calls then answer -ENOTCONN); -ETIMEDOUT (no update possible in time - a
;   second update with nothing sent since the first stays refused); poll's own -errno. Keeps rbx, rbp, r12-r15.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
UK_ROUND_US         equ 10000       ; a round's wait (10 ms): a loopback's round trip is far less, a WAN's a few rounds
UK_DEFAULT_MS       equ 1000        ; the wait at most when the connect's timeout_ms was 0

global httpasm_client_update_keys:function (httpasm_client_update_keys.end - httpasm_client_update_keys)
align 16
httpasm_client_update_keys:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     eax, -EINVAL
    test    rdi, rdi
    jz      .out
    mov     rbx, rdi
    mov     eax, -EOPNOTSUPP
    mov     r12, [rbx + client.quic]
    test    r12, r12
    jz      .out
    mov     eax, -ENOTCONN
    cmp     dword [rbx + client.open], 0
    je      .out
    ; The end: timeout_ms from now (UK_DEFAULT_MS without one).
    call    qc_clock_us
    mov     ecx, [rbx + client.timeout]
    test    ecx, ecx
    jnz     .bounded
    mov     ecx, UK_DEFAULT_MS
.bounded:
    imul    rcx, rcx, 1000
    lea     r13, [rax + rcx]
.try:
    call    qc_clock_us
    lea     rdi, [r12 + h3c.conn]
    mov     rsi, rax
    call    httpasm_quic_update_keys
    test    eax, eax
    jz      .out                            ; updated: the next packets carry it
    ; Refused - timing, not failure: a round of the connection, then the update again, until the end.
    call    qc_clock_us
    cmp     rax, r13
    jae     .timed_out
    lea     rsi, [rax + UK_ROUND_US]
    cmp     rsi, r13
    cmova   rsi, r13                        ; (a round never runs past the end)
    xor     edi, edi                        ; no flag of ours ends it early: its time does (or the connection's end)
    call    qc_run
    cmp     eax, -ETIMEDOUT
    je      .round_done
    test    eax, eax
    jnz     .out                            ; poll's own failure
.round_done:
    test    dword [r12 + h3c.flags], QC_OVER
    jz      .try
    ; The connection ended meanwhile: the client takes no more (as an exchange's end leaves it), and the end is the
    ; answer.
    mov     dword [rbx + client.open], 0
    mov     eax, [r12 + qclient.error]
    test    eax, eax
    jnz     .out
    mov     eax, -ENOTCONN
    jmp     .out
.timed_out:
    mov     eax, -ETIMEDOUT
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; qc_exchange: count requests on the connection, each opened on a stream of its own (qc_open, in order: the call's k-th
;   stream is slot k) as the server's limits and ours allow, each response read as it comes (qc_events' handlers), until
;   every request settled. First the last exchange's answers go (qc_release: their pointers were valid until this call),
;   then what came while the client was idle is taken - one round that waits for nothing: a server that closed shows
;   now (every request answers -ENOTCONN, nothing sent, safe to retry - but on a connection that never carried a request,
;   where the end is the handshake's last word and keeps its code, a TLS alert's say),
;   and a GOAWAY leaves every request at or past its ID unsent (-ENOTCONN, the connection closed with H3_NO_ERROR: the
;   server takes no more). When nothing more can open, the wait is for progress (QC_PROGRESS: a request settled, a
;   stream freed) within the exchange's time; past it every open request is cancelled (H3_REQUEST_CANCELLED) and every
;   one unopened fails unsent, all answering -ETIMEDOUT (or poll's own error). The connection's end settles every open
;   request with its error, every unopened one with -ENOTCONN, and closes the client. A request that asked to close
;   (HTTPASM_REQUEST_CLOSE) closes the connection after the exchange, as HTTP/1.1's.
;   In: rdi = the client, rsi = the requests, rdx = their count, rcx = the body (0: none; count 1 alone gives one), r8 =
;   its length, r9 = the responses. Out: eax = 0 when every request was answered, else the first failure's .result in
;   the requests' order. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
EX_DEADLINE         equ 0       ; the exchange's end (us; -1: none)
EX_RESPONSES        equ 8       ; the caller's responses
EX_COUNT            equ 16      ; the requests
EX_NEXT             equ 24      ; the next request to open (its index)
EX_FRAME            equ 40      ; six pushes + 40 + the return address: aligned
    times -(EX_FRAME % 16 != 8) db 0    ; (48 + 8 + EX_FRAME a multiple of 16: the calls aligned)

align 16
qc_exchange:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, EX_FRAME
    mov     rbx, rdi
    mov     r12, [rbx + client.quic]
    mov     r13, rsi                        ; the requests
    mov     [rsp + EX_COUNT], rdx
    mov     r14, rcx                        ; the body
    mov     r15, r8                         ; its length
    mov     [rsp + EX_RESPONSES], r9
    mov     qword [rsp + EX_NEXT], 0
    call    qc_release
    mov     ebp, -ENOTCONN
    cmp     dword [rbx + client.open], 0
    je      .unopened                       ; every request answers it, nothing sent
    xor     eax, eax
    cmp     qword [rsp + EX_COUNT], 0
    je      .out
    ; httpasm_client_limit's total: the exchange's end on the connection's clock (-1: none).
    mov     qword [rsp + EX_DEADLINE], -1
    cmp     dword [rbx + client.total], 0
    je      .no_deadline
    call    qc_clock_us
    mov     ecx, [rbx + client.total]
    imul    rcx, rcx, 1000
    add     rax, rcx
    mov     [rsp + EX_DEADLINE], rax
.no_deadline:
    ; What came while idle (the -ETIMEDOUT that ends the round is its end, no failure). (9c) A 0-RTT the server refused
    ; in it asks nothing more of this exchange: no request opened yet, and the slots' numbering starts after it. (9c)
    ; Before the handshake completed (a 0-RTT connect's first call) there is no round: no close or GOAWAY of the
    ; server's can have come yet, and the safe requests go out in 0-RTT before anything is read - a round first would
    ; take the server's handshake and send them in 1-RTT, 0-RTT's time lost.
    test    dword [r12 + h3c.flags], QC_CONNECTED
    jz      .slots
    xor     edi, edi
    xor     esi, esi
    call    qc_run
    and     dword [r12 + h3c.flags], ~QC_REJECTED
    test    dword [r12 + h3c.flags], QC_OVER
    jnz     .connection_over
.slots:
    ; The slots: one a request at most.
    mov     rdi, [rsp + EX_COUNT]
    mov     esi, qcslot_size
    call    calloc wrt ..plt
    mov     ebp, -ENOMEM
    test    rax, rax
    jz      .unopened
    mov     [r12 + qclient.slots], rax
    mov     rax, [r12 + qclient.next_request]
    mov     [r12 + qclient.first_stream], rax
.round:
    mov     rax, [rsp + EX_NEXT]
    cmp     rax, [rsp + EX_COUNT]
    jae     .all_opened
    ; A GOAWAY takes no request from here on (RFC 9114 5.2): the rest go unsent and the connection closes.
    mov     rcx, [r12 + qclient.next_request]
    cmp     rcx, [r12 + h3c.goaway]
    jae     .goaway
    imul    rsi, rax, httpasm_request_size
    add     rsi, r13
    imul    rdx, rax, httpasm_client_response_size
    add     rdx, [rsp + EX_RESPONSES]
    mov     rcx, r14
    mov     r8, r15
    test    dword [r12 + h3c.flags], QC_HQ
    jnz     .open_hq
    call    qc_open
    jmp     .opened
.open_hq:
    call    qc_open_hq                      ; (12c) HTTP/0.9's one line (the same answers as qc_open's)
.opened:
    test    eax, eax
    js      .wait                           ; no stream now: progress first
    inc     qword [rsp + EX_NEXT]
    jmp     .round
.all_opened:
    cmp     qword [r12 + qclient.unsettled], 0
    je      .done
.wait:
    and     dword [r12 + h3c.flags], ~QC_PROGRESS
    mov     edi, QC_PROGRESS
    mov     rsi, [rsp + EX_DEADLINE]
    call    qc_run
    test    eax, eax
    jnz     .expired
    test    dword [r12 + h3c.flags], QC_OVER
    jnz     .connection_over
    test    dword [r12 + h3c.flags], QC_REJECTED
    jz      .round
    ; (9c) The server refused our 0-RTT (RFC 9001 4.6.2): the requests sent in it are gone with their streams, the
    ; numbering back at 0 (qc_rejected) - every one opens again, in 1-RTT, from the first.
    and     dword [r12 + h3c.flags], ~QC_REJECTED
    mov     rdi, [rsp + EX_COUNT]
    call    qc_restart
    mov     qword [rsp + EX_NEXT], 0
    jmp     .round
.goaway:
    ; Past the GOAWAY's ID the server takes nothing (RFC 9114 5.2): every request not opened goes unsent (-ENOTCONN:
    ; safe to retry on a new connection), those in flight below it are waited for, and the connection closes at the end.
    mov     ebp, -ENOTCONN
    call    .fail_unopened
    jmp     .all_opened
.expired:
    ; The time ran out (or poll failed): every request still open cancelled, every one unopened unsent.
    mov     ebp, eax
    mov     r15, [r12 + qclient.slots]
    mov     r14, [r12 + qclient.slot_count]
.cancel:
    test    r14, r14
    jz      .unopened
    cmp     dword [r15 + qcslot.settled], 0
    jne     .cancelled
    mov     rdi, r15
    mov     esi, ebp
    mov     edx, HTTPASM_H3_REQUEST_CANCELLED
    call    qc_slot_fail
.cancelled:
    add     r15, qcslot_size
    dec     r14
    jmp     .cancel
.connection_over:
    ; The connection's end answers every request that was open; the client takes no more.
    mov     dword [rbx + client.open], 0
    mov     ebp, [r12 + qclient.error]
    mov     r15, [r12 + qclient.slots]
    mov     r14, [r12 + qclient.slot_count]
.over:
    test    r14, r14
    jz      .never_sent
    cmp     dword [r15 + qcslot.settled], 0
    jne     .over_next
    mov     rdi, r15
    mov     esi, ebp
    call    qc_slot_settle                  ; (no stream to stop or reset: nothing more is sent)
.over_next:
    add     r15, qcslot_size
    dec     r14
    jmp     .over
.never_sent:
    ; What was not opened went nowhere, whatever ended the connection: a new one may have it. But where none ever was, the
    ; end is the server's answer to the handshake (it refuses the client's certificate, say), which a new connection would
    ; only hear again: its code is told.
    cmp     qword [r12 + qclient.next_request], 0
    je      .unopened
    mov     ebp, -ENOTCONN
.unopened:
    call    .fail_unopened
.done:
    ; What the exchange's end queued goes now, not at the next call: a cancelled request's STOP_SENDING and
    ; RESET_STREAM (the server would go on working on it meanwhile), acknowledgments due. (A connection over sends nothing.)
    call    qc_flush
    ; The connection closes after the exchange when a request asked it to, or a GOAWAY left the next request
    ; unprocessed (the server takes no more: closing says we are done too, H3_NO_ERROR).
    cmp     dword [rbx + client.open], 0
    je      .answer
    mov     rax, [r12 + qclient.next_request]
    cmp     rax, [r12 + h3c.goaway]
    jae     .close
    xor     ecx, ecx
.close_asked:
    cmp     rcx, [rsp + EX_COUNT]
    jae     .answer
    imul    rax, rcx, httpasm_request_size
    inc     rcx
    test    dword [r13 + rax + httpasm_request.flags], HTTPASM_REQUEST_CLOSE
    jz      .close_asked
.close:
    call    qc_goodbye
.answer:
    ; The call's answer: the first failure in the requests' order, else 0.
    mov     rdx, [rsp + EX_RESPONSES]
    mov     rcx, [rsp + EX_COUNT]
    xor     eax, eax
.first:
    test    rcx, rcx
    jz      .out
    mov     eax, [rdx + httpasm_client_response.result]
    test    eax, eax
    jnz     .out
    add     rdx, httpasm_client_response_size
    dec     rcx
    jmp     .first
.out:
    add     rsp, EX_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
; .fail_unopened: every request from EX_NEXT on answers ebp, unsent, and EX_NEXT reaches the count. A local leaf (rsp 8
; below qc_exchange's frame). Clobbers rax, rdx.
.fail_unopened:
    mov     rax, [rsp + 8 + EX_NEXT]
    cmp     rax, [rsp + 8 + EX_COUNT]
    jae     .unopened_done
    imul    rdx, rax, httpasm_client_response_size
    add     rdx, [rsp + 8 + EX_RESPONSES]
    mov     [rdx + httpasm_client_response.result], ebp
    inc     qword [rsp + 8 + EX_NEXT]
    jmp     .fail_unopened
.unopened_done:
    ret

; -----------------------------------------------------------------------------
; qc_open: one request of an exchange opened - its HEADERS (:method; :scheme, the request's or https: HTTP/3 is secured,
;   RFC 9114 3.1; :authority, the request's or the connect's server_name; :path; content-length when there is a body or
;   the method defines content - POST, PUT and PATCH get 0, RFC9110-8.6-5#1, as HTTP/1.1's client frames them; expect:
;   100-continue when asked (the body goes at once anyway: RFC 9110 10.1.1's MAY); then the caller's fields, names
;   lower-cased, RFC9114-4.2-2#1, flags kept) held to the caller's field rules (ha_check_fields: HTTP/1.1's writer's -
;   none of the fields the client owns), to the server's field section limit (RFC 9114 4.2.2) and to HTTP/3's own request
;   rules (httpasm_h3_request: the server's - an https request without an authority is H2_MISSING), then a stream, the
;   block (HEADERS QPACK-encoded against the static table, DATA with the body copied, the FIN) written once and listed
;   until its FIN is acknowledged (.blocks), and the next slot taken with its reader made ready. A request the rules
;   refuse settles unsent (its response's result -(HTTPASM_ERROR_RULE + rule)); one whose block finds no memory settles
;   -ENOMEM, its stream reset (the slot still taken: stream first_stream + 4k is slot k).
;   In: rbx, r12, rsi = the request, rdx = its response, rcx = the body (0: none), r8 = its length; called with rsp
;   16-aligned. Out: eax = 0 (opened, or settled), -1 (no stream now - the server's MAX_STREAMS, or our slots: nothing
;   done). Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
OP_VIEW             equ 0       ; httpasm_request (96): the request as httpasm_h3_request reads it
OP_DIGITS           equ 96      ; content-length's digits (24: written backwards from OP_DIGITS + 24)
OP_HEAD             equ 120     ; HEADERS' head, made here first (16)
OP_BLOCK            equ 136     ; the block
OP_SECTION          equ 144     ; the encoder's bound, then the section's octets
OP_SIZE             equ 152     ; the field section's size as RFC 9114 4.2.2 counts it: name + value + 32 a field
OP_RESPONSE         equ 160     ; the response
OP_ITEMS            equ 168     ; the list's records
OP_NAMES            equ 176     ; where the next lower-cased name goes
OP_START            equ 184     ; the write's first octet
OP_FIELD            equ 192     ; the caller's next field
OP_METHOD           equ 200     ; the request's HTTPASM_METHOD_*
OP_FRAME            equ 216     ; six pushes + 216 + the return address: aligned
    times -(OP_FRAME % 16 != 8) db 0

align 16
qc_open:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, OP_FRAME
    mov     r13, rsi                        ; the request
    mov     [rsp + OP_RESPONSE], rdx
    mov     r14, rcx                        ; the body
    mov     r15, r8                         ; its length
    ; The caller's fields, held to the request writer's rules.
    mov     rdi, [r13 + httpasm_request.fields]
    mov     esi, [r13 + httpasm_request.field_count]
    mov     edx, HA_CHECK_REQUEST
    call    ha_check_fields
    test    eax, eax
    jnz     .caller_rule
    ; Room in wbuf: the records (the caller's and six of ours at most), then the names' copies.
    mov     eax, [r13 + httpasm_request.field_count]
    lea     rbp, [rax + 6]
    shl     rbp, 5
    mov     rdx, [r13 + httpasm_request.fields]
    mov     ecx, [r13 + httpasm_request.field_count]
.name_room:
    test    ecx, ecx
    jz      .room_known
    mov     eax, [rdx + httpasm_field.name_length]
    add     rbp, rax
    add     rdx, httpasm_field_size
    dec     ecx
    jmp     .name_room
.room_known:
    cmp     rbp, [rbx + client.wcap]
    jbe     .room
    mov     rdi, [rbx + client.wbuf]
    mov     rsi, rbp
    call    realloc wrt ..plt
    test    rax, rax
    jz      .no_memory_unsent               ; (the old room stays the client's)
    mov     [rbx + client.wbuf], rax
    mov     [rbx + client.wcap], rbp
.room:
    mov     rdi, [r13 + httpasm_request.method]
    mov     esi, [r13 + httpasm_request.method_length]
    call    ha_method_lookup
    movzx   eax, ax
    mov     [rsp + OP_METHOD], eax
    xor     eax, eax
    mov     [rsp + OP_ITEMS], eax
    mov     [rsp + OP_SIZE], rax
    mov     eax, [r13 + httpasm_request.field_count]
    add     eax, 6
    shl     rax, 5
    add     rax, [rbx + client.wbuf]
    mov     [rsp + OP_NAMES], rax
    lea     rsi, [rel s_method]
    mov     ecx, 7
    mov     rdx, [r13 + httpasm_request.method]
    mov     r8d, [r13 + httpasm_request.method_length]
    xor     r9d, r9d
    call    .item
    mov     rdx, [r13 + httpasm_request.scheme]
    mov     r8d, [r13 + httpasm_request.scheme_length]
    test    rdx, rdx
    jz      .https
    test    r8d, r8d
    jnz     .scheme
.https:
    lea     rdx, [rel s_https]
    mov     r8d, 5
.scheme:
    lea     rsi, [rel s_scheme]
    mov     ecx, 7
    xor     r9d, r9d
    call    .item
    mov     rdx, [r13 + httpasm_request.authority]
    mov     r8d, [r13 + httpasm_request.authority_length]
    test    rdx, rdx
    jz      .default_authority
    test    r8d, r8d
    jnz     .authority
.default_authority:
    lea     rdx, [r12 + qclient.name]
    mov     r8d, [r12 + qclient.name_length]
    test    r8d, r8d
    jz      .path
.authority:
    lea     rsi, [rel s_authority]
    mov     ecx, 10
    xor     r9d, r9d
    call    .item
.path:
    lea     rsi, [rel s_path]
    mov     ecx, 5
    mov     rdx, [r13 + httpasm_request.target]
    mov     r8d, [r13 + httpasm_request.target_length]
    xor     r9d, r9d
    call    .item
    test    r15, r15
    jnz     .length
    test    dword [r13 + httpasm_request.flags], HTTPASM_REQUEST_CONTENT_LENGTH
    jnz     .length                         ; (M5's client, C5) content of no octets, or a method that the caller knows better
    mov     eax, [rsp + OP_METHOD]
    cmp     eax, HTTPASM_METHOD_POST
    je      .length
    cmp     eax, HTTPASM_METHOD_PUT
    je      .length
    cmp     eax, HTTPASM_METHOD_PATCH
    jne     .expect
.length:
    mov     rax, r15
    lea     rdi, [rsp + OP_DIGITS + 24]
    mov     ecx, 10
.digit:
    xor     edx, edx
    div     rcx
    add     dl, '0'
    dec     rdi
    mov     [rdi], dl
    test    rax, rax
    jnz     .digit
    lea     r8, [rsp + OP_DIGITS + 24]
    sub     r8, rdi
    mov     rdx, rdi
    lea     rsi, [rel s_content_length]
    mov     ecx, 14
    xor     r9d, r9d
    call    .item
.expect:
    test    dword [r13 + httpasm_request.flags], HTTPASM_REQUEST_EXPECT_CONTINUE
    jz      .caller_fields
    lea     rsi, [rel s_expect]
    mov     ecx, 6
    lea     rdx, [rel s_100_continue]
    mov     r8d, 12
    xor     r9d, r9d
    call    .item
.caller_fields:
    mov     ebp, [r13 + httpasm_request.field_count]
    mov     rax, [r13 + httpasm_request.fields]
    mov     [rsp + OP_FIELD], rax
.caller_field:
    test    ebp, ebp
    jz      .listed
    mov     rax, [rsp + OP_FIELD]
    mov     rsi, [rax + httpasm_field.name]
    mov     ecx, [rax + httpasm_field.name_length]
    mov     rdi, [rsp + OP_NAMES]
.lower:
    test    ecx, ecx
    jz      .lowered
    movzx   eax, byte [rsi]
    lea     edx, [rax - 'A']
    cmp     edx, 'Z' - 'A'
    ja      .as_is
    or      eax, 0x20
.as_is:
    mov     [rdi], al
    inc     rsi
    inc     rdi
    dec     ecx
    jmp     .lower
.lowered:
    mov     rax, [rsp + OP_FIELD]
    mov     rsi, [rsp + OP_NAMES]           ; the copy
    mov     ecx, [rax + httpasm_field.name_length]
    add     [rsp + OP_NAMES], rcx
    mov     rdx, [rax + httpasm_field.value]
    mov     r8d, [rax + httpasm_field.value_length]
    movzx   r9d, word [rax + httpasm_field.flags]
    call    .item
    add     qword [rsp + OP_FIELD], httpasm_field_size
    dec     ebp
    jmp     .caller_field
.listed:
    mov     rax, [rsp + OP_SIZE]
    cmp     rax, [r12 + h3c.peer_field_limit]
    ja      .too_large
    mov     rdi, [rbx + client.wbuf]
    mov     esi, [rsp + OP_ITEMS]
    lea     rdx, [rsp + OP_VIEW]
    xor     ecx, ecx
    test    dword [r13 + httpasm_request.flags], HTTPASM_REQUEST_RAW_TARGET
    setnz   cl                              ; (a target that no URI may be: where the caller says that it knows)
    imul    ecx, ecx, HTTPASM_H1_RAW_TARGETS
    call    httpasm_h3_request
    test    eax, eax
    jnz     .request_rule
    ; (9c) Before the handshake completes a stream goes in 0-RTT, replayable: only a safe method's request is sent so
    ; (GET, HEAD, OPTIONS, TRACE: RFC 9110 9.2.1 - RFC 8470's advice, which RFC 9114 10.9 makes HTTP/3's); any other
    ; waits for the handshake, as one waits for a stream (CONNECTED's QC_PROGRESS opens it).
    test    dword [r12 + h3c.flags], QC_CONNECTED
    jnz     .may_open
    mov     eax, [rsp + OP_METHOD]
    cmp     eax, HTTPASM_METHOD_GET
    je      .may_open
    cmp     eax, HTTPASM_METHOD_HEAD
    je      .may_open
    cmp     eax, HTTPASM_METHOD_OPTIONS
    je      .may_open
    cmp     eax, HTTPASM_METHOD_TRACE
    jne     .no_stream
.may_open:
    ; The stream: none now leaves everything as it was (the exchange waits for one, then builds the list again).
    lea     rdi, [r12 + h3c.conn]
    xor     esi, esi
    call    httpasm_quic_stream_open
    test    rax, rax
    js      .no_stream
    mov     rcx, rax
    add     rcx, 4
    mov     [r12 + qclient.next_request], rcx
    ; Slot k: stream first_stream + 4k (the core's order), taken now whatever follows, so the arithmetic holds.
    mov     rbp, [r12 + qclient.slot_count]
    imul    rbp, rbp, qcslot_size
    add     rbp, [r12 + qclient.slots]
    inc     qword [r12 + qclient.slot_count]
    inc     qword [r12 + qclient.unsettled]
    mov     [rbp + qcslot.stream], rax
    mov     rcx, [rsp + OP_RESPONSE]
    mov     [rbp + qcslot.response], rcx
    mov     dword [rcx + httpasm_client_response.result], 0
    mov     ecx, [rsp + OP_METHOD]
    mov     [rbp + qcslot.method_id], ecx
    lea     rdi, [rbp + qcslot.reader]
    mov     esi, HTTPASM_H3_READ_REQUEST | HTTPASM_H3_READ_FROM_SERVER
    call    httpasm_h3_reader_init
    ; The block: its link and stream, HEADERS' head room, the section (its bound), DATA's head (16 at most), the body.
    mov     rdi, [rbx + client.wbuf]
    mov     esi, [rsp + OP_ITEMS]
    call    httpasm_qpack_encode_bound
    mov     [rsp + OP_SECTION], rax
    lea     rdi, [rax + QB_DATA + 16]
    add     rdi, r15
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory_opened
    mov     [rsp + OP_BLOCK], rax
    mov     rdi, [r12 + h3c.encoder]
    mov     rsi, [rbp + qcslot.stream]
    mov     rdx, [rbx + client.wbuf]
    mov     ecx, [rsp + OP_ITEMS]
    lea     r8, [rax + QB_DATA]
    mov     r9, [rsp + OP_SECTION]
    call    httpasm_qpack_encode            ; (the bound's room, the static table: it neither falls short nor refuses)
    mov     [rsp + OP_SECTION], rax
    lea     rdi, [rsp + OP_HEAD]
    mov     esi, 16
    mov     edx, HTTPASM_H3_FRAME_HEADERS
    mov     rcx, rax
    call    httpasm_h3_write_head           ; (2 to 9 octets)
    mov     rdi, [rsp + OP_BLOCK]
    add     rdi, QB_DATA
    sub     rdi, rax                        ; the head just before the section
    mov     [rsp + OP_START], rdi
    lea     rsi, [rsp + OP_HEAD]
    mov     rcx, rax
    mov     rdx, rax
    rep     movsb
    add     rdx, [rsp + OP_SECTION]         ; the octets so far
    mov     [rsp + OP_SIZE], rdx            ; (OP_SIZE's count was judged: the slot holds the write's length now)
    mov     rdi, r13                        ; (C5) credentials of the caller's in it?
    call    ha_request_secret
    mov     rdi, [rsp + OP_BLOCK]
    mov     qword [rdi + QB_SECRET], 0
    test    eax, eax
    jz      .plain
    mov     rax, [rsp + OP_START]
    add     rax, [rsp + OP_SIZE]
    sub     rax, rdi
    mov     [rdi + QB_SECRET], rax
.plain:
    test    r15, r15
    jz      .write                          ; no body: no DATA (a content-length, when sent, says 0)
    mov     rdi, [rsp + OP_START]
    add     rdi, [rsp + OP_SIZE]
    mov     esi, 16
    xor     edx, edx                        ; HTTPASM_H3_FRAME_DATA
    mov     rcx, r15
    call    httpasm_h3_write_head
    add     [rsp + OP_SIZE], rax
    mov     rdi, [rsp + OP_START]
    add     rdi, [rsp + OP_SIZE]
    mov     rsi, r14
    mov     rcx, r15
    add     [rsp + OP_SIZE], rcx
    rep     movsb
.write:
    lea     rdi, [r12 + h3c.conn]
    mov     rsi, [rbp + qcslot.stream]
    mov     rdx, [rsp + OP_START]
    mov     rcx, [rsp + OP_SIZE]
    mov     r8d, 1                          ; the FIN with it
    call    httpasm_quic_stream_write
    test    eax, eax
    jnz     .write_refused
    mov     rax, [rsp + OP_BLOCK]
    mov     rcx, [rbp + qcslot.stream]
    mov     [rax + QB_STREAM], rcx
    mov     rcx, [r12 + qclient.blocks]
    mov     [rax + QB_NEXT], rcx
    mov     [r12 + qclient.blocks], rax
    xor     eax, eax
    jmp     .out
.write_refused:
    ; (The core refuses a fresh stream's first write only on a connection closing or closed - which the exchange's
    ; rounds find over before they open anything - so this guards a case that cannot come.) The block goes; the stream
    ; is reset and its request fails as the connection's end would fail it.
    mov     rdi, [rsp + OP_BLOCK]
    call    qc_block_gone
    mov     rdi, rbp
    mov     esi, -ECONNRESET
    mov     edx, HTTPASM_H3_REQUEST_CANCELLED
    call    qc_slot_fail
    xor     eax, eax
    jmp     .out
.no_memory_opened:
    ; Opened, nothing written: our side reset frees the stream (the server learns of it by the reset alone).
    mov     rdi, rbp
    mov     esi, -ENOMEM
    mov     edx, HTTPASM_H3_REQUEST_CANCELLED
    call    qc_slot_fail
    xor     eax, eax
    jmp     .out
.no_stream:
    mov     eax, -1
    jmp     .out
.no_memory_unsent:
    mov     eax, -ENOMEM
    jmp     .unsent
.caller_rule:
    add     eax, HTTPASM_ERROR_RULE         ; ha_check_fields' rule: -(HTTPASM_ERROR_RULE + rule)
    neg     eax
    jmp     .unsent
.request_rule:
    sub     eax, HTTPASM_ERROR_RULE         ; httpasm_h3_request's -rule: -(HTTPASM_ERROR_RULE + rule)
    jmp     .unsent
.too_large:
    mov     eax, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_PEER_FIELD_LIMIT)
.unsent:
    mov     rcx, [rsp + OP_RESPONSE]
    mov     [rcx + httpasm_client_response.result], eax
    xor     eax, eax
.out:
    add     rsp, OP_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
; .item: one more record in the list - rsi = the name, ecx = its octets, rdx = the value, r8d = its octets, r9d = its
; flags - and its size counted (a local routine: rsp is 8 below qc_open's frame). Clobbers rax, rdx, rdi.
.item:
    mov     eax, [rsp + 8 + OP_ITEMS]
    mov     rdi, rax
    shl     rdi, 5
    add     rdi, [rbx + client.wbuf]
    mov     [rdi + httpasm_field.name], rsi
    mov     [rdi + httpasm_field.value], rdx
    mov     [rdi + httpasm_field.name_length], ecx
    mov     [rdi + httpasm_field.value_length], r8d
    mov     word [rdi + httpasm_field.id], 0
    mov     [rdi + httpasm_field.flags], r9w
    mov     dword [rdi + httpasm_field.reserved], 0
    inc     dword [rsp + 8 + OP_ITEMS]
    mov     eax, ecx
    mov     edx, r8d
    add     rax, rdx
    add     rax, 32
    add     [rsp + 8 + OP_SIZE], rax
    ret

; -----------------------------------------------------------------------------
; qc_open_hq: (M4 step 12c) one request of an exchange opened over hq-interop (QC_HQ: HTTP/0.9 over QUIC, the QUIC
;   interop runner's protocol) - "GET ", the target, CRLF, on a stream of its own with the FIN: the whole of an HTTP/0.9
;   request (RFC 1945 4.1's Simple-Request, the line the interop runner's servers read). What that line cannot carry is
;   refused unsent, never dropped silently: a method other than GET, a field, a body or an expectation (-EOPNOTSUPP:
;   HTTP/0.9 has no place for them), a target that is no absolute path of visible ASCII - a space would end it, a CR or
;   LF the line, a control octet nothing reads (-(HTTPASM_ERROR_RULE + HTTPASM_ERROR_TARGET)). The request's scheme and
;   authority go nowhere: HTTP/0.9 names neither. The stream is the connect's 0-RTT probe while one waits unused
;   (qclient.hq_stream: stream next_request, so the slot arithmetic holds), else a new one; GET is safe, so before the
;   handshake completes it goes in 0-RTT. The slot, its block and the failures after the stream opened are qc_open's:
;   the block is listed until its FIN is acknowledged, a block with no memory settles -ENOMEM with its stream reset.
;   In: rbx, r12, rsi = the request, rdx = its response, rcx = the body (0: none), r8 = its length; called with rsp
;   16-aligned. Out: eax = 0 (opened, or settled), -1 (no stream now - the server's MAX_STREAMS, or our slots: nothing
;   done). Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qc_open_hq:
    push    rbp
    push    r13
    push    r14
    push    r15
    sub     rsp, 8                          ; four pushes + 8 + the return address: aligned for the calls
    mov     r13, rsi                        ; the request
    mov     r14, rdx                        ; its response
    ; What HTTP/0.9's one line cannot carry is refused before anything opens.
    mov     eax, -EOPNOTSUPP
    test    r8, r8
    jnz     .unsent                         ; a body
    cmp     dword [r13 + httpasm_request.field_count], 0
    jne     .unsent                         ; fields
    test    dword [r13 + httpasm_request.flags], HTTPASM_REQUEST_EXPECT_CONTINUE
    jnz     .unsent                         ; an expectation (it is a field: expect)
    mov     rdi, [r13 + httpasm_request.method]
    mov     esi, [r13 + httpasm_request.method_length]
    call    ha_method_lookup
    cmp     ax, HTTPASM_METHOD_GET
    mov     eax, -EOPNOTSUPP                ; (mov keeps the flags)
    jne     .unsent
    ; The target: an absolute path of visible ASCII (0x21-0x7E), the one form the line has room for.
    mov     rsi, [r13 + httpasm_request.target]
    mov     ecx, [r13 + httpasm_request.target_length]
    mov     eax, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_TARGET)
    test    ecx, ecx
    jz      .unsent
    cmp     byte [rsi], '/'
    jne     .unsent
.octet:
    movzx   edx, byte [rsi]
    sub     edx, 0x21
    cmp     edx, 0x7E - 0x21
    ja      .unsent                         ; (unsigned: below 0x21 wraps high)
    inc     rsi
    dec     ecx
    jnz     .octet
    ; The stream: the connect's probe while it waits (taken once), else a new one - none now leaves everything as it
    ; was, and the exchange waits for one.
    mov     rax, [r12 + qclient.hq_stream]
    test    rax, rax
    jns     .probe
    lea     rdi, [r12 + h3c.conn]
    xor     esi, esi
    call    httpasm_quic_stream_open
    test    rax, rax
    js      .no_stream
    jmp     .opened
.probe:
    mov     qword [r12 + qclient.hq_stream], -1
.opened:
    lea     rcx, [rax + 4]
    mov     [r12 + qclient.next_request], rcx
    ; Slot k: stream first_stream + 4k (the core's order), taken now whatever follows, as qc_open's.
    mov     rbp, [r12 + qclient.slot_count]
    imul    rbp, rbp, qcslot_size
    add     rbp, [r12 + qclient.slots]
    inc     qword [r12 + qclient.slot_count]
    inc     qword [r12 + qclient.unsettled]
    mov     [rbp + qcslot.stream], rax
    mov     [rbp + qcslot.response], r14
    mov     dword [r14 + httpasm_client_response.result], 0
    mov     dword [rbp + qcslot.method_id], HTTPASM_METHOD_GET
    ; The block: its link and stream, then "GET ", the target and CRLF - written once with the FIN.
    mov     edi, [r13 + httpasm_request.target_length]
    add     rdi, QB_DATA + 6
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory_opened
    mov     r15, rax
    mov     qword [r15 + QB_SECRET], 0      ; (a line that has no fields brings no credentials)
    mov     dword [r15 + QB_DATA], 'GET '
    lea     rdi, [r15 + QB_DATA + 4]
    mov     rsi, [r13 + httpasm_request.target]
    mov     ecx, [r13 + httpasm_request.target_length]
    rep     movsb
    mov     word [rdi], 0x0A0D              ; CR LF
    lea     rdi, [r12 + h3c.conn]
    mov     rsi, [rbp + qcslot.stream]
    lea     rdx, [r15 + QB_DATA]
    mov     ecx, [r13 + httpasm_request.target_length]
    add     rcx, 6
    mov     r8d, 1                          ; the FIN with it
    call    httpasm_quic_stream_write
    test    eax, eax
    jnz     .write_refused
    mov     rcx, [rbp + qcslot.stream]
    mov     [r15 + QB_STREAM], rcx
    mov     rcx, [r12 + qclient.blocks]
    mov     [r15 + QB_NEXT], rcx
    mov     [r12 + qclient.blocks], r15
    xor     eax, eax
    jmp     .out
.write_refused:
    ; (As qc_open's: the core refuses a fresh stream's first write only on a connection closing or closed, which the
    ; exchange's rounds find over first - a guard for a case that cannot come.) The block goes, the request fails as the
    ; connection's end would fail it.
    mov     rdi, r15
    call    free wrt ..plt
    mov     rdi, rbp
    mov     esi, -ECONNRESET
    mov     edx, HTTPASM_H3_REQUEST_CANCELLED
    call    qc_slot_fail
    xor     eax, eax
    jmp     .out
.no_memory_opened:
    ; Opened, nothing written: our side reset frees the stream.
    mov     rdi, rbp
    mov     esi, -ENOMEM
    mov     edx, HTTPASM_H3_REQUEST_CANCELLED
    call    qc_slot_fail
    xor     eax, eax
    jmp     .out
.no_stream:
    mov     eax, -1
    jmp     .out
.unsent:
    mov     [r14 + httpasm_client_response.result], eax
    xor     eax, eax
.out:
    add     rsp, 8
    pop     r15
    pop     r14
    pop     r13
    pop     rbp
    ret

; -----------------------------------------------------------------------------
; qc_slot_find: the slot of an exchange's stream, or 0 (a stream of an earlier exchange, or of none). Slot k is stream
;   first_stream + 4k; the slot's own stream is checked too, so no arithmetic ever names a slot that is not the stream's.
;   In: r12, rdi = the stream. Out: rax. A leaf: clobbers rcx, rdx.
; -----------------------------------------------------------------------------
align 16
qc_slot_find:
    mov     rax, rdi
    ; (Mutation testing's SL4 dropped the jb: equivalent - below this exchange's first the difference wraps past 2^62,
    ; far beyond slot_count, so the bound check below refuses it all the same; and tests/coverage/unreachable.tsv proves
    ; no such stream reaches here at all.)
    sub     rax, [r12 + qclient.first_stream]
    jb      .none                           ; before this exchange's first
    test    al, 3
    jnz     .none
    shr     rax, 2
    cmp     rax, [r12 + qclient.slot_count]
    jae     .none
    imul    rax, rax, qcslot_size
    add     rax, [r12 + qclient.slots]
    cmp     [rax + qcslot.stream], rdi
    je      .out
.none:
    xor     eax, eax
.out:
    ret

; -----------------------------------------------------------------------------
; qc_slot_settle: a request's outcome known: its response's result (0, or the failure the call answers for it), the slot
;   settled, one fewer to wait for, and the exchange's wait ended (QC_PROGRESS: it opens what it can and counts what is
;   left). In: r12, rdi = the slot (not settled), esi = the result. A leaf.
; -----------------------------------------------------------------------------
align 16
qc_slot_settle:
    mov     rax, [rdi + qcslot.response]
    mov     [rax + httpasm_client_response.result], esi
    mov     dword [rdi + qcslot.settled], 1
    dec     qword [r12 + qclient.unsettled]
    or      dword [r12 + h3c.flags], QC_PROGRESS
    ret

; -----------------------------------------------------------------------------
; qc_slot_fail: a request settles as failed (esi, the call's answer for it): its reading stopped and our side reset, each
;   with the HTTP/3 code edx - what the server sends on it from now is dropped, what we had not sent never goes (each
;   refused when its side is over already: a response the server finished, a request it has whole and acknowledged;
;   both over is all that matters) - and its block freed (a reset releases it; an acknowledged FIN freed it already).
;   The connection goes on.
;   In: rbx, r12, rdi = the slot (not settled), esi = the answer, edx = the HTTP/3 code; called with rsp 16-aligned.
;   Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qc_slot_fail:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the calls
    mov     r13, rdi
    mov     r14d, esi
    mov     r15d, edx
    lea     rdi, [r12 + h3c.conn]
    mov     rsi, [r13 + qcslot.stream]
    mov     edx, r15d
    call    httpasm_quic_stream_stop
    lea     rdi, [r12 + h3c.conn]
    mov     rsi, [r13 + qcslot.stream]
    mov     edx, r15d
    call    httpasm_quic_stream_reset
    mov     rdi, [r13 + qcslot.stream]
    call    qc_block_free
    mov     rdi, r13
    mov     esi, r14d
    call    qc_slot_settle
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; qc_goaway_slots: a GOAWAY came (h3c.goaway its ID): every request in flight at or past it will not be processed
;   (RFC 9114 5.2) - each fails at once with -EAGAIN (safe to retry, on another connection), cancelled. Requests below it
;   go on. In: rbx, r12; called with rsp 16-aligned. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qc_goaway_slots:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the calls
    mov     r13, [r12 + qclient.slots]
    mov     r14, [r12 + qclient.slot_count]
.slot:
    test    r14, r14
    jz      .out
    cmp     dword [r13 + qcslot.settled], 0
    jne     .next
    mov     rax, [r13 + qcslot.stream]
    cmp     rax, [r12 + h3c.goaway]
    jb      .next                           ; below it: the server goes on with it
    mov     rdi, r13
    mov     esi, -EAGAIN
    mov     edx, HTTPASM_H3_REQUEST_CANCELLED
    call    qc_slot_fail
.next:
    add     r13, qcslot_size
    dec     r14
    jmp     .slot
.out:
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; qc_release: the last exchange's answers freed - each slot's body, section, head and trailers blocks - and the slots
;   with them (the caller's pointers into them were valid until this call). Late events of those streams then find no
;   slot (qc_slot_find) and are dropped. In: rbx, r12; called with rsp 16-aligned. Keeps rbx, rbp, r12-r15. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qc_release:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the calls
    mov     r13, [r12 + qclient.slots]
    test    r13, r13
    jz      .none
    mov     r14, [r12 + qclient.slot_count]
.slot:
    test    r14, r14
    jz      .slots
    mov     rdi, [r13 + qcslot.body]
    call    free wrt ..plt                  ; (free(NULL) does nothing)
    mov     rdi, [r13 + qcslot.section]
    call    free wrt ..plt
    mov     rdi, [r13 + qcslot.head]
    call    free wrt ..plt
    mov     rdi, [r13 + qcslot.trailers]
    call    free wrt ..plt
    add     r13, qcslot_size
    dec     r14
    jmp     .slot
.slots:
    mov     rdi, [r12 + qclient.slots]
    call    free wrt ..plt
.none:
    xor     eax, eax
    mov     [r12 + qclient.slots], rax
    mov     [r12 + qclient.slot_count], rax
    mov     [r12 + qclient.unsettled], rax
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; qc_restart: (9c) an exchange's slots emptied so its requests open again (a refused 0-RTT reset their streams, the
;   numbering back at 0: qc_rejected): each slot's buffers freed - nothing of a response comes before the handshake, so
;   they hold at most a section's room -, the slots zeroed, none opened, slot 0 the next stream (qclient.next_request).
;   The responses' results are written again as their requests open or are refused anew.
;   In: rbx, r12, rdi = the slots' room (the exchange's requests); called with rsp 16-aligned. Keeps rbx, rbp, r12-r15.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qc_restart:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the calls
    mov     r15, rdi
    mov     r13, [r12 + qclient.slots]
    mov     r14, [r12 + qclient.slot_count]
.slot:
    test    r14, r14
    jz      .zero
    mov     rdi, [r13 + qcslot.body]
    call    free wrt ..plt                  ; (free(NULL) does nothing)
    mov     rdi, [r13 + qcslot.section]
    call    free wrt ..plt
    mov     rdi, [r13 + qcslot.head]
    call    free wrt ..plt
    mov     rdi, [r13 + qcslot.trailers]
    call    free wrt ..plt
    add     r13, qcslot_size
    dec     r14
    jmp     .slot
.zero:
    mov     rdi, [r12 + qclient.slots]
    imul    rcx, r15, qcslot_size
    xor     eax, eax
    rep     stosb
    mov     [r12 + qclient.slot_count], rax
    mov     [r12 + qclient.unsettled], rax
    ; (Mutation testing's SL3 kept the exchange's old first stream here. Rare: the exchange the refusal restarts is the
    ; connection's first, whose first stream is 0 already, unless an earlier call ended - its total_ms - before the
    ; handshake did, which only a server slower than a caller's whole bound makes; then the restarted streams, from 0,
    ; would fall below a stale first and find no slot.)
    mov     rax, [r12 + qclient.next_request]
    mov     [r12 + qclient.first_stream], rax
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; qc_block_free: the block written to stream rdi leaves the list and is freed (none listed: nothing). The list is singly
;   linked (QB_NEXT is a block's first qword, as qclient.blocks is the list's): the link that points at it is made to
;   point past it. In: r12, rdi = the stream; called with rsp 16-aligned (the tail call then finds it as a call
;   would). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qc_block_free:
    lea     rax, [r12 + qclient.blocks]
.find:
    mov     rcx, [rax]
    test    rcx, rcx
    jz      .none
    cmp     [rcx + QB_STREAM], rdi
    je      .found
    mov     rax, rcx                        ; the block's link: its first qword
    jmp     .find
.found:
    mov     rdx, [rcx + QB_NEXT]
    mov     [rax], rdx
    mov     rdi, rcx
    jmp     qc_block_gone                   ; (a tail call)
.none:
    ret

; -----------------------------------------------------------------------------
; qc_block_gone: (M5's client, C5) a request's block, off its list, is freed - wiped first up to its section's end where the
;   request's own credentials are in it.
;   In: rdi = the block, .QB_SECRET written; called with rsp 16-aligned. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qc_block_gone:
    mov     rsi, [rdi + QB_SECRET]
    call    ha_up_wipe                      ; (a leaf; a count of 0 wipes nothing; rdi kept)
    jmp     free wrt ..plt                  ; (a tail call)

; -----------------------------------------------------------------------------
; qc_acked: the server acknowledged a stream's octets (ACKED: a the stream, b the octets, EF_FIN with the FIN). A
;   request's FIN acknowledged frees its block (the core reads it no more); any acknowledgment may free a stream's slot,
;   so the exchange's wait ends (QC_PROGRESS: it tries to open again). In: r12, r15 = the event; called with rsp
;   16-aligned. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qc_acked:
    or      dword [r12 + h3c.flags], QC_PROGRESS
    test    dword [r15 + httpasm_quic_event.flags], HTTPASM_QUIC_EF_FIN
    jz      .out
    mov     rdi, [r15 + httpasm_quic_event.a]
    sub     rsp, 8
    call    qc_block_free
    add     rsp, 8
.out:
    ret

; -----------------------------------------------------------------------------
; qc_request_stopped: the server stopped one of our request streams (STOP_SENDING: the core reset our side with its
;   code and gave its buffers back): the block goes. The response may still come - a server that answered early asks the
;   rest of the request to stop with H3_NO_ERROR (RFC 9114 4.1) -, and the stream's reading decides the request.
;   In: r12, r15 = the event; called with rsp 16-aligned. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qc_request_stopped:
    mov     rdi, [r15 + httpasm_quic_event.a]
    sub     rsp, 8
    call    qc_block_free
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; qc_request_reset: the server reset a response's stream (STREAM_RESET: b its code) before the request settled:
;   H3_REQUEST_REJECTED says it was not processed (RFC 9114 4.1.1: safe to retry, -EAGAIN), any other code ends the
;   exchange with it, -(HTTPASM_ERROR_STREAM_RESET + the code). Our side is reset too (qc_slot_fail). A stream of no slot, or settled,
;   changes nothing.
;   In: rbx, r12, r15 = the event; called with rsp 16-aligned. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qc_request_reset:
    mov     rdi, [r15 + httpasm_quic_event.a]
    call    qc_slot_find
    test    rax, rax
    jz      .out
    cmp     dword [rax + qcslot.settled], 0
    jne     .out
    mov     rdi, rax
    mov     rax, [r15 + httpasm_quic_event.b]
    mov     esi, -EAGAIN
    cmp     rax, HTTPASM_H3_REQUEST_REJECTED
    je      .code_known
    CODE_ERROR rax, HTTPASM_ERROR_STREAM_RESET
    mov     esi, eax
.code_known:
    mov     edx, HTTPASM_H3_REQUEST_CANCELLED
    jmp     qc_slot_fail                    ; (a tail call)
.out:
    ret

; -----------------------------------------------------------------------------
; qc_request_data: octets of a response (a STREAM event on a request's stream), through its slot's reader: HEADERS'
;   sections gathered whole (QC_SECTION at most: a larger one is refused unread, HEAD_TOO_LARGE) and decoded
;   (qc_section_done); DATA appended to the slot's body (qc_body_append), within the head's content-length and none
;   where none may come (HEAD, 204, 304); a PUSH_PROMISE, which no MAX_PUSH_ID of ours allowed, H3_ID_ERROR; frames out of
;   HTTP/3's order - DATA before the final head, anything after the trailers - H3_FRAME_UNEXPECTED (RFC 9114 4.1). Every
;   frame's payload is counted against httpasm_client_limit's max_response as it begins. At the FIN: no final head is an
;   exchange the server ended (-ECONNRESET), a body short of its content-length malformed, else the request is answered
;   (qc_answered). Octets of a stream of no slot, or of a request settled already, are dropped (qc_events consumes them).
;   In: rbx, r12, r15 = the event; called with rsp 16-aligned. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
qc_request_data:
    push    rbp
    push    r13
    push    r14                             ; three pushes: aligned for the calls
    mov     rdi, [r15 + httpasm_quic_event.a]
    call    qc_slot_find
    test    rax, rax
    jz      .out
    mov     r13, rax                        ; the slot
    ; (Mutation testing's D12 read a settled request on. Rare to meet: settling stops the stream's reading and resets
    ; it (qc_slot_fail), and the core drops what comes on it after; only an event the same receive reported after the
    ; settling one reaches here - the stream's octets told in two events of one call, which takes out-of-order octets
    ; the pool held, as a loopback never reorders. H3ClientEdgesTests.ReadsASettledRequestNoMore holds the rest.)
    cmp     dword [r13 + qcslot.settled], 0
    jne     .out
    mov     r14, [r15 + httpasm_quic_event.data]
    mov     rbp, [r15 + httpasm_quic_event.length]
    test    dword [r12 + h3c.flags], QC_HQ
    jnz     .hq                             ; (12c) no frames: the octets are the body
.read:
    lea     rdi, [r13 + qcslot.reader]
    mov     rsi, r14
    mov     rdx, rbp
    lea     rcx, [r12 + h3c.h3event]
    call    httpasm_h3_read
    test    rax, rax
    js      .connection_error
    add     r14, rax
    sub     rbp, rax
    mov     eax, [r12 + h3c.h3event + httpasm_h3_event.event]
    cmp     eax, HTTPASM_H3_EVENT_NONE
    je      .taken
    cmp     eax, HTTPASM_H3_EVENT_PAYLOAD
    je      .payload
    cmp     eax, HTTPASM_H3_EVENT_FRAME
    je      .frame
    ; END (a request stream reports no SETTING or STREAM): a section complete is decoded; DATA's end needs nothing.
    test    dword [r13 + qcslot.state], QR_SECTION
    jz      .read
    and     dword [r13 + qcslot.state], ~QR_SECTION
    call    qc_section_done
    cmp     dword [r13 + qcslot.settled], 0
    jne     .out
    test    dword [r12 + h3c.flags], QC_OVER
    jz      .read
    jmp     .out
.frame:
    mov     rcx, [r12 + h3c.h3event + httpasm_h3_event.type]
    mov     rdx, [r12 + h3c.h3event + httpasm_h3_event.value]
    cmp     rcx, HTTPASM_H3_FRAME_DATA
    je      .data
    cmp     rcx, HTTPASM_H3_FRAME_HEADERS
    je      .headers
    ; PUSH_PROMISE (the reader reports no other frame whole here): we never sent MAX_PUSH_ID (RFC 9114 7.2.5).
    mov     edi, HTTPASM_H3_ID_ERROR
    call    qc_fail
    jmp     .out
.headers:
    cmp     dword [r13 + qcslot.state], QR_TRAILERS
    je      .unexpected                     ; nothing follows the trailers
    call    .count
    jc      .out
    cmp     rdx, QC_SECTION
    ja      .head_too_large
    ; The section's room, at its frame's length (QC_SECTION at most: one past it was refused above).
    mov     [r13 + qcslot.section_length], rdx
    mov     qword [r13 + qcslot.gathered], 0
    lea     rdi, [rdx + 1]                  ; (an empty section still gets a room: malloc(0) may answer NULL)
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [r13 + qcslot.section], rax
    or      dword [r13 + qcslot.state], QR_SECTION
    jmp     .read
.data:
    cmp     dword [r13 + qcslot.state], QR_BODY
    jne     .unexpected                     ; before the final head, or after the trailers
    test    rdx, rdx
    jz      .read                           ; an empty DATA carries no content
    mov     rax, [r13 + qcslot.response]
    test    dword [rax + httpasm_client_response.head + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_NO_BODY
    jnz     .malformed_length
    test    dword [rax + httpasm_client_response.head + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH
    jz      .data_counted
    mov     rcx, [rax + httpasm_client_response.head + httpasm_response_head.content_length]
    sub     rcx, [r13 + qcslot.body_length] ; what content-length leaves
    cmp     rdx, rcx
    ja      .malformed_length
.data_counted:
    call    .count
    jc      .out
    jmp     .read
.payload:
    mov     rsi, [r12 + h3c.h3event + httpasm_h3_event.data]
    mov     rcx, [r12 + h3c.h3event + httpasm_h3_event.size]
    test    dword [r13 + qcslot.state], QR_SECTION
    jz      .body
    ; A section's octets (the reader never gives more than the frame's length, the room's size).
    mov     rdi, [r13 + qcslot.section]
    add     rdi, [r13 + qcslot.gathered]
    add     [r13 + qcslot.gathered], rcx
    rep     movsb
    jmp     .read
.body:
    mov     rdi, r13
    call    qc_body_append
    test    eax, eax
    jz      .read
.no_memory:
    mov     rdi, r13
    mov     esi, -ENOMEM
    mov     edx, HTTPASM_H3_REQUEST_CANCELLED
    call    qc_slot_fail
    jmp     .out
.taken:
    test    dword [r15 + httpasm_quic_event.flags], HTTPASM_QUIC_EF_FIN
    jz      .out
    lea     rdi, [r13 + qcslot.reader]
    call    httpasm_h3_reader_end
    test    eax, eax
    jnz     .connection_error               ; the stream ended inside a frame (H3_FRAME_ERROR)
    cmp     dword [r13 + qcslot.state], QR_HEAD
    je      .incomplete
    mov     rax, [r13 + qcslot.response]
    test    dword [rax + httpasm_client_response.head + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_NO_BODY
    jnz     .complete
    test    dword [rax + httpasm_client_response.head + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH
    jz      .complete
    mov     rcx, [rax + httpasm_client_response.head + httpasm_response_head.content_length]
    cmp     rcx, [r13 + qcslot.body_length]
    jne     .malformed_length               ; short of its content-length (RFC 9114 4.1.2)
.complete:
    mov     rdi, r13
    call    qc_answered
    jmp     .out
.incomplete:
    ; The server ended the stream before a final response: the exchange is over unanswered (as HTTP/1.1's client
    ; answers a close before a whole head).
    mov     rdi, r13
    mov     esi, -ECONNRESET
    mov     edx, HTTPASM_H3_REQUEST_CANCELLED
    call    qc_slot_fail
    jmp     .out
.malformed_length:
    mov     rdi, r13
    mov     esi, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_CONTENT_LENGTH)
    mov     edx, HTTPASM_H3_MESSAGE_ERROR
    call    qc_slot_fail
    jmp     .out
.head_too_large:
    mov     rdi, r13
    mov     esi, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_HEAD_TOO_LARGE)
    mov     edx, HTTPASM_H3_EXCESSIVE_LOAD
    call    qc_slot_fail
    jmp     .out
.unexpected:
    mov     edi, HTTPASM_H3_FRAME_UNEXPECTED
    call    qc_fail
    jmp     .out
.hq:
    ; (M4 step 12c) hq-interop: HTTP/0.9's answer has no head - the stream's octets are the body, whole at the FIN (a
    ; reset fails the request instead: qc_request_reset). Each chunk counts against max_response as it comes, as a
    ; frame's payload does.
    mov     rdx, rbp
    call    .count
    jc      .out
    test    rbp, rbp
    jz      .hq_end
    mov     rdi, r13
    mov     rsi, r14
    mov     rcx, rbp
    call    qc_body_append
    test    eax, eax
    jnz     .no_memory
.hq_end:
    test    dword [r15 + httpasm_quic_event.flags], HTTPASM_QUIC_EF_FIN
    jz      .out
    ; The caller's head, as HTTP/0.9 has one: status 200 (the server answered: a refusal is a reset), version 9, no
    ; reason, no fields, no flags - every other member zero.
    mov     rax, [r13 + qcslot.response]
    lea     rdi, [rax + httpasm_client_response.head]
    xor     eax, eax
    mov     ecx, httpasm_response_head_size / 8
    rep     stosq
    mov     rax, [r13 + qcslot.response]
    mov     word [rax + httpasm_client_response.head + httpasm_response_head.status], 200
    mov     byte [rax + httpasm_client_response.head + httpasm_response_head.version], 9
    mov     rdi, r13
    call    qc_answered
    jmp     .out
.connection_error:
    neg     eax                             ; the reader's -code: the code
    mov     edi, eax
    call    qc_fail
.out:
    pop     r14
    pop     r13
    pop     rbp
    ret
; .count: rdx more octets of the slot's response (a frame's payload, as it begins) counted against max_response: CF set
; when past it - the request then failed (-EMSGSIZE, the stream cancelled). A local routine (rsp 8 below qc_request_data's
; pushes: 8 more aligns it for the call). Keeps rdx. Clobbers the caller-saved registers but rdx.
.count:
    mov     rax, [r13 + qcslot.input]
    add     rax, rdx
    mov     [r13 + qcslot.input], rax
    mov     rcx, [rbx + client.max_input]
    test    rcx, rcx
    jz      .counted
    cmp     rax, rcx
    jbe     .counted
    sub     rsp, 8
    mov     rdi, r13
    mov     esi, -EMSGSIZE
    mov     edx, HTTPASM_H3_REQUEST_CANCELLED
    call    qc_slot_fail
    add     rsp, 8
    stc
    ret
.counted:
    clc
    ret

; -----------------------------------------------------------------------------
; qc_answered: a request's response came whole (the FIN after its final head and body): the caller's response gets the
;   body (the slot's buffer, or a valid empty one), the trailers (the slot's trailers block's records, NULL without), and
;   result 0 - its head was written at the final head - and the slot settles. The buffers stay the slot's, freed at the
;   next call. In: r12, rdi = the slot. A leaf but for qc_slot_settle's tail.
; -----------------------------------------------------------------------------
align 16
qc_answered:
    mov     rdx, [rdi + qcslot.response]
    mov     rax, [rdi + qcslot.body]
    test    rax, rax
    jnz     .bodied
    lea     rax, [rel qc_empty]             ; no DATA came: an empty body is a valid pointer all the same
.bodied:
    mov     [rdx + httpasm_client_response.body], rax
    mov     rax, [rdi + qcslot.body_length]
    mov     [rdx + httpasm_client_response.body_length], rax
    mov     qword [rdx + httpasm_client_response.trailers], 0
    mov     ecx, [rdi + qcslot.trailer_records]
    mov     [rdx + httpasm_client_response.trailer_count], ecx
    test    ecx, ecx
    jz      .settle
    mov     rax, [rdi + qcslot.trailers]
    mov     [rdx + httpasm_client_response.trailers], rax
.settle:
    xor     esi, esi
    jmp     qc_slot_settle                  ; (a tail call)

; -----------------------------------------------------------------------------
; qc_body_append: DATA's octets appended to the slot's body, whose buffer grows to twice its room or what they need
;   (16 KiB at first): memory taken as octets arrive, never as a content-length promises (a 60-octet response naming 5 GB
;   costs 60). In: rbx, r12, rdi = the slot, rsi = the octets, rcx = their count; called with rsp 16-aligned. Out: eax 0,
;   or -ENOMEM (nothing appended). Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qc_body_append:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the call
    mov     r15, rdi
    mov     r13, rsi
    mov     r14, rcx
    mov     rax, [r15 + qcslot.body_length]
    add     rax, r14                        ; the room needed
    cmp     rax, [r15 + qcslot.body_cap]
    jbe     .copy
    mov     rsi, [r15 + qcslot.body_cap]
    shl     rsi, 1
    mov     ecx, QC_BUFFER
    cmp     rsi, rcx
    jae     .doubled
    mov     rsi, rcx                        ; the first room
.doubled:
    cmp     rsi, rax
    jae     .grow
    mov     rsi, rax
.grow:
    push    rsi
    push    rsi                             ; (two: the call stays aligned; the room kept across it)
    mov     rdi, [r15 + qcslot.body]
    call    realloc wrt ..plt               ; (realloc(NULL, n) allocates)
    pop     rsi
    pop     rsi
    test    rax, rax
    jz      .no_memory                      ; (the old room stays the slot's)
    mov     [r15 + qcslot.body], rax
    mov     [r15 + qcslot.body_cap], rsi
.copy:
    mov     rdi, [r15 + qcslot.body]
    add     rdi, [r15 + qcslot.body_length]
    mov     rsi, r13
    mov     rcx, r14
    rep     movsb
    add     [r15 + qcslot.body_length], r14
    xor     eax, eax
    jmp     .out
.no_memory:
    mov     eax, -ENOMEM
.out:
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; qc_section_done: a HEADERS frame's section gathered whole (the slot's .section), decoded (httpasm_qpack_decode) into
;   the client's scratch - the records into fields, the names and values into wbuf - then kept in a block of its own
;   (qc_keep_section: the records, then the strings, pointers moved with them), so every response of an exchange keeps
;   its own while others decode. A head: HTTP/3's response rules (httpasm_h3_response, into the caller's response head);
;   1xx is interim and dropped (its block freed), but 101 malformed (no Upgrade in HTTP/3), (C5) and those before one answer are
;   refused as one section too large is once they come to more than one may together; the final one keeps its block,
;   HEAD's answer gets NO_BODY whatever it says (RFC 9110 9.3.2), and a content-length past max_response fails now,
;   before its octets come. Trailers: their rules (httpasm_h3_trailers), their block kept apart. A section past our
;   SETTINGS_MAX_FIELD_SECTION_SIZE, or past the records or the scratch's room, is refused (H3_EXCESSIVE_LOAD); one QPACK
;   cannot decode is a connection error (QPACK_DECOMPRESSION_FAILED), unless only an integer is too large for it - that
;   stream's error alone (RFC 9204 7.4). The section's room is freed whatever comes.
;   In: rbx, r12, r13 = the slot (QR_HEAD or QR_BODY); called with rsp 16-aligned. Keeps rbx, rbp, r12-r15. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qc_section_done:
    push    r14
    push    r15
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    ; The scratch: a head may take QC_HEAD_RECORDS records, the trailers what the final head left of
    ; HTTPASM_CLIENT_FIELDS; the strings the whole of wbuf.
    mov     ecx, QC_HEAD_RECORDS
    cmp     dword [r13 + qcslot.state], QR_HEAD
    je      .room
    mov     ecx, HTTPASM_CLIENT_FIELDS
    sub     ecx, [r13 + qcslot.head_records]
.room:
    lea     rdx, [r12 + qclient.output]
    mov     rax, [rbx + client.fields]
    mov     [rdx + httpasm_hpack_output.fields], rax
    mov     rax, [rbx + client.wbuf]
    mov     [rdx + httpasm_hpack_output.space], rax
    mov     rax, [rbx + client.wcap]
    mov     [rdx + httpasm_hpack_output.space_size], rax
    mov     [rdx + httpasm_hpack_output.max_fields], ecx
    xor     eax, eax
    mov     [rdx + httpasm_hpack_output.space_used], rax
    mov     [rdx + httpasm_hpack_output.list_size], rax
    mov     [rdx + httpasm_hpack_output.count], eax
    mov     rdi, [r12 + h3c.decoder]
    mov     rsi, [r13 + qcslot.stream]
    mov     rdx, [r13 + qcslot.section]
    mov     rcx, [r13 + qcslot.gathered]
    lea     r8, [r12 + qclient.output]
    call    httpasm_qpack_decode
    mov     r14, rax                        ; (kept while the room is freed)
    mov     rdi, [r13 + qcslot.section]
    call    free wrt ..plt
    mov     qword [r13 + qcslot.section], 0
    mov     rax, r14
    test    rax, rax
    js      .refused
    ; 1: fields or strings ran out. (2, HTTPASM_QPACK_BLOCKED, never: our table is empty, so a section needing an entry
    ; has a Required Insert Count no encoder could send - refused as malformed before it could wait.)
    jnz     .no_room
    cmp     qword [r12 + qclient.output + httpasm_hpack_output.list_size], QC_FIELD_SECTION
    ja      .too_large                      ; past what we advertised
    call    qc_keep_section
    test    rax, rax
    jz      .no_memory
    mov     r14, rax                        ; the block: its records first
    mov     r15d, [r12 + qclient.output + httpasm_hpack_output.count]
    cmp     dword [r13 + qcslot.state], QR_HEAD
    jne     .trailers
    mov     rdi, r14
    mov     esi, r15d
    mov     rdx, [r13 + qcslot.response]    ; (its head is its first member)
    call    httpasm_h3_response
    test    eax, eax
    jnz     .malformed_block
    mov     rax, [r13 + qcslot.response]
    movzx   ecx, word [rax + httpasm_client_response.head + httpasm_response_head.status]
    cmp     ecx, 200
    jae     .final
    mov     r15d, ecx                       ; (the status, kept across the free)
    mov     rdi, r14
    call    free wrt ..plt                  ; an interim answer's block goes with it
    cmp     r15d, 101
    je      .switch
    mov     eax, [r12 + qclient.output + httpasm_hpack_output.list_size]
    add     eax, [r13 + qcslot.interim]     ; (each within QC_FIELD_SECTION: 32 bits hold the sum)
    mov     [r13 + qcslot.interim], eax
    cmp     eax, QC_FIELD_SECTION
    jbe     .out                            ; interim (RFC 9110 15.2): dropped, the next head from the start
    jmp     .too_large                      ; (C5) a server could send them without an end
.switch:
    mov     eax, -HTTPASM_ERROR_STATUS
    jmp     .malformed
.final:
    mov     [r13 + qcslot.head], r14
    mov     [r13 + qcslot.head_records], r15d
    mov     dword [r13 + qcslot.state], QR_BODY
    cmp     dword [r13 + qcslot.method_id], HTTPASM_METHOD_HEAD
    jne     .bodied
    or      dword [rax + httpasm_client_response.head + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_NO_BODY
.bodied:
    test    dword [rax + httpasm_client_response.head + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_NO_BODY
    jnz     .out
    test    dword [rax + httpasm_client_response.head + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH
    jz      .out
    mov     rcx, [rbx + client.max_input]
    test    rcx, rcx
    jz      .out
    mov     rdx, [r13 + qcslot.input]
    add     rdx, [rax + httpasm_client_response.head + httpasm_response_head.content_length]
    jc      .too_long
    cmp     rdx, rcx
    jbe     .out
.too_long:
    mov     rdi, r13
    mov     esi, -EMSGSIZE
    mov     edx, HTTPASM_H3_REQUEST_CANCELLED
    call    qc_slot_fail
    jmp     .out
.trailers:
    mov     rdi, r14
    mov     esi, r15d
    call    httpasm_h3_trailers
    test    eax, eax
    jnz     .malformed_block
    mov     [r13 + qcslot.trailers], r14
    mov     [r13 + qcslot.trailer_records], r15d
    mov     dword [r13 + qcslot.state], QR_TRAILERS
    jmp     .out
.malformed_block:
    mov     r15d, eax
    mov     rdi, r14
    call    free wrt ..plt                  ; refused: its block goes
    mov     eax, r15d
.malformed:
    ; eax = -rule: the request answers -(HTTPASM_ERROR_RULE + rule), its stream H3_MESSAGE_ERROR (RFC 9114 4.1.2).
    sub     eax, HTTPASM_ERROR_RULE
    mov     esi, eax
    mov     rdi, r13
    mov     edx, HTTPASM_H3_MESSAGE_ERROR
    call    qc_slot_fail
    jmp     .out
.no_memory:
    mov     rdi, r13
    mov     esi, -ENOMEM
    mov     edx, HTTPASM_H3_REQUEST_CANCELLED
    call    qc_slot_fail
    jmp     .out
.no_room:
    mov     esi, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_TOO_MANY_FIELDS)
    mov     ecx, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_HEAD_TOO_LARGE)
    cmp     qword [r12 + qclient.output + httpasm_hpack_output.list_size], QC_FIELD_SECTION
    cmova   esi, ecx                        ; the strings, not the records, ran out
    jmp     .excessive
.too_large:
    mov     esi, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_HEAD_TOO_LARGE)
.excessive:
    mov     rdi, r13
    mov     edx, HTTPASM_H3_EXCESSIVE_LOAD
    call    qc_slot_fail
    jmp     .out
.refused:
    cmp     eax, -HTTPASM_ERROR_QPACK_TOO_LARGE
    jne     .decompression
    mov     rdi, r13
    mov     esi, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_QPACK_TOO_LARGE)
    mov     edx, QPACK_DECOMPRESSION_FAILED
    call    qc_slot_fail
    jmp     .out
.decompression:
    mov     edi, QPACK_DECOMPRESSION_FAILED
    call    qc_fail
.out:
    add     rsp, 8
    pop     r15
    pop     r14
    ret

; -----------------------------------------------------------------------------
; qc_keep_section: the section just decoded into the scratch (qclient.output: count records in fields, space_used
;   octets of strings in wbuf) copied into a block of its own - the records, then the strings - and every record's name
;   and value that pointed into the scratch moved to the copy (the static table's point at constant text and stay).
;   In: rbx, r12; called with rsp 16-aligned. Out: rax = the block (malloc'd), or 0 (no memory). Keeps rbx, rbp,
;   r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qc_keep_section:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the call
    mov     r14d, [r12 + qclient.output + httpasm_hpack_output.count]
    shl     r14, 5                          ; the records' octets
    mov     r15, [r12 + qclient.output + httpasm_hpack_output.space_used]
    lea     rdi, [r14 + r15 + 1]            ; (+1: never malloc(0))
    call    malloc wrt ..plt
    test    rax, rax
    jz      .out
    mov     r13, rax
    mov     rdi, r13
    mov     rsi, [rbx + client.fields]
    mov     rcx, r14
    rep     movsb                           ; the records
    lea     rdi, [r13 + r14]
    mov     rsi, [rbx + client.wbuf]
    mov     rcx, r15
    rep     movsb                           ; the strings
    ; Pointers into the scratch [wbuf, wbuf + space_used] move by the copy's distance - its end included: an empty
    ; string written last points there, and moves to the copy's end (the block's spare octet: still a valid pointer).
    mov     rsi, [rbx + client.wbuf]
    lea     r8, [rsi + r15]                 ; the scratch's end
    lea     r9, [r13 + r14]
    sub     r9, rsi                         ; the distance
    mov     rdi, r13
    mov     ecx, [r12 + qclient.output + httpasm_hpack_output.count]
.record:
    test    ecx, ecx
    jz      .kept
    mov     rax, [rdi + httpasm_field.name]
    cmp     rax, rsi
    jb      .value
    cmp     rax, r8
    ja      .value
    add     rax, r9
    mov     [rdi + httpasm_field.name], rax
.value:
    mov     rax, [rdi + httpasm_field.value]
    cmp     rax, rsi
    jb      .next
    cmp     rax, r8
    ja      .next
    add     rax, r9
    mov     [rdi + httpasm_field.value], rax
.next:
    add     rdi, httpasm_field_size
    dec     ecx
    jmp     .record
.kept:
    mov     rax, r13
.out:
    pop     r15
    pop     r14
    pop     r13
    ret
