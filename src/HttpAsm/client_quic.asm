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
; The server's unidirectional streams (qcuni) are read from their first octet by the core's reader (httpasm_h3_read,
; HTTPASM_H3_READ_FROM_SERVER): the control stream's SETTINGS (the field section limit our requests keep, RFC 9114
; 4.2.2), GOAWAY (its IDs never rising, RFC 9114 5.2; a request at or past it is not processed, so it fails as one safe
; to retry); the QPACK encoder stream fed to our decoder (whose empty table refuses any insertion), the QPACK decoder
; stream to our encoder (whose static table makes any acknowledgment an error). A push stream or a CANCEL_PUSH is
; H3_ID_ERROR (we never send MAX_PUSH_ID: RFC 9114 4.6), a second control or QPACK stream H3_STREAM_CREATION_ERROR, a
; critical stream's end or reset H3_CLOSED_CRITICAL_STREAM - each a connection error; a stream of another type is
; stopped (H3_STREAM_CREATION_ERROR) and forgotten.
;
; A request (ha_qc_send, for httpasm_client_send): one at a time, each on a new bidirectional stream: HEADERS (:method;
; :scheme, the request's or "https"; :authority, the request's or the connect's server_name; :path; content-length
; when there is a body or the method defines one; expect: 100-continue when asked; then the caller's fields
; lower-cased, RFC9114-4.2-2#1), QPACK-encoded against the static table, then DATA with the body, then the FIN - one
; block, the body copied into it, which the core reads until its FIN is acknowledged (.blocks). The request is held to
; the caller's field rules (ha_check_fields, HTTP/1.1's writer's), to HTTP/3's own request rules (httpasm_h3_request:
; the server's) and to the server's field section limit before anything goes: what a server would refuse is never
; sent. The response: interim heads (1xx) dropped, 101 malformed (HTTP/3 has no Upgrade); the final head held to the
; response rules (httpasm_h3_response); DATA within its content-length (none for HEAD, 204, 304); trailers
; (httpasm_h3_trailers); the FIN. Frames out of HTTP/3's order are a connection error (H3_FRAME_UNEXPECTED); a malformed
; response a stream error (H3_MESSAGE_ERROR): the request fails, the connection goes on. Every pointer the caller gets
; points into the client's buffers - the body into rbuf, the heads' names and values into wbuf, the records into
; fields - and stays valid until the next call on the client.
;
; Time: a QUIC connection's clock is CLOCK_MONOTONIC in microseconds (qc_clock_us). The connect's timeout_ms bounds
; the handshake, then each wait for the server - the time without a datagram from it, as SO_RCVTIMEO bounds a TCP
; client's reads; httpasm_client_limit's total_ms bounds a send as a whole. Footgun: between calls nothing runs the
; connection - what the server sends meanwhile waits in the socket, the acknowledgments owed wait for the next call -
; so a connection left idle past the idle timeout (30 s, or the server's shorter one) is over at the next send, which
; then fails with -ECONNRESET before anything is sent (safe to retry on a new connection).
;
; Registers: rbx the client (struc client, driver.inc), r12 its QUIC block (struc qclient, below) in every routine
; past the entry points; an event's handlers take it in r15 (qc_events' cursor).
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

extern ha_method_lookup                     ; the core's: (rdi = method, rsi = its octets) -> ax = HTTPASM_METHOD_*, 0
extern ha_tls_random                        ; random.asm: httpasm_tls_random, hidden - its address taken PC-relatively
extern ha_client_free                       ; client.asm: (rdi = client) the socket closed, its memory freed

SYS_connect         equ 42
SYS_poll            equ 7
SYS_clock_gettime   equ 228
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
QC_UNIS             equ 8           ; the server's unidirectional streams at once: our initial_max_streams_uni (RFC
                                    ; 9114 6.2 asks for 3 at least: control and QPACK; the rest for reserved types)
QC_TAIL             equ 64          ; a QPACK stream's instruction not yet whole (our decoder refuses one past 30
                                    ; octets at capacity 0, our encoder takes none past 10: never full)
QC_OPENING          equ 32          ; our control stream's octets: its type, then SETTINGS of two settings (23 at most)
QC_NAME             equ 256         ; the connect's server_name (253 octets at most: a DNS name)
QC_SECTION          equ 65536       ; a HEADERS frame's field section at most, gathered whole before it is decoded
QC_FIELD_SECTION    equ HA_H1_DEFAULT_MAX_HEAD      ; our SETTINGS_MAX_FIELD_SECTION_SIZE: HTTP/1.1's head (64 KiB)
QC_SPACE            equ 2 * QC_FIELD_SECTION        ; wbuf: the head's decoded strings, then the trailers'
QC_HEAD_RECORDS     equ HA_H1_DEFAULT_MAX_FIELDS + 1 ; a head's records: :status and HTTP/1.1's 128 fields
QC_BUFFER           equ 16384       ; the body's room to start with (it grows as the body arrives)
QC_IDLE_MS          equ 30000       ; max_idle_timeout (RFC 9000 10.1)
QC_WINDOW           equ 16 << 20    ; initial_max_data: the connection's receive window
QC_STREAM_WINDOW    equ 4 << 20     ; initial_max_stream_data_bidi_local: each response's
QC_UNI_WINDOW       equ 65536       ; initial_max_stream_data_uni: the server's control and QPACK streams
QC_REASSEMBLY       equ 1 << 20     ; config.reassembly: out-of-order octets held (a lost packet's followers)
QC_PARAMS_PRESENT   equ (1 << HTTPASM_QUIC_TP_MAX_IDLE_TIMEOUT) | (1 << HTTPASM_QUIC_TP_MAX_DATA) | (1 << HTTPASM_QUIC_TP_BIDI_LOCAL) | (1 << HTTPASM_QUIC_TP_UNI) | (1 << HTTPASM_QUIC_TP_STREAMS_UNI)
QPACK_DECOMPRESSION_FAILED  equ 0x200   ; RFC 9204 6's error codes, on the wire as they are
QPACK_ENCODER_STREAM_ERROR  equ 0x201
QPACK_DECODER_STREAM_ERROR  equ 0x202
QUIC_NO_ERROR               equ 0x00    ; RFC 9000 20.1's transport error codes, on the wire as they are
QUIC_INTERNAL_ERROR         equ 0x01
QUIC_NO_APPLICATION_PROTOCOL equ HTTPASM_QUIC_CRYPTO_ERROR + 120    ; CRYPTO_ERROR + TLS's no_application_protocol

; The block's flags (qclient.flags).
QC_STARTED          equ 0x0001      ; httpasm_quic_connect took the connection: it is wiped at the end
QC_CONNECTED        equ 0x0002      ; CONNECTED came
QC_ENDED            equ 0x0004      ; the connection is over (CLOSED came, or the core answered -1)
QC_FAILED           equ 0x0008      ; we closed it (the server broke a rule; a protocol other than h3; a socket error)
QC_DONE             equ 0x0010      ; the request in flight is settled (.request_error says how)
QC_CREDIT           equ 0x0020      ; a STREAMS or ACKED event came: a stream may open now
QC_REFUSED          equ 0x0040      ; the socket reported an ICMP error (ECONNREFUSED) since qc_run last looked
QC_OVER             equ QC_ENDED | QC_FAILED    ; what ends every wait: no more comes on the connection

; The response's reading (qclient.state).
QR_HEAD             equ 0           ; waiting for the final head (interim ones dropped)
QR_BODY             equ 1           ; the final head came: DATA, the trailers or the end may follow
QR_TRAILERS         equ 2           ; the trailers came: only the end may follow
QR_SECTION          equ 4           ; (or'ed) a HEADERS frame's section is being gathered into .section

; A request's block (malloc'd): its link and stream, then the octets the core reads until the FIN is acknowledged.
QB_NEXT             equ 0           ; the next block on qclient.blocks
QB_STREAM           equ 8           ; the stream it was written to
QB_DATA             equ 32          ; HEADERS' head (written just before the section: 16 octets of room), the section

; One of the server's unidirectional streams.
struc qcuni
    .id:                resq 1      ; the stream's ID; 0: the slot is free (the server's are 3, 7, 11 ...)
    .type:              resq 1      ; its type (RFC 9114 6.2), -1 until its header came whole
    .reader:            resb HTTPASM_H3_READER_SIZE
endstruc

; The QUIC block (client.quic): everything the connection is, allocated 64-aligned and zeroed at the connect.
struc qclient
    .conn:              resb HTTPASM_QUIC_CONNECTION_SIZE   ; first: httpasm_client_tls answers its TLS state - the
                                                            ; connection's own first member
    .config:            resb httpasm_quic_config_size       ; ours: the connection keeps it by pointer
    .path:              resb httpasm_quic_path_size         ; our socket's address and the server's
    .burst:             resb httpasm_quic_burst_size        ; what httpasm_quic_send wrote
    .h3event:           resb httpasm_h3_event_size          ; what the HTTP/3 reader found
    .output:            resb httpasm_hpack_output_size      ; the QPACK decoder's output record
    .events:            resb QC_EVENTS * httpasm_quic_event_size
    .unis:              resb QC_UNIS * qcuni_size           ; the server's unidirectional streams
    .reader:            resb HTTPASM_H3_READER_SIZE         ; the response's (the request in flight's stream)
    .opening:           resb QC_OPENING                     ; our control stream's octets: read until acknowledged
    .enc_tail:          resb QC_TAIL                        ; the server's encoder stream's instruction not yet whole
    .dec_tail:          resb QC_TAIL                        ; its decoder stream's
    .name:              resb QC_NAME                        ; the connect's server_name: the default :authority
    .memory:            resq 1      ; the connection's memory (config.memory octets)
    .qpack:             resq 1      ; the QPACK block (posix_memalign'd): the decoder, then the encoder
    .decoder:           resq 1
    .encoder:           resq 1
    .blocks:            resq 1      ; requests whose FIN is not acknowledged yet (QB_*), newest first
    .control:           resq 1      ; our control stream (-1 until it opens)
    .peer_control:      resq 1      ; the server's control stream (-1 until it comes)
    .peer_encoder:      resq 1      ; its QPACK encoder stream (-1 until it comes)
    .peer_decoder:      resq 1      ; its QPACK decoder stream (-1 until it comes)
    .peer_field_limit:  resq 1      ; its SETTINGS_MAX_FIELD_SECTION_SIZE (UINT64_MAX until its SETTINGS say)
    .peer_table:        resq 1      ; its SETTINGS_QPACK_MAX_TABLE_CAPACITY (0 until said)
    .peer_blocked:      resq 1      ; its SETTINGS_QPACK_BLOCKED_STREAMS (0 until said)
    .goaway:            resq 1      ; its GOAWAY's stream ID (UINT64_MAX until one came)
    .next_request:      resq 1      ; the stream the next request opens (0, 4, 8 ...: the core's order)
    .stream:            resq 1      ; the request in flight's stream (-1: none)
    .response:          resq 1      ; the caller's httpasm_client_response, while a send runs
    .section_length:    resq 1      ; the HEADERS frame's section being gathered: its octets
    .gathered:          resq 1      ; how many came so far
    .input:             resq 1      ; the response's octets so far (frames' payloads): max_response's count
    .space_used:        resq 1      ; wbuf's octets the final head's names and values took
    .name_length:       resd 1
    .enc_tail_length:   resd 1
    .dec_tail_length:   resd 1
    .flags:             resd 1      ; QC_*
    .error:             resd 1      ; the connection's end as the client's -errno (0 while it lives)
    .state:             resd 1      ; QR_*
    .request_error:     resd 1      ; with QC_DONE: 0, or the send's answer
    .head_records:      resd 1      ; the final head's records (:status and its fields)
    .trailer_records:   resd 1      ; the trailers' records
    .method_id:         resd 1      ; the request's HTTPASM_METHOD_* (HEAD's answer has no content)
    alignb 64
    .in:                resb QC_DATAGRAM    ; a datagram read (the core opens its packets in place)
    .out:               resb QC_OUT         ; a burst written; a session saved (qc_save_session's scratch)
    .section:           resb QC_SECTION     ; a HEADERS frame's field section, gathered
endstruc

; httpasm_client_tls answers client.quic for a QUIC client: the block's start must be the connection's, whose first
; member is its TLS state. Checked when the file is assembled (client.asm's way: 0 while it holds, -1 refused).
[absolute 0]
    times (qclient.conn == 0) - 1 resb 1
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

section .text

; =============================================================================
; The connection
; =============================================================================

; -----------------------------------------------------------------------------
; httpasm_client *httpasm_client_connect_quic(const httpasm_quic_address *address, uint32_t timeout_ms,
;     const httpasm_tls13_client_config *tls, const char *server_name, const uint8_t *session,
;     size_t session_length, int *error)
;   A client speaking HTTP/3 to the server at address (IPv4 or IPv6, its port in host order), over QUIC: the handshake
;   complete, ALPN "h3", our control stream written, before it returns (this file's header). tls: initialized by
;   httpasm_tls13_client_config_init with HTTPASM_TLS_QUIC and ALPN offering "h3" - kept by pointer: it outlives the
;   client. server_name: the server's DNS name, NUL-terminated (NULL: none): TLS's server_name, the identity a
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
    movzx   eax, word [r13 + httpasm_quic_address.family]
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
    mov     rax, -1
    mov     [r12 + qclient.control], rax
    mov     [r12 + qclient.peer_control], rax
    mov     [r12 + qclient.peer_encoder], rax
    mov     [r12 + qclient.peer_decoder], rax
    mov     [r12 + qclient.peer_field_limit], rax   ; unlimited until the server's SETTINGS say (RFC 9114 7.2.4.1)
    mov     [r12 + qclient.goaway], rax             ; no GOAWAY: every stream may still be processed
    mov     [r12 + qclient.stream], rax             ; no request in flight
    ; The client's buffers: the body (rbuf, grown as it arrives), the decoded heads' names and values (wbuf: the
    ; head's, then the trailers'; a request's field list before them), the field records.
    mov     edi, QC_BUFFER
    call    malloc wrt ..plt
    mov     [rbx + client.rbuf], rax
    mov     qword [rbx + client.rcap], QC_BUFFER
    test    rax, rax
    jz      .no_memory_client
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
    movzx   edi, word [r13 + httpasm_quic_address.family]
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
    cmp     word [r13 + httpasm_quic_address.family], AF_INET6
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
    ; The server's socket address.
    movzx   eax, word [r13 + httpasm_quic_address.port]
    xchg    al, ah                          ; network order
    mov     [rsp + CQ_ADDRESS + 2], ax
    mov     edx, 16
    cmp     word [r13 + httpasm_quic_address.family], AF_INET6
    je      .address6
    mov     word [rsp + CQ_ADDRESS], AF_INET
    mov     eax, [r13 + httpasm_quic_address.address]
    mov     [rsp + CQ_ADDRESS + 4], eax
    mov     qword [rsp + CQ_ADDRESS + 8], 0
    jmp     .connect
.address6:
    mov     word [rsp + CQ_ADDRESS], AF_INET6
    mov     dword [rsp + CQ_ADDRESS + 4], 0 ; no flow information
    mov     rax, [r13 + httpasm_quic_address.address]
    mov     [rsp + CQ_ADDRESS + 8], rax
    mov     rax, [r13 + httpasm_quic_address.address + 8]
    mov     [rsp + CQ_ADDRESS + 16], rax
    mov     eax, [r13 + httpasm_quic_address.scope_id]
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
    movzx   eax, word [r13 + httpasm_quic_address.family]
    mov     [r12 + qclient.path + httpasm_quic_path.local + httpasm_quic_address.family], ax
    movzx   eax, word [rsp + CQ_LOCAL + 2]
    xchg    al, ah                          ; host order
    mov     [r12 + qclient.path + httpasm_quic_path.local + httpasm_quic_address.port], ax
    cmp     word [r13 + httpasm_quic_address.family], AF_INET6
    je      .local6
    mov     eax, [rsp + CQ_LOCAL + 4]
    mov     [r12 + qclient.path + httpasm_quic_path.local + httpasm_quic_address.address], eax
    jmp     .remote
.local6:
    mov     rax, [rsp + CQ_LOCAL + 8]
    mov     [r12 + qclient.path + httpasm_quic_path.local + httpasm_quic_address.address], rax
    mov     rax, [rsp + CQ_LOCAL + 16]
    mov     [r12 + qclient.path + httpasm_quic_path.local + httpasm_quic_address.address + 8], rax
    mov     eax, [rsp + CQ_LOCAL + 24]
    mov     [r12 + qclient.path + httpasm_quic_path.local + httpasm_quic_address.scope_id], eax
.remote:
    lea     rdi, [r12 + qclient.path + httpasm_quic_path.remote]
    mov     rsi, r13
    mov     ecx, httpasm_quic_address_size
    rep     movsb

    ; Our configuration (this file's header says why each value).
    mov     [r12 + qclient.config + httpasm_quic_config.tls_client], r15
    lea     rax, [rel ha_tls_random]
    mov     [r12 + qclient.config + httpasm_quic_config.random], rax
    mov     dword [r12 + qclient.config + httpasm_quic_config.versions], HTTPASM_QUIC_V1
    mov     dword [r12 + qclient.config + httpasm_quic_config.versions + 4], HTTPASM_QUIC_V2
    mov     dword [r12 + qclient.config + httpasm_quic_config.reassembly], QC_REASSEMBLY
    lea     rdi, [r12 + qclient.config + httpasm_quic_config.params]
    mov     qword [rdi + httpasm_quic_params.max_idle_timeout], QC_IDLE_MS
    mov     qword [rdi + httpasm_quic_params.initial_max_data], QC_WINDOW
    mov     qword [rdi + httpasm_quic_params.initial_max_stream_data_bidi_local], QC_STREAM_WINDOW
    mov     qword [rdi + httpasm_quic_params.initial_max_stream_data_uni], QC_UNI_WINDOW
    mov     qword [rdi + httpasm_quic_params.initial_max_streams_uni], QC_UNIS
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
    mov     [r12 + qclient.decoder], rdi
    mov     rsi, [rsp + CQ_DSIZE]
    lea     rax, [rdi + rsi]
    mov     [r12 + qclient.encoder], rax
    xor     edx, edx
    xor     ecx, ecx
    call    httpasm_qpack_decoder_init      ; (its own size and limits: it cannot refuse)
    mov     rdi, [r12 + qclient.encoder]
    mov     rsi, [rsp + CQ_ESIZE]
    xor     edx, edx
    xor     ecx, ecx
    mov     r8d, HTTPASM_QPACK_HUFFMAN      ; strings Huffman-coded where that is shorter
    call    httpasm_qpack_encoder_init      ; (likewise)

.start:
    ; TLS's options: the server name (the block's copy), the session.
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
    mov     rax, [rsp + CQ_SESSION]
    mov     [rsp + CQ_OPTIONS + httpasm_tls13_client_options.session], rax
    mov     rax, [rsp + CQ_SESSION_LENGTH]
    mov     [rsp + CQ_OPTIONS + httpasm_tls13_client_options.session_length], rax
    call    qc_clock_us
    lea     rdi, [r12 + qclient.conn]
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
    ; A session the engine cannot offer (expired, made for another name or version) fails the start: it is dropped and
    ; the handshake goes on in full, as the TCP client drops one (connect_tls's -2). Without one the refusal stands.
    cmp     qword [rsp + CQ_SESSION], 0
    je      .refused
    mov     qword [rsp + CQ_SESSION], 0
    mov     qword [rsp + CQ_SESSION_LENGTH], 0
    jmp     .start
.started:
    or      dword [r12 + qclient.flags], QC_STARTED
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
    test    dword [r12 + qclient.flags], QC_OVER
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
;   (httpasm_quic_wipe: its keys, TLS's, the memory it was given); every buffer freed, the requests' blocks the server
;   never acknowledged whole among them; the saved session - a secret - zeroed before it is freed. A block whose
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
    test    dword [r12 + qclient.flags], QC_STARTED
    jz      .memory
    test    dword [r12 + qclient.flags], QC_ENDED
    jnz     .wipe
    lea     rdi, [r12 + qclient.conn]
    mov     esi, HTTPASM_H3_NO_ERROR
    mov     edx, 1                          ; an application's close
    xor     ecx, ecx
    xor     r8d, r8d
    call    httpasm_quic_close              ; (-1 when closing already: ours went, nothing more is said)
    call    qc_flush
.wipe:
    lea     rdi, [r12 + qclient.conn]
    call    httpasm_quic_wipe
.memory:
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
    call    free wrt ..plt
    jmp     .blocks
.session:
    call    qc_drop_session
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
;   a call the kernel refuses (a seccomp filter) reads 0 rather than the stack's leftovers. Clobbers rcx, rdx, rsi, rdi,
;   r11 and the flags.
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
    lea     rdi, [r12 + qclient.conn]
    lea     rsi, [r12 + qclient.out]
    mov     edx, QC_OUT
    mov     rcx, rax
    lea     r8, [r12 + qclient.burst]
    call    httpasm_quic_send
    test    rax, rax
    jle     .out                            ; nothing due (0), or closed (-1)
    mov     r13, rax                        ; the burst's octets
    xor     r14d, r14d                      ; the next datagram's offset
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
    or      dword [r12 + qclient.flags], QC_REFUSED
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
RN_FRAME            equ 48      ; three pushes + 48 + the return address: aligned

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
    test    dword [r12 + qclient.flags], QC_REFUSED
    jz      .judge
    and     dword [r12 + qclient.flags], ~QC_REFUSED
    test    dword [r12 + qclient.flags], QC_CONNECTED
    jnz     .judge
    mov     edi, -ECONNREFUSED
    mov     esi, QUIC_NO_ERROR
    call    qc_abandon
.judge:
    mov     eax, [rsp + RN_MASK]
    test    [r12 + qclient.flags], eax
    jnz     .met
    call    qc_clock_us
    mov     r13, rax                        ; now
    lea     rdi, [r12 + qclient.conn]
    call    httpasm_quic_deadline
    mov     r14, rax                        ; the connection's next timer
    cmp     r14, r13
    ja      .wait_time
    ; A timer due, or events an earlier call's array had no room for (the deadline 0): run now.
    lea     rdi, [r12 + qclient.conn]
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
    jz      .top                            ; the time: the top runs what is due, or ends the wait
    mov     dword [rsp + RN_BUDGET], QC_DRAIN
.drain:
    mov     edi, [rbx + client.fd]
    lea     rsi, [r12 + qclient.in]
    mov     edx, QC_DATAGRAM
    mov     r10d, MSG_DONTWAIT
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_recvfrom
    syscall
    cmp     rax, -EINTR
    je      .drain
    cmp     rax, -EAGAIN
    je      .top                            ; all taken
    cmp     rax, -ECONNREFUSED
    je      .icmp
    test    rax, rax
    js      .socket_failed
    jz      .next                           ; an empty datagram: no packet in it
    mov     r14, rax                        ; its octets
    call    qc_clock_us
    mov     r13, rax
    call    .idle_from                      ; the server is there: the per-wait timeout starts again
    lea     rdi, [r12 + qclient.conn]
    lea     rsi, [r12 + qclient.in]
    mov     rdx, r14
    xor     ecx, ecx                        ; the path: the active one's (the socket is connected to it)
    xor     r8d, r8d                        ; its ECN mark: not read (nothing is counted)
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
    or      dword [r12 + qclient.flags], QC_REFUSED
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
    test    dword [r12 + qclient.flags], QC_FAILED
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
    or      dword [r12 + qclient.flags], QC_CREDIT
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
    lea     rdi, [r12 + qclient.conn]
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
    cmp     rax, [r12 + qclient.control]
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
; qc_connected: the handshake completed (CONNECTED, its data/length the protocol ALPN chose). QC_CONNECTED first, so
;   the connect's wait ends whatever follows. The protocol must be "h3": another the configuration offered is a
;   connection error of no_application_protocol (0x0178: RFC9001-8.1-2#2, 8.1-3#4 - this client cannot speak it), and the
;   connect fails with -EPROTO, as the TCP client refuses a protocol other than http/1.1. Then our control stream opens
;   with SETTINGS (this file's
;   header): its octets stay in the block, which the core reads until they are acknowledged. A server that allows us no
;   unidirectional stream leaves HTTP/3 no control stream (RFC 9114 6.2.1): H3_GENERAL_PROTOCOL_ERROR, as the server's
;   engine answers a client that does the same (h3.asm's ha_h3_open).
;   In: rbx, r12, r15 = the event; called with rsp 16-aligned. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
CN_SETTINGS         equ 0       ; httpasm_h3_setting[2]
CN_RANDOM           equ 32      ; the reserved setting's random octets (8)
CN_FRAME            equ 40      ; the return address + 40: aligned for the calls

align 16
qc_connected:
    sub     rsp, CN_FRAME
    or      dword [r12 + qclient.flags], QC_CONNECTED
    cmp     qword [r15 + httpasm_quic_event.length], 2
    jne     .not_h3
    mov     rax, [r15 + httpasm_quic_event.data]
    cmp     word [rax], 'h3'
    jne     .not_h3
    lea     rdi, [r12 + qclient.conn]
    mov     esi, 1
    call    httpasm_quic_stream_open
    test    rax, rax
    js      .no_stream
    mov     [r12 + qclient.control], rax
    ; SETTINGS: the field section's limit, then a reserved setting - identifier 0x1f * N + 0x21 for a random 32-bit N
    ; (far below 2^62), value random too: a fixed one would let a server learn to skip only it. A draw that fails
    ; leaves the zeros: 0x21 = 0 is still reserved, and the setting has no meaning to protect.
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
    mov     byte [r12 + qclient.opening], HTTPASM_H3_STREAM_CONTROL
    lea     rdi, [r12 + qclient.opening + 1]
    mov     esi, QC_OPENING - 1
    lea     rdx, [rsp + CN_SETTINGS]
    mov     ecx, 2
    call    httpasm_h3_write_settings       ; (two valid identifiers, values below 2^62: 23 octets, it cannot refuse)
    lea     rcx, [rax + 1]                  ; and the stream's type before it
    lea     rdi, [r12 + qclient.conn]
    mov     rsi, [r12 + qclient.control]
    lea     rdx, [r12 + qclient.opening]
    xor     r8d, r8d                        ; never a FIN: the control stream lasts as long as the connection
    call    httpasm_quic_stream_write       ; (a fresh stream takes its first write)
    jmp     .out
.not_h3:
    mov     edi, -EPROTO
    mov     esi, QUIC_NO_APPLICATION_PROTOCOL
    call    qc_abandon
    jmp     .out
.no_stream:
    mov     edi, HTTPASM_H3_GENERAL_PROTOCOL_ERROR
    call    qc_fail
.out:
    add     rsp, CN_FRAME
    ret

; -----------------------------------------------------------------------------
; qc_closed: the connection ended (CLOSED: a its code, flags HTTPASM_QUIC_EF_*). QC_ENDED; and unless our own failure
;   named the end first (.error set), the end as the client's -errno: the idle timeout -ETIMEDOUT; a stateless reset
;   -ECONNRESET; no version in common (or a Retry or Version Negotiation a client may not accept) -ECONNREFUSED; TLS's
;   alert (CRYPTO_ERROR + alert, RFC 9001 4.8) -(HTTPASM_ERROR_TLS_ALERT + alert [+ HTTPASM_ERROR_TLS_PEER for the
;   server's]) - and the saved session forgotten, as the TCP client forgets a fatally failed connection's (RFC 9846 6:
;   its PSKs "SHOULD be discarded"); the server's close otherwise -ECONNRESET (its H3_NO_ERROR after a GOAWAY too); our
;   core's own close -EPROTO (the server broke QUIC's rules).
;   In: rbx, r12, r15 = the event; called with rsp 16-aligned. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
qc_closed:
    sub     rsp, 8
    or      dword [r12 + qclient.flags], QC_ENDED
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
    mov     edx, -ECONNRESET
    test    ecx, HTTPASM_QUIC_EF_APPLICATION
    jnz     .set                            ; the server's application closed it (ours names its end before)
    mov     rax, [r15 + httpasm_quic_event.a]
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
    or      dword [r12 + qclient.flags], QC_ENDED
    cmp     dword [r12 + qclient.error], 0
    jne     .out
    mov     dword [r12 + qclient.error], -ECONNRESET
.out:
    ret

; -----------------------------------------------------------------------------
; qc_fail: a connection error of HTTP/3's or QPACK's (RFC 9114 8; RFC 9204 6): the connection closes with the code as
;   an application's error (CONNECTION_CLOSE 0x1d) - its frame goes with the next qc_flush -, QC_FAILED ends every wait
;   and every event after it but CLOSED, and its end is -EPROTO for the client's calls (unless one was named: the
;   first stands, as the core's first close does).
;   In: rbx, r12, edi = the code; called with rsp 16-aligned. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
qc_fail:
    sub     rsp, 8
    or      dword [r12 + qclient.flags], QC_FAILED
    cmp     dword [r12 + qclient.error], 0
    jne     .close
    mov     dword [r12 + qclient.error], -EPROTO
.close:
    mov     esi, edi
    lea     rdi, [r12 + qclient.conn]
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
    or      dword [r12 + qclient.flags], QC_FAILED
    cmp     dword [r12 + qclient.error], 0
    jne     .close
    mov     [r12 + qclient.error], edi
.close:
    lea     rdi, [r12 + qclient.conn]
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
    lea     rdi, [r12 + qclient.conn]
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
    lea     rdi, [r12 + qclient.conn]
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
; =============================================================================

; -----------------------------------------------------------------------------
; qc_uni_find: the slot of the server's unidirectional stream rdi, or 0 when none holds it (rdi 0: the first free
;   slot - no stream of the server's is 0). In: r12, rdi. Out: rax. A leaf: clobbers rcx.
; -----------------------------------------------------------------------------
align 16
qc_uni_find:
    lea     rax, [r12 + qclient.unis]
    lea     rcx, [rax + QC_UNIS * qcuni_size]
.next:
    cmp     [rax + qcuni.id], rdi
    je      .out
    add     rax, qcuni_size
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
;   connection error. The slots never run out: the server may open QC_UNIS unidirectional streams at once (our
;   initial_max_streams_uni, raised only as they end), and each holds a slot only while it lives.
;   GOAWAY (RFC 9114 5.2): its ID never rises (H3_ID_ERROR), and a request in flight at or past it will not be
;   processed - it fails at once with -EAGAIN (safe to retry, on another connection).
;   In: rbx, r12, r15 = the event; called with rsp 16-aligned. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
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
    mov     [r13 + qcuni.id], rcx
    mov     qword [r13 + qcuni.type], -1
    lea     rdi, [r13 + qcuni.reader]
    mov     esi, HTTPASM_H3_READ_UNI | HTTPASM_H3_READ_FROM_SERVER
    call    httpasm_h3_reader_init
    jmp     .input
.known:
    mov     r13, rax
.input:
    mov     r14, [r15 + httpasm_quic_event.data]
    mov     rbp, [r15 + httpasm_quic_event.length]
.read:
    lea     rdi, [r13 + qcuni.reader]
    mov     rsi, r14
    mov     rdx, rbp
    lea     rcx, [r12 + qclient.h3event]
    call    httpasm_h3_read
    test    rax, rax
    js      .error
    add     r14, rax
    sub     rbp, rax
    mov     eax, [r12 + qclient.h3event + httpasm_h3_event.event]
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
    mov     rdi, [r12 + qclient.encoder]
    mov     rsi, [r12 + qclient.peer_table]
    mov     rdx, [r12 + qclient.peer_blocked]
    call    httpasm_qpack_encoder_settings
    jmp     .read
.type:
    mov     rsi, [r12 + qclient.h3event + httpasm_h3_event.type]
    call    qc_uni_type
    test    eax, eax
    jnz     .out                            ; stopped and forgotten: the rest is dropped
    jmp     .judged
.payload:
    mov     rsi, [r12 + qclient.h3event + httpasm_h3_event.data]
    mov     rdx, [r12 + qclient.h3event + httpasm_h3_event.size]
    xor     edi, edi                        ; the encoder stream's: our decoder takes them
    cmp     qword [r13 + qcuni.type], HTTPASM_H3_STREAM_QPACK_ENCODER
    je      .qpack
    mov     edi, 1                          ; the decoder stream's: our encoder does
.qpack:
    call    qc_qpack_input
    jmp     .judged
.setting:
    mov     rdi, [r12 + qclient.h3event + httpasm_h3_event.id]
    mov     rsi, [r12 + qclient.h3event + httpasm_h3_event.value]
    cmp     rdi, HTTPASM_H3_SETTING_QPACK_MAX_TABLE_CAPACITY
    je      .table
    cmp     rdi, HTTPASM_H3_SETTING_MAX_FIELD_SECTION_SIZE
    je      .limit
    mov     [r12 + qclient.peer_blocked], rsi   ; HTTPASM_H3_SETTING_QPACK_BLOCKED_STREAMS (the reader reports three)
    jmp     .read
.table:
    mov     [r12 + qclient.peer_table], rsi
    jmp     .read
.limit:
    mov     [r12 + qclient.peer_field_limit], rsi
    jmp     .read
.frame:
    mov     rsi, [r12 + qclient.h3event + httpasm_h3_event.value]
    mov     rax, [r12 + qclient.h3event + httpasm_h3_event.type]
    cmp     rax, HTTPASM_H3_FRAME_GOAWAY
    je      .goaway
    cmp     rax, HTTPASM_H3_FRAME_SETTINGS
    je      .read                           ; its settings follow
    ; CANCEL_PUSH (the reader reports no other frame here: MAX_PUSH_ID from a server it refuses itself): we never sent
    ; MAX_PUSH_ID, so no push ID is within ours (RFC 9114 7.2.3).
    jmp     .id_error
.goaway:
    cmp     rsi, [r12 + qclient.goaway]
    ja      .id_error                       ; rising (RFC 9114 5.2)
    mov     [r12 + qclient.goaway], rsi
    mov     rax, [r12 + qclient.stream]
    cmp     rax, -1
    je      .read                           ; no request in flight
    test    dword [r12 + qclient.flags], QC_DONE
    jnz     .read
    cmp     rax, rsi
    jb      .read                           ; below it: the server goes on with it
    mov     edi, -EAGAIN
    mov     esi, HTTPASM_H3_REQUEST_CANCELLED
    call    qc_request_fail
    jmp     .read
.judged:
    ; After a connection error nothing on these streams matters: the closing connection never uses their state again.
    test    dword [r12 + qclient.flags], QC_FAILED
    jz      .read
    jmp     .out
.taken:
    test    dword [r15 + httpasm_quic_event.flags], HTTPASM_QUIC_EF_FIN
    jz      .out
    lea     rdi, [r13 + qcuni.reader]
    call    httpasm_h3_reader_end
    test    eax, eax
    jnz     .error
    mov     qword [r13 + qcuni.id], 0       ; ended cleanly: the slot is free
    jmp     .out
.no_slot:
    mov     edi, HTTPASM_H3_INTERNAL_ERROR
    call    qc_fail
    jmp     .out
.id_error:
    mov     edi, HTTPASM_H3_ID_ERROR
    call    qc_fail
    jmp     .out
.error:
    neg     eax                             ; the reader's -code: the code
    mov     edi, eax
    call    qc_fail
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
    mov     [r13 + qcuni.type], rsi
    lea     rax, [r12 + qclient.peer_control]
    cmp     rsi, HTTPASM_H3_STREAM_CONTROL
    je      .critical
    lea     rax, [r12 + qclient.peer_encoder]
    cmp     rsi, HTTPASM_H3_STREAM_QPACK_ENCODER
    je      .critical
    lea     rax, [r12 + qclient.peer_decoder]
    cmp     rsi, HTTPASM_H3_STREAM_QPACK_DECODER
    je      .critical
    cmp     rsi, HTTPASM_H3_STREAM_PUSH
    je      .push
    lea     rdi, [r12 + qclient.conn]
    mov     rsi, [r13 + qcuni.id]
    mov     edx, HTTPASM_H3_STREAM_CREATION_ERROR
    call    httpasm_quic_stream_stop
    mov     qword [r13 + qcuni.id], 0
    mov     eax, 1
    jmp     .out
.critical:
    cmp     qword [rax], -1
    jne     .second
    mov     rcx, [r13 + qcuni.id]
    mov     [rax], rcx
    xor     eax, eax
    jmp     .out
.second:
    mov     edi, HTTPASM_H3_STREAM_CREATION_ERROR
    call    qc_fail
    xor     eax, eax
    jmp     .out
.push:
    mov     edi, HTTPASM_H3_ID_ERROR
    call    qc_fail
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
align 16
qc_uni_reset:
    mov     rdi, [r15 + httpasm_quic_event.a]
    call    qc_uni_find
    test    rax, rax
    jz      .out
    ; A critical type: control (0), or QPACK's (2, 3) - a push stream (1) failed the connection when it said its type,
    ; and a stream of another type was stopped and forgotten then; -1, no type yet, is past them all unsigned.
    cmp     qword [rax + qcuni.type], HTTPASM_H3_STREAM_QPACK_DECODER
    ja      .free
    mov     edi, HTTPASM_H3_CLOSED_CRITICAL_STREAM
    jmp     qc_fail                         ; (a tail call)
.free:
    mov     qword [rax + qcuni.id], 0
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
    lea     r13, [r12 + qclient.enc_tail]
    test    ebp, ebp
    jz      .round
    lea     r13, [r12 + qclient.dec_tail]
.round:
    ; As many of the new octets as the tail has room for.
    mov     eax, [r12 + qclient.enc_tail_length]
    test    ebp, ebp
    jz      .length
    mov     eax, [r12 + qclient.dec_tail_length]
.length:
    mov     ecx, QC_TAIL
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
    mov     [r12 + qclient.enc_tail_length], edx
    mov     rdi, [r12 + qclient.decoder]
    call    httpasm_qpack_decoder_feed
    jmp     .fed
.encoder:
    mov     [r12 + qclient.dec_tail_length], edx
    mov     rdi, [r12 + qclient.encoder]
    call    httpasm_qpack_encoder_feed
.fed:
    test    rax, rax
    js      .refused
    mov     ecx, [rsp]                      ; the tail's octets
    jnz     .taken
    cmp     ecx, QC_TAIL
    je      .refused                        ; full, and no instruction whole in it: none is that long
.taken:
    ; The octets taken leave the tail; the rest moves to its start (a forward copy down: safe over the overlap).
    sub     ecx, eax
    test    ebp, ebp
    jnz     .decoder_tail
    mov     [r12 + qclient.enc_tail_length], ecx
    jmp     .move
.decoder_tail:
    mov     [r12 + qclient.dec_tail_length], ecx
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
    call    qc_fail
.out:
    add     rsp, 8
    pop     r15
    pop     r14
    pop     r13
    pop     rbp
    ret

; =============================================================================
; The request
; =============================================================================

; -----------------------------------------------------------------------------
; ha_qc_send: httpasm_client_send for a QUIC client (client.asm hands it over, the same arguments): one request on a
;   new bidirectional stream, its response read whole (this file's header).
;   In: rdi = the client, rsi = the request, rdx = the body, rcx = its length, r8 = the response.
;   Out: eax = 0, the response filled (its pointers into the client's buffers, valid until the next call); or
;   -ENOTCONN (closed: before, or by a connection's end, a GOAWAY, a request that asked to close); -(HTTPASM_ERROR_RULE +
;   rule) for a request refused before anything was sent - the caller's fields (ha_check_fields), HTTP/3's request rules
;   (httpasm_h3_request: no :authority for an https request, a target or authority not of their grammar ...), a field
;   section past the server's SETTINGS_MAX_FIELD_SECTION_SIZE (HEAD_TOO_LARGE) - the connection unchanged; for a
;   malformed response - its head (httpasm_h3_response's rule; 101's STATUS), its DATA (none may come, or past or short
;   of its content-length: CONTENT_LENGTH), its trailers, a section past our limits (HEAD_TOO_LARGE, TOO_MANY_FIELDS),
;   a section QPACK cannot hold (QPACK_TOO_LARGE) - the stream stopped and reset, the connection going on; -EAGAIN for a
;   request the server did not process (H3_REQUEST_REJECTED, or past its GOAWAY: safe to retry); -ECONNRESET for one it
;   reset otherwise, or ended before a final head; -EMSGSIZE past httpasm_client_limit's max_response and -ETIMEDOUT
;   past its total_ms or the connect's timeout_ms without a datagram (the stream cancelled, the connection going on);
;   -ENOMEM; and the connection's end (-ECONNRESET: the server closed it - while idle too, before anything was sent;
;   -EPROTO: it broke HTTP/3's or QUIC's rules; -ETIMEDOUT: the idle timeout), after which the client is closed.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
SQ_VIEW             equ 0       ; httpasm_request (96): our request as httpasm_h3_request reads it
SQ_DIGITS           equ 96      ; content-length's digits (24: written backwards from SQ_DIGITS + 24)
SQ_HEAD             equ 120     ; HEADERS' head, made here first (16)
SQ_BLOCK            equ 136     ; the request's block
SQ_SECTION          equ 144     ; the encoder's bound, then the section's octets
SQ_SIZE             equ 152     ; the field section's size as RFC 9114 4.2.2 counts it: name + value + 32 a field
SQ_DEADLINE         equ 160     ; the send's end (us; -1: none)
SQ_RESPONSE         equ 168     ; the caller's response
SQ_ITEMS            equ 176     ; the list's records
SQ_NAMES            equ 184     ; where the next lower-cased name goes
SQ_START            equ 192     ; the write's first octet
SQ_FIELD            equ 200     ; the caller's next field
SQ_FRAME            equ 216     ; six pushes + 216 + the return address: aligned
    times -(SQ_FRAME % 16 != 8) db 0    ; (48 + 8 + SQ_FRAME a multiple of 16: the calls aligned)

global ha_qc_send:function hidden (ha_qc_send.end - ha_qc_send)
align 16
ha_qc_send:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, SQ_FRAME
    mov     rbx, rdi
    mov     r12, [rbx + client.quic]
    mov     r13, rsi                        ; the request
    mov     r14, rdx                        ; the body
    mov     r15, rcx                        ; its length
    mov     [rsp + SQ_RESPONSE], r8
    mov     eax, -ENOTCONN
    cmp     dword [rbx + client.open], 0
    je      .out
    ; httpasm_client_limit's total: this send's end on the connection's clock (-1: none).
    mov     qword [rsp + SQ_DEADLINE], -1
    cmp     dword [rbx + client.total], 0
    je      .no_deadline
    call    qc_clock_us
    mov     ecx, [rbx + client.total]
    imul    rcx, rcx, 1000
    add     rax, rcx
    mov     [rsp + SQ_DEADLINE], rax
.no_deadline:
    ; The last response leaves the client's buffers (its body; its strings in wbuf are written over from the start).
    mov     qword [rbx + client.rlen], 0
    ; What came while the client was idle is taken first - one round that waits for nothing (the -ETIMEDOUT that ends
    ; it is its end, no failure): a server that closed the connection, or sent GOAWAY, shows now, before anything goes.
    xor     edi, edi
    xor     esi, esi
    call    qc_run
    test    dword [r12 + qclient.flags], QC_OVER
    jnz     .connection_over

    ; The field list, in wbuf: the records, then the caller's names lower-cased. The caller's fields first, held to the
    ; request writer's rules (ha_check_fields: tokens, valid values, none of the fields the client owns - Content-Length,
    ; Host, Expect, Upgrade, the connection's own, TE - as HTTP/1.1's writer refuses them).
    mov     rdi, [r13 + httpasm_request.fields]
    mov     esi, [r13 + httpasm_request.field_count]
    mov     edx, HA_CHECK_REQUEST
    call    ha_check_fields
    test    eax, eax
    jnz     .caller_rule
    mov     eax, [r13 + httpasm_request.field_count]
    lea     rbp, [rax + 6]
    shl     rbp, 5                          ; the records: the caller's and ours (six at most)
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
    jz      .no_memory                      ; (the old room stays the client's)
    mov     [rbx + client.wbuf], rax
    mov     [rbx + client.wcap], rbp
.room:
    mov     rdi, [r13 + httpasm_request.method]
    mov     esi, [r13 + httpasm_request.method_length]
    call    ha_method_lookup
    movzx   eax, ax
    mov     [r12 + qclient.method_id], eax
    xor     eax, eax
    mov     [rsp + SQ_ITEMS], eax
    mov     [rsp + SQ_SIZE], rax
    mov     eax, [r13 + httpasm_request.field_count]
    add     eax, 6
    shl     rax, 5
    add     rax, [rbx + client.wbuf]
    mov     [rsp + SQ_NAMES], rax
    lea     rsi, [rel s_method]
    mov     ecx, 7
    mov     rdx, [r13 + httpasm_request.method]
    mov     r8d, [r13 + httpasm_request.method_length]
    xor     r9d, r9d
    call    .item
    ; :scheme, the request's - or https: HTTP/3 is secured (RFC 9114 3.1).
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
    ; :authority, the request's - or the connect's server_name; without either none goes, and HTTP/3's rules refuse
    ; the request below (an https request names its authority: RFC 9114 4.3.1).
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
    ; content-length: the body's octets when there is one, or when the method defines content - POST, PUT and PATCH
    ; get 0 (RFC9110-8.6-5#1), as HTTP/1.1's client frames them; others send none (8.6-5#2).
    test    r15, r15
    jnz     .length
    mov     eax, [r12 + qclient.method_id]
    cmp     eax, HTTPASM_METHOD_POST
    je      .length
    cmp     eax, HTTPASM_METHOD_PUT
    je      .length
    cmp     eax, HTTPASM_METHOD_PATCH
    jne     .expect
.length:
    mov     rax, r15
    lea     rdi, [rsp + SQ_DIGITS + 24]
    mov     ecx, 10
.digit:
    xor     edx, edx
    div     rcx
    add     dl, '0'
    dec     rdi
    mov     [rdi], dl
    test    rax, rax
    jnz     .digit
    lea     r8, [rsp + SQ_DIGITS + 24]
    sub     r8, rdi
    mov     rdx, rdi
    lea     rsi, [rel s_content_length]
    mov     ecx, 14
    xor     r9d, r9d
    call    .item
.expect:
    ; expect: 100-continue when asked (RFC 9110 10.1.1). The body goes at once anyway - a client need not wait for the
    ; 100 (10.1.1's MAY), as HTTP/1.1's sends head and body together - and the 100 is an interim answer, dropped.
    test    dword [r13 + httpasm_request.flags], HTTPASM_REQUEST_EXPECT_CONTINUE
    jz      .caller_fields
    lea     rsi, [rel s_expect]
    mov     ecx, 6
    lea     rdx, [rel s_100_continue]
    mov     r8d, 12
    xor     r9d, r9d
    call    .item
.caller_fields:
    ; The caller's fields, names lower-cased (RFC9114-4.2-2#1; ha_check_fields found them tokens), flags kept (a
    ; NEVER_INDEXED field keeps QPACK's 'N' bit).
    mov     ebp, [r13 + httpasm_request.field_count]
    mov     rax, [r13 + httpasm_request.fields]
    mov     [rsp + SQ_FIELD], rax
.caller_field:
    test    ebp, ebp
    jz      .listed
    mov     rax, [rsp + SQ_FIELD]
    mov     rsi, [rax + httpasm_field.name]
    mov     ecx, [rax + httpasm_field.name_length]
    mov     rdi, [rsp + SQ_NAMES]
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
    mov     rax, [rsp + SQ_FIELD]
    mov     rsi, [rsp + SQ_NAMES]           ; the copy
    mov     ecx, [rax + httpasm_field.name_length]
    add     [rsp + SQ_NAMES], rcx
    mov     rdx, [rax + httpasm_field.value]
    mov     r8d, [rax + httpasm_field.value_length]
    movzx   r9d, word [rax + httpasm_field.flags]
    call    .item
    add     qword [rsp + SQ_FIELD], httpasm_field_size
    dec     ebp
    jmp     .caller_field
.listed:
    ; The section against the server's limit (RFC 9114 4.2.2: it would refuse a larger one).
    mov     rax, [rsp + SQ_SIZE]
    cmp     rax, [r12 + qclient.peer_field_limit]
    ja      .too_large
    ; Our request as a server reads one: HTTP/3's request rules, the server's own (httpasm_h3_request) - what it would
    ; refuse is never sent.
    mov     rdi, [rbx + client.wbuf]
    mov     esi, [rsp + SQ_ITEMS]
    lea     rdx, [rsp + SQ_VIEW]
    call    httpasm_h3_request
    test    eax, eax
    jnz     .request_rule

.open:
    ; A request the server's GOAWAY leaves unprocessed (RFC 9114 5.2) is not sent: the connection closes, and the
    ; caller retries on a new one.
    mov     rax, [r12 + qclient.next_request]
    cmp     rax, [r12 + qclient.goaway]
    jae     .goaway
    ; The stream: when the server's limit (or our slots) leaves none, a STREAMS or ACKED event may free one - waited
    ; for within the send's time, the GOAWAY judged again after.
    lea     rdi, [r12 + qclient.conn]
    xor     esi, esi
    call    httpasm_quic_stream_open
    test    rax, rax
    jns     .opened
    and     dword [r12 + qclient.flags], ~QC_CREDIT
    mov     edi, QC_CREDIT
    mov     rsi, [rsp + SQ_DEADLINE]
    call    qc_run
    test    eax, eax
    jnz     .out                            ; the time ran out (or poll failed): nothing was sent
    test    dword [r12 + qclient.flags], QC_OVER
    jnz     .connection_over
    jmp     .open
.opened:
    mov     [r12 + qclient.stream], rax
    add     rax, 4
    mov     [r12 + qclient.next_request], rax
    ; The block: its link and stream, HEADERS' head room, the section (its bound), DATA's head (16 at most), the body.
    mov     rdi, [rbx + client.wbuf]
    mov     esi, [rsp + SQ_ITEMS]
    call    httpasm_qpack_encode_bound
    mov     [rsp + SQ_SECTION], rax
    lea     rdi, [rax + QB_DATA + 16]
    add     rdi, r15
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory_opened
    mov     [rsp + SQ_BLOCK], rax
    mov     rdi, [r12 + qclient.encoder]
    mov     rsi, [r12 + qclient.stream]
    mov     rdx, [rbx + client.wbuf]
    mov     ecx, [rsp + SQ_ITEMS]
    lea     r8, [rax + QB_DATA]
    mov     r9, [rsp + SQ_SECTION]
    call    httpasm_qpack_encode            ; (the bound's room, the static table: it neither falls short nor refuses)
    mov     [rsp + SQ_SECTION], rax
    lea     rdi, [rsp + SQ_HEAD]
    mov     esi, 16
    mov     edx, HTTPASM_H3_FRAME_HEADERS
    mov     rcx, rax
    call    httpasm_h3_write_head           ; (2 to 9 octets)
    mov     rdi, [rsp + SQ_BLOCK]
    add     rdi, QB_DATA
    sub     rdi, rax                        ; the head just before the section
    mov     [rsp + SQ_START], rdi
    lea     rsi, [rsp + SQ_HEAD]
    mov     rcx, rax
    mov     rbp, rax
    rep     movsb
    add     rbp, [rsp + SQ_SECTION]         ; the octets so far
    test    r15, r15
    jz      .write                          ; no body: no DATA (a content-length, when sent, says 0)
    mov     rdi, [rsp + SQ_START]
    add     rdi, rbp
    mov     esi, 16
    xor     edx, edx                        ; HTTPASM_H3_FRAME_DATA
    mov     rcx, r15
    call    httpasm_h3_write_head
    add     rbp, rax
    mov     rdi, [rsp + SQ_START]
    add     rdi, rbp
    mov     rsi, r14
    mov     rcx, r15
    add     rbp, rcx
    rep     movsb
.write:
    ; The response's reading, made ready before anything can come.
    lea     rdi, [r12 + qclient.reader]
    mov     esi, HTTPASM_H3_READ_REQUEST | HTTPASM_H3_READ_FROM_SERVER
    call    httpasm_h3_reader_init
    xor     eax, eax
    mov     [r12 + qclient.state], eax
    mov     [r12 + qclient.request_error], eax
    mov     [r12 + qclient.head_records], eax
    mov     [r12 + qclient.trailer_records], eax
    mov     [r12 + qclient.input], rax
    mov     [r12 + qclient.space_used], rax
    and     dword [r12 + qclient.flags], ~QC_DONE
    mov     rax, [rsp + SQ_RESPONSE]
    mov     [r12 + qclient.response], rax
    ; One write with the FIN; the block listed until its FIN is acknowledged or our side is reset (the core reads it
    ; until then).
    lea     rdi, [r12 + qclient.conn]
    mov     rsi, [r12 + qclient.stream]
    mov     rdx, [rsp + SQ_START]
    mov     rcx, rbp
    mov     r8d, 1
    call    httpasm_quic_stream_write
    test    eax, eax
    jnz     .write_refused
    mov     rax, [rsp + SQ_BLOCK]
    mov     rcx, [r12 + qclient.stream]
    mov     [rax + QB_STREAM], rcx
    mov     rcx, [r12 + qclient.blocks]
    mov     [rax + QB_NEXT], rcx
    mov     [r12 + qclient.blocks], rax
    ; The response.
    mov     edi, QC_DONE
    mov     rsi, [rsp + SQ_DEADLINE]
    call    qc_run
    test    eax, eax
    jnz     .abandon
    test    dword [r12 + qclient.flags], QC_DONE
    jz      .connection_over                ; the connection ended first
    ; Settled: a response that came whole stands even when the connection ended with it (the next call: -ENOTCONN).
    test    dword [r12 + qclient.flags], QC_OVER
    jz      .settled
    mov     dword [rbx + client.open], 0
.settled:
    mov     eax, [r12 + qclient.request_error]
    test    eax, eax
    jnz     .finished
    mov     rdx, [rsp + SQ_RESPONSE]
    mov     rax, [rbx + client.rbuf]
    mov     [rdx + httpasm_client_response.body], rax
    mov     rax, [rbx + client.rlen]
    mov     [rdx + httpasm_client_response.body_length], rax
    mov     qword [rdx + httpasm_client_response.trailers], 0
    mov     ecx, [r12 + qclient.trailer_records]
    mov     [rdx + httpasm_client_response.trailer_count], ecx
    mov     dword [rdx + httpasm_client_response.reserved], 0
    test    ecx, ecx
    jz      .close_asked
    mov     eax, [r12 + qclient.head_records]
    shl     rax, 5
    add     rax, [rbx + client.fields]
    mov     [rdx + httpasm_client_response.trailers], rax
.close_asked:
    ; A request that asked to close (HTTPASM_REQUEST_CLOSE): the connection closes after its response, as HTTP/1.1's.
    test    dword [r13 + httpasm_request.flags], HTTPASM_REQUEST_CLOSE
    jz      .success
    cmp     dword [rbx + client.open], 0
    je      .success                        ; over already
    call    qc_goodbye
.success:
    xor     eax, eax
.finished:
    mov     qword [r12 + qclient.stream], -1
    jmp     .out
.abandon:
    ; The time ran out (or poll failed) before the response settled: the request is cancelled - its reading stopped,
    ; our side reset (RFC 9114 4.1.1: H3_REQUEST_CANCELLED) - and the connection goes on.
    mov     edi, eax
    mov     esi, HTTPASM_H3_REQUEST_CANCELLED
    call    qc_request_fail
    mov     eax, [r12 + qclient.request_error]
    jmp     .finished
.write_refused:
    ; (The core refuses the first write of a fresh stream only on a connection closing or closed, which the idle round
    ; found over before - so this is the guard of a case that cannot come.) The block goes, the stream's slot is freed.
    mov     rdi, [rsp + SQ_BLOCK]
    call    free wrt ..plt
    lea     rdi, [r12 + qclient.conn]
    mov     rsi, [r12 + qclient.stream]
    mov     edx, HTTPASM_H3_REQUEST_CANCELLED
    call    httpasm_quic_stream_reset
    mov     qword [r12 + qclient.stream], -1
    mov     eax, -ECONNRESET
    jmp     .out
.no_memory_opened:
    ; Opened, nothing written: our side reset frees the stream's slot (the server learns of it by the reset alone).
    lea     rdi, [r12 + qclient.conn]
    mov     rsi, [r12 + qclient.stream]
    mov     edx, HTTPASM_H3_REQUEST_CANCELLED
    call    httpasm_quic_stream_reset
    mov     qword [r12 + qclient.stream], -1
.no_memory:
    mov     eax, -ENOMEM
    jmp     .out
.goaway:
    call    qc_goodbye
    mov     eax, -ECONNRESET
    jmp     .out
.connection_over:
    mov     dword [rbx + client.open], 0
    mov     qword [r12 + qclient.stream], -1
    mov     eax, [r12 + qclient.error]
    jmp     .out
.caller_rule:
    add     eax, HTTPASM_ERROR_RULE         ; ha_check_fields' rule: -(HTTPASM_ERROR_RULE + rule)
    neg     eax
    jmp     .out
.request_rule:
    sub     eax, HTTPASM_ERROR_RULE         ; httpasm_h3_request's -rule: -(HTTPASM_ERROR_RULE + rule)
    jmp     .out
.too_large:
    mov     eax, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_HEAD_TOO_LARGE)
.out:
    add     rsp, SQ_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
; .item: one more record in the list - rsi = the name, ecx = its octets, rdx = the value, r8d = its octets, r9d = its
; flags - and its size counted (a local routine: rsp is 8 below ha_qc_send's frame). Clobbers rax, rdx, rdi.
.item:
    mov     eax, [rsp + 8 + SQ_ITEMS]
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
    inc     dword [rsp + 8 + SQ_ITEMS]
    mov     eax, ecx
    mov     edx, r8d
    add     rax, rdx
    add     rax, 32
    add     [rsp + 8 + SQ_SIZE], rax
    ret
.end:

; -----------------------------------------------------------------------------
; qc_request_fail: the request in flight settles as failed (QC_DONE, .request_error = edi): its reading stopped and our
;   side reset, each with the code esi - what the server sends on it from now is dropped, what we had not sent never goes
;   (each refused when its side is over already: a response the server finished, a request it has whole and
;   acknowledged; both over is all that matters) - and its block freed (a reset releases it; an acknowledged FIN freed it
;   already). The connection goes on.
;   In: rbx, r12, edi = the send's answer, esi = the HTTP/3 code; called with rsp 16-aligned. Keeps rbx, rbp, r12-r15.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qc_request_fail:
    push    r13                             ; one push: aligned for the calls
    mov     [r12 + qclient.request_error], edi
    or      dword [r12 + qclient.flags], QC_DONE
    mov     r13d, esi
    lea     rdi, [r12 + qclient.conn]
    mov     rsi, [r12 + qclient.stream]
    mov     edx, r13d
    call    httpasm_quic_stream_stop
    lea     rdi, [r12 + qclient.conn]
    mov     rsi, [r12 + qclient.stream]
    mov     edx, r13d
    call    httpasm_quic_stream_reset
    mov     rdi, [r12 + qclient.stream]
    call    qc_block_free
    pop     r13
    ret

; -----------------------------------------------------------------------------
; qc_block_free: the block written to stream rdi leaves the list and is freed (none listed: nothing). The list is singly
;   linked (QB_NEXT is a block's first qword, as qclient.blocks is the list's): the link that points at it is made to
;   point past it. In: r12, rdi = the stream; called with rsp 8 below 16-aligned (free's tail call takes it as it is).
;   Clobbers the caller-saved registers.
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
    jmp     free wrt ..plt                  ; (a tail call)
.none:
    ret

; -----------------------------------------------------------------------------
; qc_acked: the server acknowledged a stream's octets (ACKED: a the stream, b the octets, EF_FIN with the FIN). A
;   request's FIN acknowledged frees its block (the core reads it no more); any acknowledgment may free a stream's slot
;   (QC_CREDIT: a send waiting to open one tries again). In: r12, r15 = the event; called with rsp 16-aligned. Clobbers
;   the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qc_acked:
    or      dword [r12 + qclient.flags], QC_CREDIT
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
;   code and gave its buffers back): the block goes. The response may still come - a server that answered early asks
;   the rest of the request to stop with H3_NO_ERROR (RFC 9114 4.1) -, and the stream's reading decides the request.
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
; qc_request_reset: the server reset the response's stream (STREAM_RESET: b its code) before the request settled:
;   H3_REQUEST_REJECTED says it was not processed (RFC 9114 4.1.1: safe to retry, -EAGAIN), any other code ends the
;   exchange (-ECONNRESET). Our side is reset too (qc_request_fail). A stream no longer in flight changes nothing.
;   In: rbx, r12, r15 = the event; called with rsp 16-aligned. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qc_request_reset:
    mov     rax, [r15 + httpasm_quic_event.a]
    cmp     rax, [r12 + qclient.stream]
    jne     .out
    test    dword [r12 + qclient.flags], QC_DONE
    jnz     .out
    mov     edi, -ECONNRESET
    mov     eax, -EAGAIN
    cmp     qword [r15 + httpasm_quic_event.b], HTTPASM_H3_REQUEST_REJECTED
    cmove   edi, eax
    mov     esi, HTTPASM_H3_REQUEST_CANCELLED
    jmp     qc_request_fail                 ; (a tail call)
.out:
    ret

; -----------------------------------------------------------------------------
; qc_request_data: octets of the response (a STREAM event on the request's stream), through its reader: HEADERS'
;   sections gathered whole (QC_SECTION at most: a larger one is refused unread, HEAD_TOO_LARGE) and decoded
;   (qc_section_done); DATA appended to rbuf (qc_body_append), within the head's content-length and none where none may
;   come (HEAD, 204, 304); a PUSH_PROMISE, which no MAX_PUSH_ID of ours allowed, H3_ID_ERROR; frames out of HTTP/3's
;   order - DATA before the final head, anything after the trailers - H3_FRAME_UNEXPECTED (RFC 9114 4.1). Every frame's
;   payload is counted against httpasm_client_limit's max_response as it begins. At the FIN: no final head is an
;   exchange the server ended (-ECONNRESET), a body short of its content-length malformed, else the request is done.
;   Octets of a stream no longer in flight, or of a request settled already, are dropped (qc_events consumes them).
;   In: rbx, r12, r15 = the event; called with rsp 16-aligned. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
qc_request_data:
    push    rbp
    push    r13
    push    r14                             ; three pushes: aligned for the calls
    mov     rax, [r15 + httpasm_quic_event.a]
    cmp     rax, [r12 + qclient.stream]
    jne     .out
    test    dword [r12 + qclient.flags], QC_DONE
    jnz     .out
    mov     r13, [r15 + httpasm_quic_event.data]
    mov     r14, [r15 + httpasm_quic_event.length]
.read:
    lea     rdi, [r12 + qclient.reader]
    mov     rsi, r13
    mov     rdx, r14
    lea     rcx, [r12 + qclient.h3event]
    call    httpasm_h3_read
    test    rax, rax
    js      .connection_error
    add     r13, rax
    sub     r14, rax
    mov     eax, [r12 + qclient.h3event + httpasm_h3_event.event]
    cmp     eax, HTTPASM_H3_EVENT_NONE
    je      .taken
    cmp     eax, HTTPASM_H3_EVENT_PAYLOAD
    je      .payload
    cmp     eax, HTTPASM_H3_EVENT_FRAME
    je      .frame
    ; END (a request stream reports no SETTING or STREAM): a section complete is decoded; DATA's end needs nothing.
    test    dword [r12 + qclient.state], QR_SECTION
    jz      .read
    and     dword [r12 + qclient.state], ~QR_SECTION
    call    qc_section_done
    test    dword [r12 + qclient.flags], QC_DONE | QC_OVER
    jz      .read
    jmp     .out
.frame:
    mov     rcx, [r12 + qclient.h3event + httpasm_h3_event.type]
    mov     rdx, [r12 + qclient.h3event + httpasm_h3_event.value]
    cmp     rcx, HTTPASM_H3_FRAME_DATA
    je      .data
    cmp     rcx, HTTPASM_H3_FRAME_HEADERS
    je      .headers
    ; PUSH_PROMISE (the reader reports no other frame whole here): we never sent MAX_PUSH_ID (RFC 9114 7.2.5).
    mov     edi, HTTPASM_H3_ID_ERROR
    call    qc_fail
    jmp     .out
.headers:
    cmp     dword [r12 + qclient.state], QR_TRAILERS
    je      .unexpected                     ; nothing follows the trailers
    call    .count
    jc      .out
    cmp     rdx, QC_SECTION
    ja      .head_too_large
    mov     [r12 + qclient.section_length], rdx
    mov     qword [r12 + qclient.gathered], 0
    or      dword [r12 + qclient.state], QR_SECTION
    jmp     .read
.data:
    cmp     dword [r12 + qclient.state], QR_BODY
    jne     .unexpected                     ; before the final head, or after the trailers
    test    rdx, rdx
    jz      .read                           ; an empty DATA carries no content
    mov     rax, [r12 + qclient.response]
    test    dword [rax + httpasm_client_response.head + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_NO_BODY
    jnz     .malformed_length
    test    dword [rax + httpasm_client_response.head + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH
    jz      .data_counted
    mov     rcx, [rax + httpasm_client_response.head + httpasm_response_head.content_length]
    sub     rcx, [rbx + client.rlen]        ; what content-length leaves
    cmp     rdx, rcx
    ja      .malformed_length
.data_counted:
    call    .count
    jc      .out
    jmp     .read
.payload:
    mov     rsi, [r12 + qclient.h3event + httpasm_h3_event.data]
    mov     rcx, [r12 + qclient.h3event + httpasm_h3_event.size]
    test    dword [r12 + qclient.state], QR_SECTION
    jz      .body
    ; A section's octets (the reader never gives more than the frame's length, which .headers bounded).
    lea     rdi, [r12 + qclient.section]
    add     rdi, [r12 + qclient.gathered]
    add     [r12 + qclient.gathered], rcx
    rep     movsb
    jmp     .read
.body:
    call    qc_body_append
    test    eax, eax
    jz      .read
    mov     edi, eax
    mov     esi, HTTPASM_H3_REQUEST_CANCELLED
    call    qc_request_fail
    jmp     .out
.taken:
    test    dword [r15 + httpasm_quic_event.flags], HTTPASM_QUIC_EF_FIN
    jz      .out
    lea     rdi, [r12 + qclient.reader]
    call    httpasm_h3_reader_end
    test    eax, eax
    jnz     .connection_error               ; the stream ended inside a frame (H3_FRAME_ERROR)
    cmp     dword [r12 + qclient.state], QR_HEAD
    je      .incomplete
    mov     rax, [r12 + qclient.response]
    test    dword [rax + httpasm_client_response.head + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_NO_BODY
    jnz     .complete
    test    dword [rax + httpasm_client_response.head + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH
    jz      .complete
    mov     rcx, [rax + httpasm_client_response.head + httpasm_response_head.content_length]
    cmp     rcx, [rbx + client.rlen]
    jne     .malformed_length               ; short of its content-length (RFC 9114 4.1.2)
.complete:
    mov     dword [r12 + qclient.request_error], 0
    or      dword [r12 + qclient.flags], QC_DONE
    jmp     .out
.incomplete:
    ; The server ended the stream before a final response: the exchange is over unanswered (as HTTP/1.1's client
    ; answers a close before a whole head).
    mov     edi, -ECONNRESET
    mov     esi, HTTPASM_H3_REQUEST_CANCELLED
    call    qc_request_fail
    jmp     .out
.malformed_length:
    mov     edi, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_CONTENT_LENGTH)
    mov     esi, HTTPASM_H3_MESSAGE_ERROR
    call    qc_request_fail
    jmp     .out
.head_too_large:
    mov     edi, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_HEAD_TOO_LARGE)
    mov     esi, HTTPASM_H3_EXCESSIVE_LOAD
    call    qc_request_fail
    jmp     .out
.unexpected:
    mov     edi, HTTPASM_H3_FRAME_UNEXPECTED
    call    qc_fail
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
; .count: rdx more octets of the response (a frame's payload, as it begins) counted against max_response: CF set when
; past it - the request then failed (-EMSGSIZE, the stream cancelled). A local routine (rsp 8 below qc_request_data's
; pushes: 8 more aligns it for the call). Keeps rdx. Clobbers the caller-saved registers but rdx.
.count:
    mov     rax, [r12 + qclient.input]
    add     rax, rdx
    mov     [r12 + qclient.input], rax
    mov     rcx, [rbx + client.max_input]
    test    rcx, rcx
    jz      .counted
    cmp     rax, rcx
    jbe     .counted
    sub     rsp, 8
    mov     edi, -EMSGSIZE
    mov     esi, HTTPASM_H3_REQUEST_CANCELLED
    call    qc_request_fail
    add     rsp, 8
    stc
    ret
.counted:
    clc
    ret

; -----------------------------------------------------------------------------
; qc_body_append: DATA's octets appended to the body (rbuf), which grows to twice its room or what they need: memory
;   taken as octets arrive, never as a content-length promises (a 60-octet response naming 5 GB costs 60). In: rbx,
;   r12, rsi = the octets, rcx = their count; called with rsp 16-aligned. Out: eax 0, or -ENOMEM (nothing appended).
;   Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qc_body_append:
    push    r13
    push    r14
    sub     rsp, 8                          ; two pushes + 8: aligned for the call
    mov     r13, rsi
    mov     r14, rcx
    mov     rax, [rbx + client.rlen]
    add     rax, r14                        ; the room needed
    cmp     rax, [rbx + client.rcap]
    jbe     .copy
    mov     rsi, [rbx + client.rcap]
    shl     rsi, 1
    cmp     rsi, rax
    jae     .grow
    mov     rsi, rax
.grow:
    mov     [rsp], rsi
    mov     rdi, [rbx + client.rbuf]
    call    realloc wrt ..plt
    test    rax, rax
    jz      .no_memory                      ; (the old room stays the client's)
    mov     [rbx + client.rbuf], rax
    mov     rax, [rsp]
    mov     [rbx + client.rcap], rax
.copy:
    mov     rdi, [rbx + client.rbuf]
    add     rdi, [rbx + client.rlen]
    mov     rsi, r13
    mov     rcx, r14
    rep     movsb
    add     [rbx + client.rlen], r14
    xor     eax, eax
    jmp     .out
.no_memory:
    mov     eax, -ENOMEM
.out:
    add     rsp, 8
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; qc_section_done: a HEADERS frame's section gathered whole, decoded (httpasm_qpack_decode) - a head's into the field
;   records from the start and wbuf's strings from the start, trailers' after the final head's records and strings -
;   and judged. A head: HTTP/3's response rules (httpasm_h3_response, into the caller's response head); 1xx is interim
;   and dropped (the next head decodes from the start again), but 101 malformed (no Upgrade in HTTP/3); the final one
;   keeps its records and strings, HEAD's answer gets NO_BODY whatever it says (RFC 9110 9.3.2), and a content-length
;   past max_response fails now, before its octets come. Trailers: their rules (httpasm_h3_trailers). A section past
;   our SETTINGS_MAX_FIELD_SECTION_SIZE, or past the records or the strings' room, is refused (H3_EXCESSIVE_LOAD); one
;   QPACK cannot decode is a connection error (QPACK_DECOMPRESSION_FAILED), unless only an integer is too large for it
;   - that stream's error alone (RFC 9204 7.4).
;   In: rbx, r12 (qclient.state: QR_HEAD or QR_BODY); called with rsp 16-aligned. Keeps rbx, rbp, r12-r15. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
qc_section_done:
    push    r13
    sub     rsp, 16                         ; one push + 16: aligned for the calls
    ; Where it goes: a head from the start, the trailers after the final head.
    xor     r13d, r13d
    mov     ecx, QC_HEAD_RECORDS
    xor     eax, eax
    cmp     dword [r12 + qclient.state], QR_HEAD
    je      .room
    mov     r13d, [r12 + qclient.head_records]
    mov     ecx, HTTPASM_CLIENT_FIELDS
    sub     ecx, r13d
    mov     rax, [r12 + qclient.space_used]
.room:
    lea     rdx, [r12 + qclient.output]
    mov     rdi, r13
    shl     rdi, 5
    add     rdi, [rbx + client.fields]
    mov     [rdx + httpasm_hpack_output.fields], rdi
    mov     rdi, [rbx + client.wbuf]
    add     rdi, rax
    mov     [rdx + httpasm_hpack_output.space], rdi
    mov     rdi, [rbx + client.wcap]
    sub     rdi, rax
    mov     [rdx + httpasm_hpack_output.space_size], rdi
    mov     [rdx + httpasm_hpack_output.max_fields], ecx
    xor     eax, eax
    mov     [rdx + httpasm_hpack_output.space_used], rax
    mov     [rdx + httpasm_hpack_output.list_size], rax
    mov     [rdx + httpasm_hpack_output.count], eax
    mov     rdi, [r12 + qclient.decoder]
    mov     rsi, [r12 + qclient.stream]
    lea     rdx, [r12 + qclient.section]
    mov     rcx, [r12 + qclient.gathered]
    lea     r8, [r12 + qclient.output]
    call    httpasm_qpack_decode
    test    rax, rax
    js      .refused
    ; 1: fields or strings ran out. (2, HTTPASM_QPACK_BLOCKED, never: our table is empty, so a section needing an entry
    ; has a Required Insert Count no encoder could send - refused as malformed before it could wait.)
    jnz     .no_room
    cmp     qword [r12 + qclient.output + httpasm_hpack_output.list_size], QC_FIELD_SECTION
    ja      .too_large                      ; past what we advertised
    cmp     dword [r12 + qclient.state], QR_HEAD
    jne     .trailers
    mov     rdi, [rbx + client.fields]
    mov     esi, [r12 + qclient.output + httpasm_hpack_output.count]
    mov     rdx, [r12 + qclient.response]   ; (its head is its first member)
    call    httpasm_h3_response
    test    eax, eax
    jnz     .malformed
    mov     rax, [r12 + qclient.response]
    movzx   ecx, word [rax + httpasm_client_response.head + httpasm_response_head.status]
    cmp     ecx, 200
    jae     .final
    cmp     ecx, 101
    jne     .out                            ; interim (RFC 9110 15.2): dropped, the next head from the start
    mov     eax, -HTTPASM_ERROR_STATUS
    jmp     .malformed
.final:
    mov     ecx, [r12 + qclient.output + httpasm_hpack_output.count]
    mov     [r12 + qclient.head_records], ecx
    mov     rcx, [r12 + qclient.output + httpasm_hpack_output.space_used]
    mov     [r12 + qclient.space_used], rcx
    mov     dword [r12 + qclient.state], QR_BODY
    cmp     dword [r12 + qclient.method_id], HTTPASM_METHOD_HEAD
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
    mov     rdx, [r12 + qclient.input]
    add     rdx, [rax + httpasm_client_response.head + httpasm_response_head.content_length]
    jc      .too_long
    cmp     rdx, rcx
    jbe     .out
.too_long:
    mov     edi, -EMSGSIZE
    mov     esi, HTTPASM_H3_REQUEST_CANCELLED
    call    qc_request_fail
    jmp     .out
.trailers:
    mov     rdi, [r12 + qclient.output + httpasm_hpack_output.fields]
    mov     esi, [r12 + qclient.output + httpasm_hpack_output.count]
    call    httpasm_h3_trailers
    test    eax, eax
    jnz     .malformed
    mov     ecx, [r12 + qclient.output + httpasm_hpack_output.count]
    mov     [r12 + qclient.trailer_records], ecx
    mov     dword [r12 + qclient.state], QR_TRAILERS
    jmp     .out
.malformed:
    ; eax = -rule: the send answers -(HTTPASM_ERROR_RULE + rule), the stream H3_MESSAGE_ERROR (RFC 9114 4.1.2).
    sub     eax, HTTPASM_ERROR_RULE
    mov     edi, eax
    mov     esi, HTTPASM_H3_MESSAGE_ERROR
    call    qc_request_fail
    jmp     .out
.no_room:
    mov     edi, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_TOO_MANY_FIELDS)
    mov     ecx, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_HEAD_TOO_LARGE)
    cmp     qword [r12 + qclient.output + httpasm_hpack_output.list_size], QC_FIELD_SECTION
    cmova   edi, ecx                        ; the strings, not the records, ran out
    jmp     .excessive
.too_large:
    mov     edi, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_HEAD_TOO_LARGE)
.excessive:
    mov     esi, HTTPASM_H3_EXCESSIVE_LOAD
    call    qc_request_fail
    jmp     .out
.refused:
    cmp     eax, -HTTPASM_ERROR_QPACK_TOO_LARGE
    jne     .decompression
    mov     edi, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_QPACK_TOO_LARGE)
    mov     esi, QPACK_DECOMPRESSION_FAILED
    call    qc_request_fail
    jmp     .out
.decompression:
    mov     edi, QPACK_DECOMPRESSION_FAILED
    call    qc_fail
.out:
    add     rsp, 16
    pop     r13
    ret
