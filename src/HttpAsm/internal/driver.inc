; =============================================================================
; internal/driver.inc - the Linux driver's internal structures and constants: the server, its
; workers, their connections, and the exchange a handler sees. Not part of the C ABI: callers
; hold only opaque pointers (httpasm_server *, httpasm_exchange *).
;
; The driver (docs/DESIGN.md, "Architecture") runs one worker thread per core. Each worker owns
; an epoll instance (or, when the options ask for it and the kernel gives one, an io_uring ring:
; uring.asm), its own listening socket (SO_REUSEPORT: the kernel spreads connections, so no
; accept lock and no hand-off), an eventfd that wakes it, and every connection it accepted.
; Nothing is shared between workers but the server's read-only settings, so no request takes a
; lock. Workers sleep in epoll_wait (or io_uring_enter) until an event arrives or the nearest
; idle deadline is due: no tick, no spin.
; =============================================================================
%ifndef HTTPASM_DRIVER_INC
%define HTTPASM_DRIVER_INC

; ---- Linux x86-64 system calls the driver makes directly (they return -errno) ----
SYS_read            equ 0
SYS_write           equ 1
SYS_close           equ 3
SYS_socket          equ 41
SYS_accept4         equ 288
SYS_sendto          equ 44
SYS_recvfrom        equ 45
SYS_shutdown        equ 48
SYS_bind            equ 49
SYS_listen          equ 50
SYS_getsockname     equ 51
SYS_setsockopt      equ 54
SYS_sched_getaffinity equ 204
SYS_epoll_wait      equ 232
SYS_epoll_ctl       equ 233
SYS_eventfd2        equ 290
SYS_epoll_create1   equ 291

AF_INET             equ 2
SOCK_STREAM         equ 1
SOCK_NONBLOCK       equ 0x800
SOCK_CLOEXEC        equ 0x80000
SOL_SOCKET          equ 1
SO_REUSEADDR        equ 2
SO_REUSEPORT        equ 15
IPPROTO_TCP         equ 6
TCP_NODELAY         equ 1
EPOLLIN             equ 0x001
EPOLLOUT            equ 0x004
EPOLLERR            equ 0x008
EPOLLHUP            equ 0x010
EPOLLRDHUP          equ 0x2000
EPOLL_CTL_ADD       equ 1
EPOLL_CTL_DEL       equ 2
EPOLL_CTL_MOD       equ 3
EPOLL_CLOEXEC       equ 0x80000
EFD_NONBLOCK        equ 0x800
EFD_CLOEXEC         equ 0x80000
MSG_NOSIGNAL        equ 0x4000
MSG_DONTWAIT        equ 0x40    ; this one call never blocks (io_uring: fails with EAGAIN, never waits)
SHUT_WR             equ 1
EAGAIN              equ 11
EINTR               equ 4
EINVAL              equ 22
ENOMEM              equ 12
ENFILE              equ 23      ; the system's descriptor table is full
EMFILE              equ 24      ; this process's descriptor limit (RLIMIT_NOFILE) is reached
ENOBUFS             equ 105
CLOCK_REALTIME         equ 0
CLOCK_REALTIME_COARSE  equ 5
CLOCK_MONOTONIC_COARSE equ 6

; ---- Tunables ----
HA_EVENTS           equ 64          ; epoll events per wait
HA_BUFFER_INITIAL   equ 16384       ; a connection's input and output buffers to start with
HA_OUTPUT_HIGH      equ 1048576     ; output pending past this: stop reading the connection
HA_DEFAULT_MAX_BODY equ 1048576     ; request body limit: 413 beyond
HA_DEFAULT_IDLE_MS  equ 60000       ; idle and request-head timeout
HA_DEFAULT_MIN_RATE equ 240         ; octets a second a transfer keeps to earn another idle window
                                    ; (ha_conn_expire; ASP.NET Core Kestrel's MinRequestBodyDataRate)
HA_LINGER_MS        equ 2000        ; after a closing response: read and discard this long, then close
HA_STOP_GRACE_MS    equ 5000        ; httpasm_server_stop waits this long for in-flight exchanges
HA_LISTEN_BACKLOG   equ 4096
HA_ACCEPT_PAUSE_MS  equ 100         ; accept4 out of descriptors or memory: the listener rests this
                                    ; long (the connection waits in the backlog), instead of a
                                    ; worker spinning on a listener that stays readable

; epoll_event is packed on x86-64: a u32 of events and a u64 of data, 12 octets.
EPOLL_EVENT_SIZE    equ 12

; The epoll data of the two descriptors that are not connections. Under io_uring they are the
; user_data of their polls; a connection's operations are its address (16-aligned by malloc)
; plus a UT_* tag, so values below 16 are never a connection.
HA_TAG_LISTENER     equ 1
HA_TAG_WAKE         equ 2
UD_IGNORE           equ 3       ; a poll update or removal: its completion means nothing here
UT_POLL             equ 1       ; the connection's POLL_ADD
UT_RECV             equ 2       ; its RECV
UT_SEND             equ 3       ; its SEND
UT_MASK             equ 15

; -----------------------------------------------------------------------------
; COPY_OCTETS: rep movsb (rdi <- rsi, rcx octets), skipped when rcx is 0. An empty rep movsb
; is not free: it costs about 30 ns on the i9-13900K (measured by tests/native/floods,
; 2026-11-26), because the fast short-copy path (FSRM) starts at 1 octet. That made each empty
; SETTINGS frame's ACK cost 2.3 times a PING's. Use it where a peer decides the length and
; can make it 0 on every frame: an empty frame's payload, an empty fragment, an empty DATA
; frame, input consumed whole. Leaves rdi, rsi and rcx as rep movsb does (rcx 0).
; -----------------------------------------------------------------------------
%macro COPY_OCTETS 0
    test    rcx, rcx
    jz      %%copied
    rep     movsb
%%copied:
%endmacro

; -----------------------------------------------------------------------------
; The server: the options it was created with, and its workers.
; -----------------------------------------------------------------------------
struc server
    .handler:           resq 1
    .context:           resq 1
    .max_body:          resq 1
    .idle_ms:           resq 1
    .workers:           resq 1  ; worker[worker_count]
    .worker_count:      resd 1
    .bind_address:      resd 1
    .port:              resd 1  ; the bound port, host order
    .started:           resd 1
    .stop:              resd 1  ; set by httpasm_server_stop; workers read it when woken
    .flags:             resd 1  ; HTTPASM_SERVER_* from the options
    .min_rate:          resd 1  ; octets a second (options.min_data_rate, or HA_DEFAULT_MIN_RATE)
    .pad:               resd 1  ; keeps .limits 8-octet aligned (copied as two qwords)
    .limits:            resb httpasm_h1_limits_size
    .tls:               resq 1  ; HTTPS: the options' TLS server configuration, or 0 (tls.asm)
    ; Phase G: the options' choice of a TLS configuration by the client's address
    ; (httpasm_tls_select_fn), asked by ha_tls_open as each connection is accepted; 0: .tls for all
    .tls_select:        resq 1
    .tls_select_context: resq 1
endstruc

; -----------------------------------------------------------------------------
; The exchange: one request and its response, as the handler sees it. HTTP/1.1 embeds it in
; its connection; HTTP/2 in each stream (h2stream), with .stream set, so a pointer to it leads
; back to both.
; -----------------------------------------------------------------------------
struc exchange
    .conn:              resq 1
    .state:             resd 1  ; X_*
    .trailer_count:     resd 1
    .body:              resq 1  ; the decoded body (HTTP/1.1: in the input buffer; HTTP/2: the stream's)
    .body_length:       resq 1
    .trailers:          resq 1  ; httpasm_field[trailer_count]
    .request:           resq 1  ; httpasm_request * (the connection's, or the stream's)
    .stream:            resq 1  ; HTTP/2: the h2stream; 0 for HTTP/1.1
endstruc

X_IDLE              equ 0       ; no request
X_IN_HANDLER        equ 1       ; the handler runs: respond writes straight into the output
X_DEFERRED          equ 2       ; the handler deferred: respond posts the response to the worker
X_RESPONDED         equ 3       ; answered
X_POSTED            equ 4       ; a deferred response was posted; the worker has not taken it yet
; Phase G (upstream.asm): an exchange sent to an upstream by httpasm_exchange_send. The worker that
; owns it calls the caller's done() when the upstream answers; meanwhile it is deferred for every
; purpose of the connection (the handler's return treats it as X_DEFERRED), but no other thread may
; answer it: httpasm_exchange_respond refuses X_UPSTREAM, so the worker's done() and a stray answer
; can never race for it.
X_UPSTREAM          equ 5
; Inside done(), on the owning worker: httpasm_exchange_respond applies the answer at once
; (ha_completion_apply), with no post and no eventfd; httpasm_exchange_send may chain another
; upstream call. A done() that answers nothing leaves the exchange X_DEFERRED afterwards.
X_CALLBACK          equ 6

; -----------------------------------------------------------------------------
; A connection.
; -----------------------------------------------------------------------------
struc conn
    .fd:                resd 1
    .flags:             resd 1  ; C_*
    .state:             resd 1  ; CS_*
    .pad:               resd 1
    .worker:            resq 1
    .rbuf:              resq 1  ; input: the current message starts at offset 0
    .rcap:              resq 1
    .rlen:              resq 1
    .wbuf:              resq 1  ; output: wbuf[wsent..wlen) is waiting to be sent
    .wcap:              resq 1
    .wlen:              resq 1
    .wsent:             resq 1
    .scan_from:         resq 1  ; the head parser's resume point
    .head_length:       resq 1
    .body_end:          resq 1  ; the end of the body decoded so far (chunked), or of the body
    .message_end:       resq 1  ; the end of the whole message, once complete
    .deadline:          resq 1  ; monotonic ms when the idle or head timeout closes it
    .progress:          resq 1  ; octets a transfer moved since the deadline was set: sent, and
                                ; request body received (ha_conn_expire judges them)
    .lru_prev:          resq 1  ; the worker's list, oldest deadline first
    .lru_next:          resq 1
    .fields:            resq 1  ; httpasm_field[max_fields]
    .h2:                resq 1  ; HTTP/2: the connection's h2 state (h2.asm); 0 otherwise
    .proto:             resd 1  ; HA_PROTO_*: decided by the connection's first octets
    .deferred:          resd 1  ; exchanges deferred and not answered yet (HTTP/1.1: 0 or 1;
                                ; HTTP/2: any number of streams): while above 0, a closed
                                ; connection stays allocated as a zombie
    ; io_uring (uring.asm; unused under epoll). conn.pad holds the mask of the armed poll.
    .u_next:            resq 1  ; the worker's pending list: work to submit before the next wait
    .uops:              resd 1  ; references io_uring holds: queued or submitted operations whose
                                ; completions are not handled yet, and the pending list; the
                                ; memory outlives a close until it is 0 (ha_conn_reap)
    .uflags:            resd 1  ; U_*
    .ring_gen:          resd 1  ; the ring the counts above belong to (worker.ring_gen at accept)
    .upad:              resd 1
    .tls:               resq 1  ; HTTPS: the connection's TLS layer (struc tlsc, tls.asm), or 0.
                                ; With it the socket's octets are records: reads land in tlsc.tin
                                ; and sends leave from tlsc.tout, while rbuf and wbuf keep the
                                ; plaintext the HTTP layers parse and write, as on cleartext
    ; Phase G: the client's address as accept4 gave it (httpasm_exchange_peer; the server's
    ; tls_select, before the handshake). 0 and 0 on an upstream connection (it has a member).
    .peer_address:      resd 1  ; IPv4, network byte order
    .peer_port:         resd 1  ; host byte order
    .chunked:           resb httpasm_h1_chunked_size
    .request:           resb httpasm_request_size
    .exchange:          resb exchange_size
endstruc

HA_PROTO_UNKNOWN    equ 0       ; nothing read yet, or a prefix of HTTP/2's preface
HA_PROTO_H1         equ 1
HA_PROTO_H2         equ 2       ; h2c with prior knowledge (RFC 9113 3.3)

; conn.flags
C_CLOSE_AFTER       equ 0x0001  ; close once the output is flushed (a closing response was written)
C_DRAINING          equ 0x0002  ; half-closed: reading and discarding until EOF or the linger ends
C_WANT_WRITE        equ 0x0004  ; output is waiting for EPOLLOUT (POLLOUT, the same bit, under io_uring)
C_DEFERRED          equ 0x0008  ; an exchange is deferred: the connection waits for its response
C_ZOMBIE            equ 0x0010  ; closed while deferred: freed when the response arrives
C_CONTINUE_SENT     equ 0x0020  ; 100 Continue went out for the current request
C_READ_PAUSED       equ 0x0040  ; EPOLLIN is off (deferred, or output past HA_OUTPUT_HIGH)
; The end of the peer's stream was read (a recv returned 0): every octet it sent is in the
; input, and nothing more can arrive. Neither EPOLLIN nor EPOLLRDHUP is asked for again: both
; stay raised at the end of the stream, and asking would wake the worker in a loop while the
; connection cannot act (ha_interest_mask). The connection answers what it holds, its deferred
; answers included (an HTTP/1.1 exchange's C_DEFERRED, HTTP/2's conn.deferred), then closes;
; no request octet can be left unread, so it closes without lingering (ha_conn_flush).
C_PEER_DONE         equ 0x0080
; Closed and on its worker's closed list: the memory stays until the end of the event batch,
; because a later event of the same batch (epoll_wait's events, or io_uring's completions) may
; still name the connection; under io_uring also until its last operation's completion is
; handled (conn.uops, ha_conn_reap). Events for a closed (or zombie) connection are skipped.
C_CLOSED            equ 0x0100
; A request head parsed on this connection: its peer speaks HTTP/1.x. Until then, a refused head
; whose request-line carries no HTTP-version is not HTTP at all (an HTTP/2 client's broken
; preface, another protocol), and the connection closes without an answer.
C_SPOKE             equ 0x0200
; io_uring: the output is with the ring (a SEND is queued for the next submission, or submitted
; and its completion not handled yet). Its completion continues what ha_conn_flush does under
; epoll; meanwhile ha_conn_drive stops, as it does for C_WANT_WRITE. Never set under epoll.
C_SEND_QUEUED       equ 0x0400
; The peer's FIN arrived (EPOLLRDHUP, or io_uring's POLLRDHUP, while a deferred exchange stopped
; the reading) but the end of the stream was not read: requests the client sent before its
; half-close may still wait in the socket ahead of it. EPOLLRDHUP stays raised from the FIN on,
; so it is not asked for again; EPOLLIN still is, once the reading resumes, and the octets
; before the end are read and answered in order, then the end itself (C_PEER_DONE). Counting
; this as the end read closed the connection over those unread requests, a reset that could
; cost the client the answer already sent (RFC 9112 9.6), until 2026-11-26.
C_FIN_SEEN          equ 0x0800
; Phase G (upstream.asm): this connection is one the worker opened to an upstream, not one it
; accepted. Its block is a conn followed by a upx (struc upx, below); conn.state holds its US_*
; state, conn.deadline its timer (the worker's upstream heap, not the deadline list: its
; timeouts are the upstream's, not the server's idle one), conn.fields the response's records.
; The dispatchers send its events to ha_up_event, and ha_interest_mask gives its events from its
; state; the generic close, reap and free apply to it unchanged.
C_UPSTREAM          equ 0x1000

; conn.uflags (io_uring only)
U_PENDING           equ 0x01    ; on the worker's pending list
U_POLL              equ 0x02    ; a POLL_ADD is armed (submitted, its completion not handled)
U_WANT_RECV         equ 0x04    ; a RECV is to be queued at the next submission
U_RECV              equ 0x08    ; a RECV is submitted, its completion not handled
U_SEND              equ 0x10    ; a SEND is submitted, its completion not handled

; conn.state
CS_HEAD             equ 0       ; waiting for a request head
CS_BODY_LENGTH      equ 1       ; reading a Content-Length body
CS_BODY_CHUNKED     equ 2       ; decoding a chunked body
CS_TRAILERS         equ 3       ; reading the chunked body's trailer section
CS_READY            equ 4       ; the message is complete: the handler may run

; INPUT_PROGRESS conn, octets: request octets just read count as progress (conn.progress, judged
; by ha_conn_expire) while the connection reads an HTTP/1.1 body (CS_BODY_LENGTH,
; CS_BODY_CHUNKED, CS_TRAILERS). A head's octets do not: a head must be whole within one idle
; window, however it trickles in (slowloris). An HTTP/2 connection stays CS_HEAD here; h2_data
; counts its DATA. Clobbers ecx and the flags.
%macro INPUT_PROGRESS 2
    mov     ecx, [%1 + conn.state]
    sub     ecx, CS_BODY_LENGTH
    cmp     ecx, CS_TRAILERS - CS_BODY_LENGTH
    ja      %%not_a_body
    add     [%1 + conn.progress], %2
%%not_a_body:
%endmacro

; -----------------------------------------------------------------------------
; A worker.
; -----------------------------------------------------------------------------
struc worker
    .server:            resq 1
    .thread:            resq 1  ; pthread_t
    .queue:             resq 1  ; completions posted by other threads (a lock-free stack)
    .lru_head:          resq 1  ; the connection whose deadline comes first
    .lru_tail:          resq 1
    .conn_count:        resq 1
    .now_ms:            resq 1  ; monotonic, refreshed after every wait
    .date_second:       resq 1  ; the realtime second .date was formatted for
    .stop_deadline:     resq 1  ; monotonic ms when stopping forces the remaining connections closed
    .closed:            resq 1  ; connections closed during this batch, linked by conn.lru_next
    .zombies:           resq 1  ; closed connections whose deferred answer has not come yet: a
                                ; stopping worker waits for them too (within the grace)
    ; HTTP/2 scratch, allocated on the worker's first HTTP/2 connection and shared by all of
    ; them (a worker handles one connection at a time): a field block decodes here, and the
    ; result is copied into its stream's own memory before any handler runs.
    .h2_fields:         resq 1  ; httpasm_field[max_fields]
    .h2_space:          resq 1  ; the decoded strings: max_head octets
    .h2_out:            resq 1  ; a response's field list, lower-cased names and HPACK block
    .h2_out_cap:        resq 1
    .epfd:              resd 1
    .listen_fd:         resd 1
    .wake_fd:           resd 1
    .stopping:          resd 1
    ; io_uring (uring.asm): the worker's ring when .uring is 1; epoll (.epfd) otherwise.
    .uring:             resd 1  ; 1: this worker waits and does its I/O through its ring
    .ring_fd:           resd 1
    .ring_gen:          resd 1  ; counts the rings this worker made (a start each)
    .sq_mask:           resd 1
    .sq_entries:        resd 1
    .sq_tail:           resd 1  ; the local tail: SQEs written, published at submission
    .cq_mask:           resd 1
    .wake_due:          resd 1  ; the eventfd's poll fired in the batch being handled
    .sq_khead:          resq 1  ; -> the kernel's SQ head (u32)
    .sq_ktail:          resq 1  ; -> the SQ tail the kernel reads (u32)
    .sqes:              resq 1  ; io_uring_sqe[sq_entries]
    .cq_khead:          resq 1  ; -> the CQ head this side advances (u32)
    .cq_ktail:          resq 1  ; -> the CQ tail the kernel advances (u32)
    .cqes:              resq 1  ; io_uring_cqe[cq_entries]
    .ring_map:          resq 1  ; the SQ and CQ rings' one mapping (IORING_FEAT_SINGLE_MMAP)
    .ring_map_size:     resq 1
    .sqes_size:         resq 1
    .pending:           resq 1  ; connections with work for the next submission (conn.u_next)
    .accept_resume:     resq 1  ; monotonic ms when a resting listener is watched again (accept4
                                ; ran out of descriptors or memory: pause_accept); 0: watched
    ; Phase G (upstream.asm): the upstreams this worker has called, and its upstream timers.
    .pools:             resq 1  ; upool list (upool.next), one per upstream this worker has used
    .uheap:             resq 1  ; conn *[uheap_cap]: a min-heap by conn.deadline (upstream timers)
    .uheap_count:       resq 1
    .uheap_cap:         resq 1
    .up_later:          resq 1  ; requests whose failure was found inside httpasm_exchange_send:
                                ; done() never runs inside send, so they are delivered at the
                                ; end of the worker's turn (ha_up_expire), chained by usend.next
    .cb_answered:       resd 1  ; set by httpasm_exchange_respond inside a done(): the exchange
                                ; was answered there (and may be freed: HTTP/2 streams are)
    .in_send:           resd 1  ; > 0 while httpasm_exchange_send runs on this worker
    .up_closed:         resd 1  ; 1 once ha_up_free ran: no request may start (send: -ECANCELED)
    .up_pad:            resd 1
    .date:              resb 32 ; IMF-fixdate, 29 octets
    .events:            resb HA_EVENTS * EPOLL_EVENT_SIZE
    .pad:               resd 1
endstruc

; -----------------------------------------------------------------------------
; HTTPS (M2 step 5, tls.asm): a connection's TLS layer, between its socket and the HTTP layers.
; One allocation (TLS_ALIGN-aligned): this header, which starts with the engine's connection
; (its record keys 16-aligned inside it), then the engine's memory (the configuration's
; .memory), then the ciphertext buffers. The layer reads like a socket for the HTTP layers:
; tls_read copies plaintext into rbuf's room and keeps the rest of a record's (.pt, .pt_len)
; for the next call, so a full input stops it as a full socket buffer would - the HTTP layers'
; limits (431, 413) and back-pressure work unchanged. Its writes seal wbuf's plaintext straight
; into .tout (httpasm_tls13_send_to: whole records, no copy; M2 step 6g) behind what the
; engine's output queued (copied into .tout first), and .tout never moves while io_uring's SEND
; reads it (the engine's output span is compacted by output_done). While a large answer waits,
; .tout is a separate buffer of four whole records (.tout_bulk), back to the block's own once
; everything went.
; -----------------------------------------------------------------------------
TLS_IN_SIZE         equ 17408   ; ciphertext read: one whole record at the most (2^14 + 256 + 5)
                                ; and part of the next
TLS_OUT_SIZE        equ 17408   ; ciphertext to send: a whole record at a time at least
TLS_ALIGN           equ 64
; TLS_RECORD_MAX: the largest record the driver seals, one of 2^14 octets of data (header, data,
; type, tag); TLS_OUT_BULK: .tout while a large answer waits - four of them, so a send takes
; 64 KiB at a time (M2 step 6g, measured: a 64 KiB .tout with whole records cost 21% less CPU a
; MiB than 17 KiB with records cut to the engine's span, every round of five - a MiB in 16
; sends instead of 60 gave about half of that, alone 1.117, and whole records the rest; the
; engine's span one record larger instead gave nothing measurable). Allocated only for that
; answer and freed after it, so idle connections and small answers keep the 17 KiB of the
; block alone.
TLS_RECORD_MAX      equ HTTPASM_TLS_RECORD_HEADER + 16384 + 1 + HTTPASM_TLS_TAG
TLS_OUT_BULK        equ 4 * TLS_RECORD_MAX

struc tlsc
    .engine:            resb httpasm_tls13_connection_size  ; first: TLS_ALIGN-aligned
    .tin:               resq 1  ; ciphertext from the socket: [tin_off, tin_len) not taken yet
    .tin_off:           resq 1  ;  (taken records before tin_off hold the plaintext .pt points
    .tin_len:           resq 1  ;  into, kept until .pt_len is 0)
    .pt:                resq 1  ; the last DATA record's plaintext not copied into rbuf yet
    .pt_len:            resq 1
    .tout:              resq 1  ; ciphertext for the socket: [tout_sent, tout_len) waiting - the
    .tout_len:          resq 1  ;  block's own TLS_OUT_SIZE octets, or .tout_bulk's while a large
    .tout_sent:         resq 1  ;  answer waits (switched only while empty: no SEND reads it then)
    .tout_capacity:     resq 1  ; .tout's octets (TLS_OUT_SIZE, or TLS_OUT_BULK)
    .tout_bulk:         resq 1  ; the bulk buffer (malloc'd; freed when everything went), or 0
    .early_end:         resq 1  ; the plaintext input's octets [0, early_end) came in 0-RTT data
                                ; (moved down as messages leave the input: ha_tls_consumed)
    .flags:             resd 1  ; TC_*
    .pad:               resd 1
endstruc
TLSC_SIZE           equ (tlsc_size + TLS_ALIGN - 1) / TLS_ALIGN * TLS_ALIGN   ; the engine's memory after it

; tlsc.flags
TC_OPEN             equ 0x01    ; the protocol is chosen (ALPN): plaintext may flow to the HTTP layers
TC_H2               equ 0x02    ; ALPN chose h2: the connection must open with HTTP/2's preface
TC_FAILED           equ 0x04    ; the engine failed: its alert goes out, then the connection closes
TC_CLOSING          equ 0x08    ; our close_notify is queued (the connection closes after it)
TC_PEER_CLOSED      equ 0x10    ; the peer's close_notify came: it sends nothing more
TC_EARLY            equ 0x20    ; the plaintext .pt holds is 0-RTT data

; -----------------------------------------------------------------------------
; A response posted from another thread to a deferred exchange's worker. HTTP/1.1's is
; serialized by the answering thread (the writer is pure). HTTP/2's cannot be: its HPACK
; encoder belongs to the connection, so the completion carries copies of the fields and the
; body, and the worker encodes them.
; -----------------------------------------------------------------------------
struc completion
    .next:              resq 1
    .conn:              resq 1
    .length:            resq 1  ; HTTP/1.1: the serialized response's octets, after this header
    .stream:            resq 1  ; HTTP/2: the h2stream; 0 for HTTP/1.1
    .fields:            resq 1  ; HTTP/2: httpasm_field[field_count], in this block
    .body:              resq 1  ; HTTP/2: the body, in this block
    .body_length:       resq 1
    .close:             resd 1  ; HTTP/1.1: the response closes the connection
    .status:            resd 1  ; HTTP/2: the status
    .field_count:       resd 1
    .pad:               resd 1
endstruc

; -----------------------------------------------------------------------------
; HTTP/2 (h2.asm): what this side advertises, and the engine's state.
; -----------------------------------------------------------------------------
HA_H2_MAX_STREAMS       equ 100         ; SETTINGS_MAX_CONCURRENT_STREAMS
HA_H2_WINDOW            equ 262144      ; SETTINGS_INITIAL_WINDOW_SIZE: each stream's receive window
HA_H2_CONNECTION_WINDOW equ 16777216    ; the connection's receive window (a WINDOW_UPDATE at start)
HA_H2_TABLE             equ 4096        ; SETTINGS_HEADER_TABLE_SIZE: the default, so not sent
HA_H2_FRAME             equ 16384       ; SETTINGS_MAX_FRAME_SIZE: the default, so not sent
HA_H2_CLOSED_RING       equ 64          ; recently closed streams remembered, with how they closed
HA_H2_MAX_CONTINUATIONS equ 128         ; CONTINUATION frames in one field block (a flood beyond)
HA_H2_RESET_FLOOR       equ 128         ; peer resets tolerated before the rapid-reset rule applies
; The glitch budget (h2_glitch): frames that cost work and move no request forward - PRIORITY,
; empty DATA without END_STREAM, unknown frame types, and every stream error the peer's frames
; provoke. A token bucket per connection: HA_H2_GLITCH_BURST at once, refilled by
; HA_H2_GLITCH_RATE a second; spent, the connection ends with ENHANCE_YOUR_CALM (RFC9113-10.5-6).
; nghttp2 1.71's defaults (NGHTTP2_DEFAULT_GLITCH_BURST and _RATE), which carried it through the
; 2023-2025 flood disclosures: no ordinary client comes near them.
HA_H2_GLITCH_BURST      equ 10000
HA_H2_GLITCH_RATE       equ 330

struc h2
    .decoder:           resq 1  ; the HPACK decoder's table (in this block, after the stream table)
    .encoder:           resq 1  ; the encoder's
    .block:             resq 1  ; a field block assembled from HEADERS and CONTINUATION, or 0
    .block_length:      resq 1
    .block_cap:         resq 1
    .send_window:       resq 1  ; signed: what this side may still send on the connection
    .recv_window:       resq 1  ; what the peer may still send on it
    .recv_unacked:      resq 1  ; received DATA octets not given back with WINDOW_UPDATE yet
    .opened:            resq 1  ; streams the peer opened (rapid-reset accounting)
    .glitch_tokens:     resq 1  ; the glitch budget left, in thousandths of a glitch (h2_glitch)
    .glitch_time:       resq 1  ; monotonic ms the budget was last refilled to
    .swept:             resq 1  ; monotonic ms the streams were last judged (ha_h2_sweep)
    .frame_payload:     resq 1  ; the frame being handled: its payload
    .frame_length:      resd 1  ;   its length
    .frame_stream:      resd 1  ;   its stream id (the reserved bit cleared)
    .frame_type:        resd 1
    .frame_flags:       resd 1
    .state:             resd 1  ; H2S_*
    .flags:             resd 1  ; H2F_*
    .last_stream:       resd 1  ; the highest stream id the peer opened
    .stream_count:      resd 1  ; streams in .streams
    .block_stream:      resd 1  ; the stream whose field block is being assembled; 0 when none
    .block_kind:        resd 1  ; H2K_*: what the block will be once whole
    .block_flags:       resd 1  ; the HEADERS frame's flags (END_STREAM) and H2B_*
    .block_frames:      resd 1  ; CONTINUATION frames so far
    .peer_window:       resd 1  ; the peer's SETTINGS_INITIAL_WINDOW_SIZE
    .peer_frame:        resd 1  ; the peer's SETTINGS_MAX_FRAME_SIZE
    .resets:            resd 1  ; active streams reset: by the peer, or by this side because of
                                ; the peer's frames (h2_count_reset)
    .closed_next:       resd 1  ; the ring's next slot
    .closed:            resq HA_H2_CLOSED_RING  ; id | H2C_* << 32
    .streams:           resq HA_H2_MAX_STREAMS  ; the active streams, unordered
    ; Each active stream's id, in the same slot as .streams: h2_slot compares four per SSE2
    ; instruction from this one array instead of following every stream's pointer. Slots past
    ; stream_count hold stale ids (or 0), and the 4 past the last slot pad its 16-octet loads.
    .ids:               resd HA_H2_MAX_STREAMS + 4
endstruc

H2S_PREFACE         equ 0       ; the client's preface is next
H2S_SETTINGS        equ 1       ; its first frame must be SETTINGS
H2S_OPEN            equ 2

H2F_CLOSING         equ 0x01    ; the final GOAWAY is written (an error, or a goodbye): input ignored, close after it
H2F_GOAWAY_RECEIVED equ 0x02    ; the peer is leaving: close once no stream is active
H2F_NOTICE          equ 0x04    ; a graceful stop's first GOAWAY (last stream 2^31 - 1) went out:
                                ; streams already on their way are still served, none should follow
H2F_NOTICE_ACKED    equ 0x08    ; the PING sent after that GOAWAY came back: everything the client
                                ; sent before it saw the notice has arrived (RFC 9113 6.8's round
                                ; trip), so an idle connection may now close with the final GOAWAY
H2F_CONN_BLOCKED    equ 0x10    ; a body may wait for the connection's window (h2_send_out found it
                                ; spent): only then does a WINDOW_UPDATE on stream 0 walk the
                                ; streams (h2_resume); otherwise the frame costs nothing more

; How a remembered stream closed: what a later frame on it means (RFC 9113 5.1).
H2C_NORMAL          equ 1       ; both sides ended it: DATA or HEADERS are a connection error STREAM_CLOSED
H2C_PEER_RESET      equ 2       ; the peer reset it: a stream error STREAM_CLOSED
H2C_RESET           equ 3       ; this side reset it: frames already in flight are ignored

; What a field block is (block_kind)
H2K_REQUEST         equ 1       ; a new stream's request head
H2K_TRAILERS        equ 2       ; an open stream's trailer section
H2K_DISCARD         equ 3       ; decoded only to keep HPACK in step, then dropped
H2K_REFUSE          equ 4       ; a new stream over the concurrency limit: RST_STREAM REFUSED_STREAM
H2K_CLOSED          equ 5       ; a half-closed or reset stream: RST_STREAM STREAM_CLOSED after decoding
H2B_SELF_DEPENDENT  equ 0x100   ; block_flags: the HEADERS' priority named the stream itself
H2B_EARLY           equ 0x200   ; block_flags: the HEADERS frame began in TLS 0-RTT data (HTTPS):
                                ; its request is HTTPASM_REQUEST_EARLY_DATA (RFC 8470)

struc h2stream
    .send_window:       resq 1  ; signed: what this side may still send on the stream
    .recv_window:       resq 1  ; what the peer may still send on it
    .recv_unacked:      resq 1  ; received octets not given back with WINDOW_UPDATE yet
    .body:              resq 1  ; the request's body (grows), or 0
    .body_length:       resq 1
    .body_cap:          resq 1
    .out:               resq 1  ; the response body not sent yet (a copy), or 0
    .out_length:        resq 1
    .out_sent:          resq 1
    .head:              resq 1  ; the request's fields and their strings, one block
    .tail:              resq 1  ; the trailers' fields and strings, one block, or 0
    .conn:              resq 1
    .moved:             resq 1  ; DATA octets in either direction since .moved_since (ha_h2_sweep)
    .moved_since:       resq 1  ; monotonic ms the stream's current window began
    .id:                resd 1
    .flags:             resd 1  ; HSF_*
    .trailer_count:     resd 1
    .pad:               resd 1
    .request:           resb httpasm_request_size
    .exchange:          resb exchange_size
endstruc

HSF_END_RECEIVED    equ 0x0001  ; the request ended (END_STREAM): half-closed (remote)
HSF_HEADERS_SENT    equ 0x0002  ; the final response's HEADERS went out
HSF_END_SENT        equ 0x0004  ; the response ended (END_STREAM): half-closed (local)
HSF_DISPATCHED      equ 0x0008  ; the handler has the exchange (or had it)
HSF_DEFERRED        equ 0x0010  ; the handler deferred: an answer from another thread will come
HSF_CANCELLED       equ 0x0020  ; detached while deferred (reset, or the connection closed):
                                ; freed when the answer comes, which is then dropped
HSF_IN_HANDLER      equ 0x0040  ; the handler runs: a finished stream is freed after it returns
HSF_ANSWERED        equ 0x0080  ; a final response was given (also an early error response)
HSF_CONTINUE_SENT   equ 0x0100  ; 100 (Continue) went out

; ---- functions shared between the driver's files ----
extern ha_date_format       ; (rdi = 32-octet buffer) -> the current IMF-fixdate, rax = its second
extern ha_conn_process      ; (rdi = conn) -> eax 1 when back-pressure stopped it: parse, dispatch, answer
extern ha_conn_drive        ; (rdi = conn): process and flush until no more can be done now
extern ha_conn_flush        ; (rdi = conn) -> eax 0 ok, 1 the connection was closed
extern ha_conn_close        ; (rdi = conn): close (or turn into a zombie while deferred); freed by ha_conn_reap
extern ha_conn_reap         ; (rdi = worker): frees the connections closed since the last reap
extern ha_conn_release      ; (rdi = conn): a zombie whose answer came: onto the closed list
extern ha_conn_respond      ; (rdi = conn, esi = status, rdx = fields, ecx = count, r8 = body, r9 = len, [rsp+8] = flags)
extern ha_lru_touch         ; (rdi = conn): the deadline moves to now + idle, to the list's tail
extern ha_conn_expire       ; (rdi = conn) -> eax 1 kept (a new window), 0 to close: its deadline passed
extern ha_set_interest      ; (rdi = conn): the events waited for follow the connection's flags
extern ha_interest_mask     ; (rdi = conn) -> esi: those events (EPOLL* = POLL*); clobbers ecx
extern ha_uring_open        ; (rdi = worker) -> eax 0 or -errno: the worker's ring (uring.asm)
extern ha_uring_close       ; (rdi = worker): unmaps and closes the ring; .uring becomes 0
extern ha_uring_sqe         ; (rdi = worker) -> rax: a zeroed SQE in the ring, submitted next
extern ha_uring_pending     ; (rdi = conn): onto the pending list (work for the next submission)
extern ha_uring_enter       ; (rdi = worker, rsi = timeout ms or -1): submit, then wait for a CQE
extern ha_uring_conn        ; (rdi = conn, esi = UT_*, edx = res): one completion of a connection
extern ha_uring_submit      ; (rdi = worker): the SQEs written go to the kernel now, no wait
extern ha_uring_poll        ; (rdi = worker, esi = fd, edx = tag): POLL_ADD for the listener or eventfd
extern ha_uring_unpoll      ; (rdi = worker, esi = tag): removes the poll armed under the tag
extern ha_uring_cqe         ; (rdi = worker) -> rax = user_data (0: none left), edx = res
extern ha_conn_append       ; (rdi = conn, rsi = octets, rdx = count) -> eax 0 or -ENOMEM
extern ha_conn_finish       ; (rdi = conn): the answered message leaves the input
extern ha_conn_free         ; (rdi = conn): frees a closed connection's memory
extern ha_output_reserve    ; (rdi = conn, rsi = octets) -> eax 0 or -ENOMEM: room after the output's end
extern ha_input_reserve     ; (rdi = conn, rsi = capacity) -> eax 0 or -ENOMEM: the input holds this much
extern ha_h2_detect         ; (rdi = conn) -> eax 1 HTTP/2's preface, 0 HTTP/1.1, -1 too few octets to tell,
                            ;   2 an HTTP/2 preface broken after its first line (close silently)
extern ha_h2_start          ; (rdi = conn) -> eax 0 or -ENOMEM: the connection speaks HTTP/2 from now on
extern ha_h2_process        ; (rdi = conn) -> eax 1 when back-pressure stopped it: frames in the input
extern ha_h2_respond        ; (rdi = conn, rsi = stream, edx = status, rcx = fields, r8d = count, r9 = body, [rsp+8] = length)
extern ha_h2_completion     ; (rdi = conn, rsi = completion): a deferred stream's answer arrived
extern ha_h2_free           ; (rdi = conn): frees the HTTP/2 state; deferred streams are detached
extern ha_h2_goodbye        ; (rdi = conn): GOAWAY(NO_ERROR) and one best-effort send, before a close
extern ha_h2_notice         ; (rdi = conn) -> eax 1 if closed: a graceful stop's GOAWAY(2^31 - 1), flushed
extern ha_h2_sweep          ; (rdi = conn): every stream judged on its own progress; stuck ones 408 or reset
extern ha_check_fields      ; (rdi = fields, esi = count, edx = HA_CHECK_*) -> eax 0 or HTTPASM_ERROR_*
extern ha_status_reason     ; (edi = status) -> rax = its reason phrase, edx = its length (0: none)
extern ha_tls_open          ; (rdi = conn) -> eax 0, -ENOMEM, -EINVAL: its TLS layer (HTTPS, tls.asm)
extern ha_tls_free          ; (rdi = conn): the TLS layer's secrets wiped and its memory freed (none: nothing)
extern ha_tls_read          ; (rdi = conn) -> eax 1 when something moved: records' plaintext into the input
extern ha_tls_flush         ; (rdi = conn) -> eax 0 or 1 (closed): ha_conn_flush for a TLS connection
extern ha_tls_consumed      ; (rdi = conn, rsi = octets): they left the input's front (the 0-RTT mark moves)
extern ha_tls_early         ; (rdi = conn, rsi = offset) -> eax 1 when that input octet came in 0-RTT data

; ha_check_fields' modes (the core's h1/write.asm WR_*)
HA_CHECK_RESPONSE       equ 0
HA_CHECK_H2_RESPONSE    equ 3

; -----------------------------------------------------------------------------
; Phase G (upstream.asm): the asynchronous upstream client. Every worker drives the connections
; it opened to upstreams in its own loop, beside the ones it accepted (DESIGN.md, phase G).
; -----------------------------------------------------------------------------
; An upstream (httpasm_upstream *): its members and limits, copied from the options at create and
; read-only after, shared by every worker of every server that uses it. The mutable parts are
; each member's rest (.down_until): written by whichever worker saw the dial fail, read by all; a
; stale read costs one more dial to a resting member, never a wrong answer, so plain 8-octet
; stores and loads suffice (they are atomic on x86-64) - and its references (.refs).
;
; References (phase G2, for live swaps): .refs holds two counts in one atomic qword, its owners
; in the high half (the creator until httpasm_upstream_destroy, and each proxy table that routes
; to it) and its pools in the low half (one per worker that has one: a pool exists while that
; worker may still touch the upstream). The upstream is freed by whoever takes the qword to 0, so
; neither count can reach 0 alone while the other holds it. A worker frees its pool of an upstream
; with no owner left once the pool is empty, at the end of a turn (ha_up_expire), closing its idle
; connections first: nothing can send to such an upstream any more, by the API's contract.
UP_OWNER            equ 1 << 32 ; one owner's share of upstream.refs (a pool's is 1)
struc upstream
    .members:           resq 1  ; httpasm_upstream_member[member_count], a copy
    .down_until:        resq 1  ; uint64_t[member_count]: monotonic ms its rest ends (0: none)
    .max_response:      resq 1  ; the largest response read whole, octets
    .refs:              resq 1  ; owners << 32 | pools (lock add / lock xadd only)
    .member_count:      resd 1
    .policy:            resd 1  ; HTTPASM_UPSTREAM_FIRST or _ROUND_ROBIN
    .connect_ms:        resd 1
    .response_ms:       resd 1
    .keepalive_ms:      resd 1
    .fail_ms:           resd 1
    .try_ms:            resd 1
    .max_conns:         resd 1  ; per member and worker, idle ones included
    .rr:                resd 1  ; round-robin's next member (lock xadd: shared by the workers)
    .pad:               resd 1
endstruc
; One worker's dealings with one upstream (found by worker.pools on first use; freed with the
; worker, or once its upstream has no owner and it is empty): its idle connections, the requests
; waiting for one, the connections open per member. It holds one of the upstream's references.
struc upool
    .next:              resq 1  ; the worker's list
    .upstream:          resq 1
    .worker:            resq 1  ; the worker it belongs to
    .idle:              resq 1  ; conn *[member_count]: each member's idle connections, newest
                                ; first (chained by upx.next_idle). Per member, so the policy picks
                                ; the member before a connection: a kept-alive connection to a
                                ; standby is never used while the first member is up (FIRST), and
                                ; ROUND_ROBIN alternates per request, not per new connection
    .waiting:           resq 1  ; requests waiting for a connection, oldest first (usend.next)
    .waiting_tail:      resq 1
    .open:              resq 1  ; uint32_t[member_count]: connections open to each member
    .retry_at:          resq 1  ; monotonic ms the waiting requests are tried again (0: none waits)
endstruc
; One request on its way (httpasm_exchange_send): serialized once, so a retry on another
; connection sends the very same octets, and the caller's request may live on its stack.
struc usend
    .next:              resq 1  ; upool.waiting's chain
    .exchange:          resq 1
    .done:              resq 1  ; void (*)(void *context, httpasm_exchange *, const httpasm_client_response *, int)
    .context:           resq 1
    .bytes:             resq 1  ; the request: its head, then its body (malloc'd)
    .length:            resq 1
    .started:           resq 1  ; monotonic ms of its first attempt: try_ms counts from here
    .method:            resd 1  ; HTTPASM_METHOD_* (HEAD and CONNECT decide the response's framing)
    .close:             resd 1  ; 1: the request asked to close, so the connection closes after
    .error:             resd 1  ; its last failure (-errno): delivered from worker.up_later, or when
                                ; a retry finds its window closed
    .attempts:          resd 1  ; connections it was tried on and lost: a retry (> 0) starts no new
                                ; dial once try_ms passed since .started (Caddy's lb_try_duration)
endstruc
; What follows a C_UPSTREAM conn in its block (UPX: its offset).
struc upx
    .pool:              resq 1
    .send:              resq 1  ; the request in flight, or 0 while idle
    .next_idle:         resq 1  ; the pool's idle list (both ways: a timer may close any of them)
    .prev_idle:         resq 1
    .written:           resq 1  ; octets of send.bytes written; 0: provably never left
    .scan_from:         resq 1  ; the head's (or the trailers') parser resume point
    .head_length:       resq 1  ; the final response head's length, once parsed
    .body_end:          resq 1  ; chunked: the decoded body's end; Content-Length: the message's
    .consumed:          resq 1  ; the whole message's octets, once complete (more: stray octets)
    .base:              resq 1  ; rbuf when the head was parsed: a moved input re-parses it
    .heap_index:        resq 1  ; the conn's slot in worker.uheap, -1 when it has no timer
    .member:            resd 1  ; the member it is connected to
    .reused:            resd 1  ; 1: taken idle for this request (a failure before any octet
                                ; written is then the upstream's close, and retried)
    .mapped:            resd 1  ; 1: conn.rbuf is a mapping of its own (mmap), grown by mremap and
                                ; freed by munmap (ha_conn_free), not a heap block (input_grow)
    .upad:              resd 1
    .response:          resb httpasm_client_response_size
endstruc
; An answer whose input passes this moves once into a mapping of its own, which then grows with
; mremap: the kernel moves page tables, not octets, so a 64 MiB answer is never copied as it grows
; (the owner's note on answers past 8 MiB). glibc's realloc does so only above its dynamic mmap
; threshold, which rises as large blocks are freed, so it cannot be counted on.
HA_UP_MAP_THRESHOLD equ 1024 * 1024
UPX                 equ (conn_size + 15) & ~15      ; the extension's offset in the block
; conn.state for C_UPSTREAM connections
US_CONNECTING       equ 1       ; the connect is in progress: waiting for OUT (SO_ERROR then)
US_SENDING          equ 2       ; the request's octets are leaving: OUT
US_HEAD             equ 3       ; waiting for the response head (1xx skipped): IN
US_LENGTH           equ 4       ; a Content-Length body: IN
US_CHUNKED          equ 5       ; a chunked body, decoded in place: IN
US_TRAILERS         equ 6       ; the chunked body's trailer section: IN
US_UNTIL_CLOSE      equ 7       ; a body delimited by the close: IN until the end of the stream
US_IDLE             equ 8       ; kept alive between requests: IN (a close or stray octets end it)
; Defaults of httpasm_upstream_options (DESIGN.md, phase G: Caddy's settings for the homelab's
; applications, which fastrun's activators depend on)
HA_UP_CONNECT_MS    equ 3000
HA_UP_RESPONSE_MS   equ 30000
HA_UP_KEEPALIVE_MS  equ 5000    ; fastrun stops an idle app only once its connections close
HA_UP_FAIL_MS       equ 30000
HA_UP_TRY_MS        equ 5000
HA_UP_MAX_CONNS     equ 64
HA_UP_MAX_RESPONSE  equ 64 * 1024 * 1024    ; the owner: past 8 MiB, grow rather than fail
HA_UP_HEAP_INITIAL  equ 64      ; timer slots to start with; the heap doubles as it needs
extern ha_up_event          ; (rdi = conn, esi = events): an upstream connection's readiness
extern ha_up_mask           ; (rdi = conn) -> esi: the events its state waits for; keeps the rest
extern ha_up_deadline       ; (rdi = worker) -> rax: the earliest upstream timer (-1: none)
extern ha_up_expire         ; (rdi = worker): runs every upstream timer that is due
extern ha_up_stop           ; (rdi = worker): a stop begins: idle upstream connections close
extern ha_up_free           ; (rdi = worker): the worker ends: every upstream connection and pool goes
extern ha_completion_apply  ; (rdi = completion, esi = 1 drive now / 0 the caller drives): an answer applied on the worker
extern ha_up_retain         ; (rdi = upstream): one more owner (a proxy table routes to it; G2)
; (and httpasm_upstream_destroy releases an owner: the creator's, or a proxy table's)

; ---- the C library ----
extern malloc
extern calloc
extern realloc
extern free
extern posix_memalign
extern pthread_create
extern pthread_join
extern clock_gettime

%endif
