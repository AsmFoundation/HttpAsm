; =============================================================================
; client.asm - the C ABI's client: one blocking HTTP/1.1 connection (RFC 9112), requests answered
; in order, built on the same codec the server uses (the request writer, the response parser,
; the chunked decoder and the trailer parser of HttpAsm.Core).
;
; A response is read whole before httpasm_client_send returns: its head (1xx interim responses
; skipped: RFC 9110 15.2), and its body framed as RFC 9112 6.3 says (no body for HEAD, 1xx, 204,
; 304; Content-Length; chunked, decoded in place, its trailers kept apart from the header fields
; (RFC 9110 6.5.1); or until the server closes). Every pointer the caller gets points into the
; client's own input buffer and stays valid until the next call on the client.
;
; The input buffer may grow, and move, while a body arrives. The head's octets never move inside
; it (they stay at its start), so instead of rebasing every pointer the head is parsed again once
; the body is complete, if the buffer moved: cheap, and no pointer can be missed.
;
; Persistence (RFC 9112 9.3): after a response that does not keep the connection (Connection:
; close, HTTP/1.0 without keep-alive, a body delimited by the close, a CONNECT tunnel), or a
; request that asked to close, the socket is closed and later calls return -ENOTCONN. An I/O
; error or an invalid response closes it too: its framing can no longer be trusted.
;
; Not thread-safe: one thread at a time per client - but for httpasm_client_cancel (M5's client, C5), by which any other
; thread ends what this one waits for. A client is made and then opened (httpasm_client_create, httpasm_client_open), so that
; there is one to cancel while it connects; httpasm_client_connect and _connect_tls are both steps in one. Timeouts
; (SO_RCVTIMEO, SO_SNDTIMEO) bound the connect and every read and write. httpasm_client_limit (M3 step 7d) bounds a send as a
; whole: the input's octets (-EMSGSIZE past them) and its time (a deadline each wait polls
; against, -ETIMEDOUT past it) - what a fetch from a URI a certificate names needs, since the
; per-wait timeout alone lets a server drip one octet per wait for ever.
;
; HTTPS (M2 step 5, httpasm_client_connect_tls): the same client over TLS 1.3, the handshake
; completed before the connect returns. Only the socket's side changes, as in the server's
; tls.asm: requests are sealed into records and sent as they are sealed (ct_write, blocking
; under SO_SNDTIMEO), records read land in the TLS block's tin and their plaintext is copied
; into the input (ct_receive, in client_receive's place), so the response parser, the chunked
; decoder and every pointer rule above stay as they are. The idle check before a send reads
; records instead of peeking at octets: NewSessionTicket and KeyUpdate may come while idle
; (the newest ticket is saved as a session, httpasm_client_session), application data may not
; (-EPROTO), and close_notify or a FIN is the server closing (-ENOTCONN: nothing was sent). A FIN
; without close_notify ends a body delimited by the close as a truncation (-ECONNRESET: RFC 9112
; 9.8), never as its end. Closing sends close_notify first (RFC 9846 6.1), best effort.
;
; HTTP/3 over QUIC (M4 step 9, client_quic.asm's httpasm_client_connect_quic): a third kind of client, its .quic set.
; httpasm_client_send hands such a client to ha_qc_send before anything of HTTP/1.1's runs, free_client closes and wipes
; its connection through ha_qc_free while the socket is still open (its CONNECTION_CLOSE goes on it), and
; httpasm_client_tls answers its QUIC connection's TLS state; httpasm_client_limit and httpasm_client_session read the
; same fields for every kind.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

extern ha_method_lookup
extern httpasm_tls13_alpn                ; (the rest of the engine's: httpasm.inc)
extern ha_qc_send                        ; client_quic.asm: httpasm_client_send for a QUIC client (the same arguments)
extern ha_qc_free                        ; client_quic.asm: (rdi = client) its QUIC block closed, wiped and freed

SYS_connect         equ 42
; SYS_sendmsg (46): driver.inc's since M4 step 6b, which the UDP datapath shares
SYS_poll            equ 7       ; an interrupted connect is waited for with these
; SYS_getsockopt (55): driver.inc's since C4g, which ha_udp_room shares
SYS_clock_gettime   equ 228
; CLOCK_MONOTONIC (1): driver.inc's since M4 step 6b (QUIC's clock)
POLLOUT             equ 4
SO_ERROR            equ 4
SO_RCVTIMEO         equ 20
SO_SNDTIMEO         equ 21
MSG_PEEK            equ 0x02        ; look without taking (MSG_DONTWAIT: driver.inc)
SYS_nanosleep       equ 35          ; (C5) client_nap
SHUT_RDWR           equ 2
EISCONN             equ 106
ENOTCONN            equ 107
ECONNRESET          equ 104
ETIMEDOUT           equ 110
EINPROGRESS         equ 115         ; a blocking connect whose SO_SNDTIMEO passed: read as ETIMEDOUT
EPROTO              equ 71          ; the server sent octets no request asked for
; EMSGSIZE (90: a response past httpasm_client_limit's bound): driver.inc's since M4 step 6b (a datagram
; past the interface's MTU there)
POLLIN              equ 1           ; (httpasm_client_limit's deadline waits with poll)

HA_CLIENT_BUFFER    equ 16384   ; the input to start with (it grows as a response needs)
HA_CLIENT_OUTPUT    equ 4096    ; the request head's buffer to start with
HA_CLIENT_FIELDS    equ HTTPASM_CLIENT_FIELDS ; response field records: the head's, then the trailers'

; A response head is parsed under the default limits (HA_H1_DEFAULT_MAX_FIELDS fields), so the
; trailers always find room after the head's records. httpasm_client_send's no-room branch
; stays safe should that ever change (it parses into a record of its frame and refuses), but
; is unreachable while this holds, as tests/coverage/unreachable.tsv says.
; Checked when the file is assembled: the count below is 0 while the rule holds and -1 when it
; breaks, which NASM refuses ("TIMES value -1 is negative"). Not a preprocessor %if: these are
; equ symbols, which the preprocessor cannot read, and the coverage build preprocesses each
; file alone (nasm -E) - an %if over them left this whole file uninstrumented (2026-11-26).
[absolute 0]
    times (HA_CLIENT_FIELDS > HA_H1_DEFAULT_MAX_FIELDS) - 1 resb 1
__SECT__

; The tests look at a client's QUIC connection white-box, from its address in .quic (AsmClient.QuicBlock,
; tests/HttpAsm.Tests/ClientTests.cs): a field added before that member moves it, and they would read whatever
; stands there instead - on 2026-12-24 a pointer that was none, which ended every suite of CI at that test. So
; new members go behind it, and the assembler holds its place (as above).
[absolute 0]
    times (client.quic == 0x90) - 1 resb 1
__SECT__

; (struc client: internal/driver.inc's since M4 step 9, which client_quic.asm shares)

section .text

; -----------------------------------------------------------------------------
; httpasm_client *httpasm_client_create(void)
;   (M5's client, C5) A client without a connection, for httpasm_client_open: there before anything is waited for, so that
;   httpasm_client_cancel has something to name while the opening waits.
;   Out: rax = the client, or 0 (no memory).
; -----------------------------------------------------------------------------
global httpasm_client_create:function (httpasm_client_create.end - httpasm_client_create)
align 16
client_create:                              ; (the library's own calls, not through the PLT)
httpasm_client_create:
    push    rbx                             ; (one push: the calls aligned)
    mov     edi, 1
    mov     esi, client_size
    call    calloc wrt ..plt
    test    rax, rax
    jz      .out
    mov     rbx, rax
    mov     dword [rbx + client.fd], -1
    mov     edi, HA_CLIENT_BUFFER
    call    malloc wrt ..plt
    mov     [rbx + client.rbuf], rax
    mov     qword [rbx + client.rcap], HA_CLIENT_BUFFER
    test    rax, rax
    jz      .no_memory
    mov     edi, HA_CLIENT_OUTPUT
    call    malloc wrt ..plt
    mov     [rbx + client.wbuf], rax
    mov     qword [rbx + client.wcap], HA_CLIENT_OUTPUT
    test    rax, rax
    jz      .no_memory
    mov     edi, HA_CLIENT_FIELDS * httpasm_field_size
    call    malloc wrt ..plt
    mov     [rbx + client.fields], rax
    test    rax, rax
    jz      .no_memory
    mov     rax, rbx
.out:
    pop     rbx
    ret
.no_memory:
    mov     rdi, rbx
    call    free_client
    xor     eax, eax
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_client_open(httpasm_client *client, const httpasm_address *address, uint32_t timeout_ms,
;     const httpasm_tls13_client_config *config, const httpasm_tls13_client_options *options)
;   (M5's client, C5) Connects a client of httpasm_client_create's and, with a config, completes a TLS handshake: what
;   httpasm_client_connect and httpasm_client_connect_tls do (below), whose failures it answers.
;   Out: eax = 0; or their *error; -EISCONN (it was opened before, whatever became of that); -ECANCELED
;   (httpasm_client_cancel was called, before or meanwhile). A failure leaves no connection; the client is
;   httpasm_client_close's then. A config or options refused with -EINVAL were refused before anything was tried: only then
;   may it be opened again.
; -----------------------------------------------------------------------------
global httpasm_client_open:function (httpasm_client_open.end - httpasm_client_open)
align 16
client_open:
httpasm_client_open:
    push    rbx
    push    r12
    push    r13                             ; (three pushes: the calls aligned)
    mov     rbx, rdi
    mov     r12, rcx                        ; config
    mov     r13, r8                         ; options
    test    r12, r12
    jz      .once
    ; What the engine would refuse later is refused before a socket is opened.
    mov     eax, -EINVAL
    cmp     qword [r12 + httpasm_tls13_client_config.memory], 0
    je      .out                            ; init never filled it
    test    r13, r13
    jz      .once
    test    dword [r13 + httpasm_tls13_client_options.flags], HTTPASM_TLS_RESUME_EARLY_DATA
    jnz     .out                            ; 0-RTT would need a request before the handshake ends
.once:
    mov     eax, -EISCONN
    cmp     dword [rbx + client.opened], 0
    jne     .out
    mov     dword [rbx + client.opened], 1
    mov     rdi, rbx
    call    client_dial                     ; (rsi, edx: the caller's address and timeout, untouched)
    test    eax, eax
    jnz     .over
    test    r12, r12
    jz      .over
    mov     rdi, rbx
    mov     rsi, r12
    mov     rdx, r13
    call    client_shake
.over:
    ; A cancel shows as whatever a socket that was shut down answered the call it met - an end of the stream, EPIPE,
    ; ECONNRESET - or as nothing, where it came between two of them: what the caller hears is the cancel.
    cmp     dword [rbx + client.cancelled], 0
    je      .out
    call    client_hangup                   ; (without a connection: nothing)
    mov     eax, -ECANCELED
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_client_cancel(httpasm_client *client)
;   (M5's client, C5) From any thread, and from several at once: ends what another thread waits for in a call on this client -
;   its connect, its TLS handshake, its request at whatever point - and every call after it, each with -ECANCELED. Out:
;   eax = 0, or -EOPNOTSUPP for a QUIC client, which goes on: its waits are not on a stream that could be shut down.
;   How: shutdown(2) wakes whoever sleeps in a connect, a read, a write or a poll of the socket, and the socket's later reads
;   and writes end at once by it. What has to be got right is the time around that:
;   - There is no socket yet. .cancelled is set first, and client_dial looks at it once .fd is known. Each side writes with
;     a locked instruction before it reads the other's word, so at least one of the two sees the other.
;   - The socket is there, its connect has not begun. Linux answers -ENOTCONN then, and a connect that begins afterwards
;     waits its whole time all the same (measured, Linux 6.12: only what follows a connect ends by an earlier shutdown).
;     So the shutdown is tried again until the connect has begun, or is over: .dialling, read before each try, tells this
;     ENOTCONN from that of a connection which is gone.
;   - The socket is being closed. Its number may be another socket's a moment later, and that one would be shut down. So
;     .cancelling is counted up before .fd is read, and client_socket_close takes .fd away before it looks at the count,
;     and closes once the count is 0.
;   Footguns: never beside or after httpasm_client_close, which frees the client; and not from a signal handler, which may
;   have interrupted the very connect that it would wait for.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_client_cancel:function (httpasm_client_cancel.end - httpasm_client_cancel)
align 16
httpasm_client_cancel:
    mov     eax, -EOPNOTSUPP_DRIVER
    cmp     qword [rdi + client.quic], 0
    jne     .out
    mov     r8, rdi
    mov     dword [r8 + client.cancelled], 1
    lock inc dword [r8 + client.cancelling] ; (locked: both are seen before anything below is read)
.again:
    mov     r9d, [r8 + client.dialling]
    mov     edi, [r8 + client.fd]
    test    edi, edi
    js      .over                           ; none yet, or none any more
    mov     esi, SHUT_RDWR
    mov     eax, SYS_shutdown
    syscall
    cmp     eax, -ENOTCONN
    jne     .over
    test    r9d, r9d
    jz      .over
    call    client_nap                      ; (r8 kept)
    jmp     .again
.over:
    lock dec dword [r8 + client.cancelling]
    xor     eax, eax
.out:
    ret
.end:

; client_nap: (C5) 20 us of sleep, for the two places where a thread waits for another one's next instruction: httpasm_client_cancel for
;   a connect to begin, client_socket_close for a cancel to be done with the socket. Sleep, not sched_yield: where the threads have
;   real-time priorities, a yield never lets one of lower priority run, and this would wait for good.
;   Clobbers rax, rcx, rdi, rsi, r11.
align 16
client_nap:
    push    20000                           ; struct timespec: the nanoseconds above
    push    0                               ; the seconds
    mov     rdi, rsp
    xor     esi, esi
    mov     eax, SYS_nanosleep
    syscall                                 ; (interrupted: shorter, and its caller looks again either way)
    add     rsp, 16
    ret

; -----------------------------------------------------------------------------
; client_connected: a client made and opened in one, or none: httpasm_client_connect's work, and _connect_tls's with a config.
;   In: rdi = address, esi = timeout_ms, rdx = config, or 0, rcx = options, or 0, r8 = error, or 0.
;   Out: rax = the client, or 0 and *error. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
client_connected:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    push    r8                              ; error
    sub     rsp, 8                          ; (six pushes + 8: the calls aligned)
    mov     r12, rdi
    mov     r13d, esi
    mov     r14, rdx
    mov     r15, rcx
    call    client_create
    mov     rbx, rax
    mov     eax, -ENOMEM
    test    rbx, rbx
    jz      .report
    mov     rdi, rbx
    mov     rsi, r12
    mov     edx, r13d
    mov     rcx, r14
    mov     r8, r15
    call    client_open
    test    eax, eax
    jnz     .failed
    mov     rax, rbx
    jmp     .out
.failed:
    mov     r12d, eax
    mov     rdi, rbx
    call    free_client
    mov     eax, r12d
.report:
    mov     rcx, [rsp + 8]
    test    rcx, rcx
    jz      .null
    mov     [rcx], eax
.null:
    xor     eax, eax
.out:
    add     rsp, 8
    pop     r8
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; httpasm_client *httpasm_client_connect(const httpasm_address *address, uint32_t timeout_ms,
;                                        int *error)
;   Connects to an address, IPv4 or IPv6 (2026-12-18, the owner's "one address type everywhere":
;   an IPv4 address and a port before), read during the call only. timeout_ms bounds the connect
;   and each later read and write (0: no limit). NULL on failure with *error = -errno (error may
;   be NULL): EINVAL (no address), EAFNOSUPPORT (a family other than AF_INET and AF_INET6, or IPv6
;   on a kernel without it), ECONNREFUSED, ENETUNREACH, ETIMEDOUT (the timeout passed, whether a
;   signal interrupted the wait or not), ENOMEM, ...
; -----------------------------------------------------------------------------
global httpasm_client_connect:function (httpasm_client_connect.end - httpasm_client_connect)
align 16
httpasm_client_connect:
    mov     r8, rdx                         ; error
    xor     edx, edx                        ; in the clear
    xor     ecx, ecx
    jmp     client_connected                ; (a tail call)
.end:

; -----------------------------------------------------------------------------
; client_dial: a client's connection made: httpasm_client_connect's contract, above. (C5: until then that function's body, which
;   made the client after its connection.)
;   In: rdi = client, without a socket, rsi = address, edx = timeout_ms. Out: eax = 0; or -errno, no socket left.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
CC_ADDRESS  equ 0       ; sockaddr_in (16) or sockaddr_in6 (28), room 32; after the connect, a
                        ; struct pollfd and a socklen_t
CC_TIME     equ 32      ; struct timeval (16); after the connect, a struct timespec
CC_OPTION   equ 48      ; an int option
CC_FRAME    equ 64      ; five pushes + 64 + the return address: 112, the calls aligned
    ; (Until 2026-12-18 the frame was 40 - five pushes + 40 + the return address, 88: every call
    ; below ran with rsp 8 off the ABI's 16, which glibc's allocator never happened to mind. Checked
    ; now, as httpasm_client_connect_tls checks its own.)
    times -((40 + 8 + CC_FRAME) % 16 != 0) db 0

; CC_NOW_MS: rax = CLOCK_MONOTONIC in milliseconds, through the frame's CC_TIME slot (free once
; the timeouts are set). Clobbers rcx, rdx, rsi, rdi, r11 and the flags.
%macro CC_NOW_MS 0
    mov     edi, CLOCK_MONOTONIC
    lea     rsi, [rsp + CC_TIME]
    mov     eax, SYS_clock_gettime
    syscall
    imul    rcx, [rsp + CC_TIME], 1000      ; seconds as milliseconds
    mov     rax, [rsp + CC_TIME + 8]        ; nanoseconds
    xor     edx, edx
    mov     esi, 1000000
    div     rsi
    add     rax, rcx
%endmacro

align 16
client_dial:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, CC_FRAME
    mov     rbx, rdi                        ; client
    mov     r15d, edx                       ; timeout
    mov     rdi, rsi
    ; The address, as the kernel takes it, before the socket: its family decides the socket's.
    ; Read during the call only - nothing of the caller's is kept.
    mov     eax, -EINVAL
    test    rdi, rdi
    jz      .fail
    movzx   ecx, word [rdi + httpasm_address.family]
    mov     [rsp + CC_ADDRESS], cx          ; sa_family: at 0 in both sockaddrs
    movzx   eax, word [rdi + httpasm_address.port]
    xchg    al, ah                          ; host to network byte order
    mov     [rsp + CC_ADDRESS + 2], ax      ; the port: at 2 in both
    cmp     ecx, AF_INET6
    je      .ipv6
    cmp     ecx, AF_INET
    jne     .no_family
    mov     eax, [rdi + httpasm_address.address]    ; IPv4: the first four octets (the rest unread)
    mov     [rsp + CC_ADDRESS + 4], eax
    mov     qword [rsp + CC_ADDRESS + 8], 0 ; sin_zero
    mov     r14d, 16                        ; the sockaddr's length, for the connect
    jmp     .socket
.ipv6:
    mov     dword [rsp + CC_ADDRESS + 4], 0 ; sin6_flowinfo
    mov     rax, [rdi + httpasm_address.address]
    mov     [rsp + CC_ADDRESS + 8], rax     ; sin6_addr
    mov     rax, [rdi + httpasm_address.address + 8]
    mov     [rsp + CC_ADDRESS + 16], rax
    mov     eax, [rdi + httpasm_address.scope_id]
    mov     [rsp + CC_ADDRESS + 24], eax    ; sin6_scope_id: a link-local address's interface
    mov     r14d, 28
    jmp     .socket
.no_family:
    mov     eax, -EAFNOSUPPORT
    jmp     .fail
.socket:
    movzx   edi, word [rsp + CC_ADDRESS]    ; the family
    mov     esi, SOCK_STREAM | SOCK_CLOEXEC
    xor     edx, edx
    mov     eax, SYS_socket
    syscall
    test    eax, eax
    js      .fail
    mov     r12d, eax
    ; (C5) From here on httpasm_client_cancel finds it; one that came before did not, and shows here (its header says why one of the
    ; two sees the other).
    mov     dword [rbx + client.dialling], 1
    xchg    [rbx + client.fd], eax          ; (locked by itself)
    mov     eax, -ECANCELED
    cmp     dword [rbx + client.cancelled], 0
    jne     .fail
    test    r15d, r15d
    jz      .no_timeout
    ; Both timeouts: the connect obeys SO_SNDTIMEO on Linux, reads SO_RCVTIMEO.
    mov     eax, r15d
    xor     edx, edx
    mov     ecx, 1000
    div     ecx
    mov     [rsp + CC_TIME], rax            ; seconds
    imul    rdx, rdx, 1000
    mov     [rsp + CC_TIME + 8], rdx        ; microseconds
    mov     edi, r12d
    mov     esi, SOL_SOCKET
    mov     edx, SO_SNDTIMEO
    lea     r10, [rsp + CC_TIME]
    mov     r8d, 16
    mov     eax, SYS_setsockopt
    syscall
    mov     edi, r12d
    mov     esi, SOL_SOCKET
    mov     edx, SO_RCVTIMEO
    lea     r10, [rsp + CC_TIME]
    mov     r8d, 16
    mov     eax, SYS_setsockopt
    syscall
.no_timeout:
    mov     dword [rsp + CC_OPTION], 1      ; TCP_NODELAY: a request leaves when it is written
    mov     edi, r12d
    mov     esi, IPPROTO_TCP
    mov     edx, TCP_NODELAY
    lea     r10, [rsp + CC_OPTION]
    mov     r8d, 4
    mov     eax, SYS_setsockopt
    syscall
    mov     edi, r12d
    lea     rsi, [rsp + CC_ADDRESS]         ; (built before the socket, above)
    mov     edx, r14d                       ; its length: 16 or 28
    mov     eax, SYS_connect
    syscall
    test    eax, eax
    jns     .connected
    ; SO_SNDTIMEO passed while the connect waited: Linux fails it with EINPROGRESS ("still
    ; connecting"), which tells a caller nothing it can act on, and which a timeout reached
    ; through the poll below would report as ETIMEDOUT. Both read ETIMEDOUT (until 2026-11-26 the
    ; first came back as -EINPROGRESS: signals.c's waiting connects only ever met the second).
    cmp     eax, -EINPROGRESS
    je      .timed_out
    cmp     eax, -EINTR
    jne     .fail
    ; A signal interrupted the connect. Nothing restarts it (SA_RESTART never does for
    ; connect), and the attempt goes on in the kernel: connecting again would only answer
    ; EALREADY. So it is waited for with poll(POLLOUT), poll itself retried on EINTR against a
    ; deadline of the timeout from here (so at most about twice the timeout in all), and its
    ; outcome read from SO_ERROR. tests/fuzz/client found this (2026-11-26): libFuzzer's timer
    ; signal failed connects with -EINTR, as any host's signals would (SIGCHLD, SIGPROF,
    ; alarms). r13 (unused since the address went to the frame) holds the deadline; the sockaddr
    ; (and r14, its length) are no longer needed - the poll's struct pollfd takes its place.
    mov     r13, -1                         ; no deadline without a timeout
    test    r15d, r15d
    jz      .connect_wait
    CC_NOW_MS
    mov     r13d, r15d                      ; the timeout, zero-extended
    add     r13, rax
.connect_wait:
    mov     edx, -1                         ; poll's timeout: none
    cmp     r13, -1
    je      .connect_poll
    CC_NOW_MS
    mov     rdx, r13
    sub     rdx, rax                        ; the milliseconds left
    jg      .connect_poll
    mov     eax, -ETIMEDOUT
    jmp     .fail
.connect_poll:
    mov     [rsp + CC_ADDRESS], r12d        ; struct pollfd: fd, events POLLOUT, revents 0
    mov     dword [rsp + CC_ADDRESS + 4], POLLOUT
    lea     rdi, [rsp + CC_ADDRESS]
    mov     esi, 1
    mov     eax, SYS_poll
    syscall
    cmp     rax, -EINTR
    je      .connect_wait
    test    rax, rax
    js      .fail
    jnz     .connect_done
.timed_out:                                 ; poll's own timeout passed (0), or the connect's (above)
    mov     eax, -ETIMEDOUT
    jmp     .fail
.connect_done:
    mov     dword [rsp + CC_OPTION], 0
    mov     dword [rsp + CC_ADDRESS + 8], 4 ; the option's length, in and out
    mov     edi, r12d
    mov     esi, SOL_SOCKET
    mov     edx, SO_ERROR
    lea     r10, [rsp + CC_OPTION]
    lea     r8, [rsp + CC_ADDRESS + 8]
    mov     eax, SYS_getsockopt
    syscall
    test    eax, eax
    js      .fail
    mov     eax, [rsp + CC_OPTION]
    neg     eax                             ; the connect's own outcome: 0, or -errno
    jnz     .fail
.connected:
    mov     dword [rbx + client.open], 1
    mov     [rbx + client.timeout], r15d
    mov     dword [rbx + client.dialling], 0    ; (from here on an ENOTCONN means that the connection is gone)
    xor     eax, eax
    jmp     .out
.fail:
    mov     r13d, eax                       ; -errno
    call    client_socket_close             ; (before there is one: nothing)
    mov     dword [rbx + client.dialling], 0
    mov     eax, r13d
.out:
    add     rsp, CC_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; client_socket_close: (C5) the client's socket closed, once, by whichever way the client comes to it: taken away first, and closed when no
;   httpasm_client_cancel is at it any more, since its number may be another socket's at once (httpasm_client_cancel's header).
;   In: rbx = client; without a socket nothing happens. Clobbers rax, rcx, rdi, r11; rsi too where it had to wait.
align 16
client_socket_close:
    mov     edi, -1
    xchg    [rbx + client.fd], edi          ; (locked: a cancel that reads it later finds none, one that read it before is counted)
    test    edi, edi
    js      .out
.look:
    cmp     dword [rbx + client.cancelling], 0
    jne     .wait
    mov     eax, SYS_close
    syscall
.out:
    ret
.wait:
    push    rdi
    call    client_nap                      ; a system call of the canceller's, or as long as it is kept from a CPU
    pop     rdi
    jmp     .look

; free_client: closes the socket if it is open and frees the client's memory. HTTPS: an open
;   connection says close_notify first (client_hangup), then the engine's secrets are wiped
;   (httpasm_tls13_wipe) and its block freed, and the saved session - a secret too - is zeroed
;   before it is freed. (M4 step 9) QUIC: the block goes first (ha_qc_free: the connection closed
;   with H3_NO_ERROR on the socket, still open then, its secrets and the session wiped).
;   ha_client_free is the same entry for client_quic.asm, whose connect frees a client it could not
;   finish (hidden: the library's own).
;   In: rdi = client. Clobbers every caller-saved register.
global ha_client_free:function hidden
align 16
ha_client_free:
free_client:
    push    rbx
    mov     rbx, rdi
    cmp     qword [rbx + client.quic], 0
    je      .tls
    mov     rdi, rbx
    call    ha_qc_free                      ; (one push: rsp aligned for the call)
.tls:
    cmp     qword [rbx + client.tls], 0
    je      .socket
    call    client_hangup                   ; close_notify (best effort) and the close
    mov     rdi, [rbx + client.tls]
    mov     rdi, [rdi + tlsc.tout_bulk]     ; (C5: free(NULL) where it has none)
    call    free wrt ..plt
    mov     rdi, [rbx + client.tls]
    call    httpasm_tls13_wipe
    mov     rdi, [rbx + client.tls]
    call    free wrt ..plt
    mov     rdi, [rbx + client.session]
    test    rdi, rdi
    jz      .socket
    mov     rcx, [rbx + client.session_length]
    xor     eax, eax
    rep     stosb                           ; the resumption secret gone before free sees it
    mov     rdi, [rbx + client.session]
    call    free wrt ..plt
.socket:
    call    client_socket_close
    mov     rdi, [rbx + client.rbuf]
    call    free wrt ..plt
    mov     rdi, [rbx + client.wbuf]        ; (C5: no secret in it: client_unsecret ran as its head left, or as the connection was given up)
    call    free wrt ..plt
    mov     rdi, [rbx + client.fields]
    call    free wrt ..plt
    mov     rdi, rbx
    call    free wrt ..plt
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; client_unsecret: (C5) a request's own credentials wiped from the client's output (client.secret; 0: nothing). What the output holds
;   is of no use any more: the head left, never will (client_hangup), or is about to be written anew into a larger one.
;   In: rbx = client. Clobbers rax, rcx, rsi, rdi.
; -----------------------------------------------------------------------------
align 16
client_unsecret:
    mov     rsi, [rbx + client.secret]
    test    rsi, rsi
    jz      .out
    mov     qword [rbx + client.secret], 0
    mov     rdi, [rbx + client.wbuf]
    jmp     ha_up_wipe                      ; (a tail call)
.out:
    ret

; -----------------------------------------------------------------------------
; void httpasm_client_close(httpasm_client *client)
;   Closes the connection and frees the client; its last response's pointers become invalid.
;   NULL does nothing.
; -----------------------------------------------------------------------------
global httpasm_client_close:function (httpasm_client_close.end - httpasm_client_close)
align 16
httpasm_client_close:
    test    rdi, rdi
    jz      .out
    jmp     free_client
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_client_limit(httpasm_client *client, size_t max_response, uint32_t total_ms)
;   Bounds each later httpasm_client_send (M3 step 7d, for fetching what certificates name):
;   max_response octets of input - the response's head and body as they arrive, a chunked
;   body's framing included until it is decoded (0: no bound) - past which the send fails with
;   -EMSGSIZE and the connection closes (a Content-Length past it fails at once, before its
;   octets come); total_ms for the whole of each send, the request's writing and the response's
;   reading together (0: none), past which it fails with -ETIMEDOUT and the connection closes.
;   Under total_ms every wait is a poll for the time left (client_wait: still bounded by the
;   connect's timeout_ms), sends never block (MSG_DONTWAIT), and a call interrupted (EINTR) or
;   finding nothing after its poll (EAGAIN: a send's room taken, a spurious read) is made again -
;   only the time ends a send (tests/native/deadline.c fails each such call in turn).
;   Without them a server bounds its own cost: the input grows as long as octets come, and the
;   connect's timeout_ms bounds each wait, not their sum - one octet per wait holds a send for
;   as long as the server likes. Clobbers nothing but the client's fields.
; -----------------------------------------------------------------------------
global httpasm_client_limit:function (httpasm_client_limit.end - httpasm_client_limit)
align 16
httpasm_client_limit:
    mov     [rdi + client.max_input], rsi
    mov     [rdi + client.total], edx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_client_timeout(httpasm_client *client, uint32_t timeout_ms)
;   (M5's client, C5) What each later wait may take, in the place of the connect's timeout_ms, which holds until this is called;
;   0: no bound. For a caller who gives a connect little time and an answer much. A TCP client's waits are bounded by the socket
;   itself (SO_SNDTIMEO, SO_RCVTIMEO: 0 is none to it too), and under a deadline by client_wait, which reads the field, as a QUIC
;   client's do.
;   Out: eax = 0; -EINVAL (no client); -ENOTCONN (not connected, or no more); the socket's -errno: the bounds are then as they were,
;   but for the sends' if only the reads' was refused. Keeps the callee-saved registers.
; -----------------------------------------------------------------------------
global httpasm_client_timeout:function (httpasm_client_timeout.end - httpasm_client_timeout)
align 16
httpasm_client_timeout:
    push    rbx
    push    r12
    sub     rsp, 24                         ; a struct timeval
    mov     rbx, rdi
    mov     r12d, esi
    mov     eax, -EINVAL
    test    rbx, rbx
    jz      .out
    mov     eax, -ENOTCONN
    cmp     dword [rbx + client.open], 0
    je      .out
    cmp     qword [rbx + client.quic], 0
    jne     .kept
    mov     eax, esi
    xor     edx, edx
    mov     ecx, 1000
    div     ecx
    mov     [rsp], rax                      ; seconds
    imul    rdx, rdx, 1000
    mov     [rsp + 8], rdx                  ; microseconds
    mov     edi, [rbx + client.fd]
    mov     esi, SOL_SOCKET
    mov     edx, SO_SNDTIMEO
    mov     r10, rsp
    mov     r8d, 16
    mov     eax, SYS_setsockopt
    syscall
    test    eax, eax
    js      .out
    mov     edi, [rbx + client.fd]
    mov     esi, SOL_SOCKET
    mov     edx, SO_RCVTIMEO
    mov     r10, rsp
    mov     r8d, 16
    mov     eax, SYS_setsockopt
    syscall
    test    eax, eax
    js      .out
.kept:
    mov     [rbx + client.timeout], r12d
    xor     eax, eax
.out:
    add     rsp, 24
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_clock_ms: rax = CLOCK_MONOTONIC in milliseconds - the deadlines' clock, never set back
;   (httpasm_client_limit's here, httpasm_fetch's in fetch.asm). The system call itself, not
;   the C library's: no call, so any stack alignment will do. Clobbers rcx, rdx, rsi, rdi, r11
;   and the flags.
; -----------------------------------------------------------------------------
global ha_clock_ms:function hidden (ha_clock_ms.end - ha_clock_ms)
align 16
ha_clock_ms:
    sub     rsp, 24                         ; a struct timespec
    xor     eax, eax
    mov     [rsp], rax                      ; zeroed first: a call the kernel refuses (a seccomp
    mov     [rsp + 8], rax                  ;  filter: the system call, not the vDSO) reads 0,
    mov     edi, CLOCK_MONOTONIC            ;  not the stack's leftovers - a deadline then never
    mov     rsi, rsp                        ;  ends, and each wait's own timeout still bounds it
    mov     eax, SYS_clock_gettime
    syscall
    imul    rcx, [rsp], 1000                ; seconds as milliseconds
    mov     rax, [rsp + 8]                  ; nanoseconds
    xor     edx, edx
    mov     esi, 1000000
    div     rsi
    add     rax, rcx
    add     rsp, 24
    ret
.end:

; -----------------------------------------------------------------------------
; client_wait: under the current send's deadline (httpasm_client_limit's total_ms), waits until
;   the socket is ready for edi's events - POLLIN before a read, POLLOUT before a write - or the
;   deadline passes, or the connect's timeout_ms does (each wait's own bound, which the socket's
;   SO_RCVTIMEO and SO_SNDTIMEO keep without a deadline: the poll must keep it too, or a silent
;   server would hold every wait to the whole deadline). Without a deadline it returns at once.
;   A ready socket can still hold an error: the read or write after this reports it.
;   In: rbx = client, edi = the events. Out: rax = 0 (ready, or no deadline), -ETIMEDOUT (the
;   deadline or the wait's timeout passed first), or poll's -errno. Clobbers rcx, rdx, rsi, rdi,
;   r11 and the flags.
; -----------------------------------------------------------------------------
align 16
client_wait:
    xor     eax, eax
    cmp     qword [rbx + client.deadline], 0
    je      .no_deadline
    push    r12
    sub     rsp, 16                         ; a struct pollfd (8)
    mov     r12d, edi
.again:
    call    ha_clock_ms
    mov     rdx, [rbx + client.deadline]
    sub     rdx, rax                        ; the milliseconds left
    jle     .timed_out
    mov     eax, [rbx + client.timeout]
    test    eax, eax
    jz      .whole
    cmp     rdx, rax
    cmova   rdx, rax                        ; this wait's own bound, when nearer
.whole:
    mov     eax, 0x7FFFFFFF
    cmp     rdx, rax
    cmova   rdx, rax                        ; (poll's timeout is an int)
    mov     eax, [rbx + client.fd]
    mov     [rsp], eax                      ; fd
    mov     [rsp + 4], r12d                 ; events (low 16 bits), revents 0
    mov     rdi, rsp
    mov     esi, 1
    mov     eax, SYS_poll
    syscall
    cmp     rax, -EINTR
    je      .again                          ; a signal: the time left, measured again
    test    rax, rax
    js      .out
    jz      .timed_out
    xor     eax, eax
    jmp     .out
.timed_out:
    mov     rax, -ETIMEDOUT
.out:
    add     rsp, 16
    pop     r12
.no_deadline:
    ret

; -----------------------------------------------------------------------------
; client_hangup: the connection carries no more requests: the socket closes (the input stays,
; so the last response remains readable). HTTPS: ct_hangup instead (its tail call), which says
; close_notify before the close. In: rbx = client. Clobbers every caller-saved register (the
; cleartext path only rax, rcx, rsi, rdi, r11; no caller keeps another across it).
; -----------------------------------------------------------------------------
align 16
client_hangup:
    call    client_unsecret                 ; (C5) a head that did not leave whole never will: its client may live on for long
    cmp     qword [rbx + client.tls], 0
    jne     ct_hangup
    mov     dword [rbx + client.open], 0
    jmp     client_socket_close             ; (a tail call)

; -----------------------------------------------------------------------------
; client_receive: reads what the socket has into the input, growing it when full.
;   In: rbx = client. Out: rax = octets read (> 0), 0 at the end of the stream, or -errno
;   (-ETIMEDOUT when the read timed out, or the send's deadline passed; -EMSGSIZE when the input
;   already holds httpasm_client_limit's max_response octets). Clobbers every caller-saved
;   register.
;   HTTPS: ct_receive instead (its tail call), to the same contract over records: plaintext
;   octets, 0 only at the server's close_notify, a FIN without it -ECONNRESET.
; -----------------------------------------------------------------------------
align 16
client_receive:
    cmp     qword [rbx + client.tls], 0
    jne     ct_receive
    sub     rsp, 8
    mov     rax, [rbx + client.rlen]
    ; The bound first: an input holding max_input octets takes no more, whatever its room.
    mov     rcx, [rbx + client.max_input]
    test    rcx, rcx
    jz      .room
    cmp     rax, rcx
    jae     .too_large
.room:
    cmp     rax, [rbx + client.rcap]
    jb      .read
    mov     rsi, [rbx + client.rcap]        ; full: twice the room
    shl     rsi, 1
    test    rcx, rcx
    jz      .grow
    cmp     rsi, rcx
    cmova   rsi, rcx                        ; no more than the bound (rcap = rlen < it: still more)
.grow:
    mov     rdi, [rbx + client.rbuf]
    push    rsi
    sub     rsp, 8
    call    realloc wrt ..plt
    add     rsp, 8
    pop     rsi
    test    rax, rax
    jz      .no_memory
    mov     [rbx + client.rbuf], rax
    mov     [rbx + client.rcap], rsi
.read:
    ; Under a deadline, the wait is poll's, for the time left: the read below then finds
    ; octets (or the end, or an error) at once.
    mov     edi, POLLIN
    call    client_wait
    test    rax, rax
    jnz     .out
    mov     edi, [rbx + client.fd]
    mov     rsi, [rbx + client.rbuf]
    add     rsi, [rbx + client.rlen]
    mov     rdx, [rbx + client.rcap]
    sub     rdx, [rbx + client.rlen]
    mov     rcx, [rbx + client.max_input]
    test    rcx, rcx
    jz      .ask
    sub     rcx, [rbx + client.rlen]        ; no more than the bound leaves room for
    cmp     rdx, rcx
    cmova   rdx, rcx
.ask:
    xor     r10d, r10d
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_recvfrom
    syscall
    cmp     rax, -EINTR
    je      .read
    cmp     rax, -EAGAIN
    jne     .received
    ; Blocking, EAGAIN is SO_RCVTIMEO passed. Under a deadline the poll above found the socket
    ; readable, so an EAGAIN after it says nothing of the time - the deadline decides when to give
    ; up, as a send's EAGAIN polls again (tests/native/deadline.c fails a read this way in turn).
    cmp     qword [rbx + client.deadline], 0
    jne     .read
    jmp     .timed_out
.received:
    test    rax, rax
    jle     .out
    add     [rbx + client.rlen], rax
    jmp     .out
.timed_out:
    mov     rax, -ETIMEDOUT
    jmp     .out
.too_large:
    mov     rax, -EMSGSIZE
    jmp     .out
.no_memory:
    mov     rax, -ENOMEM
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; int httpasm_client_send(httpasm_client *client, const httpasm_request *request,
;                         const uint8_t *body, size_t length, httpasm_client_response *response)
;   Sends a request and reads its final response (see this file's header). request gives the
;   method, target, authority (sent as Host), fields, and in flags HTTPASM_REQUEST_CLOSE (ask to
;   close after) or _EXPECT_CONTINUE; the framing is the client's: Content-Length when there is
;   a body or the method defines one (POST, PUT, PATCH). Returns 0; -(HTTPASM_ERROR_RULE + the
;   rule's HTTPASM_ERROR_*) for a request the writer refuses (nothing sent, the connection
;   unchanged) or an invalid response (the connection closed); -errno for I/O (ETIMEDOUT, ECONNRESET when the server closed before
;   a whole response, ENOMEM) with the connection closed; -ENOTCONN once it is.
;   Before sending, the connection must be quiet: -ENOTCONN when it ended while idle - the server
;   closed or reset it -, as after any other end of it: the request was not sent, and a new
;   connection may have it, whatever its method. (Until 2026-12-25 this was -ECONNRESET too, which
;   says of a request that left that the server may have acted on it: no caller could tell the two
;   apart.) (C5) And when the time for which the server keeps an idle one is over but for a second, where its answers say how
;   long that is (Keep-Alive: timeout=N). -EPROTO when it sent octets no request asked for (the connection closes; they are never
;   read as a response): not sent either.
;   Octets that follow a response close the connection the same way, after that response is
;   returned (RFC 9112 9.2).
;   (C5) -ECANCELED once httpasm_client_cancel was called, whatever became of the request, the connection closed. An answer that
;   seems to have come whole is not given: one that ends where its server closes ends at a cancel too, and nothing tells the
;   two apart.
; -----------------------------------------------------------------------------
S_REQUEST   equ 0       ; a copy of the request, with the client's framing (96)
S_IOV       equ 96      ; two iovecs: the head, the body (32)
S_MSG       equ 128     ; struct msghdr (56)
S_SCAN      equ 184     ; the parsers' resume point
S_PRODUCED  equ 192
S_HEAD      equ 200     ; the head's length
S_BASE      equ 208     ; the input buffer when the head was parsed
S_COUNT     equ 216     ; trailer fields
S_LIMITS    equ 224     ; httpasm_h1_limits for the trailers (16)
S_BODY_END  equ 240     ; the end of the body decoded so far
S_PEEK      equ 248     ; one octet for the peek that finds unsolicited octets before a send
S_SECRET    equ 252     ; (C5) not 0: the request brings credentials of its caller's (ha_request_secret)
S_NO_ROOM   equ 256     ; 1 while the trailers parse into S_SPARE_FIELD (no record left)
S_SPARE_FIELD equ 264   ; one httpasm_field (32): the trailers' destination with no room left
S_INTERIM   equ 296     ; (C5) the octets of the interim (1xx) heads so far
S_FRAME     equ 312     ; six pushes + 312 + the return address: aligned

global httpasm_client_send:function (httpasm_client_send.end - httpasm_client_send)
align 16
httpasm_client_send:
    ; (M4 step 9) A QUIC client's request is HTTP/3's: client_quic.asm takes the call as it came (a tail call, every
    ; argument in its register), before anything of HTTP/1.1's runs.
    cmp     qword [rdi + client.quic], 0
    jne     ha_qc_send
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, S_FRAME
    mov     rbx, rdi                        ; client
    mov     r12, rsi                        ; request
    mov     r13, rdx                        ; body
    mov     r14, rcx                        ; length
    mov     r15, r8                         ; response
    mov     eax, -ENOTCONN
    cmp     dword [rbx + client.open], 0
    je      .out

    ; httpasm_client_limit's total: this send's deadline, from now (0: none). Every wait below
    ; (client_wait) is for the time left, so the whole send ends by it.
    mov     qword [rbx + client.deadline], 0
    cmp     dword [rbx + client.total], 0
    je      .no_deadline
    call    ha_clock_ms
    mov     ecx, [rbx + client.total]
    add     rax, rcx
    mov     [rbx + client.deadline], rax
.no_deadline:

    ; The last response leaves the input (whatever followed it closed the connection already,
    ; at .persistence, so an open client moves nothing here and only resets the marks).
    mov     rcx, [rbx + client.rlen]
    sub     rcx, [rbx + client.consumed]
    mov     rdi, [rbx + client.rbuf]
    mov     rsi, rdi
    add     rsi, [rbx + client.consumed]
    mov     [rbx + client.rlen], rcx
    mov     qword [rbx + client.consumed], 0
    rep     movsb

    ; Nothing may be waiting in the socket either: octets the server sent since its last
    ; response answer no request (RFC9112-9.2-3#1), so the connection closes rather than read
    ; them as this request's response (-EPROTO; RFC9112-9.2-3#2). A server that closed the idle
    ; connection, or reset it, shows here as well, before this request goes out: -ENOTCONN then
    ; tells the caller it was never sent, so retrying it on a new connection is safe. One non-blocking
    ; peek; the usual answer is EAGAIN. HTTPS: the records read instead (ct_idle), which the
    ; server may send while idle - tickets, KeyUpdates - with the same answers for the rest.
    ; (C5) A server that said how long it keeps an idle connection (Keep-Alive: timeout=N) is taken at its word, less a second:
    ; its close may be on its way by then and would meet this request, so the connection is as good as gone before it.
    cmp     qword [rbx + client.idle_until], 0
    je      .in_time
    call    ha_clock_ms
    cmp     rax, [rbx + client.idle_until]
    jae     .gone
.in_time:
    cmp     qword [rbx + client.tls], 0
    je      .peek
    call    ct_idle
    test    rax, rax
    jz      .quiet
    jmp     .broken                         ; -EPROTO, -ENOTCONN, or the handshake's last word: a TLS failure
.peek:
    mov     edi, [rbx + client.fd]
    lea     rsi, [rsp + S_PEEK]
    mov     edx, 1
    mov     r10d, MSG_PEEK | MSG_DONTWAIT
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_recvfrom
    syscall
    cmp     rax, -EAGAIN
    je      .quiet                          ; nothing there: the usual case
    cmp     rax, -EINTR
    je      .quiet                          ; a signal, not the socket: nothing learned, go on
    test    rax, rax
    jle     .gone                           ; the server closed (0), or the connection broke: nothing was sent
    mov     rax, -EPROTO                    ; octets no request asked for
    jmp     .broken
.quiet:

    ; The request, with the client's framing.
    lea     rdi, [rsp + S_REQUEST]
    mov     rsi, r12
    mov     ecx, httpasm_request_size
    rep     movsb
    mov     rdi, [rsp + S_REQUEST + httpasm_request.method]
    mov     esi, [rsp + S_REQUEST + httpasm_request.method_length]
    call    ha_method_lookup
    mov     [rsp + S_REQUEST + httpasm_request.method_id], ax
    and     dword [rsp + S_REQUEST + httpasm_request.flags], HTTPASM_REQUEST_CLOSE | HTTPASM_REQUEST_EXPECT_CONTINUE | HTTPASM_REQUEST_CONTENT_LENGTH | HTTPASM_REQUEST_RAW_TARGET
    test    r14, r14
    jnz     .with_length
    test    dword [rsp + S_REQUEST + httpasm_request.flags], HTTPASM_REQUEST_CONTENT_LENGTH
    jnz     .with_length                    ; (M5's client, C5) content of no octets, or a method that the caller knows better
    cmp     eax, HTTPASM_METHOD_POST        ; methods that define content get Content-Length: 0
    je      .with_length                    ; (RFC9110-8.6-5#1); others send none (8.6-5#2)
    cmp     eax, HTTPASM_METHOD_PUT
    je      .with_length
    cmp     eax, HTTPASM_METHOD_PATCH
    jne     .framed
.with_length:
    or      dword [rsp + S_REQUEST + httpasm_request.flags], HTTPASM_REQUEST_CONTENT_LENGTH
    mov     [rsp + S_REQUEST + httpasm_request.content_length], r14
.framed:
    ; (C5) Its own credentials stay in the output no longer than its head does: the output lives as long as the client, and the next head
    ; may be a shorter one.
    lea     rdi, [rsp + S_REQUEST]
    call    ha_request_secret
    mov     [rsp + S_SECRET], eax
.write_head:
    mov     rdi, [rbx + client.wbuf]
    mov     rsi, [rbx + client.wcap]
    lea     rdx, [rsp + S_REQUEST]
    call    httpasm_h1_write_request
    test    rax, rax
    js      .request_refused                ; refused: nothing written, nothing sent
    cmp     dword [rsp + S_SECRET], 0
    je      .plain
    mov     rcx, [rbx + client.wcap]        ; (without room for it all the writer may have stopped anywhere)
    test    rax, rax
    cmovnz  rcx, rax
    mov     [rbx + client.secret], rcx
.plain:
    test    rax, rax
    jnz     .head_written
    call    client_unsecret                 ; (the head is written anew: nothing of this one is needed)
    mov     rsi, [rbx + client.wcap]        ; no room: twice as much
    shl     rsi, 1
    mov     [rbx + client.wcap], rsi
    mov     rdi, [rbx + client.wbuf]
    call    realloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [rbx + client.wbuf], rax
    jmp     .write_head
.head_written:
    ; HTTPS: head and body sealed into records and sent as they are sealed (ct_write)
    cmp     qword [rbx + client.tls], 0
    jne     .tls_send
    ; Head and body in one sendmsg (MSG_NOSIGNAL: a vanished server is an error, not SIGPIPE).
    mov     rcx, [rbx + client.wbuf]
    mov     [rsp + S_IOV], rcx
    mov     [rsp + S_IOV + 8], rax
    mov     [rsp + S_IOV + 16], r13
    mov     [rsp + S_IOV + 24], r14
    xor     eax, eax
    mov     [rsp + S_MSG], rax              ; msg_name
    mov     [rsp + S_MSG + 8], rax          ; msg_namelen (and padding)
    lea     rcx, [rsp + S_IOV]
    mov     [rsp + S_MSG + 16], rcx         ; msg_iov
    mov     qword [rsp + S_MSG + 24], 2     ; msg_iovlen
    mov     [rsp + S_MSG + 32], rax         ; msg_control
    mov     [rsp + S_MSG + 40], rax         ; msg_controllen
    mov     [rsp + S_MSG + 48], rax         ; msg_flags
.send:
    mov     rax, [rsp + S_IOV + 8]
    or      rax, [rsp + S_IOV + 24]
    jz      .sent
    mov     edi, POLLOUT                    ; under a deadline: room in the socket, in the time left
    call    client_wait
    test    rax, rax
    jnz     .io_error_rax
    mov     edi, [rbx + client.fd]
    lea     rsi, [rsp + S_MSG]
    mov     edx, MSG_NOSIGNAL
    ; Under a deadline the send never blocks: the poll above is the wait that keeps the
    ; deadline, and a blocking sendmsg would go on waiting - up to SO_SNDTIMEO - for room for
    ; the whole of what it was given (a 64 MiB body waited out the connect's 10 s timeout under
    ; a 400 ms total, ClientTests.BoundsASendInTime, 2026-12-03). It sends what fits, and the
    ; loop polls again for the rest.
    cmp     qword [rbx + client.deadline], 0
    je      .send_flags
    or      edx, MSG_DONTWAIT
.send_flags:
    mov     eax, SYS_sendmsg
    syscall
    cmp     rax, -EINTR
    je      .send
    cmp     rax, -EAGAIN
    jne     .send_done
    cmp     qword [rbx + client.deadline], 0
    jne     .send                           ; full for now: poll again, in the time left
    jmp     .timed_out                      ; blocking: SO_SNDTIMEO passed
.send_done:
    test    rax, rax
    js      .io_error
    ; Advance the iovecs past what was sent.
    mov     rcx, [rsp + S_IOV + 8]
    cmp     rax, rcx
    jb      .partial_head
    sub     rax, rcx
    mov     qword [rsp + S_IOV + 8], 0
    add     [rsp + S_IOV + 16], rax
    sub     [rsp + S_IOV + 24], rax
    jmp     .send
.partial_head:
    add     [rsp + S_IOV], rax
    sub     [rsp + S_IOV + 8], rax
    jmp     .send
.tls_send:
    mov     rsi, rax                        ; the head's octets
    mov     rdi, [rbx + client.wbuf]
    mov     rdx, r14                        ; (C5) the body's come right behind them, in the same send as far as there is room
    call    ct_write
    test    rax, rax
    js      .io_error_rax
    mov     rdi, r13                        ; the body (none: ct_write sends nothing)
    mov     rsi, r14
    xor     edx, edx
    call    ct_write
    test    rax, rax
    js      .io_error_rax
    mov     rdi, [rbx + client.tls]
    call    ha_seal_end                     ; (C5) the buffer that a large body went through
.sent:
    call    client_unsecret                 ; (one that did not leave closes the connection: client_hangup wipes it)

    ; The response head; interim (1xx) responses are dropped (RFC 9110 15.2).
    mov     qword [rsp + S_INTERIM], 0
.head:
    mov     qword [rsp + S_SCAN], 0
.parse_head:
    mov     rdi, [rbx + client.rbuf]
    mov     [rsp + S_BASE], rdi
    mov     rsi, [rbx + client.rlen]
    lea     rdx, [rsp + S_SCAN]
    xor     ecx, ecx                        ; the default limits
    movzx   r8d, word [rsp + S_REQUEST + httpasm_request.method_id]
    lea     r9, [r15 + httpasm_client_response.head]
    mov     rax, [rbx + client.fields]
    sub     rsp, 16
    mov     [rsp], rax                      ; the 7th argument: the fields
    call    httpasm_h1_parse_response
    add     rsp, 16
    test    rax, rax
    js      .bad_response
    jnz     .head_parsed
    call    client_receive
    test    rax, rax
    jg      .parse_head
    jz      .reset                          ; the server closed before a whole head
    jmp     .io_error_rax
.head_parsed:
    mov     [rsp + S_HEAD], rax
    movzx   ecx, word [r15 + httpasm_client_response.head + httpasm_response_head.status]
    cmp     ecx, 200
    jae     .final
    cmp     ecx, 100
    jb      .final                          ; 000-099: invalid, a final answer like a 5xx (RFC9110-15-6)
    cmp     ecx, 101
    je      .bad_status                     ; a protocol switch this client never asked for
    ; An interim response: out of the input, then the next head. (C5) All of them together may be as long as one head: a server that
    ; sends nothing else would hold this call for as long as it likes, for the connect's timeout ends a wait for octets, not their coming.
    add     [rsp + S_INTERIM], rax
    cmp     qword [rsp + S_INTERIM], HA_H1_DEFAULT_MAX_HEAD
    ja      .interim_enough
    mov     rcx, [rbx + client.rlen]
    sub     rcx, rax
    mov     [rbx + client.rlen], rcx
    mov     rdi, [rbx + client.rbuf]
    lea     rsi, [rdi + rax]
    rep     movsb
    jmp     .head
.final:
    mov     qword [r15 + httpasm_client_response.trailers], 0
    mov     dword [r15 + httpasm_client_response.trailer_count], 0
    mov     dword [r15 + httpasm_client_response.result], 0   ; (M4 step 9b: the answer's own; 0 when it stands)
    mov     eax, [r15 + httpasm_client_response.head + httpasm_response_head.flags]
    ; TUNNEL first: the parser gives a 2xx to CONNECT NO_BODY as well (the head ends the
    ; message), and taking it for a plain bodiless answer kept the connection for the next
    ; request whenever no tunnel octets had come yet, so that request went into the tunnel
    ; (until 2026-11-26: .tunnel never ran; the coverage report showed it).
    test    eax, HTTPASM_RESPONSE_HEAD_TUNNEL
    jnz     .tunnel
    test    eax, HTTPASM_RESPONSE_HEAD_NO_BODY
    jnz     .no_body
    test    eax, HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH
    jnz     .length
    test    eax, HTTPASM_RESPONSE_HEAD_CHUNKED
    jnz     .chunked

    ; Delimited by the close: everything until the end of the stream (RFC 9112 6.3, 8).
.until_close:
    call    client_receive
    test    rax, rax
    jg      .until_close
    js      .io_error_rax
    mov     rax, [rsp + S_HEAD]
    mov     rcx, [rbx + client.rlen]
    sub     rcx, rax
    mov     [rsp + S_BODY_END], rcx         ; (the body's length)
    mov     rdx, [rbx + client.rlen]
    mov     [rbx + client.consumed], rdx
    call    client_hangup
    mov     rcx, [rsp + S_BODY_END]
    jmp     .body_found

.no_body:
    mov     rax, [rsp + S_HEAD]
    mov     [rbx + client.consumed], rax
    xor     ecx, ecx
    jmp     .body_found
.tunnel:
    ; A 2xx to CONNECT: the connection is a tunnel now, no longer this client's to use for HTTP.
    mov     rax, [rsp + S_HEAD]
    mov     [rbx + client.consumed], rax
    call    client_hangup
    xor     ecx, ecx
    jmp     .body_found

.length:
    mov     rax, [rsp + S_HEAD]
    add     rax, [r15 + httpasm_client_response.head + httpasm_response_head.content_length]
    jc      .bad_response_length
    ; A message the bound cannot hold fails now, before its octets come: the server named its
    ; length, and none of it would be returned anyway.
    mov     rcx, [rbx + client.max_input]
    test    rcx, rcx
    jz      .length_known
    cmp     rax, rcx
    ja      .too_large
.length_known:
    mov     [rsp + S_BODY_END], rax         ; the message's end
.length_read:
    mov     rax, [rsp + S_BODY_END]
    cmp     [rbx + client.rlen], rax
    jae     .length_whole
    ; Room for more of the body, then read. Content-Length is the server's word, not yet its
    ; octets: the input grows only once the octets that arrived filled it, to twice its size
    ; (to the message's end when that is nearer), as client_receive grows it for a body of
    ; unknown length - so the room is never more than twice what arrived (or the first 16 KiB),
    ; and a head that names 5 GB costs what actually comes. Sizing it for the whole body at once
    ; let a 60-octet response make the client ask for 5.7 GB (tests/fuzz/client in CI,
    ; 2026-11-26: "out-of-memory (malloc(5777777824))"); doubling it on every read, full or not,
    ; did the same a read at a time: about twenty TLS records of a few octets each made it ask
    ; for 2 GiB (tests/fuzz/client_tls in CI run 46750084387, 2026-12-01:
    ; "out-of-memory (malloc(2147483648))"), any segments as small over plain TCP alike. The
    ; capacity is set only once realloc succeeded (rbp holds it across the call: free in this
    ; function, and kept by the callee).
    mov     rcx, [rbx + client.rlen]
    cmp     rcx, [rbx + client.rcap]
    jb      .length_receive                 ; room left: the next octets go into it
    mov     rbp, [rbx + client.rcap]
    shl     rbp, 1
    cmp     rbp, rax
    cmova   rbp, rax                        ; no more than the message needs
    mov     rsi, rbp
    mov     rdi, [rbx + client.rbuf]
    call    realloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [rbx + client.rbuf], rax
    mov     [rbx + client.rcap], rbp
.length_receive:
    call    client_receive
    test    rax, rax
    jg      .length_read
    jz      .reset                          ; closed before the body's end (RFC9112-6.3-2.6)
    jmp     .io_error_rax
.length_whole:
    mov     rax, [rsp + S_BODY_END]
    mov     [rbx + client.consumed], rax
    mov     rcx, [r15 + httpasm_client_response.head + httpasm_response_head.content_length]
    jmp     .body_found

.chunked:
    ; Decoded in place behind the head, the framing's octets closed up as the server does it.
    pxor    xmm0, xmm0
    movdqu  [rbx + client.chunked], xmm0
    movdqu  [rbx + client.chunked + 16], xmm0
    mov     dword [rbx + client.chunked + httpasm_h1_chunked.flags], HTTPASM_CHUNKED_PADDED ; (C5) an answer's sizes may be padded
    mov     rax, [rsp + S_HEAD]
    mov     [rsp + S_BODY_END], rax
.chunk:
    mov     rdx, [rbx + client.rlen]
    sub     rdx, [rsp + S_BODY_END]
    jz      .chunk_more
    lea     rdi, [rbx + client.chunked]
    mov     rsi, [rbx + client.rbuf]
    add     rsi, [rsp + S_BODY_END]
    lea     rcx, [rsp + S_PRODUCED]
    call    httpasm_h1_chunked_decode
    test    rax, rax
    js      .bad_response_chunk
    mov     rdx, [rsp + S_PRODUCED]         ; data now at [body_end, body_end + produced); the
    mov     rcx, [rbx + client.rlen]        ; unconsumed octets at [body_end + consumed, rlen)
    sub     rcx, [rsp + S_BODY_END]
    sub     rcx, rax                        ; the octets after the consumed ones
    cmp     rax, rdx
    je      .chunk_moved
    test    rcx, rcx
    jz      .chunk_moved
    mov     rdi, [rbx + client.rbuf]
    add     rdi, [rsp + S_BODY_END]
    lea     rsi, [rdi + rax]
    add     rdi, rdx
    push    rax
    push    rdx
    rep     movsb
    pop     rdx
    pop     rax
.chunk_moved:
    sub     rax, rdx                        ; framing octets removed
    sub     [rbx + client.rlen], rax
    add     [rsp + S_BODY_END], rdx
    cmp     dword [rbx + client.chunked + httpasm_h1_chunked.state], HTTPASM_CHUNKED_TRAILERS
    je      .trailers
.chunk_more:
    call    client_receive
    test    rax, rax
    jg      .chunk
    jz      .reset
    jmp     .io_error_rax
.trailers:
    ; The trailer section, into the records after the head's fields. With none left (never,
    ; while HA_CLIENT_FIELDS exceeds the head's limit: see its %if) it would go to the frame's
    ; one record, and a section with a field is refused (-431): the limit cannot say "no
    ; field", and the limit 1 with the array's end as the destination writes a record past the
    ; allocation, as the server's trailers did until 2026-11-26 (connection.asm's .trailers).
    mov     qword [rsp + S_SCAN], 0
    mov     dword [rsp + S_LIMITS + httpasm_h1_limits.max_head], 0
    mov     dword [rsp + S_LIMITS + httpasm_h1_limits.max_target], 0
    mov     dword [rsp + S_LIMITS + httpasm_h1_limits.flags], HTTPASM_H1_JOIN_FOLDS
    mov     dword [rsp + S_NO_ROOM], 0
    mov     eax, HA_CLIENT_FIELDS
    sub     eax, [r15 + httpasm_client_response.head + httpasm_response_head.field_count]
    jnz     .trailer_room
    mov     dword [rsp + S_NO_ROOM], 1
    mov     eax, 1
.trailer_room:
    mov     [rsp + S_LIMITS + httpasm_h1_limits.max_fields], eax
.trailer_parse:
    mov     rdi, [rbx + client.rbuf]
    add     rdi, [rsp + S_BODY_END]
    mov     rsi, [rbx + client.rlen]
    sub     rsi, [rsp + S_BODY_END]
    lea     rdx, [rsp + S_SCAN]
    lea     rcx, [rsp + S_LIMITS]
    mov     r8d, [r15 + httpasm_client_response.head + httpasm_response_head.field_count]
    shl     r8, 5
    add     r8, [rbx + client.fields]
    cmp     dword [rsp + S_NO_ROOM], 0
    je      .trailer_destination
    lea     r8, [rsp + S_SPARE_FIELD]       ; no room: the frame's record, never the array's end
.trailer_destination:
    lea     r9, [rsp + S_COUNT]
    call    httpasm_h1_parse_trailers
    test    rax, rax
    js      .bad_trailers                   ; edx: the rule (chunked.asm), the head knows none
    jnz     .trailers_parsed
    call    client_receive
    test    rax, rax
    jg      .trailer_parse
    jz      .reset
    jmp     .io_error_rax
.trailers_parsed:
    cmp     dword [rsp + S_COUNT], 0
    je      .trailers_fit                   ; an empty section fits whatever the room
    cmp     dword [rsp + S_NO_ROOM], 0
    je      .trailers_fit
    mov     rax, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_TOO_MANY_FIELDS) ; a field the records have no room for
    jmp     .broken
.trailers_fit:
    add     rax, [rsp + S_BODY_END]
    mov     [rbx + client.consumed], rax
    mov     eax, [rsp + S_COUNT]
    mov     [r15 + httpasm_client_response.trailer_count], eax
    mov     rcx, [rsp + S_BODY_END]
    sub     rcx, [rsp + S_HEAD]             ; the decoded body's length

.body_found:
    ; rcx = the body's length; it starts right after the head.
    mov     [r15 + httpasm_client_response.body_length], rcx
    mov     rax, [rbx + client.rbuf]
    cmp     rax, [rsp + S_BASE]
    je      .pointers_good
    ; The input moved while the body arrived: the head's pointers follow it (parsed again).
    push    rcx
    sub     rsp, 8                          ; the frame is 16 octets up from here on
    mov     qword [rsp + 16 + S_SCAN], 0
    mov     rdi, [rbx + client.rbuf]
    mov     rsi, [rsp + 16 + S_HEAD]
    lea     rdx, [rsp + 16 + S_SCAN]
    xor     ecx, ecx
    movzx   r8d, word [rsp + 16 + S_REQUEST + httpasm_request.method_id]
    lea     r9, [r15 + httpasm_client_response.head]
    mov     rax, [rbx + client.fields]
    sub     rsp, 16
    mov     [rsp], rax
    call    httpasm_h1_parse_response
    add     rsp, 16
    ; The trailers need no such move: they are parsed last, into the input as it is at the end
    ; (each retry after more octets arrived parses the section again from the current buffer,
    ; .trailer_parse), so their records already point into it, and the head's re-parse leaves
    ; them be (they follow the head's records). Moving them by the head's distance as well -
    ; what this did until 2026-11-26 - pointed them outside the input whenever it moved during
    ; the body: a chunked body past the first 16 KiB with a trailer handed the caller trailer
    ; pointers into other memory, an out-of-bounds read for whoever read them
    ; (ClientTests.ReadsAnswersThatArriveInPieces read "\0\0\0" for "300").
    add     rsp, 8
    pop     rcx
.pointers_good:
    mov     rax, [rbx + client.rbuf]
    add     rax, [rsp + S_HEAD]
    mov     [r15 + httpasm_client_response.body], rax
    cmp     dword [r15 + httpasm_client_response.trailer_count], 0
    je      .persistence
    mov     eax, [r15 + httpasm_client_response.head + httpasm_response_head.field_count]
    shl     rax, 5
    add     rax, [rbx + client.fields]
    mov     [r15 + httpasm_client_response.trailers], rax
.persistence:
    mov     dword [rbx + client.answered], 1
    ; Octets past this response are not part of it, and answer no request either (one is
    ; outstanding at a time): they are never read as a response (RFC9112-9.2-3#1, 6.3-8#2).
    ; They are dropped with the connection, which can no longer be trusted (RFC9112-9.2-3#2;
    ; 6.3-8#1 allows discarding them); this response itself was whole, and is returned.
    mov     rax, [rbx + client.rlen]
    cmp     rax, [rbx + client.consumed]
    ja      .hang_up
    ; Another request may follow only if the response keeps the connection and the request
    ; did not ask to close it (RFC9112-9.6-5#2: the client closes after such a response).
    test    dword [r15 + httpasm_client_response.head + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_KEEP_ALIVE
    jz      .hang_up
    test    dword [rsp + S_REQUEST + httpasm_request.flags], HTTPASM_REQUEST_CLOSE
    jnz     .hang_up
    ; (C5) How long the server waits for another (Keep-Alive: timeout=N), less a second, counts from now on. What an earlier answer
    ; said of it holds where this one says nothing, as with .NET's client.
    movzx   r12d, word [r15 + httpasm_client_response.head + httpasm_response_head.idle_seconds]
    test    r12d, r12d
    jnz     .waits
    mov     r12d, [rbx + client.idle_seconds]
    test    r12d, r12d
    jz      .done                           ; it never said
.waits:
    mov     [rbx + client.idle_seconds], r12d
    dec     r12d
    jz      .no_time
    imul    r12d, r12d, 1000
    call    ha_clock_ms
    add     rax, r12
    mov     [rbx + client.idle_until], rax
    jmp     .done
.no_time:                                   ; a second less is none: the caller hears it as of a server that closes
    and     dword [r15 + httpasm_client_response.head + httpasm_response_head.flags], ~HTTPASM_RESPONSE_HEAD_KEEP_ALIVE
.hang_up:
    call    client_hangup
.done:
    xor     eax, eax
    jmp     .out

.request_refused:
    ; The writer's refusal names the request's rule (-HTTPASM_ERROR_*): answered as a rule,
    ; -(HTTPASM_ERROR_RULE + rule), apart from every errno - the rules alone were errno's
    ; numbers too (-12 FIELD_VALUE and ENOMEM). Nothing was sent: the connection stays.
    sub     rax, HTTPASM_ERROR_RULE
    jmp     .out
.bad_status:
    mov     rax, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_STATUS)
    jmp     .broken
.bad_response_length:
    mov     rax, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_CONTENT_LENGTH)
    jmp     .broken
.bad_response_chunk:
    mov     rax, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_CHUNK)
    jmp     .broken
.bad_trailers:
    ; The trailer parser's refusal names its rule in edx (its status, -400 or -431, is no
    ; HTTPASM_ERROR_* code: this function returned it as is until 2026-11-27, against its
    ; contract, which tests/fuzz/client's oracle let pass by taking anything below -37 for I/O).
    lea     eax, [rdx + HTTPASM_ERROR_RULE]
    neg     rax
    jmp     .broken
.bad_response:
    ; -400 or -431 from the response parser, whose every refusal names its rule in the head
    ; (the check for none stays as a guard: tests/coverage/unreachable.tsv has the proof).
    movzx   ecx, word [r15 + httpasm_client_response.head + httpasm_response_head.error]
    test    ecx, ecx
    jz      .broken
    lea     eax, [rcx + HTTPASM_ERROR_RULE]
    neg     rax
    jmp     .broken
.interim_enough:
    mov     rax, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_HEAD_TOO_LARGE)
    jmp     .broken
.reset:
    mov     rax, -ECONNRESET
    jmp     .broken
.gone:
    mov     rax, -ENOTCONN
    jmp     .broken
.timed_out:
    mov     rax, -ETIMEDOUT
    jmp     .broken
.too_large:
    mov     rax, -EMSGSIZE
    jmp     .broken
.no_memory:
    mov     rax, -ENOMEM
    jmp     .broken
.io_error:
.io_error_rax:
.broken:
    ; Its framing cannot be trusted any more: the connection closes.
    push    rax
    sub     rsp, 8
    call    client_hangup
    add     rsp, 8
    pop     rax
.out:
    cmp     dword [rbx + client.cancelled], 0
    jne     .cancelled
.leave:
    add     rsp, S_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.cancelled:
    call    client_hangup                   ; (closed already: nothing)
    mov     eax, -ECANCELED
    jmp     .leave
.end:

; =============================================================================
; HTTPS (M2 step 5): the client's TLS layer. The routines below keep rbx = the client and, where
; they say so, r12 = its TLS block (struc tlsc, driver.inc: the engine's connection first, its
; memory after the header, tin after the memory).
; =============================================================================

; -----------------------------------------------------------------------------
; httpasm_client *httpasm_client_connect_tls(const httpasm_address *address,
;     uint32_t timeout_ms, const httpasm_tls13_client_config *config,
;     const httpasm_tls13_client_options *options, int *error)
;   httpasm_client_connect (its address, IPv4 or IPv6 since 2026-12-18), then a TLS 1.3 handshake under config (httpasm_tls13_client_config_init
;   filled it, its memory set; kept by pointer: it outlives the client) and options (server_name,
;   a session to resume, ECH; read during the call; NULL: none), complete before it returns, each
;   read and write bounded by timeout_ms. A session the engine cannot offer (expired, got under
;   another name: client_init's -2) is dropped and the handshake goes on in full. The protocol
;   must be this client's: none chosen, or "http/1.1"; another (the configuration offered it)
;   closes the connection with close_notify and -EPROTO. NULL on failure with *error (error may
;   be NULL): -EINVAL (no address or configuration, one init did not fill, options the engine
;   refuses, 0-RTT asked for - this client completes the handshake before its first request - or
;   the random source failed), -EAFNOSUPPORT (the address's family), -ENOMEM, the connect's -errno, -ETIMEDOUT, -ECONNRESET (the server closed
;   during the handshake), -EPROTO, or the TLS failure, -(HTTPASM_ERROR_TLS_ALERT + alert
;   [+ HTTPASM_ERROR_TLS_PEER]), our alert sent first.
; -----------------------------------------------------------------------------
global httpasm_client_connect_tls:function (httpasm_client_connect_tls.end - httpasm_client_connect_tls)
align 16
httpasm_client_connect_tls:
    test    rdx, rdx
    jnz     client_connected                ; (a tail call, every argument in its register)
    ; No config: client_connected would connect in the clear, which is not what was asked for.
    test    r8, r8
    jz      .null
    mov     dword [r8], -EINVAL
.null:
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; client_shake: the TLS handshake of a client that is connected: httpasm_client_connect_tls's contract, above. (C5: until then that
;   function's body.)
;   In: rdi = client, rsi = config, rdx = options, or 0 (client_open looked at both). Out: eax = 0; or the failure, the connection
;   closed. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
CT_OPTIONS  equ 0       ; the options without their session (80: 6f's identity in them, kept
                        ; for the start without the session - its validation needs it as much)
CT_NAME     equ httpasm_tls13_client_options_size   ; httpasm_tls13_alpn's answer: the protocol's name
CT_BLOCK    equ CT_NAME + 8     ; posix_memalign's answer
CT_FRAME    equ CT_BLOCK + 8    ; five pushes + 96 + the return address: aligned
    times -((40 + 8 + CT_FRAME) % 16 != 0) db 0 ; (checked: the calls aligned)

align 16
client_shake:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    sub     rsp, CT_FRAME
    mov     rbx, rdi
    mov     r13, rsi                        ; config
    mov     r14, rdx                        ; options
    ; the TLS block, zeroed through its header (a refused start writes nothing: the wipe below
    ; then meets zeros, never garbage)
    mov     rdx, [r13 + httpasm_tls13_client_config.memory]
    add     rdx, TLSC_SIZE + TLS_IN_SIZE
    lea     rdi, [rsp + CT_BLOCK]
    mov     esi, TLS_ALIGN
    call    posix_memalign wrt ..plt
    test    eax, eax
    jnz     .no_memory
    mov     r12, [rsp + CT_BLOCK]
    mov     rdi, r12
    xor     eax, eax
    mov     ecx, tlsc_size / 8
    rep     stosq
    mov     rax, [r13 + httpasm_tls13_client_config.memory]
    lea     rax, [r12 + TLSC_SIZE + rax]
    mov     [r12 + tlsc.tin], rax
    mov     rdi, r12
    mov     rsi, r13
    lea     rdx, [r12 + TLSC_SIZE]
    mov     rcx, [r13 + httpasm_tls13_client_config.memory]
    mov     r8, r14
    call    httpasm_tls13_client_init
    cmp     eax, -2
    jne     .started
    ; a session the engine cannot offer: started again without it (a full handshake)
    lea     rdi, [rsp + CT_OPTIONS]
    mov     rsi, r14
    mov     ecx, httpasm_tls13_client_options_size
    rep     movsb
    xor     eax, eax
    mov     [rsp + CT_OPTIONS + httpasm_tls13_client_options.session], rax
    mov     [rsp + CT_OPTIONS + httpasm_tls13_client_options.session_length], rax
    mov     rdi, r12
    mov     rsi, r13
    lea     rdx, [r12 + TLSC_SIZE]
    mov     rcx, [r13 + httpasm_tls13_client_config.memory]
    lea     r8, [rsp + CT_OPTIONS]
    call    httpasm_tls13_client_init
.started:
    test    eax, eax
    jnz     .refused                        ; -1, -3 (-2 needs a session: there is none now)
    mov     [rbx + client.tls], r12         ; (freed with the client from here on)
.handshake:
    xor     esi, esi
    call    ct_flush                        ; our flight: the hello first, then each answer
    test    rax, rax
    js      .io_failed
    call    ct_record
    cmp     eax, HTTPASM_TLS_EVENT_CONNECTED
    je      .connected
    cmp     eax, -2
    je      .tls_failed
    cmp     eax, -1
    jne     .handshake                      ; a message taken: the next record
.read:
    ; a wait for more (tin's room holds a record whole: the engine refuses a longer one at its
    ; header - TLS 1.3's past 2^14 + 256, TLS 1.2's past 2^14 + 2048, and TLS_IN_SIZE holds the
    ; larger (M3 step 9) - so a partial record never fills tin)
    mov     edi, [rbx + client.fd]
    mov     rsi, [r12 + tlsc.tin]
    add     rsi, [r12 + tlsc.tin_len]
    mov     rdx, TLS_IN_SIZE
    sub     rdx, [r12 + tlsc.tin_len]
    xor     r10d, r10d
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_recvfrom
    syscall
    cmp     rax, -EINTR
    je      .read
    cmp     rax, -EAGAIN
    je      .timed_out                      ; SO_RCVTIMEO passed
    test    rax, rax
    js      .io_failed
    jz      .closed
    add     [r12 + tlsc.tin_len], rax
    jmp     .handshake
.connected:
    xor     esi, esi
    call    ct_flush                        ; our Finished (with our certificate, when asked)
    test    rax, rax
    js      .io_failed
    ; the protocol: none, or http/1.1 - nothing else is this client's to speak (records that
    ; came after the server's Finished stay in tin for the first request's idle check)
    mov     rdi, r12
    lea     rsi, [rsp + CT_NAME]
    call    httpasm_tls13_alpn
    test    rax, rax
    jz      .done
    cmp     rax, 8
    jne     .not_http11
    mov     rcx, [rsp + CT_NAME]
    mov     rdx, 'http/1.1'
    cmp     [rcx], rdx
    je      .done
.not_http11:
    mov     ebp, -EPROTO
    jmp     .failed                         ; (its close says close_notify)
.done:
    xor     eax, eax
    jmp     .out
.refused:
    mov     rdi, r12
    call    httpasm_tls13_wipe              ; a start whose draw failed wrote the connection
    mov     rdi, r12
    call    free wrt ..plt
    mov     ebp, -EINVAL
    jmp     .failed
.tls_failed:
    mov     rbp, rdx                        ; the failure's code
    mov     esi, MSG_DONTWAIT
    call    ct_flush                        ; our alert, if ours, before the close
    jmp     .failed
.timed_out:
    mov     ebp, -ETIMEDOUT
    jmp     .failed
.closed:
    mov     ebp, -ECONNRESET
    jmp     .failed
.io_failed:
    mov     rbp, rax
    jmp     .failed
.no_memory:
    mov     ebp, -ENOMEM
.failed:
    call    client_hangup                   ; (what is kept of the handshake is wiped with the client: free_client)
    mov     eax, ebp
.out:
    add     rsp, CT_FRAME
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; const httpasm_tls13_connection *httpasm_client_tls(const httpasm_client *client)
;   The client's TLS state, or NULL (a cleartext client, or none): for the caller to read what
;   the handshake established - the server's certificates (httpasm_tls13_peer_certificates;
;   whether to trust them is the caller's, or with a trust store in the configuration the
;   engine's: httpasm_tls13_peer_verified, M3 6f), the protocol, the suite, whether it resumed.
;   Read only (sending or receiving through it breaks the client's records); valid until
;   httpasm_client_close, the handshake's results also after the connection closed.
;   (M4 step 9) A QUIC client's is its connection's TLS state: the QUIC block's first member is the
;   connection, whose first member is its TLS connection (client_quic.asm checks the first when it
;   is assembled; the core's conn.inc places the second), so the block's address is the answer.
; -----------------------------------------------------------------------------
global httpasm_client_tls:function (httpasm_client_tls.end - httpasm_client_tls)
align 16
httpasm_client_tls:
    xor     eax, eax
    test    rdi, rdi
    jz      .out
    mov     rax, [rdi + client.tls]
    test    rax, rax
    jnz     .out
    mov     rax, [rdi + client.quic]        ; (0 for a cleartext client: NULL as before)
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_client_session(const httpasm_client *client, uint8_t *session,
;                                size_t capacity)
;   The newest session the server's NewSessionTickets gave this connection, saved as each came
;   (httpasm_tls13_session_save's octets: the next connect's options.session): the octets
;   copied; 0 when there is none (none came yet - tickets follow the handshake, with or before
;   the first response - or never: a configuration without a clock saves none, a cleartext or
;   NULL client has none - or none any more: M3 step 9d, a connection a fatal alert ended,
;   ours or the server's, forgot its session, RFC 5246 7.2); or -(the octets needed) when
;   capacity is too small, nothing copied (session may be NULL then). A session holds the
;   resumption secret: keep it as one.
; -----------------------------------------------------------------------------
global httpasm_client_session:function (httpasm_client_session.end - httpasm_client_session)
align 16
httpasm_client_session:
    xor     eax, eax
    test    rdi, rdi
    jz      .out
    mov     rcx, [rdi + client.session_length]
    test    rcx, rcx
    jz      .out                            ; none
    mov     rax, rcx
    neg     rax
    cmp     rdx, rcx
    jb      .out                            ; too small: minus what it needs
    mov     rax, rcx
    mov     r8, rdi
    mov     rdi, rsi
    mov     rsi, [r8 + client.session]
    rep     movsb
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ct_record: the next whole record in tin, through the engine (httpasm_tls13_receive opens it in
;   place). Only with the last record's plaintext all copied (tlsc.pt_len 0): taking the next may
;   move tin's octets, which that plaintext lies in.
;   In: rbx = client, r12 = its tlsc; called with rsp 16-aligned. Out: eax = the event's kind
;   (DATA: tlsc.pt and pt_len set; CLOSED: TC_PEER_CLOSED set; TICKET: the newest of the
;   record's tickets saved as the client's session; CONNECTED with HTTPASM_TLS_EVENT_SESSION -
;   M3 step 9, a TLS 1.2 handshake's ticket - its session saved likewise), -1 when tin holds no
;   whole record (the partial one moved to tin's start), or -2 when the connection failed
;   (TC_FAILED set, our alert - when it is ours - queued, the saved session forgotten: M3 step
;   9d, ct_drop_session; rdx = the error code, -(HTTPASM_ERROR_TLS_ALERT + alert
;   [+ HTTPASM_ERROR_TLS_PEER])). Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
ct_record:
    sub     rsp, 40                         ; [rsp] the event (32): 8 + 40, aligned for the calls
    mov     rsi, [r12 + tlsc.tin]
    mov     rax, [r12 + tlsc.tin_off]
    mov     rdx, [r12 + tlsc.tin_len]
    sub     rdx, rax                        ; the octets not taken yet
    jz      .empty
    add     rsi, rax
    mov     rdi, r12                        ; the engine's connection: the block's start
    mov     rcx, rsp
    call    httpasm_tls13_receive
    test    rax, rax
    jz      .partial
    js      .failed
    add     [r12 + tlsc.tin_off], rax
    mov     eax, [rsp + httpasm_tls13_event.kind]
    cmp     eax, HTTPASM_TLS_EVENT_DATA
    je      .data
    cmp     eax, HTTPASM_TLS_EVENT_CLOSED
    je      .closed
    cmp     eax, HTTPASM_TLS_EVENT_TICKET
    je      .ticket
    cmp     eax, HTTPASM_TLS_EVENT_CONNECTED
    jne     .out                            ; NONE, AUTHENTICATED: as they are
    ; (M3 step 9) a TLS 1.2 connection's session: its NewSessionTicket came inside the handshake
    ; and is reported with CONNECTED (HTTPASM_TLS_EVENT_SESSION, the length 1: index 0) - the
    ; engine's only until its next call, as a ticket's, so saved now
    test    dword [rsp + httpasm_tls13_event.flags], HTTPASM_TLS_EVENT_SESSION
    jz      .connected
    xor     esi, esi
    call    ct_save_session
.connected:
    mov     eax, HTTPASM_TLS_EVENT_CONNECTED
    jmp     .out
.ticket:
    ; the newest of the record's tickets: the engine's only until its next call, so saved now
    mov     rsi, [rsp + httpasm_tls13_event.length]
    dec     rsi
    call    ct_save_session
    mov     eax, HTTPASM_TLS_EVENT_TICKET
    jmp     .out
.data:
    mov     rcx, [rsp + httpasm_tls13_event.data]
    mov     [r12 + tlsc.pt], rcx
    mov     rcx, [rsp + httpasm_tls13_event.length]
    mov     [r12 + tlsc.pt_len], rcx
    jmp     .out
.closed:
    or      dword [r12 + tlsc.flags], TC_PEER_CLOSED
    jmp     .out
.failed:
    or      dword [r12 + tlsc.flags], TC_FAILED
    ; (M3 step 9d) a connection ended by a fatal alert, ours or the server's, is never resumed:
    ; the session saved from it - a TLS 1.2 handshake's at CONNECTED, a TLS 1.3 ticket that came
    ; before the failure - is forgotten now (RFC 5246 7.2: "the session identifier MUST be
    ; invalidated", 7.2.2: "any connection terminated with a fatal alert MUST NOT be resumed";
    ; RFC 9846 6: a failed connection's ticket PSKs "SHOULD be discarded if possible"), so
    ; httpasm_client_session answers 0 from here on. The engine forgot its own copy already
    ; (ha_tls_forget); a close without an alert keeps the session (RFC 5246 7.2.1: a connection
    ; not closed properly no longer stops its session's resumption). The event stays at [rsp]:
    ; the call's frame lies below it
    call    ct_drop_session
    mov     edx, [rsp + httpasm_tls13_event.alert]
    add     edx, HTTPASM_ERROR_TLS_ALERT
    lea     ecx, [rdx + HTTPASM_ERROR_TLS_PEER]
    test    dword [rsp + httpasm_tls13_event.flags], HTTPASM_TLS_EVENT_PEER
    cmovnz  edx, ecx                        ; the server's alert: it refused something of ours
    neg     edx
    movsxd  rdx, edx
    mov     eax, -2
    jmp     .out
.partial:
    ; no whole record: the records before it leave tin, its octets move to tin's start
    mov     rdi, [r12 + tlsc.tin]
    mov     rax, [r12 + tlsc.tin_off]
    mov     rcx, [r12 + tlsc.tin_len]
    sub     rcx, rax
    mov     [r12 + tlsc.tin_len], rcx
    mov     qword [r12 + tlsc.tin_off], 0
    test    rax, rax
    jz      .moved                          ; at the start already
    lea     rsi, [rdi + rax]
    rep     movsb                           ; (forward: the destination is below the source)
.moved:
    mov     eax, -1
    jmp     .out
.empty:
    mov     qword [r12 + tlsc.tin_off], 0   ; all taken: tin starts over
    mov     qword [r12 + tlsc.tin_len], 0
    mov     eax, -1
.out:
    add     rsp, 40
    ret

; -----------------------------------------------------------------------------
; ct_save_session: a ticket of the last record's saved as the client's session
;   (httpasm_tls13_session_save, asked first for its length): the newest replaces the one before,
;   which is zeroed before it is freed (a secret). Memory it cannot get keeps the one before.
;   In: rbx = client, r12 = its tlsc, rsi = the ticket's index (one a TICKET event counted).
;   Called with rsp 16-aligned. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
ct_save_session:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the calls
    mov     r13, rsi
    mov     rdi, r12
    xor     edx, edx
    xor     ecx, ecx
    call    httpasm_tls13_session_save      ; -(the octets it needs), for a ticket counted
    neg     rax
    mov     r14, rax
    mov     rdi, rax
    call    malloc wrt ..plt
    test    rax, rax
    jz      .out                            ; no memory: the session before stays
    mov     r15, rax
    mov     rdi, r12
    mov     rsi, r13
    mov     rdx, r15
    mov     rcx, r14
    call    httpasm_tls13_session_save      ; the r14 octets the first call named
    mov     rdi, [rbx + client.session]
    test    rdi, rdi
    jz      .keep
    mov     rcx, [rbx + client.session_length]
    xor     eax, eax
    rep     stosb                           ; the one before: zeroed, then freed
    mov     rdi, [rbx + client.session]
    call    free wrt ..plt
.keep:
    mov     [rbx + client.session], r15
    mov     [rbx + client.session_length], r14
.out:
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; ct_drop_session: the client's saved session forgotten (M3 step 9d) - its octets zeroed (they
;   hold the resumption PSK: a secret) before free sees them, and the client left with none, so
;   httpasm_client_session answers 0 and no later connect can be handed it from this client.
;   A session the caller copied out before is the caller's to drop (httpasm.h says so).
;   In: rbx = client; called with rsp 16-aligned. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
ct_drop_session:
    mov     rdi, [rbx + client.session]
    test    rdi, rdi
    jz      .none                           ; nothing saved (or forgotten already)
    mov     rcx, [rbx + client.session_length]
    xor     eax, eax
    rep     stosb                           ; the secret gone before free sees the block
    mov     rdi, [rbx + client.session]
    sub     rsp, 8                          ; (the return address and 8: aligned for free)
    call    free wrt ..plt
    add     rsp, 8
    mov     qword [rbx + client.session], 0
    mov     qword [rbx + client.session_length], 0
.none:
    ret

; -----------------------------------------------------------------------------
; ct_flush: the records that wait (ha_sealed: a large content's, then the engine's output) to the socket
;   (sendto, MSG_NOSIGNAL: a vanished server is an error code, not SIGPIPE), each part sent taken off them
;   (ha_sealed_sent), until there are none.
;   In: rbx = client, r12 = its tlsc, esi = 0 (wait as SO_SNDTIMEO allows) or MSG_DONTWAIT (send
;   what fits now: the best effort of an alert or a close). Called with rsp 16-aligned.
;   Out: rax = 0 when all of it went; -ETIMEDOUT (waiting: the timeout, or a send's deadline,
;   passed); -EAGAIN (not waiting: the socket is full, the rest stays queued); the socket's
;   -errno.
;   Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
ct_flush:
    push    r13
    sub     rsp, 16                         ; [rsp] the output's address; one push + 16: aligned
    mov     r13d, esi
.more:
    mov     rdi, r12
    mov     rsi, rsp
    call    ha_sealed
    test    rax, rax
    jz      .out                            ; empty (rax 0)
    test    r13d, r13d
    jnz     .send                           ; not waiting: no deadline to keep either
    mov     [rsp + 8], rax                  ; (the output's octets, kept across the wait)
    mov     edi, POLLOUT
    call    client_wait                     ; under a send's deadline: room, in the time left
    test    rax, rax
    jnz     .out
    mov     rax, [rsp + 8]
.send:
    mov     edi, [rbx + client.fd]
    mov     rsi, [rsp]
    mov     rdx, rax
    mov     r10d, r13d
    ; a waiting flush under a deadline sends without blocking: the poll above keeps the
    ; deadline, where a blocking send would wait past it for the record's whole room
    cmp     qword [rbx + client.deadline], 0
    je      .send_flags
    or      r10d, MSG_DONTWAIT
.send_flags:
    or      r10d, MSG_NOSIGNAL
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_sendto
    syscall
    cmp     rax, -EINTR
    je      .more
    test    rax, rax
    js      .error
    mov     rdi, r12
    mov     rsi, rax
    call    ha_sealed_sent
    jmp     .more
.error:
    cmp     rax, -EAGAIN
    jne     .out
    test    r13d, r13d
    jnz     .out                            ; not waiting: -EAGAIN as it is
    cmp     qword [rbx + client.deadline], 0
    jne     .more                           ; under a deadline: full for now, poll again
    mov     rax, -ETIMEDOUT                 ; waiting: SO_SNDTIMEO passed
.out:
    add     rsp, 16
    pop     r13
    ret

; -----------------------------------------------------------------------------
; ct_write: plaintext sealed into records, (C5) as many as there is room for (ha_seal), and
;   sent (ct_flush, waiting), until all of it went.
;   In: rbx = client, rdi = the data, rsi = its octets (0: nothing), (C5) rdx = how many come right behind them, in the next
;   call (0: none): the last records of this one wait for those then. Called with rsp 16-aligned.
;   Out: rax = 0, or ct_flush's -errno; -ENOTCONN when the engine takes no more data (after a
;   failure or our close_notify - which close the client first: httpasm_client_send never meets
;   it). Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
ct_write:
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 8                          ; four pushes + 8: aligned for the calls
    mov     r12, [rbx + client.tls]
    mov     r13, rdi
    mov     r14, rsi
    mov     r15, rdx
.more:
    xor     eax, eax
    test    r14, r14
    jz      .out                            ; all of it went, or waits for what comes behind it
    mov     rdi, r12
    mov     rsi, r13
    mov     rdx, r14
    lea     rcx, [r14 + r15]
    call    ha_seal                         ; the octets it took (0: what is sealed goes first)
    test    rax, rax
    js      .refused
    jz      .flush
    add     r13, rax
    sub     r14, rax
    jnz     .more
    test    r15, r15
    jnz     .more                           ; (which answers 0)
.flush:
    xor     esi, esi
    call    ct_flush
    test    rax, rax
    jz      .more
    jmp     .out
.refused:
    mov     rax, -ENOTCONN
.out:
    add     rsp, 8
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ct_receive: client_receive over TLS (its tail call, the same contract): the plaintext of the
;   next record that holds some, copied into the input, which grows to hold it all (to twice its
;   size, or what it needs: a record's plaintext is 16 KiB at most); records without plaintext
;   (tickets, KeyUpdates, a post-handshake CertificateRequest) taken on the way, and what the
;   engine queues for them sent; a read that waits (SO_RCVTIMEO) when tin holds no whole record.
;   In: rbx = client; called with rsp 8 below 16-aligned (client_receive's entry).
;   Out: rax = octets copied (> 0); 0 at the server's close_notify; -ECONNRESET at a FIN without
;   it (an incomplete close, RFC 9112 9.8: a body delimited by the close is never whole without
;   close_notify, and nothing else ends at a FIN); -ETIMEDOUT (a wait, or the send's deadline);
;   -EMSGSIZE (a record whose plaintext would take the input past httpasm_client_limit's bound:
;   nothing copied); -ENOMEM; the socket's -errno; or the TLS failure's code (our alert sent
;   first, best effort). Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
ct_receive:
    push    r12
    push    r13
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    mov     r12, [rbx + client.tls]
.again:
    mov     r13, [r12 + tlsc.pt_len]
    test    r13, r13
    jnz     .copy
    test    dword [r12 + tlsc.flags], TC_PEER_CLOSED
    jnz     .end                            ; nothing is read after close_notify (RFC 9846 6.1)
    call    ct_record
    cmp     eax, -1
    je      .read
    cmp     eax, -2
    je      .failed
    cmp     eax, HTTPASM_TLS_EVENT_CLOSED
    je      .end
    cmp     eax, HTTPASM_TLS_EVENT_DATA
    je      .again                          ; its plaintext copied next (an empty one: the next)
    ; a record without plaintext: whatever the engine queued for it goes now (a post-handshake
    ; Certificate the server waits for; a KeyUpdate's answer waits for our next data anyway)
    xor     esi, esi
    call    ct_flush
    test    rax, rax
    js      .out
    jmp     .again
.copy:
    mov     rax, [rbx + client.rlen]
    add     rax, r13                        ; the room it all needs
    ; httpasm_client_limit's bound: a record's plaintext goes into the input whole or not at
    ; all, so one that would take it past the bound fails the read (nothing copied).
    mov     rcx, [rbx + client.max_input]
    test    rcx, rcx
    jz      .bounded
    cmp     rax, rcx
    ja      .too_large
.bounded:
    cmp     rax, [rbx + client.rcap]
    jbe     .room
    mov     rsi, [rbx + client.rcap]
    shl     rsi, 1
    test    rcx, rcx
    jz      .double
    cmp     rsi, rcx
    cmova   rsi, rcx                        ; no more than the bound...
.double:
    cmp     rsi, rax
    cmovb   rsi, rax                        ; ...but what the record needs (within it, above)
    mov     [rsp], rsi                      ; (the new capacity, kept across the call)
    mov     rdi, [rbx + client.rbuf]
    call    realloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [rbx + client.rbuf], rax
    mov     rsi, [rsp]
    mov     [rbx + client.rcap], rsi
.room:
    mov     rdi, [rbx + client.rbuf]
    add     rdi, [rbx + client.rlen]
    mov     rsi, [r12 + tlsc.pt]
    mov     rcx, r13
    rep     movsb
    add     [rbx + client.rlen], r13
    mov     qword [r12 + tlsc.pt_len], 0
    mov     rax, r13
    jmp     .out
.read:
    ; a wait for more (tin's room holds a record whole: the engine refuses a longer one at its
    ; header - TLS 1.3's past 2^14 + 256, TLS 1.2's past 2^14 + 2048, and TLS_IN_SIZE holds the
    ; larger (M3 step 9) - so a partial record never fills tin); under a deadline, poll's for the
    ; time left
    mov     edi, POLLIN
    call    client_wait
    test    rax, rax
    jnz     .out
    mov     edi, [rbx + client.fd]
    mov     rsi, [r12 + tlsc.tin]
    add     rsi, [r12 + tlsc.tin_len]
    mov     rdx, TLS_IN_SIZE
    sub     rdx, [r12 + tlsc.tin_len]
    xor     r10d, r10d
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_recvfrom
    syscall
    cmp     rax, -EINTR
    je      .read
    cmp     rax, -EAGAIN
    jne     .received
    cmp     qword [rbx + client.deadline], 0
    jne     .read                           ; under a deadline: poll again, in the time left
    jmp     .timed_out                      ; blocking: SO_RCVTIMEO passed
.received:
    test    rax, rax
    js      .out
    jz      .truncated
    add     [r12 + tlsc.tin_len], rax
    jmp     .again
.end:
    xor     eax, eax
    jmp     .out
.truncated:
    mov     rax, -ECONNRESET
    jmp     .out
.timed_out:
    mov     rax, -ETIMEDOUT
    jmp     .out
.too_large:
    mov     rax, -EMSGSIZE
    jmp     .out
.no_memory:
    mov     rax, -ENOMEM
    jmp     .out
.failed:
    mov     r13, rdx
    mov     esi, MSG_DONTWAIT
    call    ct_flush                        ; our alert, if ours (best effort)
    mov     rax, r13
.out:
    add     rsp, 8
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ct_idle: httpasm_client_send's idle check over TLS: the records already in tin, then what the socket
;   has, read without waiting until it is empty - (C5) or CT_IDLE_READS times: a server with more than that to say to nobody
;   has its connection taken for one that ended. (Its records without an end held the caller here past every bound of its own, for
;   this is no wait: until 2026-12-26.) NewSessionTicket (the session saved) and KeyUpdate are the
;   server's to send while the connection is idle; application data is not (-EPROTO: it answers
;   no request, RFC 9112 9.2); close_notify, a FIN or a reset is the connection's end (-ENOTCONN:
;   nothing was sent, so the request may go on a new connection). So is a TLS failure - an alert of
;   the server's, a record that does not open - once a request was answered here. Before that it is
;   the handshake's last word, and the caller hears its code: a server that refuses the client's
;   certificate says so behind its own Finished (RFC 9846 4.5.1.3), and a new connection would only
;   hear it again.
;   In: rbx = client (open); called with rsp 16-aligned. Out: rax = 0 (quiet: send), or the
;   error to close with: -EPROTO, -ENOTCONN, or the TLS failure's code
;   (our alert sent first, best effort). Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
CT_IDLE_READS equ HA_UP_READS             ; as an idle connection of the workers' has (upstream.asm's utls_idle)
align 16
ct_idle:
    push    r12
    push    r13
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    mov     r12, [rbx + client.tls]
    mov     r13d, CT_IDLE_READS
.record:
    call    ct_record
    cmp     eax, -1
    je      .read
    cmp     eax, -2
    je      .failed
    cmp     eax, HTTPASM_TLS_EVENT_DATA
    je      .unasked
    cmp     eax, HTTPASM_TLS_EVENT_CLOSED
    je      .gone
    xor     esi, esi
    call    ct_flush                        ; what the engine queued for it, if anything
    test    rax, rax
    js      .gone                           ; (the socket takes nothing more: the request would not leave either)
    jmp     .record                         ; a ticket, a KeyUpdate: taken, quietly
.read:
    dec     r13d
    js      .gone                           ; (C5) it talks on
    mov     edi, [rbx + client.fd]
    mov     rsi, [r12 + tlsc.tin]
    add     rsi, [r12 + tlsc.tin_len]
    mov     rdx, TLS_IN_SIZE
    sub     rdx, [r12 + tlsc.tin_len]
    mov     r10d, MSG_DONTWAIT
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_recvfrom
    syscall
    cmp     rax, -EAGAIN
    je      .quiet                          ; the usual answer
    cmp     rax, -EINTR
    je      .quiet                          ; a signal: nothing learned, as the cleartext peek
    test    rax, rax
    jle     .gone                           ; the server closed (close_notify or not), or a socket error
    add     [r12 + tlsc.tin_len], rax
    jmp     .record
.quiet:
    xor     eax, eax
    jmp     .out
.unasked:
    mov     qword [r12 + tlsc.pt_len], 0    ; never read as a response
    mov     rax, -EPROTO
    jmp     .out
.failed:
    mov     r13, rdx
    mov     esi, MSG_DONTWAIT
    call    ct_flush                        ; our alert, if ours (best effort)
    mov     rax, r13
    cmp     dword [rbx + client.answered], 0
    je      .out
.gone:
    mov     rax, -ENOTCONN
.out:
    add     rsp, 8
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ct_hangup: client_hangup over TLS (its tail call): no more requests; close_notify queued
;   (RFC 9846 6.1: before the write side closes, unless an alert went - a failed engine's) and
;   sent without waiting (a full socket drops it: the close must not block on a server that
;   reads nothing), then the socket closes.
;   In: rbx = client; called with rsp 8 below 16-aligned. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
ct_hangup:
    push    r12                             ; one push: aligned for the calls
    mov     dword [rbx + client.open], 0
    cmp     dword [rbx + client.fd], 0
    jl      .out                            ; closed already
    mov     r12, [rbx + client.tls]
    test    dword [r12 + tlsc.flags], TC_FAILED
    jnz     .send                           ; its alert said it
    mov     rdi, r12
    call    httpasm_tls13_close             ; (-1 when it cannot: nothing more goes)
.send:
    mov     esi, MSG_DONTWAIT
    call    ct_flush
    call    client_socket_close
.out:
    pop     r12
    ret
