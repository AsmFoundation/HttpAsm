; =============================================================================
; udp.asm - the UDP datapath (M4 step 6b; docs/DESIGN.md, M4's datapath): each worker's UDP socket per address family
; beside its TCP listener, on the same port, and the batched receiving and sending QUIC runs on.
;
; The sockets: SO_REUSEPORT (every worker's socket in the port's group, one group per family; the steering program on
; the group maps a datagram to the worker its connection ID names: quic_driver.asm), IPV6_V6ONLY for IPv6's (as the
; TCP listeners'), UDP_GRO (one flow's datagrams come as one message, their size in a cmsg), (C4g) SO_RCVBUF
; (ha_udp_room: what waits while the worker is busy), IP_RECVTOS /
; IPV6_RECVTCLASS (each datagram's ECN mark, RFC 9000 13.4), IP_PKTINFO / IPV6_RECVPKTINFO (the local address it came
; to: a wildcard socket answers from the address the client used), and IP_MTU_DISCOVER / IPV6_MTU_DISCOVER =
; PROBE (don't-fragment set, the kernel's own path-MTU cache not consulted: the transport's DPLPMTUD sizes datagrams,
; RFC 8899, and a datagram too large for the interface fails at its send rather than being cut).
;
; Receiving: recvmmsg takes up to QD_BATCH messages at once into the worker's receive area (struc quicw.rx: the
; messages' headers, their addresses and control octets, then their 64 KiB buffers), each message a GRO batch whose
; cmsg names the segment size; every datagram of it goes to the QUIC driver (ha_qd_datagram) with the path it came on
; and its ECN mark. A socket's readiness takes at most QD_RECEIVE_BUDGET calls before the turn goes on (level-
; triggered epoll reports the rest at the next wait), so a flood on one family cannot starve the other or the TCP side.
; A receive that fails past EAGAIN (ENOMEM: the kernel's memory short) rests both sockets for HA_ACCEPT_PAUSE_MS
; (server.asm's ha_udp_rest) - their queues unread, they would otherwise wake the worker at once, again and again.
;
; Sending: each burst a connection writes (httpasm_quic_send: equal-sized datagrams on one path) is written straight
; into a slot of the worker's send area (ha_udp_slot) and becomes one message (ha_udp_commit): its address, a
; UDP_SEGMENT cmsg when it holds more than one datagram (GSO: the kernel cuts the train), the ECN codepoint (IP_TOS /
; IPV6_TCLASS) and the source address (IP_PKTINFO / IPV6_PKTINFO) the path names. ha_udp_flush sends the area's
; messages with one sendmmsg per run of one family. What a full socket buffer refuses (EAGAIN, ENOBUFS) is dropped, as a
; network drops what its queue cannot hold: the connection's recovery sends it again, and the pacer keeps bursts to what
; the path carries, so this is the rare case (the flagship step measures it); a UDP_SEGMENT the route cannot take (EIO:
; no checksum offload) is sent again one datagram at a time and turns GSO off for the start, and so does one refused by a
; kernel that has no GSO (EINVAL: gVisor's; ha_udp_segments); a datagram larger than the interface (EMSGSIZE: a DPLPMTUD
; probe past the link) is dropped - lost, as the probe it is.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

extern ha_qd_datagram                       ; quic_driver.asm: (rbx = worker, rdi = datagram, esi = size, rdx = path, ecx = ecn)
extern ha_xdp_commit                        ; xdp.asm (M4 step 11b): (rbx = worker, rdi = burst, esi = octets, rdx = them) -> 0 taken, -1
extern ha_xdp_flush                         ; (rbx = worker): the AF_XDP socket's queued frames out, the done ones back
extern ha_udp_rest                          ; server.asm: (rbx = worker) both UDP sockets rest (a receive failed)

; The receive area's layout (quicw.rx): the headers and their rooms first, the buffers page-aligned after them.
RX_MSGS             equ 0
RX_IOVS             equ RX_MSGS + QD_BATCH * MMSG_SIZE
RX_NAMES            equ RX_IOVS + QD_BATCH * 16
RX_CONTROL          equ RX_NAMES + QD_BATCH * QD_NAME
RX_BUFFERS          equ (RX_CONTROL + QD_BATCH * QD_CONTROL + 4095) / 4096 * 4096
RX_SIZE             equ RX_BUFFERS + QD_BATCH * QD_BUFFER

; The send area's (quicw.tx).
TX_MSGS             equ 0
TX_IOVS             equ TX_MSGS + QD_SENDS * MMSG_SIZE
TX_NAMES            equ TX_IOVS + QD_SENDS * 16
TX_CONTROL          equ TX_NAMES + QD_SENDS * QD_NAME
TX_BUFFERS          equ (TX_CONTROL + QD_SENDS * QD_CONTROL + 4095) / 4096 * 4096
TX_SIZE             equ TX_BUFFERS + QD_SENDS * QD_BUFFER

; cmsghdr: its length (size_t, the header's 16 octets included), level, type, then the data, 8-aligned.
CMSG_LEVEL          equ 8
CMSG_TYPE           equ 12
CMSG_DATA           equ 16

section .text

; -----------------------------------------------------------------------------
; ha_udp_areas: a worker's receive and send areas, allocated and their message headers pointed at their rooms once
; (the iovecs at the buffers, msg_name at the address rooms, msg_control at the control rooms); the receive side's
; name and control lengths are set again before every call (the kernel writes what it used into them).
;   In: rdi = the quicw. Out: eax 0, or -ENOMEM (nothing kept: the caller frees the quicw, whose area pointers stay
;   0). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_udp_areas:function hidden (ha_udp_areas.end - ha_udp_areas)
align 16
ha_udp_areas:
    push    rbx
    mov     rbx, rdi
    mov     edi, 1
    mov     esi, RX_SIZE
    call    calloc wrt ..plt                ; (glibc maps a block this large: its pages come as they are touched)
    test    rax, rax
    jz      .no_memory
    mov     [rbx + quicw.rx], rax
    mov     edi, 1
    mov     esi, TX_SIZE
    call    calloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [rbx + quicw.tx], rax
    ; The receive messages: each its iovec (the buffer, QD_BUFFER), its address and control rooms.
    mov     rdx, [rbx + quicw.rx]
    xor     ecx, ecx
.rx:
    imul    r8, rcx, MMSG_SIZE
    lea     r8, [rdx + RX_MSGS + r8]        ; the message
    mov     r9, rcx
    shl     r9, 4
    lea     r9, [rdx + RX_IOVS + r9]        ; its iovec
    imul    r10, rcx, QD_BUFFER
    lea     r10, [rdx + RX_BUFFERS + r10]
    mov     [r9], r10                       ; iov_base
    mov     qword [r9 + 8], QD_BUFFER       ; iov_len
    mov     [r8 + MMSG_IOV], r9
    mov     qword [r8 + MMSG_IOVLEN], 1
    imul    r10, rcx, QD_NAME
    lea     r10, [rdx + RX_NAMES + r10]
    mov     [r8 + MMSG_NAME], r10
    imul    r10, rcx, QD_CONTROL
    lea     r10, [rdx + RX_CONTROL + r10]
    mov     [r8 + MMSG_CONTROL], r10
    inc     ecx
    cmp     ecx, QD_BATCH
    jb      .rx
    ; The send messages: their iovecs point at their slots' buffers (lengths set per message), their names and
    ; controls at their rooms.
    mov     rdx, [rbx + quicw.tx]
    xor     ecx, ecx
.tx:
    imul    r8, rcx, MMSG_SIZE
    lea     r8, [rdx + TX_MSGS + r8]
    mov     r9, rcx
    shl     r9, 4
    lea     r9, [rdx + TX_IOVS + r9]
    imul    r10, rcx, QD_BUFFER
    lea     r10, [rdx + TX_BUFFERS + r10]
    mov     [r9], r10
    mov     [r8 + MMSG_IOV], r9
    mov     qword [r8 + MMSG_IOVLEN], 1
    imul    r10, rcx, QD_NAME
    lea     r10, [rdx + TX_NAMES + r10]
    mov     [r8 + MMSG_NAME], r10
    imul    r10, rcx, QD_CONTROL
    lea     r10, [rdx + TX_CONTROL + r10]
    mov     [r8 + MMSG_CONTROL], r10
    inc     ecx
    cmp     ecx, QD_SENDS
    jb      .tx
    xor     eax, eax
    pop     rbx
    ret
.no_memory:
    mov     eax, -ENOMEM
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_udp_open: one of a worker's UDP sockets - AF_INET on the server's address4, or AF_INET6 (IPV6_V6ONLY) on its
; address6 and scope_id - bound to the server's port with SO_REUSEPORT and the datapath's options (this file's header).
; The port is the TCP listeners' (known by now: a TCP listener of this start bound it first). A server of HTTP/3 alone has none:
; where any port will do, its first socket has the kernel choose one (udp_port_choose). (M4 step 9d's suite) The
; first worker's socket of each family probes the port first (udp_port_taken): a live socket on it bound to no device -
; a stopping server's above all - fails the open with EADDRINUSE rather than let this server join that socket's group.
;   In: rdi = worker, esi = the family. Out: eax = the descriptor, or -errno (the socket closed then): EADDRINUSE when
;   another socket holds the port's UDP side - without SO_REUSEPORT, or with it but another server's (a start that
;   chose its port retries another), EAFNOSUPPORT for IPv6 on a kernel without it. Clobbers the caller-saved registers;
;   keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
UO_ADDRESS  equ 0       ; sockaddr_in (16) or sockaddr_in6 (28)
UO_VALUE    equ 32      ; an int option value
UO_FD       equ 36
UO_ERROR    equ 40
UO_FAMILY   equ 44
UO_LENGTH   equ 48      ; (9d) the address's length, kept across the probe
UO_FRAME    equ 56      ; two pushes and 56: rsp aligned

%macro UDP_OPTION 3     ; level, name, value: setsockopt(fd, level, name, &value, 4); a failure ends the open
    mov     dword [rsp + UO_VALUE], %3
    mov     edi, [rsp + UO_FD]
    mov     esi, %1
    mov     edx, %2
    lea     r10, [rsp + UO_VALUE]
    mov     r8d, 4
    mov     eax, SYS_setsockopt
    syscall
    test    eax, eax
    js      .failed
%endmacro

global ha_udp_open:function hidden (ha_udp_open.end - ha_udp_open)
align 16
ha_udp_open:
    push    rbx
    push    r12
    sub     rsp, UO_FRAME
    mov     rbx, rdi
    mov     r12, [rbx + worker.server]
    mov     [rsp + UO_FAMILY], esi
    mov     edi, esi
    mov     esi, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC
    xor     edx, edx
    mov     eax, SYS_socket
    syscall
    test    eax, eax
    js      .out                            ; no socket: nothing to close
    mov     [rsp + UO_FD], eax
    UDP_OPTION SOL_SOCKET, SO_REUSEPORT, 1
    UDP_OPTION SOL_UDP, UDP_GRO, 1
    mov     edi, [rsp + UO_FD]
    call    ha_udp_room
    mov     eax, [r12 + server.port]
    xchg    al, ah                          ; network order, at 2 in either family's address
    cmp     dword [rsp + UO_FAMILY], AF_INET6
    je      .ipv6
    mov     word [rsp + UO_ADDRESS], AF_INET
    mov     [rsp + UO_ADDRESS + 2], ax
    mov     eax, [r12 + server.address4]
    mov     [rsp + UO_ADDRESS + 4], eax
    mov     qword [rsp + UO_ADDRESS + 8], 0
    UDP_OPTION IPPROTO_IP, IP_RECVTOS, 1
    UDP_OPTION IPPROTO_IP, IP_PKTINFO, 1
    UDP_OPTION IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_PROBE
    mov     edx, 16
    jmp     .bind
.ipv6:
    mov     word [rsp + UO_ADDRESS], AF_INET6
    mov     [rsp + UO_ADDRESS + 2], ax
    mov     dword [rsp + UO_ADDRESS + 4], 0 ; the flow information: none
    mov     rax, [r12 + server.address6]
    mov     [rsp + UO_ADDRESS + 8], rax
    mov     rax, [r12 + server.address6 + 8]
    mov     [rsp + UO_ADDRESS + 16], rax
    mov     eax, [r12 + server.scope_id]
    mov     [rsp + UO_ADDRESS + 24], eax
    UDP_OPTION IPPROTO_IPV6, IPV6_V6ONLY, 1
    UDP_OPTION IPPROTO_IPV6, IPV6_RECVTCLASS, 1
    UDP_OPTION IPPROTO_IPV6, IPV6_RECVPKTINFO, 1
    UDP_OPTION IPPROTO_IPV6, IPV6_MTU_DISCOVER, IPV6_PMTUDISC_PROBE
    mov     edx, SOCKADDR_IN6_SIZE
.bind:
    ; (M4 step 9d's suite) The first worker's socket forms this server's group for the family: the port is probed first
    ; (udp_port_taken says why). The other workers' sockets join that group, which the probe would meet - none probes.
    cmp     rbx, [r12 + server.workers]
    jne     .bind_own
    mov     [rsp + UO_LENGTH], edx
    cmp     dword [r12 + server.port], 0
    jne     .port_known
    lea     rsi, [rsp + UO_ADDRESS]
    mov     ecx, [rsp + UO_FAMILY]
    call    udp_port_choose                 ; into the address, too
    test    eax, eax
    js      .failed
    mov     [r12 + server.port], eax
    mov     edx, [rsp + UO_LENGTH]
.port_known:
    lea     rsi, [rsp + UO_ADDRESS]
    mov     ecx, [rsp + UO_FAMILY]
    call    udp_port_taken
    test    eax, eax
    js      .failed                         ; -EADDRINUSE: another socket's port
    mov     edx, [rsp + UO_LENGTH]
.bind_own:
    mov     edi, [rsp + UO_FD]
    lea     rsi, [rsp + UO_ADDRESS]
    mov     eax, SYS_bind
    syscall
    test    eax, eax
    js      .failed
    mov     eax, [rsp + UO_FD]
.out:
    add     rsp, UO_FRAME
    pop     r12
    pop     rbx
    ret
.failed:
    mov     [rsp + UO_ERROR], eax
    mov     edi, [rsp + UO_FD]
    mov     eax, SYS_close
    syscall
    mov     eax, [rsp + UO_ERROR]
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; ha_udp_room: (M5's client, C4g) a QUIC socket's receive buffer - the server's, the worker client's (uh3.asm) or the
; blocking client's (client_quic.asm) - made UDP_RCVBUF, or left at what it has when that is more: an administrator's
; larger net.core.rmem_default stays. A limit, not an allocation: the kernel takes memory for what waits alone. Refused
; (a sandbox's filter), the socket serves with the buffer it has: a loss is repaired, at a cost.
;   In: edi = the socket. Out: nothing. Clobbers rax, rcx, rdx, rsi, rdi, r8, r10, r11 and the flags.
; -----------------------------------------------------------------------------
RO_VALUE    equ 0       ; an int option value
RO_LENGTH   equ 4       ; its length, which getsockopt writes back
RO_FRAME    equ 24      ; entered at 8 past 16: 24 more is 16-aligned (system calls alone: kept for any later call)

global ha_udp_room:function hidden (ha_udp_room.end - ha_udp_room)
align 16
ha_udp_room:
    sub     rsp, RO_FRAME
    mov     dword [rsp + RO_VALUE], 0       ; (refused, it has none to keep)
    mov     dword [rsp + RO_LENGTH], 4
    mov     esi, SOL_SOCKET
    mov     edx, SO_RCVBUF
    lea     r10, [rsp + RO_VALUE]
    lea     r8, [rsp + RO_LENGTH]
    mov     eax, SYS_getsockopt
    syscall
    ; The greater of the two, asked for either way: what a socket has is counted twice, and asked for once.
    mov     eax, [rsp + RO_VALUE]
    shr     eax, 1
    mov     ecx, UDP_RCVBUF
    cmp     eax, ecx
    cmovb   eax, ecx
    mov     [rsp + RO_VALUE], eax
    mov     r8d, 4
    mov     eax, SYS_setsockopt             ; (edi, esi, edx and r10 as they were: a system call keeps them)
    syscall
    add     rsp, RO_FRAME
    ret
.end:

; -----------------------------------------------------------------------------
; ha_udp_segments: (M5's client, C5) whether the kernel knows UDP_SEGMENT, asked where it refused a train with EINVAL,
; which means one of two things. A kernel without the option refuses every train: gVisor's, in which containers are run
; apart from their host. Whoever goes on asking it gets nothing out that takes more than one datagram, as a server's
; first flight does. (Until 2026-12-27 the server did, and inside gVisor its handshakes had no end.) Linux means
; that train alone: its datagrams are larger than the link now (EINVAL up to 6.13, EMSGSIZE since), or its source address
; has gone (up to 5.3, ENETUNREACH since). Whoever stopped asking for that would have the kernel send each datagram by
; itself for the rest of its life, because one route changed. The option's own value tells the two apart: Linux gives it
; since 4.18, the version that brought trains; the other kernel knows no such option (ENOPROTOOPT). Setting it would not
; tell: gVisor takes any value there and does nothing.
;   In: edi = a UDP socket. Out: eax = 1 (known: the refusal was about that train), 0 (unknown: none will pass).
;   Clobbers rcx, rdx, rsi, r8, r10, r11 and the flags.
; -----------------------------------------------------------------------------
UG_VALUE    equ 0       ; the option's value: not looked at
UG_LENGTH   equ 4       ; its length, which getsockopt writes back
UG_FRAME    equ 24      ; entered at 8 past 16: 24 more is 16-aligned (a system call alone: kept for any later call)

global ha_udp_segments:function hidden (ha_udp_segments.end - ha_udp_segments)
align 16
ha_udp_segments:
    sub     rsp, UG_FRAME
    mov     dword [rsp + UG_LENGTH], 4
    mov     esi, SOL_UDP
    mov     edx, UDP_SEGMENT
    lea     r10, [rsp + UG_VALUE]
    lea     r8, [rsp + UG_LENGTH]
    mov     eax, SYS_getsockopt
    syscall
    not     eax                             ; 0 becomes -1, -errno a number from 0 on: the sign bit is the answer
    shr     eax, 31
    add     rsp, UG_FRAME
    ret
.end:

; -----------------------------------------------------------------------------
; udp_port_taken: (M4 step 9d's suite) whether a live socket bound to no device holds the UDP port and address a
; server's first socket of a family is about to bind. A stopping server's above all: its UDP sockets stay in their
; port's SO_REUSEPORT group through the stop's grace (its exchanges in progress answer on them), while its TCP
; listeners close at once - so another server could take that TCP port (the kernel's choice for port 0, which never
; looks at UDP, or the same port named) and, binding its own UDP sockets with SO_REUSEPORT under the same user, join
; that group. The kernel's hash then hands a share of new clients' datagrams to the stopping server, which takes no
; new connection: their handshakes go unanswered until its grace ends (measured: 4 of 8 clients on both backends; the
; whole suite's rare "the handshake did not come within 5000 ms ... 0 datagrams in"). A probe socket without
; SO_REUSEPORT, bound to the loopback device (HA_PROBE_IFINDEX), binds the same address and port: the kernel refuses it
; (EADDRINUSE) for any socket there bound to no device - a live group's, or any program's: a device-bound socket
; conflicts with an unbound one whatever its device - and not for one a stop detached, bound to HA_UNBOUND_IFINDEX (a
; device the probe's is not), which under io_uring outlives the stop until its ring's teardown and must not fail a
; restart. A real device, not another index no interface has: an IPv6 bind to a given address (::1, a global one)
; looks its socket's device up and fails with ENODEV without one; an IPv4 bind, or IPv6's to ::, would take either.
; IPv6's probe is IPV6_V6ONLY, as the socket it stands for: dual-stack it would meet this server's own IPv4 socket on
; the port. A probe that cannot tell - no socket, the device refused (before Linux 5.7 an unprivileged process may not
; bind to one), its bind refused for another reason - says the port is free: the real bind decides then, as it did
; without the probe.
;   In: rsi = the address (sockaddr_in or sockaddr_in6, as the real socket binds it), edx = its length, ecx = the
;   family. Out: eax = 0 (free, or the probe could not tell), or -EADDRINUSE. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
UP_VALUE    equ 0       ; an int option value
UP_FD       equ 4       ; the probe socket
UP_ADDRESS  equ 8       ; the address's pointer
UP_LENGTH   equ 16      ; its length
UP_FAMILY   equ 20
UP_ANSWER   equ 24      ; what the probe found
UP_FRAME    equ 40      ; entered at 8 past 16: 40 more is 16-aligned (system calls alone: kept for any later call)

align 16
udp_port_taken:
    sub     rsp, UP_FRAME
    mov     [rsp + UP_ADDRESS], rsi
    mov     [rsp + UP_LENGTH], edx
    mov     [rsp + UP_FAMILY], ecx
    mov     dword [rsp + UP_ANSWER], 0
    mov     edi, ecx
    mov     esi, SOCK_DGRAM | SOCK_CLOEXEC
    xor     edx, edx
    mov     eax, SYS_socket
    syscall
    test    eax, eax
    js      .out                            ; no socket: the probe cannot tell
    mov     [rsp + UP_FD], eax
    cmp     dword [rsp + UP_FAMILY], AF_INET6
    jne     .device
    mov     dword [rsp + UP_VALUE], 1
    mov     edi, [rsp + UP_FD]
    mov     esi, IPPROTO_IPV6
    mov     edx, IPV6_V6ONLY
    lea     r10, [rsp + UP_VALUE]
    mov     r8d, 4
    mov     eax, SYS_setsockopt
    syscall
    test    eax, eax
    js      .close                          ; dual-stack it would meet our own IPv4 socket: no probe
.device:
    mov     dword [rsp + UP_VALUE], HA_PROBE_IFINDEX
    mov     edi, [rsp + UP_FD]
    mov     esi, SOL_SOCKET
    mov     edx, SO_BINDTOIFINDEX
    lea     r10, [rsp + UP_VALUE]
    mov     r8d, 4
    mov     eax, SYS_setsockopt
    syscall
    test    eax, eax
    js      .close                          ; refused the index: the probe cannot tell
    mov     edi, [rsp + UP_FD]
    mov     rsi, [rsp + UP_ADDRESS]
    mov     edx, [rsp + UP_LENGTH]
    mov     eax, SYS_bind
    syscall
    cmp     eax, -EADDRINUSE
    jne     .close                          ; bound (free), or refused otherwise: the real bind decides
    mov     dword [rsp + UP_ANSWER], -EADDRINUSE
.close:
    mov     edi, [rsp + UP_FD]
    mov     eax, SYS_close
    syscall
.out:
    mov     eax, [rsp + UP_ANSWER]
    add     rsp, UP_FRAME
    ret

; -----------------------------------------------------------------------------
; udp_port_choose: (2026-12-31) a UDP port that nobody has, for a server of HTTP/3 alone whose options ask for any. The kernel chooses it for
; a socket without SO_REUSEPORT, which is closed again. It would choose for the server's own as well, but among the ports of this user's
; other groups too: to it such a socket fits in with them (udp_lib_lport_inuse), and the server would share a port with a stranger, whose
; datagrams it would get and who would get its own. (udp_port_taken would find that and the start would draw again, eight times at the most:
; here it is drawn right at once.) Somebody may take the port between the close here and the server's bind. That fails with
; EADDRINUSE then, by udp_port_taken's word or its own, and the start tries another (httpasm_server_start).
;   In: rsi = the address (sockaddr_in or sockaddr_in6, its port 0), edx = its length, ecx = the family. Out: eax = the port, which the address
;   has as well; or -errno (no descriptor or memory; an address that this machine does not have; no port left). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
UC_ADDRESS  equ 0       ; the address's pointer
UC_LENGTH   equ 8       ; its length, which getsockname writes back
UC_FD       equ 12      ; the socket
UC_FAMILY   equ 16
UC_VALUE    equ 20      ; an int option value; then what the calls came to
UC_FRAME    equ 24      ; entered at 8 past 16: 24 more is 16-aligned (system calls alone: kept for any later call)

align 16
udp_port_choose:
    sub     rsp, UC_FRAME
    mov     [rsp + UC_ADDRESS], rsi
    mov     [rsp + UC_LENGTH], edx
    mov     [rsp + UC_FAMILY], ecx
    mov     edi, ecx
    mov     esi, SOCK_DGRAM | SOCK_CLOEXEC
    xor     edx, edx
    mov     eax, SYS_socket
    syscall
    test    eax, eax
    js      .out
    mov     [rsp + UC_FD], eax
    cmp     dword [rsp + UC_FAMILY], AF_INET6
    jne     .bind
    mov     dword [rsp + UC_VALUE], 1       ; for IPv6 alone, as the server's own: a port that IPv4 has is as good
    mov     edi, eax
    mov     esi, IPPROTO_IPV6
    mov     edx, IPV6_V6ONLY
    lea     r10, [rsp + UC_VALUE]
    mov     r8d, 4
    mov     eax, SYS_setsockopt
    syscall
    test    eax, eax
    js      .close
.bind:
    mov     edi, [rsp + UC_FD]
    mov     rsi, [rsp + UC_ADDRESS]
    mov     edx, [rsp + UC_LENGTH]
    mov     eax, SYS_bind
    syscall
    test    eax, eax
    js      .close
    mov     edi, [rsp + UC_FD]
    mov     rsi, [rsp + UC_ADDRESS]
    lea     rdx, [rsp + UC_LENGTH]
    mov     eax, SYS_getsockname
    syscall
    test    eax, eax
    js      .close
    mov     rsi, [rsp + UC_ADDRESS]
    movzx   eax, word [rsi + 2]             ; the port: at 2 in either family's address
    xchg    al, ah
.close:
    mov     [rsp + UC_VALUE], eax
    mov     edi, [rsp + UC_FD]
    mov     eax, SYS_close
    syscall
    mov     eax, [rsp + UC_VALUE]
.out:
    add     rsp, UC_FRAME
    ret

; -----------------------------------------------------------------------------
; ha_udp_steer: attaches the steering program (httpasm_quic_steer_program, the start's M and S) to a UDP socket's
; SO_REUSEPORT group - any socket of the group carries it for all. Called on the first worker's sockets, after every
; worker bound its own (the group's order is the bind order: worker w's socket is index w).
;   In: edi = the socket, esi = M, edx = S. Out: eax 0 or -errno. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
US_PROGRAM  equ 0       ; HTTPASM_QUIC_STEER_LENGTH records of 8 octets
US_FPROG    equ 96      ; struct sock_fprog: the count (u16), padding, the records' address
US_FD       equ 112
US_FRAME    equ 120     ; entered at 8 past 16: 120 more is 16-aligned for the call

global ha_udp_steer:function hidden (ha_udp_steer.end - ha_udp_steer)
align 16
ha_udp_steer:
    sub     rsp, US_FRAME
    mov     [rsp + US_FD], edi
    mov     edi, esi
    mov     esi, edx
    lea     rdx, [rsp + US_PROGRAM]
    call    httpasm_quic_steer_program
    test    eax, eax
    js      .refused
    mov     word [rsp + US_FPROG], HTTPASM_QUIC_STEER_LENGTH
    lea     rax, [rsp + US_PROGRAM]
    mov     [rsp + US_FPROG + 8], rax
    mov     edi, [rsp + US_FD]
    mov     esi, SOL_SOCKET
    mov     edx, SO_ATTACH_REUSEPORT_CBPF
    lea     r10, [rsp + US_FPROG]
    mov     r8d, 16
    mov     eax, SYS_setsockopt
    syscall
    jmp     .out
.refused:
    mov     eax, -EINVAL                    ; (M even or S outside 1-31: the start drew them, never so)
.out:
    add     rsp, US_FRAME
    ret
.end:

; -----------------------------------------------------------------------------
; ha_udp_receive: a UDP socket is readable: up to QD_RECEIVE_BUDGET recvmmsg calls of QD_BATCH messages, each
; datagram handed to the QUIC driver with its path and ECN mark (this file's header).
;   In: rbx = worker (with QUIC), edi = the socket, esi = its family. Keeps rbx, rbp, r12-r15. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
UR_PATH     equ 0       ; httpasm_quic_path (48): local, then remote
UR_FD       equ 48
UR_FAMILY   equ 52
UR_COUNT    equ 56      ; messages the call returned
UR_INDEX    equ 60      ; the message being handed over
UR_CALLS    equ 64      ; recvmmsg calls this readiness took
UR_ECN      equ 68
UR_SEGMENT  equ 72      ; the message's datagram size (its GRO segment, or its whole length)
UR_LENGTH   equ 76      ; the message's octets
UR_OFFSET   equ 80      ; the next datagram's offset in it
UR_FRAME    equ 96      ; five pushes and 96: rsp aligned for the calls

global ha_udp_receive:function hidden (ha_udp_receive.end - ha_udp_receive)
align 16
ha_udp_receive:
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    sub     rsp, UR_FRAME
    mov     [rsp + UR_FD], edi
    mov     [rsp + UR_FAMILY], esi
    mov     dword [rsp + UR_CALLS], 0
    mov     r12, [rbx + worker.quic]
    mov     r13, [r12 + quicw.rx]
.call:
    ; Every message's name and control lengths back to their rooms (the kernel wrote what it used), flags cleared.
    xor     ecx, ecx
.reset:
    imul    rax, rcx, MMSG_SIZE
    mov     dword [r13 + RX_MSGS + rax + MMSG_NAMELEN], QD_NAME
    mov     qword [r13 + RX_MSGS + rax + MMSG_CONTROLLEN], QD_CONTROL
    mov     dword [r13 + RX_MSGS + rax + MMSG_FLAGS], 0
    inc     ecx
    cmp     ecx, QD_BATCH
    jb      .reset
    mov     edi, [rsp + UR_FD]
    lea     rsi, [r13 + RX_MSGS]
    mov     edx, QD_BATCH
    xor     r10d, r10d                      ; flags: the socket is non-blocking already
    xor     r8d, r8d                        ; no timeout
    mov     eax, SYS_recvmmsg
    syscall
    cmp     eax, -EINTR
    je      .call
    test    eax, eax
    jg      .received
    jz      .out                            ; (no message: nothing to take)
    cmp     eax, -EAGAIN
    je      .out                            ; drained
    ; Any other failure (ENOMEM: the kernel's memory short) leaves the datagrams queued and the socket readable: a
    ; level-triggered wait would report it again at once, the worker spinning on a queue it cannot read. Both UDP
    ; sockets rest instead (server.asm's ha_udp_rest), as a listener whose accept4 ran out rests, and are watched again
    ; once the rest is over.
    call    ha_udp_rest                     ; (rbx = the worker)
    jmp     .out
.received:
    mov     [rsp + UR_COUNT], eax
    mov     dword [rsp + UR_INDEX], 0
.message:
    mov     eax, [rsp + UR_INDEX]
    cmp     eax, [rsp + UR_COUNT]
    jae     .called
    imul    r14, rax, MMSG_SIZE
    lea     r14, [r13 + RX_MSGS + r14]      ; the message
    inc     dword [rsp + UR_INDEX]
    test    dword [r14 + MMSG_FLAGS], MSG_TRUNC
    jnz     .message                        ; cut short: no datagram is whole (cannot happen within 64 KiB)
    mov     eax, [r14 + MMSG_LEN]
    mov     [rsp + UR_LENGTH], eax
    mov     [rsp + UR_SEGMENT], eax         ; one datagram, unless GRO says otherwise below
    mov     dword [rsp + UR_ECN], 0
    ; The path: the remote address from msg_name, the local one from the PKTINFO cmsg (family 0 when none came:
    ; it matches any), the local port the server's.
    lea     rdi, [rsp + UR_PATH]
    xor     eax, eax
    mov     ecx, 6
.clear_path:
    mov     [rdi + rcx*8 - 8], rax          ; (48 octets)
    dec     ecx
    jnz     .clear_path
    mov     rsi, [r14 + MMSG_NAME]
    movzx   eax, word [rsi]                 ; sa_family
    mov     [rsp + UR_PATH + httpasm_quic_path.remote + httpasm_address.family], ax
    movzx   eax, word [rsi + 2]
    xchg    al, ah                          ; the port in host order
    mov     [rsp + UR_PATH + httpasm_quic_path.remote + httpasm_address.port], ax
    cmp     word [rsi], AF_INET6
    je      .remote6
    mov     eax, [rsi + 4]                  ; sin_addr
    mov     [rsp + UR_PATH + httpasm_quic_path.remote + httpasm_address.address], eax
    jmp     .remote_done
.remote6:
    mov     rax, [rsi + 8]                  ; sin6_addr
    mov     [rsp + UR_PATH + httpasm_quic_path.remote + httpasm_address.address], rax
    mov     rax, [rsi + 16]
    mov     [rsp + UR_PATH + httpasm_quic_path.remote + httpasm_address.address + 8], rax
    mov     eax, [rsi + 24]                 ; sin6_scope_id
    mov     [rsp + UR_PATH + httpasm_quic_path.remote + httpasm_address.scope_id], eax
.remote_done:
    ; The control messages: GRO's segment size, the ECN mark, the local address.
    mov     r15, [r14 + MMSG_CONTROL]       ; the first cmsg
    mov     rbp, [r14 + MMSG_CONTROLLEN]
    add     rbp, r15                        ; the control's end
.cmsg:
    lea     rax, [r15 + CMSG_DATA]
    cmp     rax, rbp
    ja      .cmsgs_done                     ; no room for another header
    mov     rdx, [r15]                      ; cmsg_len
    cmp     rdx, CMSG_DATA
    jb      .cmsgs_done                     ; malformed (the kernel writes none): stop reading
    mov     eax, [r15 + CMSG_LEVEL]
    mov     ecx, [r15 + CMSG_TYPE]
    cmp     eax, SOL_UDP
    jne     .not_gro
    cmp     ecx, UDP_GRO
    jne     .next_cmsg
    mov     eax, [r15 + CMSG_DATA]          ; the segment size (int)
    test    eax, eax
    jz      .next_cmsg
    mov     [rsp + UR_SEGMENT], eax
    jmp     .next_cmsg
.not_gro:
    cmp     eax, IPPROTO_IP
    jne     .not_ip
    cmp     ecx, IP_TOS
    jne     .not_tos
    movzx   eax, byte [r15 + CMSG_DATA]     ; a received IP_TOS is one octet
    and     eax, 3                          ; its ECN field
    mov     [rsp + UR_ECN], eax
    jmp     .next_cmsg
.not_tos:
    cmp     ecx, IP_PKTINFO
    jne     .next_cmsg
    mov     word [rsp + UR_PATH + httpasm_quic_path.local + httpasm_address.family], AF_INET
    mov     eax, [r15 + CMSG_DATA + 8]      ; in_pktinfo.ipi_addr: the header's destination
    mov     [rsp + UR_PATH + httpasm_quic_path.local + httpasm_address.address], eax
    jmp     .next_cmsg
.not_ip:
    cmp     eax, IPPROTO_IPV6
    jne     .next_cmsg
    cmp     ecx, IPV6_TCLASS
    jne     .not_tclass
    mov     eax, [r15 + CMSG_DATA]          ; an int
    and     eax, 3
    mov     [rsp + UR_ECN], eax
    jmp     .next_cmsg
.not_tclass:
    cmp     ecx, IPV6_PKTINFO
    jne     .next_cmsg
    mov     word [rsp + UR_PATH + httpasm_quic_path.local + httpasm_address.family], AF_INET6
    mov     rax, [r15 + CMSG_DATA]          ; in6_pktinfo.ipi6_addr
    mov     [rsp + UR_PATH + httpasm_quic_path.local + httpasm_address.address], rax
    mov     rax, [r15 + CMSG_DATA + 8]
    mov     [rsp + UR_PATH + httpasm_quic_path.local + httpasm_address.address + 8], rax
    mov     eax, [r15 + CMSG_DATA + 16]     ; ipi6_ifindex: a link-local address's scope
    mov     [rsp + UR_PATH + httpasm_quic_path.local + httpasm_address.scope_id], eax
.next_cmsg:
    add     rdx, 7
    and     rdx, -8                         ; CMSG_ALIGN(cmsg_len)
    add     r15, rdx
    jmp     .cmsg
.cmsgs_done:
    cmp     word [rsp + UR_PATH + httpasm_quic_path.local + httpasm_address.family], 0
    je      .local_unknown
    mov     rax, [rbx + worker.server]
    mov     eax, [rax + server.port]
    mov     [rsp + UR_PATH + httpasm_quic_path.local + httpasm_address.port], ax
.local_unknown:
    ; Each datagram of the batch, in order: segment octets each, the last one possibly shorter.
    mov     dword [rsp + UR_OFFSET], 0
    mov     rax, [r14 + MMSG_IOV]
    mov     r15, [rax]                      ; the buffer
.datagram:
    mov     eax, [rsp + UR_OFFSET]
    mov     ecx, [rsp + UR_LENGTH]
    sub     ecx, eax
    jbe     .message                        ; the message is done (an empty message carries no datagram)
    mov     edx, [rsp + UR_SEGMENT]
    cmp     ecx, edx
    jbe     .last
    mov     ecx, edx
.last:
    add     [rsp + UR_OFFSET], ecx
    lea     rdi, [r15 + rax]                ; the datagram
    mov     esi, ecx
    lea     rdx, [rsp + UR_PATH]
    mov     ecx, [rsp + UR_ECN]
    call    ha_qd_datagram                  ; (rbx = worker)
    jmp     .datagram
    ; The budget is fairness, not outcome: a socket kept readable - datagrams coming faster than full batches drain
    ; them - would otherwise hold the worker here, its TCP connections, answers and QUIC timers waiting. No test can
    ; keep a loopback socket so: one sender fills it slower than calls of QD_BATCH empty it (mutation testing's U4 of
    ; step 6b: equivalent in every test).
.called:
    inc     dword [rsp + UR_CALLS]
    cmp     dword [rsp + UR_CALLS], QD_RECEIVE_BUDGET
    jae     .out                            ; the turn goes on: the next wait reports what is left
    cmp     dword [rsp + UR_COUNT], QD_BATCH
    je      .call                           ; a full batch: more may wait
.out:
    add     rsp, UR_FRAME
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_udp_slot: the next send slot's buffer, for httpasm_quic_send to write a burst into (QD_SEND_ROOM octets); a full
; area is flushed first (ha_udp_flush always empties it), so there is always one.
;   In: rbx = worker (with QUIC). Out: rax = the buffer. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_udp_slot:function hidden (ha_udp_slot.end - ha_udp_slot)
align 16
ha_udp_slot:
    mov     rax, [rbx + worker.quic]
    cmp     dword [rax + quicw.tx_count], QD_SENDS
    jb      .free
    sub     rsp, 8                          ; aligned for the call
    call    ha_udp_flush
    add     rsp, 8
    mov     rax, [rbx + worker.quic]
.free:
    mov     ecx, [rax + quicw.tx_count]
    imul    rcx, rcx, QD_BUFFER
    mov     rax, [rax + quicw.tx]
    lea     rax, [rax + TX_BUFFERS + rcx]
    ret
.end:

; -----------------------------------------------------------------------------
; ha_udp_commit: the burst written into the slot ha_udp_slot gave becomes a message: its length, the address it goes
; to, and its cmsgs - UDP_SEGMENT with the datagram size when it holds more than one datagram (GSO), the ECN codepoint,
; and the source address when the path names one. (M4 step 11b) A worker with an AF_XDP socket offers the burst to it
; first (ha_xdp_commit: its datagrams into frames on the NIC's send ring); what that socket cannot take - a peer whose
; MAC it has not seen, no frame free, a datagram past a frame - becomes the message as before.
;   In: rbx = worker, rdi = the burst (httpasm_quic_burst: size, count, length, ecn, path), esi = its octets. Keeps
;   rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_udp_commit:function hidden (ha_udp_commit.end - ha_udp_commit)
align 16
ha_udp_commit:
    mov     r8, [rbx + worker.quic]
    cmp     qword [r8 + quicw.xsk], 0
    je      .message
    ; The burst's octets: the slot ha_udp_slot gave, at tx_count (not counted up: a burst the socket takes leaves
    ; the slot to the next burst). (Rare: tx_count above 0 here - a send pass in which a burst went to the kernel's
    ; socket before this one: a peer whose MAC the table lost to another peer of its slot, or a datagram past a frame.
    ; No test's pass mixes the two; mutation testing's U2 of step 11b, reading slot 0, passed every case for that.)
    mov     ecx, [r8 + quicw.tx_count]
    imul    rcx, rcx, QD_BUFFER
    mov     rdx, [r8 + quicw.tx]
    lea     rdx, [rdx + TX_BUFFERS + rcx]
    push    rdi                             ; the burst and its octets, kept for the message (two pushes and
    push    rsi                             ; the 8 below: rsp aligned for the call)
    sub     rsp, 8
    call    ha_xdp_commit
    add     rsp, 8
    pop     rsi
    pop     rdi
    test    eax, eax
    jnz     .message_again                  ; the kernel's: the message as before
    ret
.message_again:
    mov     r8, [rbx + worker.quic]
.message:
    mov     r9, [r8 + quicw.tx]
    mov     ecx, [r8 + quicw.tx_count]
    inc     dword [r8 + quicw.tx_count]
    imul    r10, rcx, MMSG_SIZE
    lea     r10, [r9 + TX_MSGS + r10]       ; the message
    mov     r11, [r10 + MMSG_IOV]
    mov     [r11 + 8], rsi                  ; iov_len: the burst's octets (esi's write cleared the upper half)
    mov     dword [r10 + MMSG_FLAGS], 0
    mov     rdx, [rdi + httpasm_quic_burst.path]
    ; The destination: the path's remote address as a sockaddr.
    mov     rax, [r10 + MMSG_NAME]
    movzx   ecx, word [rdx + httpasm_quic_path.remote + httpasm_address.port]
    xchg    cl, ch
    cmp     word [rdx + httpasm_quic_path.remote + httpasm_address.family], AF_INET6
    je      .to6
    mov     word [rax], AF_INET
    mov     [rax + 2], cx
    mov     ecx, [rdx + httpasm_quic_path.remote + httpasm_address.address]
    mov     [rax + 4], ecx
    mov     qword [rax + 8], 0
    mov     dword [r10 + MMSG_NAMELEN], 16
    jmp     .control
.to6:
    mov     word [rax], AF_INET6
    mov     [rax + 2], cx
    mov     dword [rax + 4], 0
    mov     rcx, [rdx + httpasm_quic_path.remote + httpasm_address.address]
    mov     [rax + 8], rcx
    mov     rcx, [rdx + httpasm_quic_path.remote + httpasm_address.address + 8]
    mov     [rax + 16], rcx
    mov     ecx, [rdx + httpasm_quic_path.remote + httpasm_address.scope_id]
    mov     [rax + 24], ecx
    mov     dword [r10 + MMSG_NAMELEN], SOCKADDR_IN6_SIZE
.control:
    ; The cmsgs, one after the other (each CMSG_SPACE: 16 + the data rounded up to 8).
    mov     r11, [r10 + MMSG_CONTROL]
    xor     ecx, ecx                        ; the control octets so far
    cmp     qword [rdi + httpasm_quic_burst.count], 1
    jbe     .no_segment
    ; Several datagrams: UDP_SEGMENT whatever QW_GSO_OFF says. With segmentation off qd_send gives a burst one
    ; datagram's room (QD_STREAMS_ROOM), so none comes here; were one to, a route that cannot segment refuses it
    ; with EIO and ha_udp_flush sends its datagrams one by one (split_send) - where the message without the cmsg
    ; would go as one datagram holding them all, which its peer cannot read (a short header's packet runs to its
    ; datagram's end). tests/native/faults.c's part 5 runs a route that cannot segment.
    mov     qword [r11], CMSG_DATA + 2      ; cmsg_len: CMSG_LEN(sizeof(u16))
    mov     dword [r11 + CMSG_LEVEL], SOL_UDP
    mov     dword [r11 + CMSG_TYPE], UDP_SEGMENT
    mov     eax, [rdi + httpasm_quic_burst.size]
    mov     [r11 + CMSG_DATA], ax
    mov     ecx, CMSG_DATA + 8
.no_segment:
    ; The ECN codepoint (an int, the TOS / traffic class octet's low two bits; the other six left 0).
    lea     r9, [r11 + rcx]
    mov     qword [r9], CMSG_DATA + 4
    mov     eax, [rdi + httpasm_quic_burst.ecn]
    and     eax, 3
    mov     [r9 + CMSG_DATA], eax
    cmp     word [rdx + httpasm_quic_path.remote + httpasm_address.family], AF_INET6
    je      .tclass
    mov     dword [r9 + CMSG_LEVEL], IPPROTO_IP
    mov     dword [r9 + CMSG_TYPE], IP_TOS
    jmp     .ecn_set
.tclass:
    mov     dword [r9 + CMSG_LEVEL], IPPROTO_IPV6
    mov     dword [r9 + CMSG_TYPE], IPV6_TCLASS
.ecn_set:
    add     ecx, CMSG_DATA + 8
    ; The source address, when the path names one of the same family (family 0: the kernel's route chooses).
    movzx   eax, word [rdx + httpasm_quic_path.local + httpasm_address.family]
    cmp     ax, [rdx + httpasm_quic_path.remote + httpasm_address.family]
    jne     .control_done
    lea     r9, [r11 + rcx]
    cmp     eax, AF_INET6
    je      .source6
    mov     qword [r9], CMSG_DATA + 12      ; CMSG_LEN(sizeof(struct in_pktinfo))
    mov     dword [r9 + CMSG_LEVEL], IPPROTO_IP
    mov     dword [r9 + CMSG_TYPE], IP_PKTINFO
    mov     dword [r9 + CMSG_DATA], 0       ; ipi_ifindex: any (the route's)
    mov     eax, [rdx + httpasm_quic_path.local + httpasm_address.address]
    mov     [r9 + CMSG_DATA + 4], eax       ; ipi_spec_dst: the source address
    mov     dword [r9 + CMSG_DATA + 8], 0
    add     ecx, CMSG_DATA + 16
    jmp     .control_done
.source6:
    mov     qword [r9], CMSG_DATA + 20      ; CMSG_LEN(sizeof(struct in6_pktinfo))
    mov     dword [r9 + CMSG_LEVEL], IPPROTO_IPV6
    mov     dword [r9 + CMSG_TYPE], IPV6_PKTINFO
    mov     rax, [rdx + httpasm_quic_path.local + httpasm_address.address]
    mov     [r9 + CMSG_DATA], rax
    mov     rax, [rdx + httpasm_quic_path.local + httpasm_address.address + 8]
    mov     [r9 + CMSG_DATA + 8], rax
    mov     eax, [rdx + httpasm_quic_path.local + httpasm_address.scope_id]
    mov     [r9 + CMSG_DATA + 16], eax      ; ipi6_ifindex: a link-local source's interface
    add     ecx, CMSG_DATA + 24
.control_done:
    mov     [r10 + MMSG_CONTROLLEN], rcx
    ; The message's segment size, kept in its spare msg_len (written by the kernel only after the send) for the
    ; split ha_udp_flush makes when GSO is off or refused.
    mov     eax, [rdi + httpasm_quic_burst.size]
    mov     [r10 + MMSG_LEN], eax
    ret
.end:

; -----------------------------------------------------------------------------
; ha_udp_flush: sends the send area's messages - one sendmmsg per run of one family, on that family's socket - and
; empties the area. A run the kernel takes in part is sent again from where it stopped; what a full socket buffer
; (EAGAIN, ENOBUFS) refuses is dropped, as a network drops what its queue cannot hold (QUIC's recovery sends it again:
; the pacer keeps bursts to what the path carries, so this is the rare case); EIO on a UDP_SEGMENT message (the route
; cannot segment) turns GSO off for the start and sends that message's datagrams one by one; (C5) EINVAL on one sends
; them one by one as well, and turns GSO off where the kernel does not know it (ha_udp_segments); EMSGSIZE (a datagram
; past the interface's MTU: a DPLPMTUD probe) drops the message alone.
;   In: rbx = worker (with QUIC). Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_udp_flush:function hidden (ha_udp_flush.end - ha_udp_flush)
align 16
ha_udp_flush:
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp                             ; five pushes: rsp aligned for the calls
    mov     r12, [rbx + worker.quic]
    mov     r13, [r12 + quicw.tx]
    xor     r14d, r14d                      ; the run's first message
.run:
    cmp     r14d, [r12 + quicw.tx_count]
    jae     .done
    ; The run: the messages from r14 whose destination's family is the first one's (r15d its end).
    imul    rax, r14, MMSG_SIZE
    mov     rax, [r13 + TX_MSGS + rax + MMSG_NAME]
    movzx   ebp, word [rax]                 ; the family
    lea     r15d, [r14 + 1]
.extend:
    cmp     r15d, [r12 + quicw.tx_count]
    jae     .send
    imul    rax, r15, MMSG_SIZE
    mov     rax, [r13 + TX_MSGS + rax + MMSG_NAME]
    cmp     [rax], bp
    jne     .send
    inc     r15d
    jmp     .extend
.send:
    mov     edi, [r12 + quicw.udp4]
    cmp     ebp, AF_INET6
    jne     .socket
    mov     edi, [r12 + quicw.udp6]
.socket:
    imul    rsi, r14, MMSG_SIZE
    lea     rsi, [r13 + TX_MSGS + rsi]
    mov     edx, r15d
    sub     edx, r14d
    xor     r10d, r10d
    mov     eax, SYS_sendmmsg
    syscall
    cmp     eax, -EINTR
    je      .send
    test    eax, eax
    jle     .failed
    ; (The jump back is a shortcut: .run would find the same run's rest - the same family from r14 to r15 - and send
    ; it; mutation testing's U9 of step 6b, equivalent.)
    add     r14d, eax                       ; sent: the rest of the run, if any, goes again
    cmp     r14d, r15d
    jb      .send
    jmp     .run
.failed:
    ; The first message of what remains was refused. EIO with a segment size: the route cannot take GSO - its
    ; datagrams one by one, and none of the start's later bursts segmented (qd_send). EINVAL with one: the same where
    ; the kernel does not know GSO; where it does, this train's datagrams one by one, each to be judged by itself, and
    ; the later bursts as before. EMSGSIZE and other refusals of one message: it alone is dropped. EAGAIN, ENOBUFS (the
    ; socket's buffer full): the rest of the run is dropped, the turn going on.
    cmp     eax, -EAGAIN
    je      .drop_run
    cmp     eax, -ENOBUFS
    je      .drop_run
    cmp     eax, -EIO
    je      .train
    cmp     eax, -EINVAL
    jne     .drop_one
.train:
    imul    rcx, r14, MMSG_SIZE
    lea     rcx, [r13 + TX_MSGS + rcx]
    mov     rdx, [rcx + MMSG_IOV]
    mov     edx, [rdx + 8]                  ; its octets
    cmp     edx, [rcx + MMSG_LEN]
    jbe     .drop_one                       ; one datagram: GSO was not the cause
    cmp     eax, -EIO
    je      .no_segments
    call    ha_udp_segments                 ; (edi: the socket that refused it, which the system call left there)
    test    eax, eax
    jnz     .split
.no_segments:
    or      dword [r12 + quicw.flags], QW_GSO_OFF
.split:
    mov     edi, ebp
    mov     esi, r14d
    call    split_send
.drop_one:
    inc     r14d
    cmp     r14d, r15d
    jb      .send
    jmp     .run
.drop_run:
    mov     r14d, r15d
    jmp     .run
.done:
    mov     dword [r12 + quicw.tx_count], 0
    ; (M4 step 11b) The frames this pass queued on the AF_XDP socket go out too (the kernel woken when it must), and
    ; the frames the NIC is done with come back (ha_xdp_flush: nothing without a socket).
    cmp     qword [r12 + quicw.xsk], 0
    je      .flushed
    call    ha_xdp_flush                    ; (rbx = worker; rsp aligned: five pushes)
.flushed:
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; split_send: one queued message sent again as its datagrams, one sendmsg each, without UDP_SEGMENT (its control
; rebuilt without that cmsg: the ECN and source cmsgs kept). Failures are not looked at: each datagram is QUIC's to
; lose.
;   In: r12 = the quicw, r13 = its send area, edi = the family, esi = the message's index. Keeps rbx, rbp, r12-r15.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
SS_MSG      equ 0       ; a msghdr (56) for one datagram
SS_IOV      equ 56      ; its iovec (16)
SS_FD       equ 72
SS_OFFSET   equ 76
SS_FRAME    equ 88      ; entered at 8 past 16: 88 more is 16-aligned (only system calls are made)

align 16
split_send:
    sub     rsp, SS_FRAME
    mov     ecx, [r12 + quicw.udp4]
    cmp     edi, AF_INET6
    jne     .fd
    mov     ecx, [r12 + quicw.udp6]
.fd:
    mov     [rsp + SS_FD], ecx
    imul    rsi, rsi, MMSG_SIZE
    lea     rsi, [r13 + TX_MSGS + rsi]      ; the queued message
    ; The datagrams' msghdr: the same name; the control without its first cmsg when that is UDP_SEGMENT's.
    mov     rax, [rsi + MMSG_NAME]
    mov     [rsp + SS_MSG + MMSG_NAME], rax
    mov     eax, [rsi + MMSG_NAMELEN]
    mov     [rsp + SS_MSG + MMSG_NAMELEN], eax
    lea     rax, [rsp + SS_IOV]
    mov     [rsp + SS_MSG + MMSG_IOV], rax
    mov     qword [rsp + SS_MSG + MMSG_IOVLEN], 1
    mov     rax, [rsi + MMSG_CONTROL]
    mov     rcx, [rsi + MMSG_CONTROLLEN]
    cmp     dword [rax + CMSG_TYPE], UDP_SEGMENT
    jne     .control
    cmp     dword [rax + CMSG_LEVEL], SOL_UDP
    jne     .control
    add     rax, CMSG_DATA + 8              ; past the segment's cmsg
    sub     rcx, CMSG_DATA + 8
.control:
    mov     [rsp + SS_MSG + MMSG_CONTROL], rax
    mov     [rsp + SS_MSG + MMSG_CONTROLLEN], rcx
    mov     dword [rsp + SS_MSG + MMSG_FLAGS], 0
    mov     dword [rsp + SS_OFFSET], 0
    mov     r8, [rsi + MMSG_IOV]
    mov     r9, [r8]                        ; the burst's octets
    mov     r10, [r8 + 8]                   ; its length
    mov     r11d, [rsi + MMSG_LEN]          ; the datagram size (ha_udp_commit kept it there)
.datagram:
    mov     eax, [rsp + SS_OFFSET]
    cmp     rax, r10
    jae     .out
    lea     rcx, [r9 + rax]
    mov     [rsp + SS_IOV], rcx
    mov     rcx, r10
    sub     rcx, rax
    cmp     rcx, r11
    jbe     .last
    mov     rcx, r11
.last:
    mov     [rsp + SS_IOV + 8], rcx
    add     [rsp + SS_OFFSET], ecx
    push    r9
    push    r10
    push    r11
    mov     edi, [rsp + 24 + SS_FD]
    lea     rsi, [rsp + 24 + SS_MSG]
    xor     edx, edx
    mov     eax, SYS_sendmsg
    syscall
    pop     r11
    pop     r10
    pop     r9
    jmp     .datagram
.out:
    add     rsp, SS_FRAME
    ret
