; =============================================================================
; xdp.asm - AF_XDP's datapath (M4 step 11b; docs/DESIGN.md, M4 step 11): a server's QUIC datagrams read from and
; written to the NIC's own rings, past the kernel's IP and UDP layers - opt-in (httpasm_server_options.xdp_ifindex),
; for NICs whose drivers have AF_XDP zero-copy; the owner's pick of 2026-12-10, "All, for zero-copy NICs".
;
; The parts, made at each start once every UDP socket is bound (ha_xdp_start), gone at the stop (ha_xdp_stop):
;   - the XDP program (net/xdp_program.asm's bytecode, httpasm_xdp_program) loaded and attached to the interface
;     through a BPF link, in native (driver) mode: it hands the frames of the server's UDP port that
;     httpasm_xdp_frame_parse could take to the AF_XDP socket of the receive queue they came on, everything else to
;     the kernel. The link is the attachment: its close detaches the program, so a server that dies leaves nothing
;     attached (the kernel closes its descriptors).
;   - the XSKMAP the program redirects through: queue q -> worker q's socket.
;   - an AF_XDP socket for each worker on the queue of its index, up to the NIC's queues (ETHTOOL_GCHANNELS: the
;     queues both directions have); a worker past them has none, and takes no connection of the interface's (a
;     connection is the worker's whose queue its Initial came on: QD_XSK_BIT) - only the kernel's datagrams: other
;     interfaces', and those of a NIC's queues past the workers', which the program leaves to the kernel (a queue
;     past the map's entries: bpf_redirect_map's XDP_PASS). So the datapath is whole when the NIC has as many queues
;     as the server has workers (ethtool -L <dev> combined <workers>).
;     Each with its UMEM (struc xsk: XSK_RX_FRAMES frames for receiving, XSK_TX_FRAMES for sending, XSK_FRAME octets
;     each) and four rings of XSK_RING entries, bound with XDP_ZEROCOPY - a driver without zero-copy is refused
;     (EOPNOTSUPP: copy mode measured 5.5 times the kernel UDP's CPU an octet on sends, step 11's record) unless
;     HTTPASM_SERVER_XDP_COPY allows copy mode (the tests' veth pairs and virtio-net have no zero-copy).
;   - the neighbour table, the server's: the MAC each peer's frames came from - the peer's, or its last router's -
;     by the peer's address, written by the worker that received the frame and read by the one that answers. The
;     two are one worker while the flow keeps its 4-tuple (an Initial off a socket's ring starts its connection at
;     that socket's worker, QD_XSK_BIT, and the NIC's hash keeps the flow on its queue); a peer that moves - a NAT's
;     rebinding, a migration - lands on whichever queue the hash picks for its new 4-tuple, the QUIC driver hands
;     those datagrams to the connection's owner, copied (xsk.handed counts them), and the owner answers to the MAC
;     the other worker learnt. A seqlock per entry: a writer claims
;     it (an odd sequence, by lock cmpxchg; a claim lost to another writer just skips the update: the next frame
;     teaches it), stores, and releases it (the next even sequence); a reader takes the entry only when the
;     sequence it saw before and after is the same and even. x86's store and load orders are the fences.
;
; Receiving (ha_xdp_receive, on the socket's readiness - epoll's or io_uring's poll, as the UDP sockets'): each frame
; of the receive ring, XSK_BUDGET a readiness, read by httpasm_xdp_frame_parse and held to the kernel's rule for its
; destination MAC (the interface's own or a group address; another station's is refused); a frame it takes teaches the
; neighbour table its peer's MAC and goes to the QUIC driver (ha_qd_datagram) as a datagram of the path it names -
; IPv6's local scope the interface and the remote's too when link-local, as the kernel's IPV6_PKTINFO and
; sin6_scope_id name them, so a connection that sees datagrams come both ways sees one path - and every frame goes
; back to the fill ring after (the driver keeps nothing of it: what it keeps, it copies). A frame the parser refuses
; is dropped, as the kernel drops it.
;
; Sending (ha_xdp_commit, from udp.asm's ha_udp_commit; ha_xdp_flush from ha_udp_flush, which the driver's send pass
; now calls when quicw.xsk_pending says frames wait): each datagram of a burst copied into a free frame of the send
; half after its headers' room, the headers written by httpasm_xdp_frame_build (both checksums, the ECN mark, IPv6's
; flow label), the frame queued on the send ring; the flush wakes the kernel when the send ring's flags ask
; (XDP_RING_NEED_WAKEUP - set by the kernel when it makes the ring, cleared only by a zero-copy driver that polls the
; ring itself, so copy mode, whose sends happen in that call, 32 a call, is woken at every flush) and takes back the
; frames the NIC is done with from the completion ring. A burst the socket cannot take - no MAC known for the peer yet, too few frames free, a
; datagram larger than a frame, a path whose local address is unknown - is the kernel's UDP socket's, as before.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

extern ha_qd_datagram                       ; quic_driver.asm: (rbx = worker, rdi = datagram, esi = size, rdx = path, ecx = ecn)

XS_SYS_MMAP         equ 9
XS_SYS_MUNMAP       equ 11
XS_SYS_IOCTL        equ 16
XS_SYS_GETSOCKOPT   equ 55
XS_SYS_BPF          equ 321
XS_SYS_NANOSLEEP    equ 35
XS_EOPNOTSUPP       equ 95
XS_EBUSY            equ 16
XO_BUSY_TRIES       equ 1000        ; a bind's tries while its queue answers EBUSY, 1 ms apart (xo_bind says why)
AF_XDP              equ 44
SOCK_RAW            equ 3
SOL_XDP             equ 283
XDP_MMAP_OFFSETS    equ 1           ; getsockopt: struct xdp_mmap_offsets (128 octets with the flags: Linux 5.4)
XDP_RX_RING         equ 2           ; setsockopt: the rings' entries
XDP_TX_RING         equ 3
XDP_UMEM_REG        equ 4           ; struct xdp_umem_reg (32 octets)
XDP_UMEM_FILL_RING  equ 5
XDP_UMEM_COMPLETION_RING equ 6
XDP_COPY            equ 2           ; sockaddr_xdp's flags
XDP_ZEROCOPY        equ 4
XDP_USE_NEED_WAKEUP equ 8
XDP_RING_NEED_WAKEUP equ 1          ; a ring's flags: the kernel waits to be woken
XDP_PGOFF_RX_RING   equ 0           ; the rings' mmap offsets
XDP_PGOFF_TX_RING   equ 0x80000000
XDP_UMEM_PGOFF_FILL_RING equ 0x100000000
XDP_UMEM_PGOFF_COMPLETION_RING equ 0x180000000
XS_PROT_RW          equ 3           ; PROT_READ | PROT_WRITE
XS_MAP_SHARED       equ 1
XS_MAP_PRIVATE_ANON equ 0x22        ; MAP_PRIVATE | MAP_ANONYMOUS
XS_MAP_POPULATE     equ 0x8000
BPF_MAP_CREATE      equ 0           ; bpf()'s commands
BPF_MAP_UPDATE_ELEM equ 2
BPF_PROG_LOAD       equ 5
BPF_LINK_CREATE     equ 28
BPF_MAP_TYPE_XSKMAP equ 17
BPF_PROG_TYPE_XDP   equ 6
BPF_XDP             equ 37          ; the attach type
XDP_FLAGS_DRV_MODE  equ 4           ; native XDP, in the driver (zero-copy needs it)
XS_ATTR_SIZE        equ 128         ; the union bpf_attr given: zeroed past the fields a command reads
SIOCGIFNAME         equ 0x8910
SIOCGIFHWADDR       equ 0x8927
SIOCETHTOOL         equ 0x8946
ETHTOOL_GCHANNELS   equ 0x3c
ARPHRD_ETHER        equ 1
XSK_BUDGET          equ 64          ; frames one readiness takes before the turn goes on (as the UDP sockets' budget)
XSK_KICKS           equ XSK_RING / 32 + 2   ; copy mode's send calls a flush makes at most (32 frames a call)
XDP_NEIGH_SLOTS     equ 4096        ; the neighbour table's entries (a power of two)
XDP_NEIGH_SHIFT     equ 52          ; 64 - log2(XDP_NEIGH_SLOTS): a multiplicative hash's top bits
XDP_NEIGH_MULTIPLY  equ 0x9E3779B97F4A7C15

; A neighbour: a peer's address and the MAC its frames came from (32 octets, the table's stride).
struc xneigh
    .seq:               resd 1      ; even: stable; odd: being written
    .family:            resw 1      ; 2, 10; 0: empty
    .pad:               resw 1
    .address:           resb 16     ; the peer's address as a path holds it (IPv4's in the first four, the rest 0)
    .mac:               resb 6
    .pad2:              resw 1
endstruc
    times -(xneigh_size != 32) db 0

section .text

; -----------------------------------------------------------------------------
; ha_xdp_start: (M4 step 11b) this start's AF_XDP parts on server.xdp_ifindex (the file's header): the interface's name,
; MAC and queues; the neighbour table; the XSKMAP; the program; each worker's socket and its map entry; the link,
; last - frames reach the sockets only once every socket is in the map. Called by httpasm_server_start once every UDP
; socket is bound (the port is final) and before any worker runs; server.asm watches the sockets after it.
;   In: rdi = server (xdp_ifindex set). Out: eax = 0, or -errno - ENODEV (no such interface), EOPNOTSUPP (not
;   Ethernet; no zero-copy without HTTPASM_SERVER_XDP_COPY; no native XDP), EPERM (privileges), EAFNOSUPPORT (a kernel
;   without AF_XDP), EBUSY (a queue another AF_XDP socket held past xo_bind's second of tries, or the interface has an
;   XDP program already), ENOMEM - with every part made so far undone (ha_xdp_stop). Keeps rbx, rbp, r12-r15. Clobbers
;   the caller-saved registers.
; -----------------------------------------------------------------------------
XS_IFREQ            equ 0       ; struct ifreq (40)
XS_CHANNELS         equ 40      ; struct ethtool_channels (36)
XS_ATTR             equ 80      ; union bpf_attr (XS_ATTR_SIZE)
XS_PROGRAM          equ XS_ATTR + XS_ATTR_SIZE     ; the program (HTTPASM_XDP_PROGRAM_LENGTH x 8)
XS_KEY              equ XS_PROGRAM + HTTPASM_XDP_PROGRAM_LENGTH * 8
XS_VALUE            equ XS_KEY + 4
XS_SOCK             equ XS_VALUE + 4
XS_ERROR            equ XS_SOCK + 4
XS_FRAME            equ (XS_ERROR + 4 + 15) / 16 * 16 + 8   ; six pushes and this: rsp aligned for the calls

; XS_ZERO_ATTR: the bpf_attr in the frame zeroed (the kernel refuses an attr whose octets past what the command reads
; are not 0). Clobbers rax, rcx, rdi.
%macro XS_ZERO_ATTR 0
    lea     rdi, [rsp + XS_ATTR]
    xor     eax, eax
    mov     ecx, XS_ATTR_SIZE / 8
    rep     stosq
%endmacro

; XS_BPF command: bpf(command, the frame's attr, XS_ATTR_SIZE). Out: eax = the answer (a descriptor, 0, or -errno).
; Clobbers rax, rcx, rdx, rsi, rdi, r11.
%macro XS_BPF 1
    mov     edi, %1
    lea     rsi, [rsp + XS_ATTR]
    mov     edx, XS_ATTR_SIZE
    mov     eax, XS_SYS_BPF
    syscall
%endmacro

global ha_xdp_start:function hidden (ha_xdp_start.end - ha_xdp_start)
align 16
ha_xdp_start:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, XS_FRAME
    mov     rbx, rdi
    ; The interface, through a datagram socket of its own (the ioctls need one): its name (the ioctls go by it), its
    ; MAC (every frame's source; Ethernet only: the frames are Ethernet II), its queues.
    mov     edi, AF_INET
    mov     esi, SOCK_DGRAM | SOCK_CLOEXEC
    xor     edx, edx
    mov     eax, SYS_socket
    syscall
    test    eax, eax
    js      .out                            ; nothing made yet
    mov     [rsp + XS_SOCK], eax
    lea     rdi, [rsp + XS_IFREQ]           ; the ifreq and the channels' record zeroed (80 octets)
    xor     eax, eax
    mov     ecx, 10
    rep     stosq
    mov     eax, [rbx + server.xdp_ifindex]
    mov     [rsp + XS_IFREQ + 16], eax      ; ifr_ifindex
    mov     edi, [rsp + XS_SOCK]
    mov     esi, SIOCGIFNAME
    lea     rdx, [rsp + XS_IFREQ]
    mov     eax, XS_SYS_IOCTL
    syscall
    test    eax, eax
    js      .close_socket                   ; ENODEV: no such interface
    mov     edi, [rsp + XS_SOCK]
    mov     esi, SIOCGIFHWADDR
    lea     rdx, [rsp + XS_IFREQ]
    mov     eax, XS_SYS_IOCTL
    syscall
    test    eax, eax
    js      .close_socket
    mov     eax, -XS_EOPNOTSUPP
    cmp     word [rsp + XS_IFREQ + 16], ARPHRD_ETHER
    jne     .close_socket                   ; not Ethernet: no frame of ours fits it
    mov     eax, [rsp + XS_IFREQ + 18]      ; the MAC: sa_data's first six octets
    mov     [rbx + server.xdp_mac], eax
    movzx   eax, word [rsp + XS_IFREQ + 22]
    mov     [rbx + server.xdp_mac + 4], ax
    ; The queues a socket can bind to: those both directions have - rx_count + combined_count against tx_count +
    ; combined_count (ethtool_channels: cmd, max_rx, max_tx, max_other, max_combined, rx_count, tx_count,
    ; other_count, combined_count). A device without ETHTOOL_GCHANNELS has one.
    mov     dword [rsp + XS_CHANNELS], ETHTOOL_GCHANNELS
    lea     rax, [rsp + XS_CHANNELS]
    mov     [rsp + XS_IFREQ + 16], rax      ; ifr_data (the name stays from SIOCGIFNAME)
    mov     edi, [rsp + XS_SOCK]
    mov     esi, SIOCETHTOOL
    lea     rdx, [rsp + XS_IFREQ]
    mov     eax, XS_SYS_IOCTL
    syscall
    mov     r12d, 1
    test    eax, eax
    js      .queues
    ; (The combined count added to each: a NIC's driver - mlx5, ice - reports its queues as combined channels alone;
    ; veth reports receive and send counts, tun none, so no test's device has a combined channel in use - mutation
    ; testing's X2 of step 11b, dropping the receive side's add, passed every case: rare, a real NIC's report.)
    mov     eax, [rsp + XS_CHANNELS + 20]
    add     eax, [rsp + XS_CHANNELS + 32]
    mov     ecx, [rsp + XS_CHANNELS + 24]
    add     ecx, [rsp + XS_CHANNELS + 32]
    cmp     eax, ecx
    cmova   eax, ecx
    test    eax, eax
    jz      .queues                         ; (a count of 0 is a device's misreport: one queue)
    mov     r12d, eax
.queues:
    mov     eax, [rbx + server.worker_count]
    cmp     r12d, eax
    cmova   r12d, eax                       ; a socket per worker at most
    mov     [rbx + server.xdp_queues], r12d
    mov     edi, [rsp + XS_SOCK]
    mov     eax, SYS_close
    syscall
    ; AF_XDP itself, before anything it needs is made (and after the interface's checks, which need no privilege): a
    ; kernel built without it answers EAFNOSUPPORT here - the XSKMAP below, a map type such a kernel does not know,
    ; would answer only EINVAL (found on WSL2's 5.15, CONFIG_XDP_SOCKETS unset); a caller without CAP_NET_RAW, EPERM.
    ; The probe's socket is closed at once: each worker opens its own.
    mov     edi, AF_XDP
    mov     esi, SOCK_RAW | SOCK_CLOEXEC
    xor     edx, edx
    mov     eax, SYS_socket
    syscall
    test    eax, eax
    js      .failed                         ; (nothing of AF_XDP made: ha_xdp_stop finds nothing to undo)
    mov     edi, eax
    mov     eax, SYS_close
    syscall
    ; The neighbour table.
    mov     edi, XDP_NEIGH_SLOTS
    mov     esi, xneigh_size
    call    calloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [rbx + server.xdp_neigh], rax
    ; The map: queue -> its worker's socket.
    XS_ZERO_ATTR
    mov     dword [rsp + XS_ATTR], BPF_MAP_TYPE_XSKMAP
    mov     dword [rsp + XS_ATTR + 4], 4    ; key_size
    mov     dword [rsp + XS_ATTR + 8], 4    ; value_size
    mov     [rsp + XS_ATTR + 12], r12d      ; max_entries
    XS_BPF  BPF_MAP_CREATE
    test    eax, eax
    js      .failed
    mov     [rbx + server.xdp_map], eax
    ; The program, for this start's port, addresses and map (its octets name the descriptor: this process's, for this
    ; load): each family's address when this start listens on it (create refused an unspecified one), else none - 0
    ; and NULL, the unspecified addresses no frame the parser takes is sent to - so the program keeps from the
    ; datapath every datagram the server's own sockets would not have been given.
    mov     edi, [rbx + server.port]
    xor     esi, esi
    test    dword [rbx + server.listening], HTTPASM_SERVER_IPV4
    jz      .no_ipv4
    mov     esi, [rbx + server.address4]
.no_ipv4:
    xor     edx, edx
    test    dword [rbx + server.listening], HTTPASM_SERVER_IPV6
    jz      .no_ipv6
    lea     rdx, [rbx + server.address6]
.no_ipv6:
    mov     ecx, [rbx + server.xdp_map]
    lea     r8, [rsp + XS_PROGRAM]
    call    httpasm_xdp_program
    XS_ZERO_ATTR
    mov     dword [rsp + XS_ATTR], BPF_PROG_TYPE_XDP
    mov     dword [rsp + XS_ATTR + 4], HTTPASM_XDP_PROGRAM_LENGTH   ; insn_cnt
    lea     rax, [rsp + XS_PROGRAM]
    mov     [rsp + XS_ATTR + 8], rax        ; insns
    lea     rax, [rel xdp_license]
    mov     [rsp + XS_ATTR + 16], rax       ; license (bpf_redirect_map is not GPL-only: the project's license loads it)
    mov     rax, [rel xdp_name]
    mov     [rsp + XS_ATTR + 48], rax       ; prog_name, as bpftool lists it
    mov     eax, [rel xdp_name + 8]
    mov     [rsp + XS_ATTR + 56], eax
    ; The type the link attaches it as, named as libbpf names an "xdp" program's. (Mutation testing's X10 of step 11b,
    ; leaving it 0: equivalent - for an XDP program the kernel refuses only devmap's and cpumap's types at a device's
    ; attach, and checks nothing else of it.)
    mov     dword [rsp + XS_ATTR + 68], BPF_XDP     ; expected_attach_type
    XS_BPF  BPF_PROG_LOAD
    test    eax, eax
    js      .failed                         ; EPERM (no CAP_BPF), EINVAL (the verifier: never with this program)
    mov     [rbx + server.xdp_prog], eax
    ; Each worker's socket on the queue of its index, and its entry in the map.
    xor     r13d, r13d
.socket:
    cmp     r13d, r12d
    jae     .attach
    imul    r14, r13, worker_size
    add     r14, [rbx + server.workers]
    mov     rdi, rbx
    mov     rsi, r14
    mov     edx, r13d
    call    xsk_open
    test    eax, eax
    js      .failed
    mov     rax, [r14 + worker.quic]
    mov     rax, [rax + quicw.xsk]
    mov     eax, [rax + xsk.fd]
    mov     [rsp + XS_VALUE], eax
    mov     [rsp + XS_KEY], r13d
    XS_ZERO_ATTR
    mov     eax, [rbx + server.xdp_map]
    mov     [rsp + XS_ATTR], eax            ; map_fd
    lea     rax, [rsp + XS_KEY]
    mov     [rsp + XS_ATTR + 8], rax        ; key
    lea     rax, [rsp + XS_VALUE]
    mov     [rsp + XS_ATTR + 16], rax       ; value (flags 0: BPF_ANY)
    XS_BPF  BPF_MAP_UPDATE_ELEM
    test    eax, eax
    js      .failed
    inc     r13d
    jmp     .socket
.attach:
    ; The program on the interface, in the driver, through a link: its close detaches it.
    XS_ZERO_ATTR
    mov     eax, [rbx + server.xdp_prog]
    mov     [rsp + XS_ATTR], eax            ; prog_fd
    mov     eax, [rbx + server.xdp_ifindex]
    mov     [rsp + XS_ATTR + 4], eax        ; target_ifindex
    mov     dword [rsp + XS_ATTR + 8], BPF_XDP
    mov     dword [rsp + XS_ATTR + 12], XDP_FLAGS_DRV_MODE
    XS_BPF  BPF_LINK_CREATE
    test    eax, eax
    js      .failed                         ; EBUSY: another program; EOPNOTSUPP: no native XDP
    mov     [rbx + server.xdp_link], eax
    xor     eax, eax
    jmp     .out
.close_socket:
    mov     [rsp + XS_ERROR], eax
    mov     edi, [rsp + XS_SOCK]
    mov     eax, SYS_close
    syscall
    mov     eax, [rsp + XS_ERROR]
    jmp     .out                            ; nothing else made yet
.no_memory:
    mov     eax, -ENOMEM
.failed:
    mov     [rsp + XS_ERROR], eax
    mov     rdi, rbx
    call    ha_xdp_stop                     ; whatever was made, undone
    mov     eax, [rsp + XS_ERROR]
.out:
    add     rsp, XS_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; xsk_open: one worker's AF_XDP socket on its queue: the record (struc xsk, in quicw.xsk from the start, so that
; ha_xdp_stop undoes a half-made one), the socket, its UMEM registered, its four rings sized and mapped, every receive
; frame on the fill ring, every send frame free, then the bind - XDP_ZEROCOPY, or (only under HTTPASM_SERVER_XDP_COPY,
; when the driver refuses zero-copy) XDP_COPY.
;   In: rdi = server, rsi = worker, edx = the queue. Out: eax = 0, or -errno (EAFNOSUPPORT, EPERM, ENOMEM, EINVAL
;   (a queue past the device's), EOPNOTSUPP (no zero-copy, no copy allowed; an old kernel's offsets), EBUSY (the queue
;   held by another socket past xo_bind's second of tries)). Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
XO_REG              equ 0       ; struct xdp_umem_reg (32)
XO_OFFSETS          equ 32      ; struct xdp_mmap_offsets: rx, tx, fr, cr - each producer, consumer, desc, flags (128)
XO_ADDR             equ 160     ; struct sockaddr_xdp (16)
XO_INT              equ 176     ; an option's int
XO_LENGTH           equ 180     ; getsockopt's socklen_t
XO_FRAME            equ 184     ; four pushes and this (8 off 16): rsp aligned for the calls

align 16
xsk_open:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, XO_FRAME
    mov     r12, rdi                        ; the server
    mov     r13, rsi                        ; the worker
    mov     r14d, edx                       ; the queue
    mov     edi, 1
    mov     esi, xsk_size
    call    calloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     rbx, rax
    mov     dword [rbx + xsk.fd], -1        ; (calloc's 0 is a descriptor)
    mov     rax, [r13 + worker.quic]
    mov     [rax + quicw.xsk], rbx
    mov     edi, AF_XDP
    mov     esi, SOCK_RAW | SOCK_CLOEXEC
    xor     edx, edx
    mov     eax, SYS_socket
    syscall
    test    eax, eax
    js      .out                            ; EAFNOSUPPORT: no AF_XDP in the kernel; EPERM: no CAP_NET_RAW
    mov     [rbx + xsk.fd], eax
    ; The UMEM: anonymous, populated (the kernel pins it at the registration anyway).
    xor     edi, edi
    mov     esi, XSK_UMEM
    mov     edx, XS_PROT_RW
    mov     r10d, XS_MAP_PRIVATE_ANON | XS_MAP_POPULATE
    mov     r8, -1
    xor     r9d, r9d
    mov     eax, XS_SYS_MMAP
    syscall
    cmp     rax, -4096
    ja      .out                            ; -errno (mmap's answers past -4096 are errors)
    mov     [rbx + xsk.umem], rax
    mov     [rsp + XO_REG], rax             ; addr
    mov     qword [rsp + XO_REG + 8], XSK_UMEM      ; len
    mov     dword [rsp + XO_REG + 16], XSK_FRAME    ; chunk_size
    mov     qword [rsp + XO_REG + 20], 0    ; headroom 0, flags 0 (aligned chunks)
    mov     dword [rsp + XO_REG + 28], 0    ; tx_metadata_len (Linux 6.8; 0 on any)
    mov     esi, XDP_UMEM_REG
    lea     r10, [rsp + XO_REG]
    mov     r8d, 32
    call    xo_setsockopt
    test    eax, eax
    js      .out                            ; ENOMEM, EPERM: locked memory past RLIMIT_MEMLOCK
    ; The rings' sizes: every ring XSK_RING entries.
    mov     dword [rsp + XO_INT], XSK_RING
    mov     esi, XDP_UMEM_FILL_RING
    lea     r10, [rsp + XO_INT]
    mov     r8d, 4
    call    xo_setsockopt
    test    eax, eax
    js      .out
    mov     esi, XDP_UMEM_COMPLETION_RING
    lea     r10, [rsp + XO_INT]
    mov     r8d, 4
    call    xo_setsockopt
    test    eax, eax
    js      .out
    mov     esi, XDP_RX_RING
    lea     r10, [rsp + XO_INT]
    mov     r8d, 4
    call    xo_setsockopt
    test    eax, eax
    js      .out
    mov     esi, XDP_TX_RING
    lea     r10, [rsp + XO_INT]
    mov     r8d, 4
    call    xo_setsockopt
    test    eax, eax
    js      .out
    ; Where each ring's parts lie in its mapping (with the flags words: Linux 5.4's 128 octets).
    mov     dword [rsp + XO_LENGTH], 128
    mov     edi, [rbx + xsk.fd]
    mov     esi, SOL_XDP
    mov     edx, XDP_MMAP_OFFSETS
    lea     r10, [rsp + XO_OFFSETS]
    lea     r8, [rsp + XO_LENGTH]
    mov     eax, XS_SYS_GETSOCKOPT
    syscall
    test    eax, eax
    js      .out
    mov     eax, -XS_EOPNOTSUPP
    cmp     dword [rsp + XO_LENGTH], 128
    jne     .out                            ; a kernel without the rings' flags (need_wakeup): before 5.4
    ; The rings mapped: receive and send hold xdp_desc records (16 octets), fill and completion addresses (8).
    lea     rsi, [rbx + xsk.rx]
    mov     rdx, XDP_PGOFF_RX_RING
    lea     rcx, [rsp + XO_OFFSETS]
    mov     r8d, 16
    call    xring_map
    test    eax, eax
    js      .out
    lea     rsi, [rbx + xsk.tx]
    mov     rdx, XDP_PGOFF_TX_RING
    lea     rcx, [rsp + XO_OFFSETS + 32]
    mov     r8d, 16
    call    xring_map
    test    eax, eax
    js      .out
    lea     rsi, [rbx + xsk.fill]
    mov     rdx, XDP_UMEM_PGOFF_FILL_RING
    lea     rcx, [rsp + XO_OFFSETS + 64]
    mov     r8d, 8
    call    xring_map
    test    eax, eax
    js      .out
    lea     rsi, [rbx + xsk.comp]
    mov     rdx, XDP_UMEM_PGOFF_COMPLETION_RING
    lea     rcx, [rsp + XO_OFFSETS + 96]
    mov     r8d, 8
    call    xring_map
    test    eax, eax
    js      .out
    ; Every receive frame on the fill ring (the frames' chunks from 0, XSK_FRAME apart), published at once.
    mov     rdi, [rbx + xsk.fill + xring.descs]
    xor     eax, eax
    xor     ecx, ecx
.fill:
    mov     [rdi + rcx * 8], rax
    add     rax, XSK_FRAME
    inc     ecx
    cmp     ecx, XSK_RX_FRAMES
    jb      .fill
    mov     dword [rbx + xsk.fill + xring.cached], XSK_RX_FRAMES
    mov     rax, [rbx + xsk.fill + xring.producer]
    mov     dword [rax], XSK_RX_FRAMES
    ; Every send frame free (the chunks after the receive half's).
    mov     rax, XSK_RX_FRAMES * XSK_FRAME
    xor     ecx, ecx
.free:
    mov     [rbx + xsk.free + rcx * 8], rax
    add     rax, XSK_FRAME
    inc     ecx
    cmp     ecx, XSK_TX_FRAMES
    jb      .free
    mov     dword [rbx + xsk.free_count], XSK_TX_FRAMES
    ; The bind: zero-copy; copy mode only where the options allow it and the driver refused zero-copy.
    mov     edx, XDP_ZEROCOPY | XDP_USE_NEED_WAKEUP
    call    xo_bind                         ; (rbx = xsk, r12 = server, r14d = queue)
    cmp     eax, -XS_EOPNOTSUPP
    jne     .out                            ; bound (0), or another error
    test    dword [r12 + server.flags], HTTPASM_SERVER_XDP_COPY
    jz      .out                            ; no zero-copy, and none other allowed
    mov     edx, XDP_COPY | XDP_USE_NEED_WAKEUP
    call    xo_bind
    test    eax, eax
    js      .out
    mov     dword [r12 + server.xdp_copy], 1
    xor     eax, eax
    jmp     .out
.no_memory:
    mov     eax, -ENOMEM
.out:
    add     rsp, XO_FRAME
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; xo_setsockopt: setsockopt(the socket in rbx's xsk, SOL_XDP, esi, r10, r8d) from xsk_open's frame. Out: eax = 0 or
; -errno. Clobbers rax, rcx, rdx, rdi, r11.
align 16
xo_setsockopt:
    mov     edi, [rbx + xsk.fd]
    mov     edx, esi
    mov     esi, SOL_XDP
    mov     eax, SYS_setsockopt
    syscall
    ret

; xo_bind: the socket in rbx's xsk bound to r12's interface, queue r14d, with flags edx. A queue that answers EBUSY is
; tried again, every millisecond, XO_BUSY_TRIES times: a socket closed a moment ago - this server's own, by the stop
; before a start - leaves its queue only in the kernel's deferred work (its buffer pool's release, xp_release_deferred,
; a workqueue that takes the RTNL), so a start right after a stop can meet the queue still held. Found by the restart
; test: the NIC's queues could not be cut right after a stop, for "existing zerocopy AF_XDP sockets". So too a server
; started while another still holds the interface takes it over when that one stops within the second (a blue-green
; restart: the new process up before the old one's stop); a queue another live socket keeps holding stays EBUSY, and
; the start then fails with it, a second later. Out: eax = 0 or -errno. Clobbers rax, rcx, rdx, rsi, rdi, r8, r11.
align 16
xo_bind:
    sub     rsp, 40                         ; the sockaddr_xdp (16) and a timespec (16); nothing is called
    mov     word [rsp], AF_XDP
    mov     [rsp + 2], dx                   ; sxdp_flags
    mov     eax, [r12 + server.xdp_ifindex]
    mov     [rsp + 4], eax
    mov     [rsp + 8], r14d                 ; sxdp_queue_id
    mov     dword [rsp + 12], 0             ; sxdp_shared_umem_fd: none
    mov     qword [rsp + 16], 0             ; the wait between tries: 1 ms
    mov     qword [rsp + 24], 1000000
    mov     r8d, XO_BUSY_TRIES              ; (a syscall keeps r8)
.try:
    mov     edi, [rbx + xsk.fd]
    mov     rsi, rsp
    mov     edx, 16
    mov     eax, SYS_bind
    syscall
    cmp     eax, -XS_EBUSY
    jne     .out                            ; bound, or another refusal
    dec     r8d
    jz      .out                            ; still held: another socket's (EBUSY answered)
    lea     rdi, [rsp + 16]
    xor     esi, esi
    mov     eax, XS_SYS_NANOSLEEP           ; (a signal cuts the wait short: the next try comes sooner, no harm)
    syscall
    jmp     .try
.out:
    add     rsp, 40
    ret

; xring_map: one ring of the socket in rbx's xsk mapped and its parts recorded: mmap(XSK_RING descriptors past
; the offsets' desc, shared, populated, at the ring's page offset), then the producer, consumer, descriptors and flags
; at the offsets the kernel gave (struct xdp_ring_offset: producer, consumer, desc, flags, each a u64).
;   In: rsi = the xring, rdx = the page offset, rcx = its xdp_ring_offset, r8d = a descriptor's octets. Out: eax = 0
;   or -errno. Clobbers rax, rcx, rdx, rsi, rdi, r8-r11.
align 16
xring_map:
    push    r12                             ; the xring
    push    r13                             ; the offsets (rcx does not survive a syscall)
    sub     rsp, 8
    mov     r12, rsi
    mov     r13, rcx
    imul    esi, r8d, XSK_RING
    add     rsi, [r13 + 16]                 ; the mapping's octets: the descriptors' end
    mov     [r12 + xring.map_size], rsi
    mov     r8d, [rbx + xsk.fd]
    mov     r9, rdx
    xor     edi, edi
    mov     edx, XS_PROT_RW
    mov     r10d, XS_MAP_SHARED | XS_MAP_POPULATE
    mov     eax, XS_SYS_MMAP
    syscall
    cmp     rax, -4096
    ja      .out
    mov     [r12 + xring.map], rax
    mov     rcx, [r13]
    add     rcx, rax
    mov     [r12 + xring.producer], rcx
    mov     rcx, [r13 + 8]
    add     rcx, rax
    mov     [r12 + xring.consumer], rcx
    mov     rcx, [r13 + 16]
    add     rcx, rax
    mov     [r12 + xring.descs], rcx
    mov     rcx, [r13 + 24]
    add     rcx, rax
    mov     [r12 + xring.flags], rcx
    xor     eax, eax
.out:
    add     rsp, 8
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ha_xdp_stop: (M4 step 11b) every AF_XDP part the server holds undone, the link first (the program detached: frames
; go to the kernel's UDP sockets again), then each worker's socket (closed, its rings and UMEM unmapped, its record
; freed), the map, the program, the neighbour table. Whatever was not made is skipped, so it undoes a start that
; failed half way as well as a whole one, and a second call does nothing. Called when no worker runs: by
; ha_xdp_start's failure, httpasm_server_start's, and httpasm_server_stop after the workers are closed.
;   In: rdi = server. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_xdp_stop:function hidden (ha_xdp_stop.end - ha_xdp_stop)
align 16
ha_xdp_stop:
    push    rbx
    push    r12
    push    r13
    mov     rbx, rdi
    lea     rdi, [rbx + server.xdp_link]
    call    xs_close_fd
    xor     r12d, r12d
.worker:
    cmp     r12d, [rbx + server.worker_count]
    jae     .shared
    imul    rax, r12, worker_size
    add     rax, [rbx + server.workers]
    mov     rax, [rax + worker.quic]
    test    rax, rax
    jz      .next
    mov     r13, [rax + quicw.xsk]
    test    r13, r13
    jz      .next
    mov     qword [rax + quicw.xsk], 0
    mov     dword [rax + quicw.xsk_pending], 0
    lea     rdi, [r13 + xsk.fd]
    call    xs_close_fd
    lea     rdi, [r13 + xsk.rx]
    call    xs_unmap_ring
    lea     rdi, [r13 + xsk.tx]
    call    xs_unmap_ring
    lea     rdi, [r13 + xsk.fill]
    call    xs_unmap_ring
    lea     rdi, [r13 + xsk.comp]
    call    xs_unmap_ring
    mov     rdi, [r13 + xsk.umem]
    test    rdi, rdi
    jz      .record
    mov     esi, XSK_UMEM
    mov     eax, XS_SYS_MUNMAP
    syscall
.record:
    mov     rdi, r13
    call    free wrt ..plt
.next:
    inc     r12d
    jmp     .worker
.shared:
    lea     rdi, [rbx + server.xdp_map]
    call    xs_close_fd
    lea     rdi, [rbx + server.xdp_prog]
    call    xs_close_fd
    mov     rdi, [rbx + server.xdp_neigh]
    mov     qword [rbx + server.xdp_neigh], 0
    call    free wrt ..plt                  ; (free(NULL) does nothing)
    mov     dword [rbx + server.xdp_queues], 0
    mov     dword [rbx + server.xdp_copy], 0
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; xs_close_fd: the descriptor at [rdi] closed when open, and marked closed (-1). Clobbers rax, rcx, rdi, r11.
align 16
xs_close_fd:
    mov     eax, [rdi]
    test    eax, eax
    js      .out
    mov     dword [rdi], -1
    mov     edi, eax
    mov     eax, SYS_close
    syscall
.out:
    ret

; xs_unmap_ring: the xring at rdi unmapped when mapped, and marked so. Clobbers rax, rcx, rsi, rdi, r11.
align 16
xs_unmap_ring:
    mov     rax, [rdi + xring.map]
    test    rax, rax
    jz      .out
    mov     qword [rdi + xring.map], 0
    mov     rsi, [rdi + xring.map_size]
    mov     rdi, rax
    mov     eax, XS_SYS_MUNMAP
    syscall
.out:
    ret

; -----------------------------------------------------------------------------
; ha_xdp_receive: (M4 step 11b) the worker's AF_XDP socket is readable: up to XSK_BUDGET frames of its receive ring,
; each read by httpasm_xdp_frame_parse - taken: its peer's MAC learnt, its datagram to the QUIC driver; refused:
; dropped - and each frame back to the fill ring; then the receive ring's slots and the fill ring's frames published
; to the kernel, which is woken when the fill ring says it waits. Frames past the budget stay: the socket stays
; readable, and the next wait reports it.
;   In: rbx = worker (with an AF_XDP socket). Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
XR_VIEW             equ 0       ; httpasm_xdp_frame_view (72)
XR_ADDRESS          equ 72      ; the frame's address in the UMEM
XR_END              equ 80      ; the receive ring's index the batch ends at
XR_FRAME            equ 96      ; five pushes and this: rsp aligned for the calls

global ha_xdp_receive:function hidden (ha_xdp_receive.end - ha_xdp_receive)
align 16
ha_xdp_receive:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, XR_FRAME
    mov     r12, [rbx + worker.quic]
    mov     r13, [r12 + quicw.xsk]
    mov     r15, [rbx + worker.server]
    mov     r14d, [r13 + xsk.rx + xring.cached]     ; the receive ring's consumer: this side's
    mov     rax, [r13 + xsk.rx + xring.producer]
    mov     eax, [rax]                      ; the kernel's producer (its stores of the descriptors came first)
    sub     eax, r14d                       ; frames waiting
    jz      .out
    cmp     eax, XSK_BUDGET
    jbe     .batch
    mov     eax, XSK_BUDGET
.batch:
    add     eax, r14d
    mov     [rsp + XR_END], eax
.frame:
    cmp     r14d, [rsp + XR_END]
    je      .publish
    mov     eax, r14d
    and     eax, XSK_RING - 1
    shl     eax, 4                          ; an xdp_desc: addr (u64), len (u32), options (u32)
    add     rax, [r13 + xsk.rx + xring.descs]
    mov     rdi, [rax]                      ; the frame's address in the UMEM (past the headroom the kernel kept)
    mov     esi, [rax + 8]                  ; its octets
    mov     [rsp + XR_ADDRESS], rdi
    add     rdi, [r13 + xsk.umem]
    lea     rdx, [rsp + XR_VIEW]
    call    httpasm_xdp_frame_parse
    test    eax, eax
    jnz     .refused
    ; The frame's destination MAC as the kernel's IP layer judges it: this interface's own, or a group address
    ; (broadcast, multicast: the kernel delivers a unicast datagram that came in one); another station's unicast MAC -
    ; PACKET_OTHERHOST, a promiscuous interface's or a bridge port's view of the link - the kernel drops, and so does
    ; this (refused: the program cannot see the interface's MAC, the parser does not know the interface).
    mov     eax, [rsp + XR_VIEW + httpasm_xdp_frame_view.local_mac]
    cmp     eax, [r15 + server.xdp_mac]
    jne     .other_mac
    movzx   ecx, word [rsp + XR_VIEW + httpasm_xdp_frame_view.local_mac + 4]
    cmp     cx, [r15 + server.xdp_mac + 4]
    je      .mac_ours
.other_mac:
    test    al, 1                           ; the group bit (the first octet's lowest: eax holds the first four)
    jz      .refused
.mac_ours:
    inc     qword [r13 + xsk.received]
    ; The peer's MAC, for the answers (whichever worker sends them).
    mov     rdi, [r15 + server.xdp_neigh]
    lea     rsi, [rsp + XR_VIEW + httpasm_xdp_frame_view.path + httpasm_quic_path.remote]
    lea     rdx, [rsp + XR_VIEW + httpasm_xdp_frame_view.remote_mac]
    call    xdp_learn
    ; IPv6's scopes as the kernel's path would name them: the local one the interface (IPV6_PKTINFO's ifindex), the
    ; remote one the interface when link-local (fe80::/10: sin6_scope_id), else 0. (The scopes keep a connection's path
    ; one path whichever way its datagrams come - the kernel's socket or this ring. Mutation testing's R6 and R7 of step
    ; 11b, leaving the local one 0 or a link-local peer's 0, each passed every case: a flow keeps its queue, so no test's
    ; connection comes both ways; and a fallback the kernel's socket sends to a link-local peer is given the interface
    ; by either one - IPV6_PKTINFO's ifindex or the destination's sin6_scope_id.)
    cmp     word [rsp + XR_VIEW + httpasm_xdp_frame_view.path + httpasm_quic_path.local + httpasm_quic_address.family], AF_INET6
    jne     .deliver
    mov     eax, [r15 + server.xdp_ifindex]
    mov     [rsp + XR_VIEW + httpasm_xdp_frame_view.path + httpasm_quic_path.local + httpasm_quic_address.scope_id], eax
    movzx   ecx, word [rsp + XR_VIEW + httpasm_xdp_frame_view.path + httpasm_quic_path.remote + httpasm_quic_address.address]
    and     ecx, 0xc0ff                     ; the first octet and the second's top two bits, as loaded
    cmp     ecx, 0x80fe                     ; fe 80/10
    jne     .deliver
    mov     [rsp + XR_VIEW + httpasm_xdp_frame_view.path + httpasm_quic_path.remote + httpasm_quic_address.scope_id], eax
.deliver:
    mov     rdi, [rsp + XR_ADDRESS]
    add     rdi, [r13 + xsk.umem]
    mov     eax, [rsp + XR_VIEW + httpasm_xdp_frame_view.payload]
    add     rdi, rax                        ; the datagram: opened in place by its connection (the frame is ours)
    mov     esi, [rsp + XR_VIEW + httpasm_xdp_frame_view.payload_length]
    lea     rdx, [rsp + XR_VIEW + httpasm_xdp_frame_view.path]
    movzx   ecx, byte [rsp + XR_VIEW + httpasm_xdp_frame_view.ecn]
    or      ecx, QD_XSK_BIT                 ; an Initial starts its connection here, where its flow's queue comes
    call    ha_qd_datagram                  ; (keeps rbx, rbp, r12-r15) -> eax 1: handed to another worker
    add     [r13 + xsk.handed], rax
    jmp     .recycle
.refused:
    inc     qword [r13 + xsk.refused]
.recycle:
    ; The frame back to the fill ring: its chunk's start (the descriptor's address is past the headroom). The fill
    ; ring always has room: it holds every receive frame, and this one left it. (Mutation testing's R12 of step 11b,
    ; giving back the address past the headroom: equivalent - an aligned UMEM's chunks are whole 2,048-octet ones, and
    ; the kernel takes a fill ring's address as its chunk, whatever offset it carries.)
    mov     rax, [rsp + XR_ADDRESS]
    and     rax, -XSK_FRAME
    mov     ecx, [r13 + xsk.fill + xring.cached]
    mov     edx, ecx
    and     edx, XSK_RING - 1
    mov     rdi, [r13 + xsk.fill + xring.descs]
    mov     [rdi + rdx * 8], rax
    inc     ecx
    mov     [r13 + xsk.fill + xring.cached], ecx
    inc     r14d
    jmp     .frame
.publish:
    ; The receive ring's slots, then the fill ring's frames, the kernel's again (each index stored after what it
    ; covers: x86 keeps stores in order).
    mov     [r13 + xsk.rx + xring.cached], r14d
    mov     rax, [r13 + xsk.rx + xring.consumer]
    mov     [rax], r14d
    mov     eax, [r13 + xsk.fill + xring.cached]
    mov     rcx, [r13 + xsk.fill + xring.producer]
    mov     [rcx], eax
    ; The fill ring's flag is a zero-copy driver's to set, when its own ring of frames ran dry; copy mode never sets
    ; it (read on Linux 6.12: 0 once the ring was made, after a copy-mode bind, and after a send). So no test here
    ; wakes the kernel this way - mutation testing's R16 of step 11b, never waking it, passed every case - and only a
    ; zero-copy NIC would show a wrong rule here.
    mov     rax, [r13 + xsk.fill + xring.flags]
    test    dword [rax], XDP_RING_NEED_WAKEUP
    jz      .out
    mov     edi, [r13 + xsk.fd]             ; the driver waits for frames: recvfrom wakes it (nothing is read)
    xor     esi, esi
    xor     edx, edx
    mov     r10d, MSG_DONTWAIT
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_recvfrom
    syscall
.out:
    add     rsp, XR_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret
.end:

; -----------------------------------------------------------------------------
; ha_xdp_commit: (M4 step 11b) a burst onto the worker's AF_XDP socket, when it can take it: the path's two ends of one
; family, the peer's MAC known, a frame free for each datagram, each datagram no larger than a frame with its headers.
; Each datagram copied into a free frame of the send half after its headers' room, the headers written
; (httpasm_xdp_frame_build: the server's MAC to the peer's, the burst's ECN mark and flow label), the frame queued on
; the send ring; the ring's producer published, quicw.xsk_pending counted up for the send pass's flush.
;   In: rbx = worker (with an AF_XDP socket), rdi = the burst (httpasm_quic_burst), esi = its octets, rdx = them
;   (the send slot ha_udp_slot gave). Out: eax = 0 (taken), or -1 (the kernel's UDP socket sends it: counted as a
;   fallback). Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
XC_ARG7             equ 0       ; httpasm_xdp_frame_build's seventh argument (the flow label): at [rsp] when it is
                                ; called, which is [rsp + 8] where it reads it
XC_MAC              equ 8       ; the peer's MAC (6)
XC_HEADERS          equ 16      ; the headers' octets: 42 or 62
XC_LENGTH           equ 20      ; this datagram's octets
XC_ADDRESS          equ 24      ; its frame's address in the UMEM
XC_FRAME            equ 32      ; five pushes and this: rsp aligned for the calls, XC_ARG7 at [rsp]

global ha_xdp_commit:function hidden (ha_xdp_commit.end - ha_xdp_commit)
align 16
ha_xdp_commit:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, XC_FRAME
    mov     r12, rdi                        ; the burst
    mov     r13d, esi                       ; its octets
    mov     r14, rdx                        ; them
    mov     rax, [rbx + worker.quic]
    mov     r15, [rax + quicw.xsk]
    ; The path: both ends of one family (a local end not known - family 0 - is the kernel's to route).
    mov     rcx, [r12 + httpasm_quic_burst.path]
    movzx   eax, word [rcx + httpasm_quic_path.remote + httpasm_quic_address.family]
    cmp     ax, [rcx + httpasm_quic_path.local + httpasm_quic_address.family]
    jne     .fallback
    mov     edx, HTTPASM_XDP_IPV4_HEADERS
    cmp     eax, AF_INET6
    jne     .headers
    mov     edx, HTTPASM_XDP_IPV6_HEADERS
.headers:
    mov     [rsp + XC_HEADERS], edx
    ; Each datagram must fit a frame with its headers (a DPLPMTUD probe past XSK_FRAME is the kernel's).
    mov     rax, [r12 + httpasm_quic_burst.size]
    add     rax, rdx
    cmp     rax, XSK_FRAME
    ja      .fallback
    ; The peer's MAC.
    mov     rax, [rbx + worker.server]
    mov     rdi, [rax + server.xdp_neigh]
    lea     rsi, [rcx + httpasm_quic_path.remote]
    lea     rdx, [rsp + XC_MAC]
    call    xdp_learnt
    test    eax, eax
    jz      .fallback                       ; not seen yet: the kernel resolves it
    ; A frame for each datagram: those the NIC is done with taken back first when short. (Rare: one send pass holding
    ; more than the free stack's 1,024 frames at once - many connections' bursts in one worker's turn, or a zero-copy
    ; NIC slow to finish them; copy mode finishes each within the flush that sends it, and no test's load fills the
    ; stack. Mutation testing's C5 of step 11b, going on as if there were always room, passed every case for that.)
    mov     rax, [r12 + httpasm_quic_burst.count]
    cmp     [r15 + xsk.free_count], eax
    jae     .room
    mov     rdi, r15
    call    xsk_reclaim
    mov     rax, [r12 + httpasm_quic_burst.count]
    cmp     [r15 + xsk.free_count], eax
    jb      .fallback
.room:
    mov     eax, [r12 + httpasm_quic_burst.flow_label]
    mov     [rsp + XC_ARG7], rax
    xor     ebp, ebp                        ; the datagram's offset in the burst
.datagram:
    ; This datagram: size octets, the last one what is left.
    mov     r8d, r13d
    sub     r8d, ebp
    mov     rax, [r12 + httpasm_quic_burst.size]
    cmp     r8, rax
    cmova   r8, rax
    mov     [rsp + XC_LENGTH], r8d
    ; A free frame (the send ring has room for it: the ring holds XSK_TX_FRAMES, and a frame in it is not free).
    mov     eax, [r15 + xsk.free_count]
    dec     eax
    mov     [r15 + xsk.free_count], eax
    mov     r9, [r15 + xsk.free + rax * 8]  ; its address in the UMEM
    mov     [rsp + XC_ADDRESS], r9
    ; The datagram after the headers' room.
    mov     edx, [rsp + XC_HEADERS]
    mov     rdi, [r15 + xsk.umem]
    add     rdi, r9
    add     rdi, rdx
    lea     rsi, [r14 + rbp]
    mov     ecx, r8d
    COPY_OCTETS
    ; The headers (the families and the length were checked: the builder answers the headers' octets).
    mov     rdi, [r15 + xsk.umem]
    add     rdi, [rsp + XC_ADDRESS]         ; the frame
    mov     rsi, [r12 + httpasm_quic_burst.path]
    mov     rdx, [rbx + worker.server]
    add     rdx, server.xdp_mac             ; our MAC: the source
    lea     rcx, [rsp + XC_MAC]             ; the peer's: the destination
    mov     r8d, [rsp + XC_LENGTH]
    mov     r9d, [r12 + httpasm_quic_burst.ecn]
    call    httpasm_xdp_frame_build         ; (XC_ARG7 at [rsp]: the flow label)
    ; The send ring's descriptor: the frame's address, its octets.
    mov     ecx, [r15 + xsk.tx + xring.cached]
    mov     edx, ecx
    and     edx, XSK_RING - 1
    shl     edx, 4
    add     rdx, [r15 + xsk.tx + xring.descs]
    mov     rax, [rsp + XC_ADDRESS]
    mov     [rdx], rax
    mov     eax, [rsp + XC_HEADERS]
    add     eax, [rsp + XC_LENGTH]
    mov     [rdx + 8], eax
    mov     dword [rdx + 12], 0             ; options
    inc     ecx
    mov     [r15 + xsk.tx + xring.cached], ecx
    add     ebp, [rsp + XC_LENGTH]
    cmp     ebp, r13d
    jb      .datagram
    ; Published: the ring's producer after its descriptors (stores keep their order).
    mov     ecx, [r15 + xsk.tx + xring.cached]
    mov     rax, [r15 + xsk.tx + xring.producer]
    mov     [rax], ecx
    mov     rax, [r12 + httpasm_quic_burst.count]
    add     [r15 + xsk.sent], rax
    mov     rcx, [rbx + worker.quic]
    add     [rcx + quicw.xsk_pending], eax
    xor     eax, eax
    jmp     .out
.fallback:
    inc     qword [r15 + xsk.fallbacks]
    mov     eax, -1
.out:
    add     rsp, XC_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret
.end:

; -----------------------------------------------------------------------------
; ha_xdp_flush: (M4 step 11b) the frames this send pass queued on the worker's AF_XDP socket go out: the kernel woken
; when the send ring's flags ask (XDP_RING_NEED_WAKEUP) - copy mode's sends happen in that call, 32 a call, so it is
; made again while it answers EAGAIN, at most XSK_KICKS times (what is left goes at the next flush) - then the frames
; the NIC is done with taken back. quicw.xsk_pending is 0 after.
;   In: rbx = worker (with QUIC). Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_xdp_flush:function hidden (ha_xdp_flush.end - ha_xdp_flush)
align 16
ha_xdp_flush:
    push    r12
    push    r13
    sub     rsp, 8
    mov     rax, [rbx + worker.quic]
    mov     r12, [rax + quicw.xsk]
    test    r12, r12
    jz      .out
    cmp     dword [rax + quicw.xsk_pending], 0
    je      .reclaim
    ; (The count back to 0 for the next pass. Mutation testing's F2 of step 11b, leaving it, only made later passes
    ; flush again for nothing: equivalent.)
    mov     dword [rax + quicw.xsk_pending], 0
    ; The flag alone decides, in either mode: the kernel sets it on the send ring when it makes the ring, and only a
    ; zero-copy driver clears it (while it polls the ring itself) - so copy mode, whose frames go only in this call or
    ; at a poll of the socket, keeps it set for good (read on Linux 6.12: set once the ring was made, after a copy-mode
    ; bind, and after a send). A copy-mode exception was built first, and under it the tests never read the flag:
    ; mutation testing's M3 of step 11b, a wrong pointer to it (the descriptors' offset), passed every case - where a
    ; zero-copy NIC's sends would have waited until something else woke its driver. tests/native/xdp.sh's later case
    ; now sends an answer that only this wake puts on the wire. (F7, a wake at every flush whatever the flag: equivalent
    ; where the flag never clears - copy mode, the tests' only - and one call more a flush on a zero-copy NIC.)
    mov     rax, [r12 + xsk.tx + xring.flags]
    test    dword [rax], XDP_RING_NEED_WAKEUP
    jz      .reclaim
    ; Copy mode sends 32 frames a call and answers EAGAIN while more wait: called again, XSK_KICKS times at most. (F5,
    ; one call a flush, passed every case: what the first call leaves goes at the socket's next poll, which the peer's
    ; acknowledgments of the first frames bring - later, not lost.)
    mov     r13d, XSK_KICKS
.send:
    mov     edi, [r12 + xsk.fd]
    xor     esi, esi
    xor     edx, edx
    mov     r10d, MSG_DONTWAIT
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_sendto
    syscall
    cmp     eax, -EAGAIN
    jne     .reclaim                        ; sent (0), or a failure the next flush meets again
    dec     r13d
    jnz     .send
.reclaim:
    ; The frames the NIC finished, back on the free stack between bursts. (F6, leaving this out, passed every case: a
    ; commit short of frames takes them back itself - only later.)
    mov     rdi, r12
    call    xsk_reclaim
.out:
    add     rsp, 8
    pop     r13
    pop     r12
    ret
.end:

; xsk_reclaim: the frames the NIC is done with, from the completion ring back to the free stack. Clobbers rax, rcx,
; rdx, rsi, r8.
;   In: rdi = the xsk.
align 16
xsk_reclaim:
    mov     ecx, [rdi + xsk.comp + xring.cached]
    mov     rax, [rdi + xsk.comp + xring.producer]
    mov     edx, [rax]                      ; the kernel's producer
    cmp     ecx, edx
    je      .out
    mov     rsi, [rdi + xsk.comp + xring.descs]
    mov     r8d, [rdi + xsk.free_count]
.take:
    ; (The chunk's start. Mutation testing's K1 of step 11b, taking the address as it came: equivalent - every send
    ; descriptor names its chunk's start, the frame written from its first octet, and the ring hands that back.)
    mov     eax, ecx
    and     eax, XSK_RING - 1
    mov     rax, [rsi + rax * 8]
    and     rax, -XSK_FRAME
    mov     [rdi + xsk.free + r8 * 8], rax
    inc     r8d
    inc     ecx
    cmp     ecx, edx
    jne     .take
    mov     [rdi + xsk.free_count], r8d
    mov     [rdi + xsk.comp + xring.cached], ecx
    mov     rax, [rdi + xsk.comp + xring.consumer]
    mov     [rax], ecx                      ; the completion ring's slots, the kernel's again
.out:
    ret

; -----------------------------------------------------------------------------
; xdp_learn / xdp_learnt: the neighbour table (the file's header). xneigh_slot: the entry an address hashes to - the
; address's octets folded to a qword (IPv4's first four, or the two halves of IPv6's sixteen XORed), multiplied by
; the golden ratio's constant, its top bits the index.
;   xneigh_slot In: rdi = the table, rsi = the httpasm_quic_address. Out: rax = the entry. Clobbers rcx.
; -----------------------------------------------------------------------------
align 16
xneigh_slot:
    mov     rax, [rsi + httpasm_quic_address.address]
    xor     rax, [rsi + httpasm_quic_address.address + 8]   ; (IPv4's last twelve octets are 0: its first four alone)
    mov     rcx, XDP_NEIGH_MULTIPLY
    imul    rax, rcx
    shr     rax, XDP_NEIGH_SHIFT
    shl     rax, 5                          ; 32 octets an entry
    add     rax, rdi
    ret

; xdp_learn: the peer at rsi (an httpasm_quic_address) sends from the MAC at rdx: its entry written unless it holds
; this already, or another writer holds it (skipped: the next frame teaches it).
;   In: rdi = the table, rsi = the address, rdx = the MAC. Clobbers rax, rcx, rdx, r8, r9, r10, r11.
align 16
xdp_learn:
    mov     r8, rdx                         ; the MAC
    call    xneigh_slot                     ; rax = the entry
    mov     r9, rax
    mov     eax, [r9 + xneigh.seq]
    test    eax, 1
    jnz     .out                            ; being written
    ; Known already? (the common case: every frame of a flow; compared without the claim - a torn read only costs a
    ; write that was not needed)
    movzx   ecx, word [rsi + httpasm_quic_address.family]
    cmp     cx, [r9 + xneigh.family]
    jne     .claim
    mov     rcx, [rsi + httpasm_quic_address.address]
    cmp     rcx, [r9 + xneigh.address]
    jne     .claim
    mov     rcx, [rsi + httpasm_quic_address.address + 8]
    cmp     rcx, [r9 + xneigh.address + 8]
    jne     .claim
    mov     ecx, [r8]
    cmp     ecx, [r9 + xneigh.mac]
    jne     .claim
    movzx   ecx, word [r8 + 4]
    cmp     cx, [r9 + xneigh.mac + 4]
    je      .out
.claim:
    lea     r10d, [rax + 1]                 ; odd: being written
    lock cmpxchg [r9 + xneigh.seq], r10d    ; (eax: the even sequence read)
    jne     .out                            ; another writer: skipped
    movzx   ecx, word [rsi + httpasm_quic_address.family]
    mov     [r9 + xneigh.family], cx
    mov     rcx, [rsi + httpasm_quic_address.address]
    mov     [r9 + xneigh.address], rcx
    mov     rcx, [rsi + httpasm_quic_address.address + 8]
    mov     [r9 + xneigh.address + 8], rcx
    mov     ecx, [r8]
    mov     [r9 + xneigh.mac], ecx
    movzx   ecx, word [r8 + 4]
    mov     [r9 + xneigh.mac + 4], cx
    add     r10d, 1                         ; even again: stable (stored after the fields: x86's store order)
    mov     [r9 + xneigh.seq], r10d
.out:
    ret

; xdp_learnt: the MAC the peer at rsi sends from, when the table holds it. Out: eax = 1 with the MAC at rdx (6 octets),
; or 0.
;   In: rdi = the table, rsi = the address, rdx = where the MAC goes. Clobbers rax, rcx, r8-r11.
align 16
xdp_learnt:
    mov     r8, rdx
    call    xneigh_slot
    mov     r9, rax
    mov     r10d, [r9 + xneigh.seq]         ; before the fields (x86 keeps loads in order)
    test    r10d, 1
    jnz     .miss
    movzx   ecx, word [r9 + xneigh.family]
    cmp     cx, [rsi + httpasm_quic_address.family]
    jne     .miss
    mov     rcx, [r9 + xneigh.address]
    cmp     rcx, [rsi + httpasm_quic_address.address]
    jne     .miss
    mov     rcx, [r9 + xneigh.address + 8]
    cmp     rcx, [rsi + httpasm_quic_address.address + 8]
    jne     .miss
    mov     ecx, [r9 + xneigh.mac]
    movzx   r11d, word [r9 + xneigh.mac + 4]
    cmp     r10d, [r9 + xneigh.seq]         ; after: unchanged, or a writer came between
    jne     .torn
    mov     [r8], ecx
    mov     [r8 + 4], r11w
    mov     eax, 1
    ret
.miss:
    xor     eax, eax
    ret
.torn:
    ; A writer came between the two reads of the sequence: what was read may be half its write, so it is not
    ; taken (the burst goes to the kernel's socket). Apart from .miss so the coverage gate can list this race on
    ; its own (its key is not the slot's other peers').
    xor     eax, eax
    ret

; -----------------------------------------------------------------------------
; int httpasm_server_xdp_stats(const httpasm_server *server, httpasm_xdp_stats *stats)
;   (M4 step 11b) AF_XDP's counts since the start (httpasm.h): every worker socket's received, handed, refused, sent
;   and fallbacks summed, the sockets counted, zero_copy 1 unless some socket runs in copy mode. Each count is an aligned
;   qword its worker writes: read whole, the sum a moment's. Returns 0, or -1 (stats untouched) when the server is not
;   running or runs without AF_XDP.
;   In: rdi = server, rsi = stats. A leaf: clobbers rax, rcx, rdx, r8-r11.
; -----------------------------------------------------------------------------
global httpasm_server_xdp_stats:function (httpasm_server_xdp_stats.end - httpasm_server_xdp_stats)
align 16
httpasm_server_xdp_stats:
    mov     eax, -1
    test    rdi, rdi
    jz      .out
    test    rsi, rsi
    jz      .out
    cmp     dword [rdi + server.started], 0
    je      .out
    cmp     dword [rdi + server.xdp_link], 0
    jl      .out                            ; no AF_XDP this start
    xor     r8d, r8d                        ; received
    xor     r9d, r9d                        ; refused
    xor     r10d, r10d                      ; sent
    xor     r11d, r11d                      ; fallbacks
    mov     qword [rsi + httpasm_xdp_stats.handed], 0   ; summed in place (past every -1 above: stats untouched there)
    xor     edx, edx                        ; sockets
    xor     ecx, ecx
.worker:
    cmp     ecx, [rdi + server.worker_count]
    jae     .done
    imul    rax, rcx, worker_size
    add     rax, [rdi + server.workers]
    mov     rax, [rax + worker.quic]
    test    rax, rax
    jz      .next
    mov     rax, [rax + quicw.xsk]
    test    rax, rax
    jz      .next
    add     r8, [rax + xsk.received]
    add     r9, [rax + xsk.refused]
    add     r10, [rax + xsk.sent]
    add     r11, [rax + xsk.fallbacks]
    mov     rax, [rax + xsk.handed]         ; (the socket's last read: rax is the only register left)
    add     [rsi + httpasm_xdp_stats.handed], rax
    inc     edx
.next:
    inc     ecx
    jmp     .worker
.done:
    mov     [rsi + httpasm_xdp_stats.received], r8
    mov     [rsi + httpasm_xdp_stats.refused], r9
    mov     [rsi + httpasm_xdp_stats.sent], r10
    mov     [rsi + httpasm_xdp_stats.fallbacks], r11
    mov     [rsi + httpasm_xdp_stats.sockets], edx
    xor     eax, eax
    cmp     dword [rdi + server.xdp_copy], 0
    sete    al
    mov     [rsi + httpasm_xdp_stats.zero_copy], eax
    xor     eax, eax
.out:
    ret
.end:

section .rodata
xdp_license:        db "Apache-2.0", 0      ; the program's license (BPF_PROG_LOAD's): the project's own
xdp_name:           db "httpasm_xdp", 0     ; its name, as bpftool and the kernel's tables list it (12 octets: copied as 8 + 4)
                    db 0, 0, 0, 0           ; (room for the dword copy's read)
