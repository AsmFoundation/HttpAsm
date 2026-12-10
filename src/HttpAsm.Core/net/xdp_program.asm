; =============================================================================
; net/xdp_program.asm - the XDP program of AF_XDP's datapath (M4 step 11b; docs/DESIGN.md, M4 step 11): eBPF bytecode
; that hands a server's QUIC frames to its AF_XDP sockets and every other frame to the kernel, written here (as the
; steering program is in quic/quic_steer.asm) so that its bytecode is the core's and its logic testable without a NIC
; or a privilege: the library's xdp.asm loads it (BPF_PROG_LOAD) and attaches it to the interface; the tests run the
; same octets in an interpreter of the eBPF they use.
;
; What it hands over is what net/xdp_frame.asm's parser takes at the most - every frame it redirects is read by
; httpasm_xdp_frame_parse, which drops what the kernel would drop (a checksum that fails, a martian) - and what it
; keeps out goes to the kernel's stack exactly as without it, the server's UDP sockets serving it:
;   - an untagged Ethernet II frame of 42 octets or more carrying IPv4 with IHL 5 (no options: source routing and the
;     rest are the kernel's), not a fragment (more-fragments clear, offset 0: the kernel reassembles), protocol UDP,
;     to the server's port and its IPv4 address; or of 62 octets or more carrying IPv6 whose next header is UDP (an
;     extension header is the kernel's), to the server's port and its IPv6 address - redirected to the XSKMAP's entry
;     for the receive queue it came on (bpf_redirect_map(map, ctx->rx_queue_index, XDP_PASS): a queue whose entry is
;     empty passes it to the kernel);
;   - every other frame: XDP_PASS (a VLAN tag, ARP, another protocol or port, a short frame - and one to another
;     address: a host that forwards sees others' datagrams to the port, which the kernel routes and a server bound to
;     its own address never answers; nor may the datapath, which would answer from the other host's address).
; A family the server does not serve has the unspecified address (0.0.0.0, ::) patched in: the only frames to it are
; ones the parser refuses (a martian destination), so that family's frames all stay the kernel's.
;
; The program (43 eBPF instructions: 8-octet records - the opcode; the registers, dst in the low four bits and src in
; the high; a signed 16-bit offset; a signed 32-bit constant - a jump's offset counting instructions from the next):
;
;    0  r2 = *(u32 *)(r1 + 0)          ctx->data
;    1  r3 = *(u32 *)(r1 + 4)          ctx->data_end
;    2  r4 = r2
;    3  r4 += 42                       Ethernet, IPv4 without options, UDP
;    4  if r4 > r3 goto 41             shorter: the kernel's
;    5  r5 = *(u16 *)(r2 + 12)         the EtherType, as a little-endian load reads the wire's octets (08 00: 0x0008)
;    6  if r5 == 0x0008 goto 24
;    7  if r5 != 0xdd86 goto 41
;    8  r4 = r2
;    9  r4 += 62                       Ethernet, IPv6, UDP
;   10  if r4 > r3 goto 41
;   11  r5 = *(u8 *)(r2 + 20)          IPv6's next header
;   12  if r5 != 17 goto 41
;   13  r5 = *(u16 *)(r2 + 56)         UDP's destination port
;   14  if r5 != PORT goto 41          (PORT: the port byte-swapped, as the load reads it)
;   15  r5 = *(u32 *)(r2 + 38)         IPv6's destination, four octets at a time
;   16  if w5 != A6_0 goto 41          (a 32-bit compare, BPF_JMP32: a 64-bit one would sign-extend the constant, and
;   17  r5 = *(u32 *)(r2 + 42)          an address whose load has its top bit set would never match; each A6_k the
;   18  if w5 != A6_1 goto 41           address's octets 4k to 4k + 3 as the same little-endian load reads them)
;   19  r5 = *(u32 *)(r2 + 46)
;   20  if w5 != A6_2 goto 41
;   21  r5 = *(u32 *)(r2 + 50)
;   22  if w5 != A6_3 goto 41
;   23  goto 35
;   24  r5 = *(u8 *)(r2 + 14)          IPv4's version and IHL
;   25  if r5 != 0x45 goto 41
;   26  r5 = *(u16 *)(r2 + 20)         flags and fragment offset
;   27  r5 &= 0xff3f                   more-fragments and the offset, as the little-endian load lays them
;   28  if r5 != 0 goto 41
;   29  r5 = *(u8 *)(r2 + 23)          the protocol
;   30  if r5 != 17 goto 41
;   31  r5 = *(u16 *)(r2 + 36)         UDP's destination port
;   32  if r5 != PORT goto 41
;   33  r5 = *(u32 *)(r2 + 30)         IPv4's destination
;   34  if w5 != A4 goto 41            (A4: the address's four octets as the load reads them)
;   35  r2 = *(u32 *)(r1 + 16)         ctx->rx_queue_index
;   36  r1 = MAP (ld_imm64, src 1: BPF_PSEUDO_MAP_FD; 37 holds the constant's high half)
;   38  r3 = 2                         XDP_PASS: the action when the queue's entry is empty
;   39  call 51                        bpf_redirect_map (not GPL-only: any license loads it)
;   40  exit
;   41  r0 = 2                         XDP_PASS
;   42  exit
;
; The verifier's rules met: every packet load lies inside a bound checked before it (42 octets for everything up to
; IPv4's UDP header, 62 for IPv6's); the context's fields are read as u32s at their offsets; r0 is set on both exits.
; BPF_JMP32 needs Linux 5.1; the library's attach (a BPF link) needs 5.9 already.
; =============================================================================
default rel
%include "httpasm_core.inc"

; One eBPF instruction: the opcode, dst, src, the offset, the constant.
%macro EBPF 5
    db      %1, (%3 << 4) | %2
    dw      %4
    dd      %5
%endmacro

section .rodata
align 8
xdp_program:
    EBPF    0x61, 2, 1, 0, 0                ;  0 r2 = ctx->data
    EBPF    0x61, 3, 1, 4, 0                ;  1 r3 = ctx->data_end
    EBPF    0xbf, 4, 2, 0, 0                ;  2 r4 = r2
    EBPF    0x07, 4, 0, 0, 42               ;  3 r4 += 42
    EBPF    0x2d, 4, 3, 36, 0               ;  4 if r4 > r3 goto 41
    EBPF    0x69, 5, 2, 12, 0               ;  5 r5 = the EtherType
    EBPF    0x15, 5, 0, 17, 0x0008          ;  6 if r5 == IPv4 goto 24
    EBPF    0x55, 5, 0, 33, 0xdd86          ;  7 if r5 != IPv6 goto 41
    EBPF    0xbf, 4, 2, 0, 0                ;  8 r4 = r2
    EBPF    0x07, 4, 0, 0, 62               ;  9 r4 += 62
    EBPF    0x2d, 4, 3, 30, 0               ; 10 if r4 > r3 goto 41
    EBPF    0x71, 5, 2, 20, 0               ; 11 r5 = the next header
    EBPF    0x55, 5, 0, 28, 17              ; 12 if r5 != UDP goto 41
    EBPF    0x69, 5, 2, 56, 0               ; 13 r5 = UDP's destination port
XP_PORT6            equ ($ - xdp_program) + 4
    EBPF    0x55, 5, 0, 26, 0               ; 14 if r5 != PORT goto 41
    EBPF    0x61, 5, 2, 38, 0               ; 15 r5 = the destination's octets 0-3
XP_A6               equ ($ - xdp_program) + 4
    EBPF    0x56, 5, 0, 24, 0               ; 16 if w5 != A6_0 goto 41
    EBPF    0x61, 5, 2, 42, 0               ; 17 r5 = its octets 4-7
    EBPF    0x56, 5, 0, 22, 0               ; 18 if w5 != A6_1 goto 41
    EBPF    0x61, 5, 2, 46, 0               ; 19 r5 = its octets 8-11
    EBPF    0x56, 5, 0, 20, 0               ; 20 if w5 != A6_2 goto 41
    EBPF    0x61, 5, 2, 50, 0               ; 21 r5 = its octets 12-15
    EBPF    0x56, 5, 0, 18, 0               ; 22 if w5 != A6_3 goto 41
    EBPF    0x05, 0, 0, 11, 0               ; 23 goto 35
    EBPF    0x71, 5, 2, 14, 0               ; 24 r5 = version and IHL
    EBPF    0x55, 5, 0, 15, 0x45            ; 25 if r5 != 0x45 goto 41
    EBPF    0x69, 5, 2, 20, 0               ; 26 r5 = flags and fragment offset
    EBPF    0x57, 5, 0, 0, 0xff3f           ; 27 r5 &= more-fragments, the offset
    EBPF    0x55, 5, 0, 12, 0               ; 28 if r5 != 0 goto 41
    EBPF    0x71, 5, 2, 23, 0               ; 29 r5 = the protocol
    EBPF    0x55, 5, 0, 10, 17              ; 30 if r5 != UDP goto 41
    EBPF    0x69, 5, 2, 36, 0               ; 31 r5 = UDP's destination port
XP_PORT4            equ ($ - xdp_program) + 4
    EBPF    0x55, 5, 0, 8, 0                ; 32 if r5 != PORT goto 41
    EBPF    0x61, 5, 2, 30, 0               ; 33 r5 = the destination
XP_A4               equ ($ - xdp_program) + 4
    EBPF    0x56, 5, 0, 6, 0                ; 34 if w5 != A4 goto 41
    EBPF    0x61, 2, 1, 16, 0               ; 35 r2 = ctx->rx_queue_index
XP_MAP              equ ($ - xdp_program) + 4
    EBPF    0x18, 1, 1, 0, 0                ; 36 r1 = MAP
    EBPF    0x00, 0, 0, 0, 0                ; 37 (its high half)
    EBPF    0xb7, 3, 0, 0, 2                ; 38 r3 = XDP_PASS
    EBPF    0x85, 0, 0, 0, 51               ; 39 call bpf_redirect_map
    EBPF    0x95, 0, 0, 0, 0                ; 40 exit
    EBPF    0xb7, 0, 0, 0, 2                ; 41 r0 = XDP_PASS
    EBPF    0x95, 0, 0, 0, 0                ; 42 exit
XP_LENGTH           equ ($ - xdp_program) / 8
    ; (the header's count and the table's must agree: a negative count fails the build)
    times -(XP_LENGTH != HTTPASM_XDP_PROGRAM_LENGTH) db 0

section .text

; -----------------------------------------------------------------------------
; int httpasm_xdp_program(uint16_t port, uint32_t address4, const uint8_t *address6, int map_fd, void *out)
;   (M4 step 11b) Writes the XDP program (the file's header) for a server on port at its addresses - address4 (as
;   httpasm_server_options holds it: network order in memory; 0 when the server does not serve IPv4) and address6's 16
;   octets (NULL, or ::, when it does not serve IPv6) - its redirects going to the XSKMAP map_fd names:
;   HTTPASM_XDP_PROGRAM_LENGTH instructions of 8 octets each, for BPF_PROG_LOAD (BPF_PROG_TYPE_XDP, expected_attach_type
;   BPF_XDP). The map's descriptor is the loading process's own: the kernel resolves it at the load, so the octets are
;   good for that load only. An unspecified address is patched in as it is: it matches no frame the parser takes.
;   Returns HTTPASM_XDP_PROGRAM_LENGTH, or -1 (nothing written) for port 0 (no server listens there), a negative
;   map_fd, or a NULL out.
;   In: di port, esi address4, rdx address6, ecx map_fd, r8 out. A leaf: clobbers rax, rcx, rdx, rsi, rdi, r8-r10 and
;   the flags.
; -----------------------------------------------------------------------------
global httpasm_xdp_program:function (httpasm_xdp_program.end - httpasm_xdp_program)
align 16
httpasm_xdp_program:
    test    di, di
    jz      .refused                        ; port 0: no server's
    test    ecx, ecx
    js      .refused                        ; no descriptor
    test    r8, r8
    jz      .refused
    movzx   r9d, di
    rol     r9w, 8                          ; the port as a little-endian load of its wire octets reads it
    mov     r10, rdx                        ; address6 (rdx and rsi are the copy's)
    mov     eax, esi                        ; address4: its octets already as the load reads them
    mov     edx, ecx                        ; the map's descriptor
    lea     rsi, [rel xdp_program]
    mov     rdi, r8
    mov     ecx, HTTPASM_XDP_PROGRAM_LENGTH ; one qword an instruction
    rep     movsq
    mov     [r8 + XP_PORT6], r9d
    mov     [r8 + XP_PORT4], r9d
    mov     [r8 + XP_A4], eax
    mov     [r8 + XP_MAP], edx
    test    r10, r10
    jz      .written                        ; no IPv6: the table's zeros (::) stay
    mov     eax, [r10]                      ; each dword as the program's 32-bit load of the frame reads it
    mov     [r8 + XP_A6], eax
    mov     eax, [r10 + 4]
    mov     [r8 + XP_A6 + 16], eax          ; (the compares are every other instruction: 16 octets apart)
    mov     eax, [r10 + 8]
    mov     [r8 + XP_A6 + 32], eax
    mov     eax, [r10 + 12]
    mov     [r8 + XP_A6 + 48], eax
.written:
    mov     eax, HTTPASM_XDP_PROGRAM_LENGTH
    ret
.refused:
    mov     eax, -1
    ret
.end:
