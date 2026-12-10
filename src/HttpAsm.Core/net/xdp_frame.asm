; =============================================================================
; net/xdp_frame.asm - the frames of AF_XDP's datapath (M4 step 11; docs/DESIGN.md, M4 step 11): an Ethernet frame
; carrying a UDP datagram over IPv4 or IPv6, read with every length, address and checksum checked
; (httpasm_xdp_frame_parse), or its headers written with their checksums (httpasm_xdp_frame_build) - the work the
; kernel's IP and UDP layers do for a UDP socket, which AF_XDP leaves to the program that owns the frames. Sans-I/O,
; as the rest of the core: the library's xdp.asm reads each frame its receive ring hands over through the parser, and
; writes each datagram it sends into a frame through the builder.
;
; What a frame may be - what the kernel would deliver to a UDP socket, narrowed to what the datapath's XDP program
; hands over (it leaves every other frame to the kernel, whose UDP socket the server keeps):
;   - untagged Ethernet II (a VLAN tag, 0x8100, is refused: a NIC that strips tags never shows one);
;   - IPv4 without options (IHL 5: options, source routing among them, are the kernel's), not a fragment
;     (more-fragments clear, offset 0: QUIC's datagrams go with don't-fragment, and nothing here reassembles), its
;     header checksum holding; or IPv6 with UDP as the next header (an extension header is the kernel's);
;   - unicast addresses both ways. What the kernel's IP layer drops before any socket sees it is refused (a martian:
;     IPv4's 0/8, 127/8 off the loopback device, a 224/4 source, 255.255.255.255 as the source; IPv6's multicast
;     source, ::1 off the loopback device), and so is what no QUIC server can answer from or to: IPv4's multicast and
;     limited-broadcast destinations, IPv6's multicast destinations, :: either way, and ::ffff:0:0/96 either way (an
;     IPv4 address dressed as IPv6, which a path would carry under the wrong family). A subnet's directed broadcast
;     cannot be told from a unicast address without the interface's prefix: the datapath checks the destination is
;     one of its own;
;   - UDP whose length is 8 or more and fits the IP payload - shorter is allowed, as the kernel allows it (it trims
;     the surplus, UDP options' area: draft-ietf-tsvwg-udp-options) -, its checksum over the length it states
;     holding: always over IPv6 (RFC 8200 8.1: zero is not allowed), over IPv4 unless it is zero (RFC 768: none
;     computed).
; Every length is checked against the frame before it is read, so nothing past the frame is read; octets past the IP
; packet (Ethernet's padding to 60 octets) are ignored.
;
; The checksum (RFC 1071): the ones'-complement sum of the data as big-endian 16-bit words, complemented. Summed
; here as little-endian 64-bit words with every carry added back (adc), which RFC 1071's byte-order independence
; (its section 2(B)) makes the byte-swapped sum of the big-endian words; folded to 16 bits and complemented, the value
; stored little-endian (a plain 16-bit mov) is the checksum in network order, and a header or datagram that checks
; sums to all ones either way. The pseudo-header's protocol (00 11) and length (its two octets as they go on the wire)
; enter the same way: 0x1100, and the wire length's little-endian read.
;
; No secret passes through here (frames are what the wire carries), so the branches on their contents are free to
; be fast; neither function keeps state, and neither touches a callee-saved register.
; =============================================================================
default rel
%include "httpasm_core.inc"

XF_AF_INET      equ 2
XF_AF_INET6     equ 10
XF_ETH          equ 14              ; the Ethernet header: destination MAC, source MAC, EtherType
XF_ETYPE_IPV4   equ 0x0008          ; 08 00 read as a little-endian word
XF_ETYPE_IPV6   equ 0xDD86          ; 86 DD read the same way
XF_UDP          equ 17              ; IP's protocol (next header) number for UDP
XF_PSEUDO_PROTO equ 0x1100          ; the pseudo-header's zero and protocol octets as a little-endian word

section .text

; -----------------------------------------------------------------------------
; xf_sum: rax plus rsi[0..rcx) as little-endian words, ones'-complement (every carry added back), not folded: a
; 64-bit partial sum that XF_FOLD reduces. 32 octets a step (four adc in a chain, the carry back once), then 8 at a
; time, then the last 4, 2 and 1 octets loaded zero-extended in order, each at an even offset from the data's start
; - so every 16-bit word sits on a 16-bit boundary of the qword it is added as, and an odd last octet is the low
; octet of a word whose high one is the zero RFC 1071 pads with. The trailing adc 0 never carries out: a chain that
; starts with add cannot reach all ones with a carry pending (the most two qwords and a carry make is 2^65 - 1 only
; when both were all ones and the carry came from a sum that itself could not have been).
;   In: rax = the sum so far, rsi = the data, rcx = its octets (any). Out: rax. Clobbers rcx, rdx, rsi, the flags.
; -----------------------------------------------------------------------------
align 16
xf_sum:
.step32:
    cmp     rcx, 32
    jb      .step8
    add     rax, [rsi]
    adc     rax, [rsi + 8]
    adc     rax, [rsi + 16]
    adc     rax, [rsi + 24]
    adc     rax, 0
    add     rsi, 32
    sub     rcx, 32
    jmp     .step32
.step8:
    cmp     rcx, 8
    jb      .last
    add     rax, [rsi]
    adc     rax, 0
    add     rsi, 8
    sub     rcx, 8
    jmp     .step8
.last:
    test    ecx, 4
    jz      .two
    mov     edx, [rsi]
    add     rax, rdx
    adc     rax, 0
    add     rsi, 4
.two:
    test    ecx, 2
    jz      .one
    movzx   edx, word [rsi]
    add     rax, rdx
    adc     rax, 0
    add     rsi, 2
.one:
    test    ecx, 1
    jz      .done
    movzx   edx, byte [rsi]
    add     rax, rdx
    adc     rax, 0
.done:
    ret

; XF_FOLD: rax's 64-bit partial sum folded to 16 bits in eax (not complemented): the high and low dwords added with
; the carry back (at most 0xFFFFFFFF after it), then the two halves twice (0x1FFFE at most after the first, 0xFFFF
; after the second). A sum of anything but zeros never folds to 0: adding a nonzero value with its carry back cannot
; make 0, so a datagram that checks folds to 0xFFFF, never to the other zero. Clobbers edx and the flags.
%macro XF_FOLD 0
    mov     rdx, rax
    shr     rdx, 32
    add     eax, edx
    adc     eax, 0
    mov     edx, eax
    shr     edx, 16
    and     eax, 0xffff
    add     eax, edx
    mov     edx, eax
    shr     edx, 16
    and     eax, 0xffff
    add     eax, edx
%endmacro

; XF_UNICAST4: refuses (to .refuse) the IPv4 address in eax - its four octets read little-endian, so the first is al
; - when no unicast peer or server could hold it: 0/8 ("this network": the kernel's martian), 127/8 (loopback: a
; martian off the loopback device, which AF_XDP never serves), 224/4 (multicast: a martian as the source, no QUIC
; server's as the destination), 255.255.255.255 (the limited broadcast: the same). Clobbers ecx and the flags.
%macro XF_UNICAST4 0
    test    al, al
    jz      .refuse
    cmp     al, 127
    je      .refuse
    mov     ecx, eax
    and     ecx, 0xf0
    cmp     ecx, 0xe0
    je      .refuse
    cmp     eax, -1
    je      .refuse
%endmacro

; XF_UNICAST6 offset: refuses (to .refuse) the IPv6 address at [rdi + offset] when no unicast peer or server could
; hold it: multicast (ff00::/8: RFC 4291 2.7 forbids it as a source, and a QUIC server answers no group), :: (the
; unspecified address: nobody to answer, nothing to answer from), ::1 (loopback: RFC 4291 2.5.3, a packet off the
; loopback device that names it is dropped), ::ffff:0:0/96 (an IPv4-mapped address: IPv4 dressed as IPv6, which a
; path would carry under the wrong family - the same client twice to the address-validation tokens). The last three
; start with 64 zero bits, so most addresses take two compares. Clobbers rax, rcx and the flags.
%macro XF_UNICAST6 1
    cmp     byte [rdi + %1], 0xff
    je      .refuse
    mov     rax, [rdi + %1]
    test    rax, rax
    jnz     %%unicast
    mov     rax, [rdi + %1 + 8]
    test    rax, rax
    jz      .refuse                         ; ::
    mov     rcx, 1 << 56
    cmp     rax, rcx
    je      .refuse                         ; ::1 (its one octet last: the high octet of the qword read little-endian)
    cmp     eax, 0xffff0000
    je      .refuse                         ; ::ffff:a.b.c.d (octets 8-9 zero, 10-11 all ones)
%%unicast:
%endmacro

; XF_UDP_LENGTH: r11 (the IP payload's octets) becomes the UDP header's (at r9) own length when that is 8 or more and
; within the payload - shorter is allowed, as the kernel allows it: the surplus is ignored -, else the frame is
; refused (to .refuse). Clobbers eax and the flags.
%macro XF_UDP_LENGTH 0
    movzx   eax, word [r9 + 4]
    rol     ax, 8
    cmp     eax, 8
    jb      .refuse
    cmp     rax, r11
    ja      .refuse
    mov     r11d, eax
%endmacro

; -----------------------------------------------------------------------------
; int httpasm_xdp_frame_parse(const uint8_t *frame, size_t length, httpasm_xdp_frame_view *view)
;   (M4 step 11) Reads an Ethernet frame carrying a UDP datagram (the file's header: what is taken, what is
;   refused) into view: its path (local = the destination address and port, remote = the source; ports in host
;   order; scope_id 0 - the datapath names an IPv6 link-local address's interface), both MACs, the ECN bits, and
;   the UDP payload's offset and length. Every length is checked against the frame before it is read, and both
;   checksums are verified (a frame that fails is the network's damage or a forgery: dropped, as the kernel drops
;   it before a socket sees it).
;   Returns 0, or -1 (view all zero, so a caller that ignores the answer reads no stale path).
;   In: rdi frame, rsi length, rdx view (72 writable octets; not checked for NULL). A leaf but for xf_sum: clobbers
;   rax, rcx, rdx, rsi, r8-r11 and the flags.
; -----------------------------------------------------------------------------
global httpasm_xdp_frame_parse:function (httpasm_xdp_frame_parse.end - httpasm_xdp_frame_parse)
align 16
httpasm_xdp_frame_parse:
    mov     r8, rsi                         ; the frame's octets (rsi and rdx are xf_sum's)
    mov     r10, rdx                        ; the view
    ; The view zeroed first: what a refusal leaves, and the fields the frame does not set (scope_id, reserved, an IPv4
    ; address's last twelve octets) stay 0. Its last qword (the payload's place and length) is cleared too, though only
    ; a taken frame writes it (.payload) and a refusal wipes it: kept whole so no order of the writes below can leave a
    ; stale field - step 11a's mutant P23 (that qword not cleared) is equivalent for it, and P22 at .wipe likewise.
    xor     eax, eax
    mov     ecx, httpasm_xdp_frame_view_size / 8
.clear:
    mov     [r10 + rcx * 8 - 8], rax
    dec     ecx
    jnz     .clear
    cmp     r8, XF_ETH + 20 + 8
    jb      .refuse                         ; shorter than the shortest: IPv4's header and a UDP header
    movzx   eax, word [rdi + 12]            ; the EtherType
    cmp     eax, XF_ETYPE_IPV4
    je      .ipv4
    cmp     eax, XF_ETYPE_IPV6
    jne     .refuse                         ; another protocol, or a VLAN tag (0x8100): not the datapath's
    cmp     r8, XF_ETH + 40 + 8
    jb      .refuse
    movzx   eax, byte [rdi + XF_ETH]
    shr     eax, 4
    cmp     eax, 6
    jne     .refuse
    cmp     byte [rdi + XF_ETH + 6], XF_UDP
    jne     .refuse                         ; an extension header first: the kernel's, never the datapath's
    movzx   r11d, word [rdi + XF_ETH + 4]   ; the payload length, big-endian on the wire
    rol     r11w, 8                         ; host order (the upper bits stay movzx's zeros)
    lea     rcx, [r8 - XF_ETH - 40]
    cmp     r11, rcx
    ja      .refuse                         ; past the frame
    XF_UNICAST6 XF_ETH + 8                  ; the source: a unicast peer's
    XF_UNICAST6 XF_ETH + 24                 ; the destination: ours, unicast
    lea     r9, [rdi + XF_ETH + 40]         ; the UDP header
    XF_UDP_LENGTH
    cmp     word [r9 + 6], 0
    je      .refuse                         ; IPv6: a zero UDP checksum is not allowed (RFC 8200 8.1)
    movzx   eax, byte [rdi + XF_ETH + 1]    ; the traffic class's low four bits are this octet's high ones;
    shr     eax, 4                          ; ECN is the class's low two
    and     eax, 3
    mov     [r10 + httpasm_xdp_frame_view.ecn], al
    mov     word [r10 + httpasm_xdp_frame_view.path + httpasm_quic_path.local + httpasm_quic_address.family], XF_AF_INET6
    mov     word [r10 + httpasm_xdp_frame_view.path + httpasm_quic_path.remote + httpasm_quic_address.family], XF_AF_INET6
    mov     rax, [rdi + XF_ETH + 8]         ; the source address
    mov     [r10 + httpasm_xdp_frame_view.path + httpasm_quic_path.remote + httpasm_quic_address.address], rax
    mov     rax, [rdi + XF_ETH + 16]
    mov     [r10 + httpasm_xdp_frame_view.path + httpasm_quic_path.remote + httpasm_quic_address.address + 8], rax
    mov     rax, [rdi + XF_ETH + 24]        ; the destination
    mov     [r10 + httpasm_xdp_frame_view.path + httpasm_quic_path.local + httpasm_quic_address.address], rax
    mov     rax, [rdi + XF_ETH + 32]
    mov     [r10 + httpasm_xdp_frame_view.path + httpasm_quic_path.local + httpasm_quic_address.address + 8], rax
    mov     rax, [rdi + XF_ETH + 8]         ; the pseudo-header: both addresses (four qwords, the carries back),
    add     rax, [rdi + XF_ETH + 16]        ; the zeros and next header, and UDP's length as the upper-layer
    adc     rax, [rdi + XF_ETH + 24]        ; length (RFC 8200 8.1: a protocol's own length when it has one)
    adc     rax, [rdi + XF_ETH + 32]
    adc     rax, XF_PSEUDO_PROTO
    adc     rax, 0
    movzx   ecx, word [r9 + 4]
    add     rax, rcx
    adc     rax, 0
    jmp     .checksum
.ipv4:
    cmp     byte [rdi + XF_ETH], 0x45
    jne     .refuse                         ; another version, or options (IHL past 5): the kernel's
    movzx   r11d, word [rdi + XF_ETH + 2]   ; the total length
    rol     r11w, 8
    lea     rcx, [r8 - XF_ETH]
    cmp     r11, rcx
    ja      .refuse                         ; past the frame (padding past the packet is fine)
    sub     r11, 20                         ; the IP payload's octets; a total under the header's 20 borrows
    jb      .refuse                         ; (under 28 is refused by XF_UDP_LENGTH: no room for a UDP header)
    movzx   eax, word [rdi + XF_ETH + 6]    ; flags and fragment offset, read little-endian: the flags octet low
    test    eax, 0xff3f                     ; (more-fragments 0x20, the offset's high five bits), the offset's
    jnz     .refuse                         ; low octet high - more fragments, or an offset: a fragment
    cmp     byte [rdi + XF_ETH + 9], XF_UDP
    jne     .refuse
    mov     eax, [rdi + XF_ETH + 12]        ; the source: a unicast peer's
    XF_UNICAST4
    mov     eax, [rdi + XF_ETH + 16]        ; the destination: ours, unicast
    XF_UNICAST4
    lea     rsi, [rdi + XF_ETH]             ; the header's checksum: the header, its field in, sums to all ones
    mov     ecx, 20
    xor     eax, eax
    call    xf_sum
    XF_FOLD
    cmp     eax, 0xffff
    jne     .refuse
    lea     r9, [rdi + XF_ETH + 20]         ; the UDP header
    XF_UDP_LENGTH
    movzx   eax, byte [rdi + XF_ETH + 1]    ; TOS: its low two bits are the ECN field
    and     eax, 3
    mov     [r10 + httpasm_xdp_frame_view.ecn], al
    mov     word [r10 + httpasm_xdp_frame_view.path + httpasm_quic_path.local + httpasm_quic_address.family], XF_AF_INET
    mov     word [r10 + httpasm_xdp_frame_view.path + httpasm_quic_path.remote + httpasm_quic_address.family], XF_AF_INET
    mov     eax, [rdi + XF_ETH + 12]
    mov     [r10 + httpasm_xdp_frame_view.path + httpasm_quic_path.remote + httpasm_quic_address.address], eax
    mov     ecx, [rdi + XF_ETH + 16]
    mov     [r10 + httpasm_xdp_frame_view.path + httpasm_quic_path.local + httpasm_quic_address.address], ecx
    cmp     word [r9 + 6], 0
    je      .payload                        ; IPv4: a zero checksum means none was computed (RFC 768)
    add     rax, rcx                        ; the pseudo-header: both addresses (zero-extended: no carry out),
    add     rax, XF_PSEUDO_PROTO            ; the zero and protocol octets, UDP's length
    movzx   ecx, word [r9 + 4]
    add     rax, rcx
.checksum:
    mov     rsi, r9                         ; the datagram, its checksum field in, as long as UDP says
    mov     rcx, r11
    call    xf_sum
    XF_FOLD
    cmp     eax, 0xffff
    jne     .refuse
.payload:
    mov     eax, [rdi]                      ; the destination MAC: ours (copied only once the frame is taken: a
    mov     [r10 + httpasm_xdp_frame_view.local_mac], eax   ; refusal never wrote them)
    movzx   eax, word [rdi + 4]
    mov     [r10 + httpasm_xdp_frame_view.local_mac + 4], ax
    mov     eax, [rdi + 6]                  ; the source MAC: the peer's, or the last router's - where answers go
    mov     [r10 + httpasm_xdp_frame_view.remote_mac], eax
    movzx   eax, word [rdi + 10]
    mov     [r10 + httpasm_xdp_frame_view.remote_mac + 4], ax
    movzx   eax, word [r9]                  ; the source port: the peer's
    rol     ax, 8
    mov     [r10 + httpasm_xdp_frame_view.path + httpasm_quic_path.remote + httpasm_quic_address.port], ax
    movzx   eax, word [r9 + 2]              ; the destination port: ours
    rol     ax, 8
    mov     [r10 + httpasm_xdp_frame_view.path + httpasm_quic_path.local + httpasm_quic_address.port], ax
    lea     rax, [r9 + 8]
    sub     rax, rdi
    mov     [r10 + httpasm_xdp_frame_view.payload], eax
    lea     eax, [r11 - 8]
    mov     [r10 + httpasm_xdp_frame_view.payload_length], eax
    xor     eax, eax
    ret
.refuse:
    ; Nothing of a refused frame stays in the view: the families, addresses and ECN field written before a later
    ; check refused it. The last qword is wiped too, though nothing writes it before a refusal (P22, equivalent).
    xor     eax, eax
    mov     ecx, httpasm_xdp_frame_view_size / 8
.wipe:
    mov     [r10 + rcx * 8 - 8], rax
    dec     ecx
    jnz     .wipe
    mov     eax, -1
    ret
.end:

; XF_UDP: the UDP header at r9 written and its checksum computed - the path's (r10) local port as the source, its
; remote port as the destination, r11d (the datagram's octets) as the length - over rax (the pseudo-header's addresses
; and protocol, summed by the caller), the length twice (the header's word and the pseudo-header's: the same two
; octets), the ports, and the payload (r8d octets at r9 + 8: the caller's, stored long before this call). The header's
; own words are summed from the registers that write them, never loaded back: a qword load of the two dwords just
; stored spans two pending stores, which the store buffer cannot forward, and waits for both to reach the cache (step
; 11a measured the builder at 88.5 ns over IPv4 and 78.8 over IPv6 against the parser's 60 that way - 11a's second
; part, this, removed it). A computed 0 goes as all ones (RFC 768: 0 says none was computed; all ones is the same sum,
; so the receiver's check holds). Clobbers rax, rcx, rdx, rsi and the flags.
%macro XF_UDP 0
    movzx   ecx, word [r10 + httpasm_quic_path.local + httpasm_quic_address.port]
    rol     cx, 8
    movzx   edx, word [r10 + httpasm_quic_path.remote + httpasm_quic_address.port]
    rol     dx, 8
    shl     edx, 16
    or      ecx, edx
    mov     [r9], ecx                       ; the source port (ours), the destination port (the peer's)
    add     rax, rcx                        ; (each add's carry added back: IPv6's pseudo-header sum may be near 2^64)
    adc     rax, 0
    mov     ecx, r11d
    rol     cx, 8
    movzx   ecx, cx
    mov     [r9 + 4], ecx                   ; the length, then the checksum's 0 until it is known
    add     rax, rcx                        ; the header's length word,
    adc     rax, 0
    add     rax, rcx                        ; and the pseudo-header's
    adc     rax, 0
    lea     rsi, [r9 + 8]                   ; the payload (8 is even: its words keep their place in the datagram's)
    mov     ecx, r8d
    call    xf_sum
    XF_FOLD
    not     eax
    test    ax, ax
    jnz     %%store
    mov     eax, 0xffff
%%store:
    mov     [r9 + 6], ax
%endmacro

; -----------------------------------------------------------------------------
; int64_t httpasm_xdp_frame_build(uint8_t *frame, const httpasm_quic_path *path, const uint8_t local_mac[6],
;                                 const uint8_t remote_mac[6], uint32_t payload_length, uint32_t ecn,
;                                 uint32_t flow_label)
;   (M4 step 11) Writes the headers of a frame that carries payload_length octets of UDP payload - already at frame
;   + h, h the headers' octets the answer gives - from path's local address and port to its remote ones, from
;   local_mac to remote_mac (the peer's, or the next router's), with ecn's low two bits as the IP header's ECN field:
;   Ethernet (14 octets), IPv4 (20: no options; don't-fragment set and an identification of 0, as RFC 6864 4.1 lets
;   an atomic datagram have; TTL 64) or IPv6 (40: hop limit 64, flow_label's low 20 bits as its flow label - RFC 9000
;   9.7's SHOULD, the label the connection keys per path, httpasm_quic_burst.flow_label; IPv4 has none and ignores
;   it), then UDP (8), both checksums computed - UDP's over the pseudo-header, the header and the payload, as IPv6
;   requires and IPv4 allows (a computed 0 goes as all ones, RFC 768). The path's scope_id is not the frame's
;   business (the datapath picks the interface).
;   Returns h - HTTPASM_XDP_IPV4_HEADERS (42) or HTTPASM_XDP_IPV6_HEADERS (62) - or -1 (nothing written) when the
;   path's two families differ or are neither 2 (AF_INET) nor 10 (AF_INET6), or the datagram is longer than its IP
;   header can say (65,507 octets of payload over IPv4, 65,527 over IPv6). Footgun: nothing checks that the frame
;   holds h + payload_length octets - the caller's frame (an AF_XDP UMEM frame) bounds it.
;   In: rdi frame, rsi path, rdx local_mac, rcx remote_mac, r8d payload_length, r9d ecn, [rsp + 8] flow_label (the
;   seventh argument: System V's stack; nothing is pushed before it is read). A leaf but for xf_sum: clobbers rax,
;   rcx, rdx, rsi, r8-r11 and the flags.
; -----------------------------------------------------------------------------
global httpasm_xdp_frame_build:function (httpasm_xdp_frame_build.end - httpasm_xdp_frame_build)
align 16
httpasm_xdp_frame_build:
    mov     r10, rsi                        ; the path (rsi is xf_sum's)
    movzx   eax, word [r10 + httpasm_quic_path.local + httpasm_quic_address.family]
    cmp     ax, [r10 + httpasm_quic_path.remote + httpasm_quic_address.family]
    jne     .refuse
    cmp     eax, XF_AF_INET
    je      .v4_length
    cmp     eax, XF_AF_INET6
    jne     .refuse
    cmp     r8d, 65535 - 8
    ja      .refuse                         ; IPv6's payload length counts UDP's header and payload
    jmp     .ethernet
.v4_length:
    cmp     r8d, 65535 - 20 - 8
    ja      .refuse                         ; IPv4's total length counts its own header too
.ethernet:
    mov     esi, [rcx]                      ; the destination: the peer's (or the next router's) MAC
    mov     [rdi], esi
    movzx   esi, word [rcx + 4]
    mov     [rdi + 4], si
    mov     esi, [rdx]                      ; the source: ours
    mov     [rdi + 6], esi
    movzx   esi, word [rdx + 4]
    mov     [rdi + 10], si
    lea     r11d, [r8 + 8]                  ; the UDP datagram's octets
    and     r9d, 3                          ; the ECN field
    cmp     eax, XF_AF_INET6
    je      .ipv6
    ; IPv4's header, its checksum summed from the registers that write it (XF_UDP says why) - its words as little-
    ; endian dwords, the fold's 2^16 = 1 taking each dword as its two words: the first (version, IHL, TOS) from the dword
    ; that also writes the EtherType, then total length and identification, flags and TTL and protocol, both addresses.
    mov     eax, r9d                        ; the EtherType (08 00), version 4 and IHL 5 (0x45), then DSCP 0 with
    shl     eax, 24                         ; ECN in the TOS octet's low two bits
    or      eax, 0x00450008
    mov     [rdi + 12], eax
    shr     eax, 16                         ; the header's first word: the sum starts there
    lea     ecx, [r11 + 20]                 ; the total length, big-endian, then identification 0
    rol     cx, 8
    movzx   ecx, cx
    mov     [rdi + XF_ETH + 2], ecx
    add     eax, ecx
    mov     ecx, (XF_UDP << 24) | (64 << 16) | 0x0040   ; 40 00: don't fragment, offset 0; TTL 64; UDP
    mov     [rdi + XF_ETH + 6], ecx
    add     rax, rcx
    mov     ecx, [r10 + httpasm_quic_path.local + httpasm_quic_address.address]
    mov     [rdi + XF_ETH + 12], ecx        ; the source: ours
    add     rax, rcx
    mov     edx, [r10 + httpasm_quic_path.remote + httpasm_quic_address.address]
    mov     [rdi + XF_ETH + 16], edx        ; the destination: the peer's
    add     rax, rdx                        ; (five values under 2^32: no carry out of 64 bits)
    lea     rsi, [rcx + rdx + XF_PSEUDO_PROTO]  ; the pseudo-header's sum (both addresses, the zero and protocol
    XF_FOLD                                 ; octets), kept past the fold, which takes edx
    not     eax
    mov     [rdi + XF_ETH + 10], ax         ; (IPv4's header checksum may be 0: no special value there)
    lea     r9, [rdi + XF_ETH + 20]
    mov     rax, rsi
    XF_UDP
    mov     eax, HTTPASM_XDP_IPV4_HEADERS
    ret
.ipv6:
    mov     edx, [rsp + 8]                  ; the flow label (the seventh argument), its low 20 bits
    and     edx, 0xfffff
    mov     eax, r9d                        ; octet 15: the traffic class's low four bits (ECN their low two),
    shl     eax, 4                          ; then the label's high four
    mov     ecx, edx
    shr     ecx, 16
    or      eax, ecx
    shl     eax, 24                         ; under it the EtherType (86 DD), and version 6 with the class's high
    or      eax, 0x0060dd86                 ; four bits 0
    mov     [rdi + 12], eax
    mov     eax, r11d                       ; the label's low 16 bits, then the payload length (UDP's header and
    rol     ax, 8                           ; payload), both big-endian
    shl     eax, 16
    rol     dx, 8
    movzx   edx, dx
    or      eax, edx
    mov     [rdi + XF_ETH + 2], eax
    mov     eax, (64 << 8) | XF_UDP         ; the next header, UDP; the hop limit, 64
    mov     [rdi + XF_ETH + 6], ax
    ; Both addresses copied from the path, and summed as they go for the pseudo-header (four qwords, every carry
    ; added back: the movs between the adds leave the flags alone).
    mov     rax, [r10 + httpasm_quic_path.local + httpasm_quic_address.address]
    mov     [rdi + XF_ETH + 8], rax         ; the source: ours
    mov     rcx, [r10 + httpasm_quic_path.local + httpasm_quic_address.address + 8]
    mov     [rdi + XF_ETH + 16], rcx
    add     rax, rcx
    mov     rcx, [r10 + httpasm_quic_path.remote + httpasm_quic_address.address]
    mov     [rdi + XF_ETH + 24], rcx        ; the destination: the peer's
    adc     rax, rcx
    mov     rcx, [r10 + httpasm_quic_path.remote + httpasm_quic_address.address + 8]
    mov     [rdi + XF_ETH + 32], rcx
    adc     rax, rcx
    adc     rax, XF_PSEUDO_PROTO            ; the zeros and next header
    adc     rax, 0
    lea     r9, [rdi + XF_ETH + 40]
    XF_UDP
    mov     eax, HTTPASM_XDP_IPV6_HEADERS
    ret
.refuse:
    mov     rax, -1
    ret
.end:
