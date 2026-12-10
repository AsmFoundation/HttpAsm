#!/usr/bin/env python3
"""The cases of kernel-frames.tsv (M4 step 11a) and both halves of making it; make-frames.sh runs this file.

  count          prints how many datagrams `send` sends (tcpdump's -c)
  send           sends each case's datagram through Linux's own UDP sockets, from 10.99.0.2 / fd99::2 to port 443 of
                 10.99.0.1 / fd99::1 (run in the sender's namespace): its IP and UDP headers and checksums are then the
                 kernel's - an implementation independent of httpasm_xdp_frame_parse and _build
  tsv <pcap>     prints kernel-frames.tsv from tcpdump's capture of them (classic pcap, Ethernet), each frame beside its
                 case; refuses a capture of another format, a frame cut short, or a count or order that does not match
                 the cases, rather than write a vector under the wrong name

Each case varies one thing the codec must handle: payload lengths whose checksum tails differ (1, 2, 3, 33 odd, 100,
1200 - a QUIC Initial's), every ECN codepoint (IP_TOS / IPV6_TCLASS's low two bits), an IPv4 datagram sent without a
checksum (SO_NO_CHECK: 0 on the wire, RFC 768), and one whose checksum computes to 0, which the kernel sends as 0xFFFF
(CSUM_MANGLED_0) - its last two payload octets solved for here. The payloads are fixed, so a rerun makes the same
datagrams; only the MACs (veth draws them) and the kernel's own IPv4 identifications and IPv6 flow labels differ.
"""
import os
import socket
import struct
import sys

SRV = {socket.AF_INET: "10.99.0.1", socket.AF_INET6: "fd99::1"}
CLI = {socket.AF_INET: "10.99.0.2", socket.AF_INET6: "fd99::2"}
PORT = 443
SO_NO_CHECK = 11
ZERO_SUM = -1               # a case's seed when its last two octets are solved so the checksum computes to 0

# name, family, source port, ECN, payload octets, seed, SO_NO_CHECK
CASES = [
    ("ipv4-1", socket.AF_INET, 40001, 0, 1, 1, False),
    ("ipv4-2-ect1", socket.AF_INET, 40002, 1, 2, 2, False),
    ("ipv4-3-ect0", socket.AF_INET, 40003, 2, 3, 3, False),
    ("ipv4-33-ce", socket.AF_INET, 40004, 3, 33, 4, False),
    ("ipv4-100", socket.AF_INET, 40005, 2, 100, 5, False),
    ("ipv4-1200", socket.AF_INET, 40006, 2, 1200, 6, False),
    ("ipv4-64-no-checksum", socket.AF_INET, 40007, 0, 64, 7, True),
    ("ipv4-32-computes-0", socket.AF_INET, 40008, 0, 32, ZERO_SUM, False),
    ("ipv6-1", socket.AF_INET6, 40011, 0, 1, 11, False),
    ("ipv6-2-ect1", socket.AF_INET6, 40012, 1, 2, 12, False),
    ("ipv6-33-ect0", socket.AF_INET6, 40013, 2, 33, 13, False),
    ("ipv6-100-ce", socket.AF_INET6, 40014, 3, 100, 14, False),
    ("ipv6-1200", socket.AF_INET6, 40015, 2, 1200, 15, False),
    ("ipv6-32-computes-0", socket.AF_INET6, 40016, 0, 32, ZERO_SUM, False),
]


def octets(n, seed):
    """A case's fixed octets, which differ by seed (XdpFrameTests computes the same to check what it parsed).

    Args:
        n: How many.
        seed: Which run of them.

    Returns:
        bytes: octet i is (seed x 31 + i x 7) mod 256.
    """
    return bytes((seed * 31 + i * 7) & 0xFF for i in range(n))


def ones_sum(data):
    """RFC 1071's ones'-complement sum, the model the zero-checksum case is solved with.

    Args:
        data: The octets, summed as big-endian 16-bit words (an odd last octet padded with 0).

    Returns:
        int: The sum folded to 16 bits, not complemented (0xFFFF for data that checks).
    """
    if len(data) % 2:
        data += b"\0"
    s = 0
    for (w,) in struct.iter_unpack("!H", data):
        s += w
        s = (s & 0xFFFF) + (s >> 16)
    return s


def payload(family, sport, n, seed):
    """A case's payload.

    For ZERO_SUM, n - 2 octets of seed 99 and then the word that brings the sum of the pseudo-header, the UDP header
    (its checksum 0) and the payload to 0xFFFF, so the checksum the kernel computes is 0 - which it sends as 0xFFFF.

    Args:
        family: socket.AF_INET or socket.AF_INET6 (which addresses the pseudo-header holds).
        sport: The source port (it is in the UDP header the checksum covers).
        n: The payload's octets (2 or more for ZERO_SUM).
        seed: octets()'s seed, or ZERO_SUM.

    Returns:
        bytes: The n octets.
    """
    if seed != ZERO_SUM:
        return octets(n, seed)
    body = octets(n - 2, 99)
    length = 8 + n
    src, dst = socket.inet_pton(family, CLI[family]), socket.inet_pton(family, SRV[family])
    if family == socket.AF_INET:
        pseudo = src + dst + struct.pack("!BBH", 0, 17, length)
    else:
        pseudo = src + dst + struct.pack("!I3xB", length, 17)
    header = struct.pack("!HHHH", sport, PORT, length, 0)
    return body + struct.pack("!H", (~ones_sum(pseudo + header + body)) & 0xFFFF)


def send():
    """Sends every case's datagram from the sender's addresses (run inside the sender's namespace).

    Each from its own socket bound to the case's source port (the capture's order check reads it), with the case's
    ECN codepoint in IP_TOS or IPV6_TCLASS and, for the IPv4 case that asks, SO_NO_CHECK.

    Raises:
        OSError: An address is not configured here, a port is taken, or the kernel refuses a send.
    """
    for _, family, sport, ecn, n, seed, no_check in CASES:
        s = socket.socket(family, socket.SOCK_DGRAM)
        s.bind((CLI[family], sport))
        if family == socket.AF_INET:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, ecn)
            if no_check:
                s.setsockopt(socket.SOL_SOCKET, SO_NO_CHECK, 1)
        else:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_TCLASS, ecn)
        s.sendto(payload(family, sport, n, seed), (SRV[family], PORT))
        s.close()


def frames(path):
    """The frames of a classic pcap file, in capture order.

    Args:
        path: tcpdump's -w output (little-endian, microsecond timestamps, Ethernet link type).

    Yields:
        bytes: Each frame whole.

    Raises:
        SystemExit: The file has another format or link type, or a frame was cut short by the snap length.
        OSError: The file cannot be read.
    """
    data = open(path, "rb").read()
    (magic,) = struct.unpack_from("<I", data, 0)
    if magic != 0xA1B2C3D4:
        sys.exit(f"frames.py: not a little-endian microsecond pcap (magic {magic:#x})")
    (linktype,) = struct.unpack_from("<I", data, 20)
    if linktype != 1:
        sys.exit(f"frames.py: link type {linktype}, not Ethernet")
    at = 24
    while at < len(data):
        _, _, included, original = struct.unpack_from("<IIII", data, at)
        at += 16
        if included != original:
            sys.exit(f"frames.py: a frame cut to {included} of {original} octets")
        yield data[at:at + included]
        at += included


def tsv(path):
    """Prints kernel-frames.tsv: its header lines, then one line per case with the frame captured for it.

    Args:
        path: The capture of `send`'s datagrams.

    Raises:
        SystemExit: The capture holds another count of frames than there are cases, or a frame's source port is not
            its case's (out of order, or a stray datagram).
        OSError: The capture cannot be read.
    """
    got = list(frames(path))
    if len(got) != len(CASES):
        sys.exit(f"frames.py: {len(got)} frames captured for {len(CASES)} cases")
    print(f"# Frames Linux {os.uname().release} built for UDP datagrams its own sockets sent (M4 step 11a; "
          "make-frames.sh and frames.py beside this file made it), captured at the receiving end of a veth pair "
          "with the sender's checksum offload off, so every UDP checksum is the kernel's.")
    print("# From 10.99.0.2 / fd99::2 to port 443 of 10.99.0.1 / fd99::1. Each payload octet i is "
          "(seed x 31 + i x 7) mod 256; seed -1: the first n - 2 octets of seed 99, the last two solved so UDP's "
          "checksum computes to 0 (sent as ffff).")
    print("# name\tfamily\tsource port\tecn\tpayload octets\tseed\tUDP checksum as sent\tthe frame (hex)")
    for (name, family, sport, ecn, n, seed, _), frame in zip(CASES, got):
        udp = 14 + (20 if family == socket.AF_INET else 40)     # Ethernet, then IPv4 without options or IPv6
        port, = struct.unpack_from("!H", frame, udp)
        if port != sport:
            sys.exit(f"frames.py: {name}: the frame came from port {port}, not {sport} (out of order)")
        checksum, = struct.unpack_from("!H", frame, udp + 6)
        print(f"{name}\t{4 if family == socket.AF_INET else 6}\t{sport}\t{ecn}\t{n}\t{seed}\t{checksum:04x}\t{frame.hex()}")


if __name__ == "__main__":
    if sys.argv[1:] == ["count"]:
        print(len(CASES))
    elif sys.argv[1:] == ["send"]:
        send()
    elif len(sys.argv) == 3 and sys.argv[1] == "tsv":
        tsv(sys.argv[2])
    else:
        sys.exit("usage: frames.py count | send | tsv <capture.pcap>")
