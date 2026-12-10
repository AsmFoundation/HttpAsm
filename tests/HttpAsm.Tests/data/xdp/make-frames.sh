#!/bin/bash
# make-frames.sh - writes kernel-frames.tsv (M4 step 11a): frames Linux's own UDP stack builds, which XdpFrameTests
# reads with httpasm_xdp_frame_parse and builds again with httpasm_xdp_frame_build - IP's and UDP's headers and
# checksums from an implementation independent of ours.
#
# How: two network namespaces of its own joined by a veth pair; the sender's checksum offload off (veth would otherwise
# hand each frame over with UDP's checksum unfilled, for the receiver to trust) and GRO off at the receiver (each
# datagram captured as it came); the neighbours resolved before the capture (no datagram waits in ARP's or NDP's
# queue); tcpdump at the receiver while frames.py sends from the sender's namespace, ending by itself after the last
# case (-c); then frames.py writes the TSV from the capture, refusing one that does not match its cases. The
# namespaces go when it ends, whatever the outcome.
#
# Needs: root, veth, ip, ethtool, tcpdump and python3. Made on 2026-12-10 on VM 920 (Debian 13, Linux 6.12.121) on
# the homelab's worker2.
# Usage: sudo bash make-frames.sh > kernel-frames.tsv   (exits non-zero, with nothing usable written, when a step fails)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
srv=httpasm-xdpk-srv
cli=httpasm-xdpk-cli
pcap=""
# cleanup: removes both namespaces (their veth pair goes with them) and the capture, if any; quiet about what is not
# there, so it serves as the start's sweep of a run that died half way as well as the exit trap. No arguments; always
# returns 0.
cleanup() {
  ip netns del "$srv" 2>/dev/null || true
  ip netns del "$cli" 2>/dev/null || true
  # (an if, not `[ ] && rm`: a false test as the last command would return 1, and set -e ends the script there)
  if [ -n "$pcap" ]; then rm -f "$pcap"; fi
  return 0
}
trap cleanup EXIT
cleanup
ip netns add "$srv"
ip netns add "$cli"
ip link add k0 netns "$srv" type veth peer name k1 netns "$cli"
ip -n "$srv" addr add 10.99.0.1/24 dev k0
ip -n "$cli" addr add 10.99.0.2/24 dev k1
ip -n "$srv" addr add fd99::1/64 dev k0 nodad
ip -n "$cli" addr add fd99::2/64 dev k1 nodad
ip -n "$srv" link set k0 up
ip -n "$cli" link set k1 up
ip netns exec "$cli" ethtool -K k1 tx off >/dev/null
ip netns exec "$srv" ethtool -K k0 gro off >/dev/null
ip netns exec "$cli" ping -c1 -W2 10.99.0.1 >/dev/null
ip netns exec "$cli" ping -6 -c1 -W2 fd99::1 >/dev/null
# The capture's name ends in .pcap (tcpdump's AppArmor profile writes only such files); -Z root keeps tcpdump from
# dropping to its own user, which could not write a file mktemp made for root.
pcap=$(mktemp --suffix=.pcap)
count=$(python3 "$here/frames.py" count)
ip netns exec "$srv" timeout 20 tcpdump -Z root -i k0 -c "$count" -U -w "$pcap" 'udp dst port 443' 2>/dev/null &
dump=$!
sleep 2                                     # tcpdump's capture open before the first datagram
ip netns exec "$cli" python3 "$here/frames.py" send
wait "$dump"
python3 "$here/frames.py" tsv "$pcap"
