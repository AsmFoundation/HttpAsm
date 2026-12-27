#!/usr/bin/env bash
# =============================================================================
# xdp.sh - AF_XDP's datapath end to end (M4 step 11c; docs/DESIGN.md, M4 step 11): httpasm-serve (tests/interop/
# serve.c) serving HTTP/3 with --xdp on one end of a veth pair, httpasm-h3get (tests/interop/h3get.c) asking from the
# other, each in a network namespace of the script's own - so every QUIC datagram the server receives crosses its XDP
# program and AF_XDP sockets, and every one it sends is a frame it built.
#
# The cases, each a server started and stopped (its "xdp received ... sent ... fallbacks ..." line read at the stop):
#   ipv4, ipv6          GETs, a 200,000-octet answer, POSTs echoed back (every octet checked by h3get), then a
#                       connection of 3 MB down and 2 MB echoed, then 2 more of a GET each, on 4 workers over 4
#                       queues: every request answered; frames received and sent; none refused; none handed to
#                       another worker (a connection is the worker's whose
#                       queue its Initial came on); no burst left to the kernel's socket (fallbacks 0: the peer's MAC
#                       is learnt from its first frame); the namespace's kernel UDP counters unmoved (AF_XDP carried
#                       every datagram); 4 sockets; copy mode (veth has no zero-copy); TCP on the same port still
#                       reaches the kernel's listener (the program passes everything but our UDP)
#   uring               ipv4's on io_uring (--uring on): the sockets' polls on the ring
#   queues              8 workers over 4 queues, 8 connections: 4 sockets, and still every connection the worker's of
#                       its queue - none named past the queues, where a worker has no socket (the first VM run's
#                       finding: such a connection answered through the kernel's UDP)
#   control             (before the cases above) the server without --xdp: the kernel's UDP counters move - the
#                       check that they stay still under AF_XDP reads real numbers
#   strays              16 datagrams for no connection with random IDs: the ones named elsewhere handed over (the
#                       count above 0), each answered by a stateless reset through its named worker's own socket, to
#                       the MAC another worker learnt; then 4 with UDP's checksum unfilled, each refused
#   fewer               2 workers on the 4 queues: 2 sockets; a connection steered (XPS) to a queue no socket holds
#                       goes through the kernel both ways, its answers fallbacks (no MAC known yet); one steered to a
#                       socket's queue goes through AF_XDP
#   asymmetric          a second veth pair, 4 receive queues and 2 send queues at the server's end: 2 sockets
#   restart             one server stopped and started again in one process (serve --restart on): the stop itself
#                       detaches the program (the process alive); the queues cut to 2 between the runs, the second
#                       start makes 2 sockets where the first made 4, and serves through them
#   linklocal           the server on its own link-local address (with its scope), the client asking from its own:
#                       served through AF_XDP, the client's link-local source given the interface as its scope
#   moved               the client's MAC changed between connections (its last two octets, then its first): the
#                       server learns the new one from its first frame and answers to it
#   foreign             frames to another address (passed by the program; the kernel, forwarding nothing, drops
#                       them), to the server's address under another station's MAC (refused, as the kernel drops
#                       PACKET_OTHERHOST), and under the broadcast MAC (taken, as the kernel takes them)
#   budget              100 datagrams waiting at one wakeup (the server SIGSTOPped while they came): all received,
#                       64 at the first readiness and the rest at the next
#   full                the receive ring full: 1,100 datagrams of 1,400 octets at a stopped server of one worker (the
#                       ring's 1,024 received, the rest dropped by the kernel), each wakeup's stateless resets written
#                       while 960 frames still wait - none of them overwritten (refused 0) - then 100 more, received
#                       whole (the fill ring taken again)
#   later               GET /later/300, answered by a thread of serve's 300 ms after the request, while the client
#                       waits in silence: the send pass's flush alone puts the answer on the wire (copy mode sends a
#                       frame only when the kernel is woken - or the socket polled, which an arrival does)
#   tap, bridge         a TAP device, whose channels read 0 (one queue: one socket, served); a bridge, which
#                       answers no channel query and has no native XDP (-95 at the attach, nothing left attached)
#   any                 --bind :: and 0.0.0.0 with --xdp: create refuses each (-22)
#   family              a server of one family whose options also carry the other family's address (its flag unset):
#                       frames to that address go to the kernel, none to the datapath - IPv4 then IPv6
#   refused             --xdp without --xdp-copy on veth: the start fails with -95 (EOPNOTSUPP: no zero-copy), and
#                       the interface keeps no XDP program
#   busy                a second server's AF_XDP on an interface the first holds: its start fails with -16 (EBUSY),
#                       a second later (its binds try again for that long), and the first serves on
#   handover            a second server started while the first holds the interface, the first stopped within the
#                       second's second of tries: the second takes the interface over and serves
#   restart-now         a stop and a start on its heels in one process (serve --restart now): the start's binds may
#                       meet the stop's queues not yet let go, and try again - all 4 sockets, served
# ipv4 and ipv6 also capture the frames the server built at the client's end (tcpdump): every one from the server's
# MAC to the client's, no bad checksum, ECT(0) marks, and IPv6 flow labels not 0. Each serving case first checks the
# program attached is the server's, in the driver's mode; the second connection of ipv4, ipv6, uring and queues moves
# more than a ring's 1,024 frames each way through one socket (every ring's index wraps). After every case the
# interface holds no XDP program (the link's close detached it), and a server that does not stop within 20 s of its
# SIGTERM is a failure.
#
# Needs: root (the namespaces, veth, the XDP program and its sockets), a kernel with AF_XDP and veth's native XDP
# (5.9 or later: the library attaches through a BPF link), ip, ethtool (veth's offloads), tcpdump (the wire checks),
# ps, openssl (a certificate for the run), and the programs built (tests/native/build.sh: serve and h3get in BIN).
# Without root, a tool or AF_XDP
# (a start answering -97: WSL2's kernel has none) it says why and exits 0 - unless HTTPASM_REQUIRE_XDP=1 (CI), which
# makes that a failure, so a run meant to prove the datapath cannot pass by skipping it. tests/run-linux.sh runs it
# after the other native programs, through sudo when that needs no password; HTTPASM_COVERAGE_DIR passes through, so
# the coverage run counts the datapath's blocks too.
#
# Usage: sudo [HTTPASM_REQUIRE_XDP=1] [HTTPASM_XDP_FAIL_FAST=1] tests/native/xdp.sh BIN
#   HTTPASM_XDP_FAIL_FAST=1 ends the run at the first failure (a mutation judge's setting) instead of running on.
# Exit status: 0 every case passed (or skipped, as above); 1 a case failed; 2 a usage error.
# =============================================================================
set -uo pipefail
bin="${1:-}"
[ -n "$bin" ] && [ -x "$bin/serve" ] && [ -x "$bin/h3get" ] || { echo "usage: xdp.sh BIN (serve and h3get built in BIN)" >&2; exit 2; }

# skip WHY: not a machine that can run this - a failure under HTTPASM_REQUIRE_XDP=1, else said and passed.
skip() {
  if [ "${HTTPASM_REQUIRE_XDP:-}" = 1 ]; then echo "xdp.sh: FAILED: $1 (HTTPASM_REQUIRE_XDP=1)" >&2; exit 1; fi
  echo "xdp.sh: skipped: $1"
  exit 0
}
[ "$(id -u)" = 0 ] || skip "not root"
command -v ip >/dev/null || skip "no ip command"
command -v openssl >/dev/null || skip "no openssl"
command -v ethtool >/dev/null || skip "no ethtool"
command -v tcpdump >/dev/null || skip "no tcpdump"
command -v ps >/dev/null || skip "no ps"

tag="$$"
srv="hxsrv$tag"
cli="hxcli$tag"
dev="hxs${tag: -6}"                     # interface names: 15 characters at most
peer="hxc${tag: -6}"
adev="hxa${tag: -6}"                    # the asymmetric pair: 4 receive queues, 2 send queues on the server's end
apeer="hxb${tag: -6}"
work="$(mktemp -d)"
failures=0
server_pid=""

# cleanup: the namespaces (their veth pair with them), any server still running, the run's files. Quiet about what is
# not there, so it serves as the start's sweep and as the exit trap; always returns 0.
cleanup() {
  if [ -n "$server_pid" ]; then kill -KILL "$server_pid" 2>/dev/null; wait "$server_pid" 2>/dev/null; fi
  ip netns del "$srv" 2>/dev/null
  ip netns del "$cli" 2>/dev/null
  rm -rf "$work"
  return 0
}
trap cleanup EXIT

# fail CASE WHAT: a case's failure, said, and counted (the run goes on to the next case) - or, under
# HTTPASM_XDP_FAIL_FAST=1, the run ended there (exit 1; the EXIT trap's cleanup still runs): a mutation judge needs
# only the first failure, and a datapath a mutant broke would otherwise sit out every later case's timeouts, minutes
# a mutant.
fail() {
  echo "xdp.sh: FAILED: $1: $2" >&2
  failures=$((failures + 1))
  if [ "${HTTPASM_XDP_FAIL_FAST:-}" = 1 ]; then
    echo "xdp.sh: $failures failures (HTTPASM_XDP_FAIL_FAST=1: the first ends the run)" >&2
    exit 1
  fi
}

# The two namespaces over a veth pair of 4 queues each way, both families, GRO on (veth's NAPI, which its native XDP
# rides), the neighbours resolved before any case.
ip netns add "$srv" || skip "cannot make a network namespace"
ip netns add "$cli"
ip link add "$dev" numrxqueues 4 numtxqueues 4 netns "$srv" type veth peer name "$peer" numrxqueues 4 numtxqueues 4 netns "$cli" \
  || skip "no veth"
# IPv6's addresses kept through a down and an up of the link (keep_addr_on_down): the moved case takes the client's
# end down to change its MAC, and Linux drops an interface's IPv6 addresses at a down by default - every later IPv6
# send would then find no route (found when the family case, after moved, could not send to fd99:7::1).
ip netns exec "$srv" sysctl -qw "net.ipv6.conf.$dev.keep_addr_on_down=1"
ip netns exec "$cli" sysctl -qw "net.ipv6.conf.$peer.keep_addr_on_down=1"
ip -n "$srv" addr add 10.99.7.1/24 dev "$dev"
ip -n "$cli" addr add 10.99.7.2/24 dev "$peer"
ip -n "$srv" addr add fd99:7::1/64 dev "$dev" nodad
ip -n "$cli" addr add fd99:7::2/64 dev "$peer" nodad
ip -n "$srv" link set lo up
ip -n "$cli" link set lo up
ip -n "$srv" link set "$dev" up
ip -n "$cli" link set "$peer" up
ip netns exec "$srv" ethtool -K "$dev" gro on >/dev/null 2>&1
ip netns exec "$cli" ethtool -K "$peer" gro on >/dev/null 2>&1
# The client's checksum offload off: with it on, veth hands each frame to its peer with UDP's checksum unfilled
# (CHECKSUM_PARTIAL) and the peer's kernel trusts it - but AF_XDP sees the frame as it is, and the parser checks the
# checksum (as a real NIC's wire always carries it whole). Found by this script's first run: every frame refused.
ip netns exec "$cli" ethtool -K "$peer" tx off >/dev/null 2>&1 || { echo "xdp.sh: ethtool could not turn veth's offload off" >&2; exit 1; }
ip netns exec "$cli" ping -c1 -W2 10.99.7.1 >/dev/null || { fail setup "no IPv4 between the namespaces"; exit 1; }
ip netns exec "$cli" ping -6 -c1 -W2 fd99:7::1 >/dev/null || { fail setup "no IPv6 between the namespaces"; exit 1; }
# A second pair whose server end has 4 receive queues and 2 send queues: a socket both receives and sends on its
# queue, so the datapath takes the queues both directions have (2), not the larger count.
ip link add "$adev" numrxqueues 4 numtxqueues 2 netns "$srv" type veth peer name "$apeer" numrxqueues 2 numtxqueues 4 netns "$cli"
ip -n "$srv" addr add 10.99.8.1/24 dev "$adev"
ip -n "$cli" addr add 10.99.8.2/24 dev "$apeer"
ip -n "$srv" link set "$adev" up
ip -n "$cli" link set "$apeer" up
ip netns exec "$srv" ethtool -K "$adev" gro on >/dev/null 2>&1
ip netns exec "$cli" ethtool -K "$apeer" tx off >/dev/null 2>&1 || { echo "xdp.sh: ethtool could not turn veth's offload off" >&2; exit 1; }
ip netns exec "$cli" ping -c1 -W2 10.99.8.1 >/dev/null || { fail setup "no IPv4 over the asymmetric pair"; exit 1; }
# The two ends' MACs, for the wire checks: every frame the server builds goes from its own to the client's.
server_mac="$(ip -n "$srv" link show dev "$dev" | sed -n 's/.*link\/ether \([0-9a-f:]*\).*/\1/p')"
client_mac="$(ip -n "$cli" link show dev "$peer" | sed -n 's/.*link\/ether \([0-9a-f:]*\).*/\1/p')"
[ -n "$server_mac" ] && [ -n "$client_mac" ] || { fail setup "the veth pair's MACs could not be read"; exit 1; }

# A certificate for the run (h3get judges none without --trust).
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$work/key.pem" -out "$work/cert.pem" \
  -days 1 -subj "/CN=localhost" >/dev/null 2>&1 || { fail setup "openssl could not make a certificate"; exit 1; }

# no_program [DEV]: whether the interface (default the first pair's) holds no XDP program (ip's detail names it while
# one is attached: "prog/xdp" natively, "prog/xdpgeneric" in the generic mode - either matches).
no_program() {
  local link
  link="$(ip -n "$srv" -d link show dev "${1:-$dev}")"     # (read whole first: wire_check's note on grep -q)
  ! grep -q "prog/xdp" <<< "$link"
}

# attached_ours [DEV]: whether the interface holds this server's program in the driver's own mode - its name
# httpasm_xdp (BPF_PROG_LOAD's prog_name) on ip's "prog/xdp" line; the generic mode's "prog/xdpgeneric" is not it.
attached_ours() {
  local link
  link="$(ip -n "$srv" -d link show dev "${1:-$dev}")"
  grep -q "prog/xdp id [0-9]* name httpasm_xdp " <<< "$link"
}

# running PID: whether the process runs (a zombie - exited, not yet waited for - does not: kill -0 would say it does).
running() {
  local state
  state="$(ps -o stat= -p "$1" 2>/dev/null)"
  [ -n "$state" ] && [ "${state#Z}" = "$state" ]
}

# start_server LOG ARGS...: httpasm-serve in the server's namespace with the run's certificate, HTTP/3 and ARGS;
# waits for its listening line (5 s at most). Sets server_pid and port; returns 1 when it did not start (a server that
# exited is reaped at once, its log holding why; one still starting after 5 s - a start that hangs - is killed, so no
# case leaves a process behind).
start_server() {
  local log="$1"; shift
  # (Emptied here, not by the background job's own ">", which may come behind the first look: that would read an earlier server's line.)
  : > "$log"
  ip netns exec "$srv" "$bin/serve" --cert "$work/cert.pem" --key "$work/key.pem" --h3 on --port 0 "$@" >> "$log" 2>&1 &
  server_pid=$!
  local tries=50
  while [ $tries -gt 0 ]; do
    if grep -q "listening on" "$log"; then
      port="$(sed -n 's/.*listening on .*:\([0-9]*\) (.*/\1/p' "$log" | head -1)"
      return 0
    fi
    running "$server_pid" || { wait "$server_pid" 2>/dev/null; server_pid=""; return 1; }
    sleep 0.1
    tries=$((tries - 1))
  done
  echo "xdp.sh: a start still running after 5 s, killed" >> "$log"
  kill -KILL "$server_pid" 2>/dev/null
  wait "$server_pid" 2>/dev/null
  server_pid=""
  return 1
}

# stop_server: SIGTERM, then the wait (the server prints its xdp line before it stops) - 20 s at most: a watchdog
# kills a server still running then, and the run counts that a failure (a hang must not hold the run). The watchdog's
# own kill comes from its subshell, so stopping the subshell first leaves it nothing to kill. Clears server_pid.
stop_server() {
  local status watchdog
  kill -TERM "$server_pid" 2>/dev/null
  ( sleep 20; kill -KILL "$server_pid" 2>/dev/null ) &
  watchdog=$!
  wait "$server_pid" 2>/dev/null
  status=$?
  kill "$watchdog" 2>/dev/null
  wait "$watchdog" 2>/dev/null
  [ "$status" -ne 137 ] || fail stop "the server did not stop within 20 s of SIGTERM (killed)"
  server_pid=""
}

# capture_start NAME FILTER: tcpdump in the client's namespace on the first pair, the frames FILTER selects with
# their link-level headers and IP details (-e -v), to NAME.wire - waiting for it to listen (5 s at most). Sets
# capture_pid.
capture_start() {
  ip netns exec "$cli" tcpdump -i "$peer" -e -n -v -l -c 2000 "$2" > "$work/$1.wire" 2> "$work/$1.wire.log" &
  capture_pid=$!
  local tries=50
  while [ $tries -gt 0 ] && ! grep -q "listening on" "$work/$1.wire.log"; do sleep 0.1; tries=$((tries - 1)); done
}

# capture_stop: the capture ended (SIGINT: it flushes what it has) and waited for.
capture_stop() {
  sleep 0.5
  kill -INT "$capture_pid" 2>/dev/null
  wait "$capture_pid" 2>/dev/null
  capture_pid=""
}

# wire_check NAME FAMILY: the frames the server built, as the client's end saw them - some captured; every one from
# the server's MAC to the client's (one "ethertype" line each: "SRC > DST, ethertype ..."); none with a checksum
# tcpdump calls bad; some carrying ECT(0) (the connection's ECN, RFC 9000 13.4: the burst's mark in the IP header);
# and over IPv6 a flow label not 0 (the label the connection keys per path, RFC 9000 9.7's SHOULD).
wire_check() {
  local name="$1" family="$2" wire="$work/$1.wire" frames others labelled
  frames="$(grep -c "ethertype" "$wire")"
  [ "$frames" -gt 0 ] || { fail "$name" "no frame of the server's captured at the client's end"; return; }
  # Counted, never "grep -q" at a pipe's end: under pipefail its early exit can kill the grep feeding it (SIGPIPE),
  # and the pipe's status then says the opposite - found when the label check below failed on frames that had labels.
  others="$(grep "ethertype" "$wire" | grep -v -c "^[0-9:.]* $server_mac > $client_mac, ")"
  [ "$others" -eq 0 ] || fail "$name" "$others frames not from $server_mac to $client_mac: $(grep "ethertype" "$wire" | grep -v -m1 "$server_mac > $client_mac")"
  grep -q -i "bad .*cksum\|bad .*sum" "$wire" && fail "$name" "a frame with a bad checksum: $(grep -i -m1 "bad" "$wire")"
  if [ "$family" = 4 ]; then
    grep -q "ECT(0)" "$wire" || fail "$name" "no frame marked ECT(0) of $frames"
  else
    grep -q "class 0x02" "$wire" || fail "$name" "no frame marked ECT(0) (class 0x02) of $frames"
    labelled="$(grep -c "flowlabel 0x[0-9a-f]*[1-9a-f]" "$wire")"     # tcpdump names a label only when it is not 0
    [ "$labelled" -gt 0 ] || fail "$name" "every flow label 0 of $frames: $(grep -m1 "ethertype" "$wire")"
  fi
  echo "xdp.sh: $name: $frames frames on the wire from $server_mac to $client_mac${labelled:+, $labelled with flow labels}"
}

# xps_to QUEUE: the client's first-pair sends steered to one transmit queue (every CPU's XPS mask on it, none on the
# others); veth hands each frame to the peer's receive queue of the same index. "none" clears every mask (the hash
# chooses again).
xps_to() {
  local cpus words mask k q
  cpus="$(nproc)"
  words=$(( (cpus + 31) / 32 ))
  mask=""
  for k in $(seq "$words"); do
    if [ "$k" -eq 1 ] && [ $((cpus % 32)) -ne 0 ]; then
      mask="$(printf '%x' $(( (1 << (cpus % 32)) - 1 )))"
    else
      mask="${mask:+$mask,}ffffffff"
    fi
  done
  for q in 0 1 2 3; do
    if [ "$1" = "$q" ]; then
      ip netns exec "$cli" sh -c "echo $mask > /sys/class/net/$peer/queues/tx-$q/xps_cpus"
    else
      ip netns exec "$cli" sh -c "echo 0 > /sys/class/net/$peer/queues/tx-$q/xps_cpus"
    fi
  done
}

# stat LOG NAME [last]: a number from the server's xdp line ("... NAME N ..."), or -1 without the line - the first
# line, or with "last" the last (a restarted server prints one a run).
stat() {
  local value pick=head
  [ "${3:-}" = last ] && pick=tail
  value="$(sed -n "s/.*httpasm-serve: xdp .*\\b$2 \\([0-9]*\\).*/\\1/p" "$1" | "$pick" -1)"
  echo "${value:--1}"
}

# wait_line LOG TEXT: waits for TEXT in LOG, 10 s at most; returns 1 when it did not come.
wait_line() {
  local tries=100
  while [ $tries -gt 0 ]; do
    grep -q "$2" "$1" && return 0
    sleep 0.1
    tries=$((tries - 1))
  done
  return 1
}

# queues_to N: both ends of the first pair cut (or given back) to N queues each way (ethtool -L; veth takes it while
# up). Both, because veth runs the receiving end's XDP only for a frame whose sending queue the receiving end has as
# a receive queue (its NAPI's) - a client queue past the server's would carry frames past the program. Tried again
# for 5 s: the kernel lets go of a closed AF_XDP socket's queue in deferred work (its buffer pool's release), and
# refuses the cut while it holds one ("existing zerocopy AF_XDP sockets") - found by the coverage build's slower run.
queues_to() {
  local tries=50
  until ip netns exec "$srv" ethtool -L "$dev" rx "$1" tx "$1" 2>/dev/null && ip netns exec "$cli" ethtool -L "$peer" rx "$1" tx "$1" 2>/dev/null; do
    tries=$((tries - 1))
    [ $tries -gt 0 ] || return 1
    sleep 0.1
  done
}

# udp_counts: the server namespace's kernel UDP datagrams, "IN OUT", both families summed (/proc/net/snmp's Udp
# InDatagrams and OutDatagrams, /proc/net/snmp6's Udp6 ones; the namespace's own, which only the server uses) - what
# its UDP sockets received and sent, none while AF_XDP carries every datagram.
udp_counts() {
  local v4 v6
  v4="$(ip netns exec "$srv" awk '
    /^Udp: / && !named { for (i = 2; i <= NF; i++) column[$i] = i; named = 1; next }
    /^Udp: / { print $column["InDatagrams"] + 0, $column["OutDatagrams"] + 0 }' /proc/net/snmp)"
  v6="$(ip netns exec "$srv" awk '
    $1 == "Udp6InDatagrams" { received = $2 } $1 == "Udp6OutDatagrams" { sent = $2 }
    END { print received + 0, sent + 0 }' /proc/net/snmp6)"
  echo "$(( ${v4% *} + ${v6% *} )) $(( ${v4#* } + ${v6#* } ))"
}

# serve_case NAME HOST SOCKETS CONNECTIONS WIRE ARGS...: a server on HOST with --xdp and ARGS - its program attached
# in the driver's mode while it runs (attached_ours); h3get's requests on one connection; then on a second a
# 3,000,000-octet answer and a 2,000,000-octet POST echoed back (more than a ring's 1,024 frames through one socket
# each way: every ring's index wraps, the fill ring is refilled, the completion ring returns send frames); then
# CONNECTIONS - 2 more connections of a GET each (each from a port of its own: the NIC's hash - here veth's, the
# sender's queue - spreads them over the queues); with WIRE 4 or 6, the frames the server built captured at the
# client's end and held to wire_check; the stop's counts held to the case (above) - none handed to another worker
# (each connection is its queue's worker's), the kernel's UDP carrying nothing either way; TCP on the port reached;
# the interface free after.
serve_case() {
  local name="$1" host="$2" sockets="$3" connections="$4" wire="$5"; shift 5
  local log="$work/$name.serve.log" client="$work/$name.h3get.log"
  if ! start_server "$log" --bind "$host" --xdp "$dev" --xdp-copy on "$@"; then
    fail "$name" "the server did not start: $(tail -2 "$log" | tr '\n' ' ')"
    return
  fi
  attached_ours || fail "$name" "no program named httpasm_xdp in the driver's mode: $(ip -n "$srv" -d link show dev "$dev" | grep -o 'prog/[a-z]*.*' | head -1)"
  [ "$wire" = - ] || capture_start "$name" "udp and src port $port"
  local before after
  before="$(udp_counts)"
  timeout 60 ip netns exec "$cli" "$bin/h3get" --host "$host" --port "$port" --get / --get /bytes/200000 \
    --post /echo:100000 --get /bytes/1300 --repeat 3 > "$client" 2>&1
  local answered=$?
  local k=1
  if [ "$connections" -ge 2 ] && [ $answered -eq 0 ]; then
    timeout 120 ip netns exec "$cli" "$bin/h3get" --host "$host" --port "$port" --get /bytes/3000000 \
      --post /echo:2000000 --total-ms 60000 >> "$client" 2>&1
    answered=$?
    k=2
  fi
  while [ $k -lt "$connections" ] && [ $answered -eq 0 ]; do
    timeout 30 ip netns exec "$cli" "$bin/h3get" --host "$host" --port "$port" --get /bytes/5000 >> "$client" 2>&1
    answered=$?
    k=$((k + 1))
  done
  [ "$wire" = - ] || { capture_stop; wire_check "$name" "$wire"; }
  # TCP on the same port: the program passes it to the kernel's listener (a connection opens).
  local tcp=0
  timeout 3 ip netns exec "$cli" bash -c "exec 3<>/dev/tcp/$host/$port" 2>/dev/null || tcp=1
  stop_server
  after="$(udp_counts)"                 # after the stop: its closes counted too
  [ $answered -eq 0 ] || fail "$name" "h3get exited $answered (connection $k): $(tail -3 "$client" | tr '\n' ' ')"
  [ $tcp -eq 0 ] || fail "$name" "TCP did not reach the server's listener"
  local received handed sent refused fallbacks socks zc
  received="$(stat "$log" received)"; handed="$(stat "$log" handed)"; sent="$(stat "$log" sent)"
  refused="$(stat "$log" refused)"; fallbacks="$(stat "$log" fallbacks)"; socks="$(stat "$log" sockets)"
  zc="$(stat "$log" zero-copy)"
  [ "$received" -gt 0 ] || fail "$name" "no frame received through AF_XDP ($received)"
  [ "$handed" -eq 0 ] || fail "$name" "$handed datagrams handed to another worker (a connection not its queue's worker's)"
  [ "$sent" -gt 0 ] || fail "$name" "no datagram sent through AF_XDP ($sent)"
  [ "$refused" -eq 0 ] || fail "$name" "$refused frames refused"
  [ "$fallbacks" -eq 0 ] || fail "$name" "$fallbacks bursts left to the kernel's socket"
  [ "$socks" -eq "$sockets" ] || fail "$name" "$socks sockets, not $sockets"
  [ "$zc" -eq 0 ] || fail "$name" "zero-copy said on veth ($zc)"
  [ "$before" = "$after" ] || fail "$name" "the kernel's UDP carried datagrams (in and out: $before before, $after after)"
  no_program || fail "$name" "the interface still holds an XDP program after the stop"
  echo "xdp.sh: $name: $connections connections, received $received handed $handed sent $sent refused $refused" \
    "fallbacks $fallbacks sockets $socks, the kernel's UDP $before -> $after"
}

# AF_XDP in this kernel: a start on one built without it fails with -97 (EAFNOSUPPORT, the library's probe before the
# map - WSL2's 5.15 is such a kernel): said and skipped, as above. Any other failure is the cases' to report.
if start_server "$work/probe.log" --bind 10.99.7.1 --xdp "$dev" --xdp-copy on --workers 1; then
  stop_server
elif grep -q "failed: -97" "$work/probe.log"; then
  skip "no AF_XDP in this kernel ($(uname -r))"
fi

# control: the same server without --xdp - the kernel's UDP carries its datagrams, so udp_counts must see them move
# (else the cases' "unmoved" would prove nothing).
if start_server "$work/control.log" --bind 10.99.7.1 --workers 4; then
  control_before="$(udp_counts)"
  timeout 30 ip netns exec "$cli" "$bin/h3get" --host 10.99.7.1 --port "$port" --get /bytes/5000 > "$work/control.h3get.log" 2>&1 \
    || fail control "h3get failed without AF_XDP: $(tail -2 "$work/control.h3get.log" | tr '\n' ' ')"
  stop_server
  control_after="$(udp_counts)"
  [ "${control_after% *}" -gt "${control_before% *}" ] && [ "${control_after#* }" -gt "${control_before#* }" ] \
    || fail control "the kernel's UDP counters did not move without AF_XDP ($control_before -> $control_after)"
  echo "xdp.sh: control: without AF_XDP the kernel's UDP $control_before -> $control_after"
else
  fail control "the server did not start without --xdp: $(tail -2 "$work/control.log" | tr '\n' ' ')"
fi

serve_case ipv4 10.99.7.1 4 4 4 --workers 4
serve_case ipv6 fd99:7::1 4 4 6 --workers 4
serve_case uring 10.99.7.1 4 4 - --workers 4 --uring on
serve_case queues 10.99.7.1 4 8 - --workers 8

# fewer: 2 workers on the 4 queues - 2 sockets, the map 2 entries long; a queue past them is the kernel's (the
# program's redirect answers XDP_PASS for a queue past the map). The client's sends steered by XPS: first to queue 3,
# which no socket holds - that connection goes through the kernel's UDP both ways, and each of its answers is a
# fallback (no frame of the peer's came through AF_XDP yet: no MAC is known for it); then to queue 0, a socket's - the
# next connection's frames through AF_XDP, the peer's MAC learnt from them, its answers sent as frames.
if start_server "$work/fewer.log" --bind 10.99.7.1 --xdp "$dev" --xdp-copy on --workers 2; then
  fewer_before="$(udp_counts)"
  xps_to 3
  timeout 30 ip netns exec "$cli" "$bin/h3get" --host 10.99.7.1 --port "$port" --get /bytes/20000 > "$work/fewer.h3get.log" 2>&1 \
    || fail fewer "h3get failed through queue 3 (the kernel's): $(tail -2 "$work/fewer.h3get.log" | tr '\n' ' ')"
  fewer_middle="$(udp_counts)"
  xps_to 0
  timeout 30 ip netns exec "$cli" "$bin/h3get" --host 10.99.7.1 --port "$port" --get /bytes/20000 >> "$work/fewer.h3get.log" 2>&1 \
    || fail fewer "h3get failed through queue 0 (a socket's): $(tail -2 "$work/fewer.h3get.log" | tr '\n' ' ')"
  xps_to none
  stop_server
  received="$(stat "$work/fewer.log" received)"; sent="$(stat "$work/fewer.log" sent)"
  fallbacks="$(stat "$work/fewer.log" fallbacks)"; socks="$(stat "$work/fewer.log" sockets)"
  [ "$socks" -eq 2 ] || fail fewer "$socks sockets, not 2"
  [ "$fallbacks" -gt 0 ] || fail fewer "no fallback while the peer's MAC was unknown ($fallbacks)"
  [ "$received" -gt 0 ] || fail fewer "nothing received through queue 0's socket ($received)"
  [ "$sent" -gt 0 ] || fail fewer "nothing sent as frames once the MAC was learnt ($sent)"
  [ "${fewer_middle% *}" -gt "${fewer_before% *}" ] && [ "${fewer_middle#* }" -gt "${fewer_before#* }" ] \
    || fail fewer "queue 3's connection did not go through the kernel's UDP ($fewer_before -> $fewer_middle)"
  no_program || fail fewer "the interface still holds an XDP program after the stop"
  echo "xdp.sh: fewer: received $received sent $sent fallbacks $fallbacks sockets $socks, the kernel's UDP $fewer_before -> $fewer_middle"
else
  fail fewer "the server did not start: $(tail -2 "$work/fewer.log" | tr '\n' ' ')"
fi

# asymmetric: the second pair, whose server end has 4 receive queues and 2 send queues: 2 sockets on 4 workers (the
# queues both directions have), and the server answers.
if start_server "$work/asymmetric.log" --bind 10.99.8.1 --xdp "$adev" --xdp-copy on --workers 4; then
  attached_ours "$adev" || fail asymmetric "no program named httpasm_xdp in the driver's mode on $adev"
  timeout 30 ip netns exec "$cli" "$bin/h3get" --host 10.99.8.1 --port "$port" --get /bytes/20000 > "$work/asymmetric.h3get.log" 2>&1 \
    || fail asymmetric "h3get failed: $(tail -2 "$work/asymmetric.h3get.log" | tr '\n' ' ')"
  stop_server
  socks="$(stat "$work/asymmetric.log" sockets)"
  [ "$socks" -eq 2 ] || fail asymmetric "$socks sockets, not 2 (4 receive queues, 2 send queues)"
  no_program "$adev" || fail asymmetric "the interface still holds an XDP program after the stop"
  echo "xdp.sh: asymmetric: sockets $socks"
else
  fail asymmetric "the server did not start: $(tail -2 "$work/asymmetric.log" | tr '\n' ' ')"
fi

# restart: one server object stopped and started again in one process (serve's --restart on). The stop itself must
# detach the program - checked while the process lives on, so no exit's close does it for the library. Between the
# two runs the pair's queues are cut to 2: the second start makes 2 sockets where the first made 4, and the workers
# past them must hold none of the first's (the stop forgot every socket: the counts read 2), the datapath serving on.
# The queues are given back after, whatever happened.
if start_server "$work/restart.log" --bind 10.99.7.1 --xdp "$dev" --xdp-copy on --workers 4 --restart on; then
  timeout 30 ip netns exec "$cli" "$bin/h3get" --host 10.99.7.1 --port "$port" --get /bytes/20000 > "$work/restart.h3get.log" 2>&1 \
    || fail restart "h3get failed before the restart: $(tail -2 "$work/restart.h3get.log" | tr '\n' ' ')"
  kill -TERM "$server_pid"
  if wait_line "$work/restart.log" "httpasm-serve: stopped"; then
    no_program || fail restart "the program still attached after httpasm_server_stop, the process alive"
    queues_to 2 || fail restart "ethtool -L could not cut the queues to 2"
    kill -USR1 "$server_pid"
    if wait_line "$work/restart.log" "listening again on port"; then
      port="$(sed -n 's/.*listening again on port \([0-9]*\).*/\1/p' "$work/restart.log" | tail -1)"
      attached_ours || fail restart "no program named httpasm_xdp in the driver's mode after the restart"
      for k in 1 2 3 4; do
        timeout 30 ip netns exec "$cli" "$bin/h3get" --host 10.99.7.1 --port "$port" --get /bytes/20000 >> "$work/restart.h3get.log" 2>&1 \
          || fail restart "h3get $k failed after the restart: $(tail -2 "$work/restart.h3get.log" | tr '\n' ' ')"
      done
    else
      fail restart "the server did not start again: $(tail -2 "$work/restart.log" | tr '\n' ' ')"
    fi
  else
    fail restart "no \"stopped\" line within 10 s of the first SIGTERM"
  fi
  stop_server
  queues_to 4 || { fail restart "ethtool -L could not give the queues back"; exit 1; }
  first="$(stat "$work/restart.log" sockets)"; socks="$(stat "$work/restart.log" sockets last)"
  received="$(stat "$work/restart.log" received last)"; sent="$(stat "$work/restart.log" sent last)"
  fallbacks="$(stat "$work/restart.log" fallbacks last)"; handed="$(stat "$work/restart.log" handed last)"
  [ "$first" -eq 4 ] || fail restart "$first sockets on the first run, not 4"
  [ "$socks" -eq 2 ] || fail restart "$socks sockets after the restart on 2 queues, not 2"
  [ "$received" -gt 0 ] && [ "$sent" -gt 0 ] || fail restart "nothing through AF_XDP after the restart (received $received, sent $sent)"
  [ "$fallbacks" -eq 0 ] && [ "$handed" -eq 0 ] || fail restart "after the restart: fallbacks $fallbacks, handed $handed"
  no_program || fail restart "the interface still holds an XDP program after the stop"
  echo "xdp.sh: restart: sockets $first, then $socks: received $received sent $sent"
else
  fail restart "the server did not start: $(tail -2 "$work/restart.log" | tr '\n' ' ')"
fi

# set_client_mac MAC: the client end's MAC changed (down, the address, up: veth takes a new one while down; the
# neighbours each end held for the other are forgotten with the link, and learnt again).
set_client_mac() {
  ip -n "$cli" link set dev "$peer" down && ip -n "$cli" link set dev "$peer" address "$1" && ip -n "$cli" link set dev "$peer" up
}

# send_strays HOST COUNT: COUNT datagrams for no connection to HOST at the server's port, each a short header with a
# random 8-octet ID from a socket of its own (bash's /dev/udp: one write each, one datagram).
send_strays() {
  local k
  for k in $(seq "$2"); do
    { printf '\x40'; head -c 47 /dev/urandom; } > "$work/stray.bin"     # 0x40: a short header, its fixed bit set
    ip netns exec "$cli" bash -c "cat '$work/stray.bin' > /dev/udp/$1/$port" || fail send "a datagram to $1 could not be sent"
  done
}

# restart-now: a stop and a start on its heels (serve --restart now: no signal between): the stop's sockets let go of
# their queues only in the kernel's deferred work, so the start's binds can meet them still held (EBUSY) - the library
# tries a bind again for a while rather than fail; the second run serves through all 4 sockets.
if start_server "$work/restart-now.log" --bind 10.99.7.1 --xdp "$dev" --xdp-copy on --workers 4 --restart now; then
  timeout 30 ip netns exec "$cli" "$bin/h3get" --host 10.99.7.1 --port "$port" --get /bytes/20000 > "$work/restart-now.h3get.log" 2>&1 \
    || fail restart-now "h3get failed before the restart: $(tail -2 "$work/restart-now.h3get.log" | tr '\n' ' ')"
  kill -TERM "$server_pid"
  if wait_line "$work/restart-now.log" "listening again on port"; then
    port="$(sed -n 's/.*listening again on port \([0-9]*\).*/\1/p' "$work/restart-now.log" | tail -1)"
    timeout 30 ip netns exec "$cli" "$bin/h3get" --host 10.99.7.1 --port "$port" --get /bytes/20000 >> "$work/restart-now.h3get.log" 2>&1 \
      || fail restart-now "h3get failed after the restart: $(tail -2 "$work/restart-now.h3get.log" | tr '\n' ' ')"
  else
    fail restart-now "the server did not start again at once: $(tail -2 "$work/restart-now.log" | tr '\n' ' ')"
  fi
  stop_server
  socks="$(stat "$work/restart-now.log" sockets last)"; received="$(stat "$work/restart-now.log" received last)"
  [ "$socks" -eq 4 ] && [ "$received" -gt 0 ] || fail restart-now "after the restart: sockets $socks, received $received"
  echo "xdp.sh: restart-now: sockets $socks, received $received"
else
  fail restart-now "the server did not start: $(tail -2 "$work/restart-now.log" | tr '\n' ' ')"
fi

# linklocal: the server on its own link-local address (--bind fe80::..%DEV: create takes a link-local address with its
# scope), the client asking from its own link-local address (--host fe80::..%PEER): the program's IPv6 address is the
# link-local one, and the client's source is link-local too, so the receive path names its scope the interface (as
# sin6_scope_id would) - served through AF_XDP both ways.
srv_ll="$(ip -n "$srv" -6 addr show dev "$dev" scope link | sed -n 's/.*inet6 \(fe80::[0-9a-f:]*\)\/64.*/\1/p' | head -1)"
if [ -z "$srv_ll" ]; then
  fail linklocal "the server's end has no link-local address"
elif start_server "$work/linklocal.log" --bind "$srv_ll%$dev" --xdp "$dev" --xdp-copy on --workers 4; then
  attached_ours || fail linklocal "no program named httpasm_xdp in the driver's mode"
  for k in 1 2; do
    timeout 30 ip netns exec "$cli" "$bin/h3get" --host "$srv_ll%$peer" --port "$port" --get /bytes/20000 >> "$work/linklocal.h3get.log" 2>&1 \
      || fail linklocal "h3get $k failed: $(tail -2 "$work/linklocal.h3get.log" | tr '\n' ' ')"
  done
  stop_server
  received="$(stat "$work/linklocal.log" received)"; sent="$(stat "$work/linklocal.log" sent)"
  fallbacks="$(stat "$work/linklocal.log" fallbacks)"; refused="$(stat "$work/linklocal.log" refused)"
  [ "$received" -gt 0 ] && [ "$sent" -gt 0 ] || fail linklocal "nothing through AF_XDP (received $received, sent $sent)"
  [ "$fallbacks" -eq 0 ] && [ "$refused" -eq 0 ] || fail linklocal "fallbacks $fallbacks, refused $refused"
  echo "xdp.sh: linklocal: $srv_ll: received $received sent $sent"
else
  fail linklocal "the server did not start on $srv_ll%$dev: $(tail -2 "$work/linklocal.log" | tr '\n' ' ')"
fi

# moved: the client's MAC changes between connections - its last two octets, then its first - and the server follows:
# the first frame from the new MAC teaches the neighbour table (the entry's address the same, its MAC not: written
# again), and the answers go to the new one, which alone the client takes. The MAC is given back after.
if start_server "$work/moved.log" --bind 10.99.7.1 --xdp "$dev" --xdp-copy on --workers 4; then
  # (2026-12-19) Each move changes its octets whatever veth's random MAC is: the last two XORed with 0x5a and 0xa5, then
  # the first with 0x04 - still a locally administered unicast address (its bits 0 and 1 kept). Fixed octets (5a:a5,
  # then 02) left a move undone when the random MAC already had them - a first octet of 02 is 1 in 64 of veth's MACs -,
  # and a coverage run then missed the learning of a MAC whose first octets changed (xdp_learn's jne .claim on them).
  o1="${client_mac%%:*}"; o5="${client_mac%:*}"; o5="${o5##*:}"; o6="${client_mac##*:}"
  moved_tail="${client_mac%:*:*}:$(printf '%02x:%02x' $(( 0x$o5 ^ 0x5a )) $(( 0x$o6 ^ 0xa5 )))"
  moved_head="$(printf '%02x' $(( 0x$o1 ^ 0x04 ))):${moved_tail#*:}"
  for mac in "$client_mac" "$moved_tail" "$moved_head"; do
    [ "$mac" = "$client_mac" ] || set_client_mac "$mac" || fail moved "the client's MAC could not be set to $mac"
    timeout 30 ip netns exec "$cli" "$bin/h3get" --host 10.99.7.1 --port "$port" --get /bytes/20000 >> "$work/moved.h3get.log" 2>&1 \
      || fail moved "h3get from $mac failed: $(tail -2 "$work/moved.h3get.log" | tr '\n' ' ')"
  done
  set_client_mac "$client_mac" || { fail moved "the client's MAC could not be given back"; exit 1; }
  stop_server
  fallbacks="$(stat "$work/moved.log" fallbacks)"; refused="$(stat "$work/moved.log" refused)"
  [ "$fallbacks" -eq 0 ] && [ "$refused" -eq 0 ] || fail moved "fallbacks $fallbacks, refused $refused"
  echo "xdp.sh: moved: served from $client_mac, $moved_tail and $moved_head"
else
  fail moved "the server did not start: $(tail -2 "$work/moved.log" | tr '\n' ' ')"
fi

# foreign: frames the kernel would not give the server's socket - to another address on the link (10.99.7.99, through
# a neighbour entry of the server's MAC: the program passes them, and the kernel, which forwards nothing here, drops
# them), and to the server's address under another station's unicast MAC (the server's own with its last octet
# changed - the same first four octets, so the receive path's compare of the last two must tell them apart: it
# refuses them, as the kernel drops PACKET_OTHERHOST) - beside frames to it under the broadcast MAC (a group address:
# taken, as the kernel takes them). 8 datagrams each; the kernel's UDP unmoved.
if start_server "$work/foreign.log" --bind 10.99.7.1 --xdp "$dev" --xdp-copy on --workers 4; then
  foreign_before="$(udp_counts)"
  ip -n "$cli" neigh replace 10.99.7.99 lladdr "$server_mac" dev "$peer" nud permanent
  send_strays 10.99.7.99 8
  other_mac="${server_mac%:*}:$(printf '%02x' $(( 0x${server_mac##*:} ^ 0x01 )))"
  ip -n "$cli" neigh replace 10.99.7.1 lladdr "$other_mac" dev "$peer" nud permanent
  send_strays 10.99.7.1 8
  ip -n "$cli" neigh replace 10.99.7.1 lladdr ff:ff:ff:ff:ff:ff dev "$peer" nud permanent
  send_strays 10.99.7.1 8
  ip -n "$cli" neigh del 10.99.7.1 dev "$peer"
  ip -n "$cli" neigh del 10.99.7.99 dev "$peer"
  sleep 1
  stop_server
  foreign_after="$(udp_counts)"
  received="$(stat "$work/foreign.log" received)"; refused="$(stat "$work/foreign.log" refused)"
  [ "$received" -eq 8 ] || fail foreign "received $received, not the 8 under the broadcast MAC"
  [ "$refused" -eq 8 ] || fail foreign "refused $refused, not the 8 under another station's MAC"
  [ "$foreign_before" = "$foreign_after" ] || fail foreign "the kernel's UDP carried datagrams ($foreign_before -> $foreign_after)"
  echo "xdp.sh: foreign: another address passed to the kernel, another MAC refused ($refused), the broadcast MAC taken ($received)"
else
  fail foreign "the server did not start: $(tail -2 "$work/foreign.log" | tr '\n' ' ')"
fi

# budget: 100 datagrams waiting at one wakeup - the server stopped (SIGSTOP) while one socket of the client's sends
# them (one flow: one queue, one socket's ring), then let go (SIGCONT): the worker takes XSK_BUDGET (64) at that
# readiness and the rest at the next, every one received.
if start_server "$work/budget.log" --bind 10.99.7.1 --xdp "$dev" --xdp-copy on --workers 4; then
  { printf '\x40'; head -c 47 /dev/urandom; } > "$work/stray.bin"
  kill -STOP "$server_pid"
  ip netns exec "$cli" bash -c "exec 3>/dev/udp/10.99.7.1/$port; for k in \$(seq 100); do cat '$work/stray.bin' >&3; done" \
    || fail budget "the burst could not be sent"
  kill -CONT "$server_pid"
  sleep 1
  stop_server
  received="$(stat "$work/budget.log" received)"
  [ "$received" -eq 100 ] || fail budget "received $received of 100"
  echo "xdp.sh: budget: 100 waiting at once, received $received"
else
  fail budget "the server did not start: $(tail -2 "$work/budget.log" | tr '\n' ' ')"
fi

# full: the receive ring full at one wakeup, answers written while its frames still wait, and the fill ring taken
# again after. One worker (one socket, on queue 0) and the client's sends steered to queue 0; the server stopped
# (SIGSTOP) while one socket of the client's sends 1,100 datagrams of 1,400 octets for no connection: the kernel fills
# every receive frame (1,024) and drops the other 76 (no frame left on the fill ring: dropped, not passed to the
# kernel's UDP). Let go (SIGCONT), the worker reads 64 at a wakeup and answers the first 64 with stateless resets
# (the reply bucket's 64, each of a random size up to 1,199 octets, so most reach past the 256 octets of headroom
# where copy mode puts a received frame) while 960 frames still wait: the resets are written into the send half's
# frames, which no receive frame shares, so every waiting frame is read as it came - received 1,024, refused 0. Then
# 100 more, every one received: each frame went back to the fill ring as it was read, and the ring's producer counts
# on past its size, so the kernel takes them again. (Mutation testing's O7, O8 and O10 of step 11b - receive frames
# laid over send frames, the fill ring's producer counted from 0, the send half laid over the receive half - passed
# every other case: a frame overwritten while it waits, or a send frame overwritten before it went, is only a lost
# datagram to QUIC, which sends it again; and a fill ring whose producer lags the kernel's consumer starves only once
# every frame was in the kernel's hands at once.)
if start_server "$work/full.log" --bind 10.99.7.1 --xdp "$dev" --xdp-copy on --workers 1; then
  full_before="$(udp_counts)"
  xps_to 0
  printf '\x40' > "$work/full.bin"                  # 0x40: a short header (its fixed bit set); with one worker, any ID
  head -c 1399 /dev/urandom >> "$work/full.bin"     # is the worker's to answer
  kill -STOP "$server_pid"
  ip netns exec "$cli" bash -c "exec 3>/dev/udp/10.99.7.1/$port; for k in \$(seq 1100); do cat '$work/full.bin' >&3; done" \
    || fail full "the first 1,100 could not be sent"
  kill -CONT "$server_pid"
  sleep 1                                           # 16 wakeups of 64 (and the resets' sends)
  ip netns exec "$cli" bash -c "exec 3>/dev/udp/10.99.7.1/$port; for k in \$(seq 100); do cat '$work/full.bin' >&3; done" \
    || fail full "the next 100 could not be sent"
  sleep 1
  xps_to none
  stop_server
  full_after="$(udp_counts)"
  received="$(stat "$work/full.log" received)"; refused="$(stat "$work/full.log" refused)"
  sent="$(stat "$work/full.log" sent)"; fallbacks="$(stat "$work/full.log" fallbacks)"
  socks="$(stat "$work/full.log" sockets)"
  [ "$socks" -eq 1 ] || fail full "$socks sockets on one worker, not 1"
  [ "$refused" -eq 0 ] || fail full "$refused frames refused: a waiting frame was overwritten before it was read"
  [ "$received" -eq 1124 ] || fail full "received $received, not the ring's 1,024 and the next 100"
  [ "$sent" -ge 64 ] && [ "$fallbacks" -eq 0 ] || fail full "sent $sent resets through AF_XDP (the bucket's 64 at least), fallbacks $fallbacks"
  [ "$full_before" = "$full_after" ] || fail full "the kernel's UDP carried datagrams ($full_before -> $full_after)"
  echo "xdp.sh: full: 1,100 sent at the stopped server and 100 after, received $received, refused $refused, sent $sent"
else
  fail full "the server did not start: $(tail -2 "$work/full.log" | tr '\n' ' ')"
fi

# later: an answer no arriving datagram carries out - GET /later/300, which serve answers from a thread of its own
# 300 ms after the request (httpasm_exchange_defer): by then the client waits in silence (its request acknowledged,
# nothing of its own in flight), so only the send pass's flush, waking the kernel, puts the answer's frames on the wire.
# Copy mode sends nothing else on its own - a datagram's arrival would (the socket's poll then sends what waits on its
# send ring), which every other case's answers ride. Answered within h3get's 3 s, through AF_XDP. (Mutation testing's
# M3 of step 11b read the send ring's flag from its descriptors, so the flush never woke the kernel - and it passed
# every other case: each answer made on a datagram's arrival went out with the socket's next poll.)
if start_server "$work/later.log" --bind 10.99.7.1 --xdp "$dev" --xdp-copy on --workers 4; then
  timeout 30 ip netns exec "$cli" "$bin/h3get" --host 10.99.7.1 --port "$port" --get /later/300 --total-ms 3000 \
    > "$work/later.h3get.log" 2>&1 \
    || fail later "h3get failed (no answer within 3 s of one made 300 ms after the request?): $(tail -3 "$work/later.h3get.log" | tr '\n' ' ')"
  grep -q "status=200 length=5 .*text=later" "$work/later.h3get.log" \
    || fail later "not the deferred answer: $(grep "request=" "$work/later.h3get.log" | head -1)"
  stop_server
  sent="$(stat "$work/later.log" sent)"; fallbacks="$(stat "$work/later.log" fallbacks)"
  [ "$sent" -gt 0 ] && [ "$fallbacks" -eq 0 ] || fail later "sent $sent through AF_XDP, fallbacks $fallbacks"
  echo "xdp.sh: later: the answer made 300 ms after its request came, sent $sent"
else
  fail later "the server did not start: $(tail -2 "$work/later.log" | tr '\n' ' ')"
fi

# tap: a TAP device (Ethernet; native XDP through tun's driver) reports no channels in use (combined 0, as tun does):
# a count of 0 is taken as one queue - one socket - and the server starts on it. bridge: a device that answers no
# ETHTOOL_GCHANNELS at all (one queue too), and has no native XDP: the start fails at the attach with -95
# (EOPNOTSUPP), nothing left attached. (A bridge, not a dummy device: the bridge module is on every machine that runs
# Docker, CI's runners among them; the dummy module is not always installed.)
tapdev="hxt${tag: -6}"
brdev="hxd${tag: -6}"
if ip -n "$srv" tuntap add dev "$tapdev" mode tap && ip -n "$srv" link set "$tapdev" up; then
  if start_server "$work/tap.log" --bind 10.99.7.1 --xdp "$tapdev" --xdp-copy on --workers 2; then
    attached_ours "$tapdev" || fail tap "no program named httpasm_xdp in the driver's mode on the TAP device"
    stop_server
    socks="$(stat "$work/tap.log" sockets)"
    [ "$socks" -eq 1 ] || fail tap "$socks sockets on a device of no channels, not 1"
    no_program "$tapdev" || fail tap "the TAP device still holds an XDP program after the stop"
    echo "xdp.sh: tap: sockets $socks"
  else
    fail tap "the server did not start on the TAP device: $(tail -2 "$work/tap.log" | tr '\n' ' ')"
  fi
else
  fail tap "no TAP device could be made (CONFIG_TUN)"
fi
if ip -n "$srv" link add name "$brdev" type bridge && ip -n "$srv" link set "$brdev" up; then
  if start_server "$work/bridge.log" --bind 10.99.7.1 --xdp "$brdev" --xdp-copy on --workers 2; then
    stop_server
    fail bridge "the server started on a device without native XDP"
  else
    grep -q "failed: -95" "$work/bridge.log" || fail bridge "not EOPNOTSUPP: $(tail -1 "$work/bridge.log")"
    no_program "$brdev" || fail bridge "the bridge holds an XDP program after the refused start"
    echo "xdp.sh: bridge: -95, nothing left attached"
  fi
else
  fail bridge "no bridge device could be made"
fi

# any: AF_XDP for a server on an unspecified address (--bind :: and 0.0.0.0) - create refuses it (-22): the program
# takes the frames to the server's own addresses alone, and an unspecified one names none.
for any in :: 0.0.0.0; do
  if start_server "$work/any.log" --bind "$any" --xdp "$dev" --xdp-copy on --workers 2; then
    stop_server
    fail any "the server was created on $any with --xdp"
  else
    grep -q "httpasm_server_create: -22" "$work/any.log" || fail any "not EINVAL on $any: $(tail -1 "$work/any.log")"
  fi
done
echo "xdp.sh: any: refused on :: and 0.0.0.0"

# family: a server of one family whose options carry the other family's address too, that family's flag unset (serve's
# --other-address: a caller that fills every field and names its families by the flags) - IPv4 at 10.99.7.1 with
# fd99:7::1 beside it, then IPv6 at fd99:7::1 with 10.99.7.1 beside it; 8 datagrams to the other address each time.
# The program is written with the unspecified address for a family the server does not listen on, so it passes those
# frames to the kernel (which has no socket for them), and the datapath takes none. (Mutation testing's X17 of step
# 11b, the program written with an address of a family the server does not listen on, passed every other case: no
# other case fills an unused family's address.)
for pair in "10.99.7.1 fd99:7::1" "fd99:7::1 10.99.7.1"; do
  own="${pair% *}"; other="${pair#* }"
  if start_server "$work/family.log" --bind "$own" --other-address "$other" --xdp "$dev" --xdp-copy on --workers 4; then
    send_strays "$other" 8
    sleep 1
    stop_server
    received="$(stat "$work/family.log" received)"
    [ "$received" -eq 0 ] || fail family "$received frames to $other taken by a server of $own's family alone"
  else
    fail family "the server did not start on $own with $other beside it: $(tail -2 "$work/family.log" | tr '\n' ' ')"
  fi
done
echo "xdp.sh: family: no frame to the other family's address taken, either way"

# strays: 16 datagrams for no connection, each a short header with a random 8-octet ID from a port of its own (bash's
# /dev/udp: one socket, one write, one datagram each) - so each lands on whichever queue the hash picks, and its ID
# names a worker under the start's steering, usually another one: handed to it (handed > 0: all 16 staying where they
# came has odds of 4^-16), which answers with a stateless reset through its own socket, to the MAC the receiving worker
# learnt (the server's neighbour table, read across workers). Every one received, every one answered through AF_XDP
# (sent 16: the reset bucket holds 64), none left to the kernel's socket, the kernel's UDP unmoved. Then 4 datagrams
# more with the client's checksum offload on again: veth hands those over with UDP's checksum unfilled, so the
# parser refuses each (refused 4) and none reaches QUIC.
if start_server "$work/strays.log" --bind 10.99.7.1 --xdp "$dev" --xdp-copy on --workers 4; then
  strays_before="$(udp_counts)"
  for k in $(seq 16); do
    { printf '\x40'; head -c 47 /dev/urandom; } > "$work/stray.bin"     # 0x40: a short header, its fixed bit set
    ip netns exec "$cli" bash -c "cat '$work/stray.bin' > /dev/udp/10.99.7.1/$port" \
      || fail strays "datagram $k could not be sent"
  done
  ip netns exec "$cli" ethtool -K "$peer" tx on >/dev/null 2>&1
  for k in $(seq 4); do
    { printf '\x40'; head -c 47 /dev/urandom; } > "$work/stray.bin"
    ip netns exec "$cli" bash -c "cat '$work/stray.bin' > /dev/udp/10.99.7.1/$port" \
      || fail strays "unfilled datagram $k could not be sent"
  done
  ip netns exec "$cli" ethtool -K "$peer" tx off >/dev/null 2>&1 || { fail strays "the offload could not be turned off again"; exit 1; }
  sleep 1                               # the resets' sends (no client waits for them)
  stop_server
  strays_after="$(udp_counts)"
  received="$(stat "$work/strays.log" received)"; handed="$(stat "$work/strays.log" handed)"
  sent="$(stat "$work/strays.log" sent)"; refused="$(stat "$work/strays.log" refused)"
  fallbacks="$(stat "$work/strays.log" fallbacks)"
  [ "$received" -eq 16 ] || fail strays "received $received, not 16"
  [ "$handed" -gt 0 ] && [ "$handed" -le 16 ] || fail strays "handed $handed, not 1 to 16"
  [ "$sent" -eq 16 ] || fail strays "sent $sent resets through AF_XDP, not 16"
  [ "$refused" -eq 4 ] || fail strays "$refused frames refused, not the 4 with unfilled checksums"
  [ "$fallbacks" -eq 0 ] || fail strays "$fallbacks bursts left to the kernel's socket"
  [ "$strays_before" = "$strays_after" ] || fail strays "the kernel's UDP carried datagrams ($strays_before -> $strays_after)"
  no_program || fail strays "the interface still holds an XDP program after the stop"
  echo "xdp.sh: strays: received $received handed $handed sent $sent refused $refused fallbacks $fallbacks"
else
  fail strays "the server did not start: $(tail -2 "$work/strays.log" | tr '\n' ' ')"
fi

# refused: no zero-copy on veth, and no copy mode allowed.
if start_server "$work/refused.log" --bind 10.99.7.1 --xdp "$dev" --workers 2; then
  stop_server
  fail refused "the server started without zero-copy and without --xdp-copy"
else
  grep -q "failed: -95" "$work/refused.log" || fail refused "not EOPNOTSUPP: $(tail -1 "$work/refused.log")"
  no_program || fail refused "the interface holds an XDP program after the refused start"
  echo "xdp.sh: refused: -95, nothing left attached"
fi

# busy: a second server's AF_XDP on the interface the first holds; the first serves on.
if start_server "$work/first.log" --bind 10.99.7.1 --xdp "$dev" --xdp-copy on --workers 4; then
  first_pid="$server_pid"; first_port="$port"; server_pid=""
  if start_server "$work/second.log" --bind 10.99.7.1 --xdp "$dev" --xdp-copy on --workers 4; then
    stop_server
    fail busy "a second server attached to an interface the first holds"
  else
    grep -q "failed: -16" "$work/second.log" || fail busy "not EBUSY: $(tail -1 "$work/second.log")"
  fi
  timeout 30 ip netns exec "$cli" "$bin/h3get" --host 10.99.7.1 --port "$first_port" --get / > "$work/busy.h3get.log" 2>&1 \
    || fail busy "the first server stopped serving: $(tail -2 "$work/busy.h3get.log" | tr '\n' ' ')"
  server_pid="$first_pid"
  stop_server
  no_program || fail busy "the interface holds an XDP program after both stops"
  echo "xdp.sh: busy: -16, the first served on"
else
  fail busy "the first server did not start: $(tail -2 "$work/first.log" | tr '\n' ' ')"
fi

# handover: a second server started while the first still holds the interface (a blue-green restart: the new process
# up before the old one's stop) - its binds meet the first's queues held (EBUSY) and try again, the first is stopped
# meanwhile, well within the second's one second of tries - and the second takes the interface over and serves.
if start_server "$work/handover-first.log" --bind 10.99.7.1 --xdp "$dev" --xdp-copy on --workers 4; then
  first_pid="$server_pid"
  ip netns exec "$srv" "$bin/serve" --cert "$work/cert.pem" --key "$work/key.pem" --h3 on --port 0 --bind 10.99.7.1 \
    --xdp "$dev" --xdp-copy on --workers 4 > "$work/handover.log" 2>&1 &
  second_pid=$!
  sleep 0.2                             # the second's start reaches its binds and meets the first's queues
  stop_server                           # the first: its program detached, its sockets closed
  server_pid="$second_pid"
  if wait_line "$work/handover.log" "listening on"; then
    port="$(sed -n 's/.*listening on .*:\([0-9]*\) (.*/\1/p' "$work/handover.log" | head -1)"
    attached_ours || fail handover "no program named httpasm_xdp in the driver's mode after the handover"
    timeout 30 ip netns exec "$cli" "$bin/h3get" --host 10.99.7.1 --port "$port" --get /bytes/20000 > "$work/handover.h3get.log" 2>&1 \
      || fail handover "the second server did not serve: $(tail -2 "$work/handover.h3get.log" | tr '\n' ' ')"
    stop_server
    socks="$(stat "$work/handover.log" sockets)"; received="$(stat "$work/handover.log" received)"
    [ "$socks" -eq 4 ] && [ "$received" -gt 0 ] || fail handover "the second server: sockets $socks, received $received"
    no_program || fail handover "the interface holds an XDP program after both stops"
    echo "xdp.sh: handover: the second server took the interface over (sockets $socks, received $received)"
  else
    fail handover "the second server did not start once the first stopped: $(tail -2 "$work/handover.log" | tr '\n' ' ')"
    stop_server
  fi
else
  fail handover "the first server did not start: $(tail -2 "$work/handover-first.log" | tr '\n' ' ')"
fi

if [ $failures -ne 0 ]; then
  echo "xdp.sh: $failures failures" >&2
  exit 1
fi
echo "xdp.sh: every case passed"
exit 0
