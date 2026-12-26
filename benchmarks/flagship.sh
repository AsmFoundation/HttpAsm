#!/usr/bin/env bash
# =============================================================================
# flagship.sh - M4's flagship measure (docs/DESIGN.md, M4 step 10): what an octet of an answer costs the server over
# HTTP/3 against HTTP/2 over TLS, on the same server and build. The goal it judges, decided 2026-12-05: HTTP/3 without
# QUIC's CPU tax - "QUIC is not Quick Enough over Fast Internet" (WWW '24) found HTTP/3 up to 45% below HTTP/2 on fast
# links - measured as HTTP/3's CPU per octet against our own HTTP/2 over TLS.
#
# One tree's build. benchmarks/quic/quicbench.c's server with QUICBENCH_TLS=1 serves both from one process: HTTPS over
# TCP (TLS 1.3, ALPN h2) and HTTP/3 over QUIC, on one port. Two such servers (s1, s2: the A/A control - the gap between
# them on one protocol is the noise), each measured once a round per protocol, in turn, so drift hits all alike: h2load
# (nghttp2's, the system's) drives HTTP/2 over TLS, quicbench's own load (QUICBENCH_H3=1) drives HTTP/3. The server's
# CPU time (utime + stime from /proc, its threads included) over each run, per octet of the answers' bodies the load
# counted - meaningful whatever limits the run (the load, the loopback, the server). Both loads use AES-128-GCM's suite
# (h2load is held to TLS_AES_128_GCM_SHA256: QUIC's packet protection uses it too).
#
#   large   1 MiB answers on 8 connections, one request in flight on each: the cost of an octet sent - records and
#           their sealing over TCP; packets, their protection, GSO trains, acknowledgments, the pacer over QUIC
#   small   13-octet answers ("Hello, World!"'s length) on 64 connections, 8 requests in flight on each: a request's
#           own cost - the protocols' framing and their compression of the head
#
# Usage (on Linux, in WSL from Windows; the tree's src/HttpAsm built in Release):
#   benchmarks/flagship.sh <tree> [rounds, default 5] [seconds per run, default 10]
# Environment: SERVER_CPUS (default 0-3), CLIENT_CPUS (default 8-15), WORKERS (default 4), QUIC_IO (epoll, the default,
# or uring), SCENARIOS ("large small" by default), THREADS (load threads, default 4), QUICBENCH_SPIN (1: quicbench's
# load threads never sleep - quicbench.c's header says why the server's cost moves with the load's sleeps; h2load has
# no such switch), QUICBENCH_GRO (1: the load's sockets take UDP_GRO, so the server's GSO trains arrive whole rather than
# cut datagram by datagram in the server's context - TCP's receiving needs no such switch).
#
# Output: every run, then the medians, as markdown on stdout. Reading it: s1 against s2 on one protocol is the noise; the
# ratio h3/h2 (each server's own, then the medians') is the flagship's figure - below 1 is HTTP/3 cheaper per octet.
# Each run's line: requests/s, MB/s, server CPU ns/octet, server CPU µs/request, and the octet's user and system parts.
# On loopback the kernel's receive path for a packet often runs in the sender's context (its softirq), so the server's
# system time carries part of the load's receiving too - HTTP/3's datagrams more of it than TCP's segments.
# =============================================================================
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "usage: benchmarks/flagship.sh <tree> [rounds] [seconds]" >&2
  exit 2
fi
tree="$(cd "$1" && pwd)"
rounds="${2:-5}"
seconds="${3:-10}"
server_cpus="${SERVER_CPUS:-0-3}"
client_cpus="${CLIENT_CPUS:-8-15}"
workers="${WORKERS:-4}"
threads="${THREADS:-4}"
scenarios="${SCENARIOS:-large small}"
io="${QUIC_IO:-epoll}"
for scenario in $scenarios; do
  case "$scenario" in small|large) ;; *) echo "flagship.sh: no scenario $scenario (large, small)" >&2; exit 2;; esac
done
command -v h2load >/dev/null || { echo "flagship.sh: h2load (nghttp2-client) is not installed" >&2; exit 2; }

# build: quicbench against the tree's libhttpasm.so (its RUNPATH names the library), as benchmarks/quic.sh builds it.
lib="$tree/src/HttpAsm/bin/Release/libc/linux-x64"
[ -f "$lib/libhttpasm.so" ] || { echo "flagship.sh: $lib/libhttpasm.so is missing: build src/HttpAsm in Release" >&2; exit 2; }
mkdir -p "$tree/benchmarks/quic/bin"
cc -O2 -std=c11 -D_GNU_SOURCE -Wall -Wextra -Werror -Wno-unused-function -I "$tree/src/HttpAsm/include" \
  -I "$tree/tests/native" "$tree/benchmarks/quic/quicbench.c" -L "$lib" -l:libhttpasm.so -Wl,-rpath,"$lib" -lpthread \
  -o "$tree/benchmarks/quic/bin/quicbench"
bench="$tree/benchmarks/quic/bin/quicbench"

pids=()
# cleanup: on any exit, stops every server this script started (SIGTERM: a graceful stop).
cleanup() {
  for p in "${pids[@]}"; do kill -TERM "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
}
trap cleanup EXIT

# start PORT ANSWER: one server serving both protocols, in the background ($! names it afterwards).
start() {
  QUICBENCH_TLS=1 taskset -c "$server_cpus" "$bench" serve "$1" "$workers" "$io" "$2" >"/tmp/flagship-$1.log" 2>&1 &
}
# ready PORT: waits (10 s at most) for that server's "listening" line.
ready() {
  for _ in $(seq 100); do grep -q "listening on port" "/tmp/flagship-$1.log" 2>/dev/null && return 0; sleep 0.1; done
  echo "flagship.sh: the server on port $1 did not start:" >&2
  cat "/tmp/flagship-$1.log" >&2
  exit 1
}

tick="$(getconf CLK_TCK)"
# ticks PID: "utime stime" of the process (its threads included), in clock ticks (fields 14 and 15) - apart, since
# where an octet's cost lies (our code, or the kernel's paths for each packet) decides what can lower it.
ticks() { sed -E 's/^[0-9]+ \(.*\) //' "/proc/$1/stat" | awk '{print $12, $13}'; }

# load_h2 PORT CONNECTIONS STREAMS: h2load over TLS for the run's seconds; prints "requests octets" - the requests done
# and the answers' body octets (h2load's "data" count).
load_h2() {
  local text
  text="$(taskset -c "$client_cpus" h2load -t "$threads" -c "$2" -m "$3" -D "$seconds" \
    --tls13-ciphers=TLS_AES_128_GCM_SHA256 "https://127.0.0.1:$1/" 2>&1)"
  echo "$text" | awk '
    /^requests:/ { r = $8 }
    /^traffic:/ { for (i = 1; i <= NF; i++) if ($i == "data") { d = $(i - 1); gsub(/[()]/, "", d) } }
    END { printf "%.0f %.0f\n", r, d }'
}
# load_h3 PORT CONNECTIONS STREAMS: quicbench's HTTP/3 load (CONNECTIONS in all, spread over the threads); prints
# "requests octets" (the answers' frames' octets: their DATA payloads and the short HEADERS before them).
load_h3() {
  local per=$(( ($2 + threads - 1) / threads ))
  QUICBENCH_H3=1 taskset -c "$client_cpus" "$bench" load "$1" "$threads" "$per" "$3" "$seconds" 2>/dev/null |
    awk '/^quicbench:/ { printf "%.0f %.0f\n", $2, $4 }'
}

# run PROTOCOL PORT PID CONNECTIONS STREAMS: one load run; prints "requests/s MB/s ns-per-octet µs-per-request
# user-ns-per-octet system-ns-per-octet" - the server's CPU over the run per body octet and per request, then the
# octet's cost in user time and in system time apart (their sum the third field).
run() {
  local before after line
  before="$(ticks "$3")"
  line="$("load_$1" "$2" "$4" "$5")"
  after="$(ticks "$3")"
  echo "$line" | awk -v b="$before" -v a="$after" -v t="$tick" -v s="$seconds" '
    { n = $1; o = $2 }
    END {
      split(b, x, " "); split(a, y, " ")
      user = (y[1] - x[1]) / t; sys = (y[2] - x[2]) / t; cpu = user + sys
      printf "%.0f %.1f %.3f %.2f %.3f %.3f\n", n / s, o / s / 1e6, (o > 0 ? cpu * 1e9 / o : 0), (n > 0 ? cpu * 1e6 / n : 0),
        (o > 0 ? user * 1e9 / o : 0), (o > 0 ? sys * 1e9 / o : 0)
    }'
}

echo "# flagship.sh, $(date '+%F %H:%M')"
echo "- tree: $tree ($(git -c safe.directory="*" -C "$tree" -c core.autocrlf=input describe --always --dirty 2>/dev/null || echo '?')), QUIC on $io"
echo "- $(lscpu | awk -F: '/^ *Model name/ {gsub(/^ +/, "", $2); print $2}'), kernel $(uname -r); $workers workers on CPUs $server_cpus, $threads load threads on $client_cpus; $rounds rounds of $seconds s; $(h2load --version 2>&1 | head -1)"

declare -A results
for scenario in $scenarios; do
  if [ "$scenario" = small ]; then answer=13; connections=64; streams=8; else answer=1048576; connections=8; streams=1; fi
  start 18291 "$answer"; pid_1=$!; pids+=("$pid_1")
  start 18292 "$answer"; pid_2=$!; pids+=("$pid_2")
  ready 18291
  ready 18292
  echo
  for r in $(seq "$rounds"); do
    for entry in "h2:s1:18291:$pid_1" "h3:s1:18291:$pid_1" "h2:s2:18292:$pid_2" "h3:s2:18292:$pid_2"; do
      IFS=: read -r protocol name port pid <<<"$entry"
      line="$(run "$protocol" "$port" "$pid" "$connections" "$streams")"
      results["$scenario|$protocol|$name"]+="$line;"
      echo "- round $r $scenario $protocol $name: $line"
    done
  done
  for p in "$pid_1" "$pid_2"; do kill -TERM "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done
  pids=()
done

# median FIELD "a b c d e f;...": the median of field 1 (requests/s), 2 (MB/s), 3 (ns/octet), 4 (µs/request), 5 (user
# ns/octet) or 6 (system ns/octet).
median() {
  echo "$2" | tr ';' '\n' | awk -v f="$1" 'NF { print $f }' | sort -g |
    awk '{ v[NR] = $1 } END { print (NR % 2 ? v[(NR + 1) / 2] : (v[NR / 2] + v[NR / 2 + 1]) / 2) }'
}
echo
echo "| scenario | protocol | server | requests/s | MB/s | server CPU ns/octet | server CPU µs/request | user ns/octet | system ns/octet |"
echo "|---|---|---|---:|---:|---:|---:|---:|---:|"
for scenario in $scenarios; do
  for protocol in h2 h3; do
    for name in s1 s2; do
      r="${results["$scenario|$protocol|$name"]}"
      echo "| $scenario | $protocol | $name | $(median 1 "$r") | $(median 2 "$r") | $(median 3 "$r") | $(median 4 "$r") | $(median 5 "$r") | $(median 6 "$r") |"
    done
  done
done
echo
echo "| scenario | server | h3/h2 CPU per octet | h3/h2 CPU per request |"
echo "|---|---|---:|---:|"
for scenario in $scenarios; do
  for name in s1 s2; do
    h2="${results["$scenario|h2|$name"]}"
    h3="${results["$scenario|h3|$name"]}"
    awk -v a="$(median 3 "$h3")" -v b="$(median 3 "$h2")" -v c="$(median 4 "$h3")" -v d="$(median 4 "$h2")" -v s="$scenario" -v n="$name" \
      'BEGIN { printf "| %s | %s | %.3f | %.3f |\n", s, n, (b > 0 ? a / b : 0), (d > 0 ? c / d : 0) }'
  done
done
