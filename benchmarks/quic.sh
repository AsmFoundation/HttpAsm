#!/usr/bin/env bash
# =============================================================================
# quic.sh - what HTTP over QUIC costs the server, by build and by I/O backend (M4 step 6c: the
# QUIC side's backend chosen by measurement, as M1 chose TCP's). benchmarks/quic/quicbench.c's
# server and load generator, both on the library: three servers measured interleaved - build A,
# build B, and build B again in another process (the A/A control) - their CPU time per request
# read from /proc, which stays meaningful when the load generator or the machine is the limit.
#
# Usage (on Linux, in WSL from Windows; each tree's src/HttpAsm built in Release):
#   benchmarks/quic.sh <tree A> <tree B> [rounds, default 5] [seconds per run, default 10]
# Environment: SERVER_CPUS (default 0-3), CLIENT_CPUS (default 8-15), WORKERS (default 4),
# QUIC_IO_A and QUIC_IO_B (each tree's backend: epoll, the default, or uring), SCENARIOS (the
# scenarios below, default "small large"), THREADS (load threads, default 4), QUICBENCH_SPIN (1:
# the load threads never sleep - on loopback the server pays, in system time, every wake-up its
# sends give a sleeping load thread, so how often the load sleeps moves the server's cost:
# quicbench.c's header has the measurement), QUICBENCH_H3 (1, M4 step 8c: the load speaks HTTP/3
# instead of hq-interop - each tree's quicbench.c must have the mode: copy the newer file into an
# older tree before measuring it).
#   small   13-octet answers ("Hello, World!"'s length), 16 connections a load thread, 8 requests
#           in flight on each: a request's own cost - packets in, packets out, the handler
#   large   1 MiB answers, 2 connections a load thread, 1 request in flight on each: the cost of
#           an octet sent - GSO trains, acknowledgments, the pacer and the congestion window
# Each scenario starts its three servers (their answers sized for it), runs every server once a
# round in turn, so drift hits all three alike, then stops them.
#
# Output: every run, then the medians, as markdown on stdout. Reading it: b2 is b's build in
# another process, so the gap between b and b2 is the noise; a difference between a and b counts
# only where it is larger, and a per-round ordering that holds round after round is stronger
# evidence than one median.
# =============================================================================
set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "usage: benchmarks/quic.sh <tree A> <tree B> [rounds] [seconds]" >&2
  exit 2
fi
tree_a="$(cd "$1" && pwd)"
tree_b="$(cd "$2" && pwd)"
rounds="${3:-5}"
seconds="${4:-10}"
server_cpus="${SERVER_CPUS:-0-3}"
client_cpus="${CLIENT_CPUS:-8-15}"
workers="${WORKERS:-4}"
threads="${THREADS:-4}"
scenarios="${SCENARIOS:-small large}"
io_a="${QUIC_IO_A:-epoll}"
io_b="${QUIC_IO_B:-epoll}"
for scenario in $scenarios; do
  case "$scenario" in small|large) ;; *) echo "quic.sh: no scenario $scenario (small, large)" >&2; exit 2;; esac
done

# build TREE: quicbench against that tree's libhttpasm.so (its RUNPATH names the library, so each
# server loads its own tree's), into TREE/benchmarks/quic/bin. (-Wno-unused-function: quic_peer.h's
# one-request client, qp_get, is the test programs'; quicbench keeps requests in flight itself.)
build() {
  local lib="$1/src/HttpAsm/bin/Release/libc/linux-x64"
  [ -f "$lib/libhttpasm.so" ] || { echo "quic.sh: $lib/libhttpasm.so is missing: build src/HttpAsm in Release in $1" >&2; exit 2; }
  mkdir -p "$1/benchmarks/quic/bin"
  cc -O2 -std=c11 -D_GNU_SOURCE -Wall -Wextra -Werror -Wno-unused-function -I "$1/src/HttpAsm/include" -I "$1/tests/native" \
    "$1/benchmarks/quic/quicbench.c" -L "$lib" -l:libhttpasm.so -Wl,-rpath,"$lib" -lpthread \
    -o "$1/benchmarks/quic/bin/quicbench"
}
build "$tree_a"
[ "$tree_b" = "$tree_a" ] || build "$tree_b"

pids=()
# cleanup: on any exit, stops every server this script started (SIGTERM: a graceful stop), so
# none outlives a failed run.
cleanup() {
  for p in "${pids[@]}"; do kill -TERM "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
}
trap cleanup EXIT

# start TREE PORT IO ANSWER: one quicbench server of that tree's build, in the background, its
# output in a file; $! names it afterwards (taskset execs the server). Called directly, not in
# $(...): a job started in a subshell would not be this shell's to wait for.
start() {
  taskset -c "$server_cpus" "$1/benchmarks/quic/bin/quicbench" serve "$2" "$workers" "$3" "$4" >"/tmp/quicbench-$2.log" 2>&1 &
}
# ready PORT: waits (10 s at most) for that server's "listening" line.
ready() {
  for _ in $(seq 100); do grep -q "listening on port" "/tmp/quicbench-$1.log" 2>/dev/null && return 0; sleep 0.1; done
  echo "quic.sh: the server on port $1 did not start:" >&2
  cat "/tmp/quicbench-$1.log" >&2
  exit 1
}

tick="$(getconf CLK_TCK)"
# ticks PID: utime + stime of the process (its threads included), in clock ticks; fields 14 and
# 15, counted after the command name, which may hold spaces.
ticks() { sed -E 's/^[0-9]+ \(.*\) //' "/proc/$1/stat" | awk '{print $12 + $13}'; }
# sleeps PID: the voluntary context switches of all the process's threads - each wait that blocked
# once: how often the workers went to sleep and were woken.
sleeps() { cat /proc/"$1"/task/*/status 2>/dev/null | awk '/^voluntary_ctxt_switches/ { s += $2 } END { print s + 0 }'; }

# run TREE PORT PID CONNECTIONS STREAMS: one load run against that server; prints "requests/s
# MB/s cpu-µs-per-request sleeps-per-request load-sleeps-per-request" (the load's own line, on its
# stderr, kept in a file: the server's sleeps and the load's tell together how the two ends took
# turns).
run() {
  local before after slept woke text load
  before="$(ticks "$3")"
  slept="$(sleeps "$3")"
  text="$(taskset -c "$client_cpus" "$1/benchmarks/quic/bin/quicbench" load "$2" "$threads" "$4" "$5" "$seconds" 2>/tmp/quicbench-load.err)"
  after="$(ticks "$3")"
  woke="$(sleeps "$3")"
  load="$(awk '/the load:/ { print $(NF - 3) }' /tmp/quicbench-load.err)"
  echo "$text" | awk -v d="$((after - before))" -v t="$tick" -v w="$((woke - slept))" -v l="${load:-0}" '
    /^quicbench:/ { n = $2; r = $(NF - 3); m = $(NF - 1) }
    END { printf "%.0f %.1f %.2f %.3f %.3f\n", r, m, (n > 0 ? d / t * 1e6 / n : 0), (n > 0 ? w / n : 0), l }'
}

echo "# quic.sh, $(date '+%F %H:%M')"
echo "- a: $tree_a ($(git -c safe.directory="*" -C "$tree_a" -c core.autocrlf=input describe --always --dirty 2>/dev/null || echo '?')), $io_a"
echo "- b, b2: $tree_b ($(git -c safe.directory="*" -C "$tree_b" -c core.autocrlf=input describe --always --dirty 2>/dev/null || echo '?')), $io_b"
echo "- $(lscpu | awk -F: '/^ *Model name/ {gsub(/^ +/, "", $2); print $2}'), kernel $(uname -r); $workers workers on CPUs $server_cpus, $threads load threads on $client_cpus; $rounds rounds of $seconds s"

declare -A results
for scenario in $scenarios; do
  if [ "$scenario" = small ]; then answer=13; connections=16; streams=8; else answer=1048576; connections=2; streams=1; fi
  start "$tree_a" 18191 "$io_a" "$answer"; pid_a=$!; pids+=("$pid_a")
  start "$tree_b" 18192 "$io_b" "$answer"; pid_b=$!; pids+=("$pid_b")
  start "$tree_b" 18193 "$io_b" "$answer"; pid_b2=$!; pids+=("$pid_b2")
  for port in 18191 18192 18193; do ready "$port"; done
  echo
  for r in $(seq "$rounds"); do
    for entry in "a:18191:$pid_a:$tree_a" "b:18192:$pid_b:$tree_b" "b2:18193:$pid_b2:$tree_b"; do
      IFS=: read -r name port pid tree <<<"$entry"
      line="$(run "$tree" "$port" "$pid" "$connections" "$streams")"
      results["$scenario|$name"]+="$line;"
      echo "- round $r $scenario $name: $line"
    done
  done
  for p in "$pid_a" "$pid_b" "$pid_b2"; do kill -TERM "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done
  pids=()
done

# median FIELD "a b c d e;...": the median of field 1 (requests/s), 2 (MB/s), 3 (µs/request), 4
# (the server's sleeps a request) or 5 (the load's).
median() {
  echo "$2" | tr ';' '\n' | awk -v f="$1" 'NF { print $f }' | sort -g |
    awk '{ v[NR] = $1 } END { print (NR % 2 ? v[(NR + 1) / 2] : (v[NR / 2] + v[NR / 2 + 1]) / 2) }'
}
echo
echo "| scenario | server | requests/s | MB/s | CPU µs/request | sleeps/request | load sleeps/request |"
echo "|---|---|---:|---:|---:|---:|---:|"
for scenario in $scenarios; do
  for name in a b b2; do
    r="${results["$scenario|$name"]}"
    echo "| $scenario | $name | $(median 1 "$r") | $(median 2 "$r") | $(median 3 "$r") | $(median 4 "$r") | $(median 5 "$r") |"
  done
done
