#!/usr/bin/env bash
# =============================================================================
# flagship-ab.sh - M4 step 10's A/B of two builds on the flagship's measure (benchmarks/flagship.sh): what an octet of
# an answer costs the server, here build A's against build B's on the same protocol and load - the verdict on a change
# to the paths every packet takes, which flagship.sh's A/A pair (two servers of one build) cannot give.
#
# Two trees (A: the reference; B: the change), each with src/HttpAsm built in Release. The servers run in PAIRS: each
# pair is a fresh process of each build, up for its rounds; each round runs one load per server and protocol in turn -
# A then B, then B then A in the next round, so drift and order hit both alike. Per run: the server's CPU (utime +
# stime from /proc, its threads included) per body octet, the user and system parts apart, and per request.
#
# Why pairs, and why their slots swap: one process is no proof. Two servers of the SAME build measured 9-10% apart,
# the second one started dearer in both of two A/A runs (2026-12-09: B/A 1.095 and 1.098, rounds 0.97 to 1.19) - a
# process's layout and its slot (start order, port) move its cost as much as a change would, as benchmarks/bench.sh's
# in-process A/B found for routines (+-12%: three processes, unanimous). So each pair is a new pair of processes, and
# the builds trade slots from pair to pair: in odd pairs A starts first on the first port, in even pairs B does. A
# couple of pairs (1 and 2, 3 and 4, ...) then holds each build in each slot once, and the geometric mean of the
# couple's two B/A cancels a slot's factor, whatever it is: the verdict is the couples' agreement.
#
# Usage (Linux, or WSL from Windows):
#   benchmarks/flagship-ab.sh <tree A> <tree B> [rounds per pair, default 4] [seconds per run, default 10]
#   (PAIRS, default 4 - even, so every couple is whole.)
# Environment: as flagship.sh's (SERVER_CPUS, CLIENT_CPUS, WORKERS, QUIC_IO, THREADS, QUICBENCH_SPIN, QUICBENCH_GRO),
# SCENARIOS ("large" by default: the bulk path, where packets are the cost; "small" too on request), PROTOCOLS ("h3" by
# default; "h2 h3" adds HTTP/2 over TLS, a control for a change QUIC alone should feel), and:
# - LOADS: whose HTTP/3 load each server gets. "a" (the default): build A's program for both, so the load is the same
#   and only the servers differ - right for a change to how a server sends. "own": each server gets its own tree's
#   program - needed when the change is a receiver's (how often it acknowledges, say), since the load is the receiver
#   of the answers: under "a" such a change in tree B never runs. (h2load is the HTTP/2 load either way.)
# - WARMUP: seconds of an unmeasured load against a server right before each of its measured runs (0, the default:
#   none). With both servers up and taking turns, a server's run right after the other's measured dearer than its run
#   right after its own (about 12% on 2026-12-09, in rounds whose B/A then alternated about 1); a warm-up gives every
#   measured run the same history, its server having just served. (The A/A runs above, with and without it, differed
#   by slot alike: the warm-up is no cure for the slot; the pairs are.)
#
# Output: every run, then per scenario and protocol the medians of A and B over all pairs and their ratio, each pair's
# median B/A with its slot ("A first" or "B first"), and each couple's geometric mean - below 1: B cheaper. A verdict
# needs every couple on the same side of 1, beyond what an A/A of one build gives.
# =============================================================================
set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "usage: benchmarks/flagship-ab.sh <tree A> <tree B> [rounds] [seconds]" >&2
  exit 2
fi
tree_a="$(cd "$1" && pwd)"
tree_b="$(cd "$2" && pwd)"
rounds="${3:-4}"
seconds="${4:-10}"
pairs="${PAIRS:-4}"
case "$pairs" in ''|*[!0-9]*|0) echo "flagship-ab.sh: PAIRS is a positive even number, not $pairs" >&2; exit 2;; esac
[ $((pairs % 2)) -eq 0 ] || { echo "flagship-ab.sh: PAIRS must be even (each couple holds each build in each slot)" >&2; exit 2; }
server_cpus="${SERVER_CPUS:-0-3}"
client_cpus="${CLIENT_CPUS:-8-15}"
workers="${WORKERS:-4}"
threads="${THREADS:-4}"
scenarios="${SCENARIOS:-large}"
protocols="${PROTOCOLS:-h3}"
io="${QUIC_IO:-epoll}"
loads="${LOADS:-a}"
warmup="${WARMUP:-0}"
case "$loads" in a|own) ;; *) echo "flagship-ab.sh: LOADS is a or own, not $loads" >&2; exit 2;; esac
case "$warmup" in ''|*[!0-9]*) echo "flagship-ab.sh: WARMUP is whole seconds, not $warmup" >&2; exit 2;; esac
for scenario in $scenarios; do
  case "$scenario" in small|large) ;; *) echo "flagship-ab.sh: no scenario $scenario (large, small)" >&2; exit 2;; esac
done
for protocol in $protocols; do
  case "$protocol" in h2|h3) ;; *) echo "flagship-ab.sh: no protocol $protocol (h2, h3)" >&2; exit 2;; esac
done
case " $protocols " in *" h2 "*) command -v h2load >/dev/null || { echo "flagship-ab.sh: h2load is not installed" >&2; exit 2; };; esac

# (this run's scratch folder: both builds' programs and the servers' logs; removed on exit)
work="$(mktemp -d)"
# build TREE NAME: quicbench against the tree's libhttpasm.so (its RUNPATH names that library), into the scratch folder
# as quicbench-NAME - both trees' programs from the same source, quicbench.c of tree A, so a change to the bench tool
# itself never passes for a change to the library. Exits 2 when the tree's Release library is missing.
build() {
  local lib="$1/src/HttpAsm/bin/Release/libc/linux-x64"
  [ -f "$lib/libhttpasm.so" ] || { echo "flagship-ab.sh: $lib/libhttpasm.so is missing: build src/HttpAsm in Release" >&2; exit 2; }
  cc -O2 -std=c11 -D_GNU_SOURCE -Wall -Wextra -Werror -Wno-unused-function -I "$tree_a/src/HttpAsm/include" \
    -I "$tree_a/tests/native" "$tree_a/benchmarks/quic/quicbench.c" -L "$lib" -l:libhttpasm.so -Wl,-rpath,"$lib" \
    -lpthread -o "$work/quicbench-$2"
}
build "$tree_a" a
build "$tree_b" b

pids=()
# cleanup: on any exit, stops every server this script started (SIGTERM: a graceful stop) and removes the scratch folder.
cleanup() {
  for p in "${pids[@]}"; do kill -TERM "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

# start NAME PORT ANSWER: build NAME's server serving both protocols, in the background ($! names it afterwards).
start() {
  QUICBENCH_TLS=1 taskset -c "$server_cpus" "$work/quicbench-$1" serve "$2" "$workers" "$io" "$3" >"$work/serve-$2.log" 2>&1 &
}
# ready PORT: waits (10 s at most) for that server's "listening" line.
ready() {
  for _ in $(seq 100); do grep -q "listening on port" "$work/serve-$1.log" 2>/dev/null && return 0; sleep 0.1; done
  echo "flagship-ab.sh: the server on port $1 did not start:" >&2
  cat "$work/serve-$1.log" >&2
  exit 1
}

tick="$(getconf CLK_TCK)"
# ticks PID: "utime stime" of the process, threads included, in clock ticks (fields 14 and 15).
ticks() { sed -E 's/^[0-9]+ \(.*\) //' "/proc/$1/stat" | awk '{print $12, $13}'; }

# load_h2 PORT CONNECTIONS STREAMS SECONDS: h2load over TLS (AES-128-GCM, as QUIC's packets use); prints "requests
# octets". (h2load is the HTTP/2 load whatever LOADS says: no tree's code is in it.)
load_h2() {
  taskset -c "$client_cpus" h2load -t "$threads" -c "$2" -m "$3" -D "$4" \
    --tls13-ciphers=TLS_AES_128_GCM_SHA256 "https://127.0.0.1:$1/" 2>&1 | awk '
    /^requests:/ { r = $8 }
    /^traffic:/ { for (i = 1; i <= NF; i++) if ($i == "data") { d = $(i - 1); gsub(/[()]/, "", d) } }
    END { printf "%.0f %.0f\n", r, d }'
}
# load_h3 PORT CONNECTIONS STREAMS SECONDS NAME: quicbench's HTTP/3 load, build NAME's program (LOADS: build A's for
# both servers by default, each server's own under "own"); prints "requests octets".
load_h3() {
  local per=$(( ($2 + threads - 1) / threads ))
  QUICBENCH_H3=1 taskset -c "$client_cpus" "$work/quicbench-$5" load "$1" "$threads" "$per" "$3" "$4" 2>/dev/null |
    awk '/^quicbench: [0-9]+ requests/ { printf "%.0f %.0f\n", $2, $4 }'
}

# run PROTOCOL PORT PID CONNECTIONS STREAMS NAME: one load run against server NAME (a or b); prints "ns-per-octet
# user-ns system-ns µs-per-request MB/s". WARMUP's unmeasured load goes first, against the same server, outside the
# ticks taken: the measured run then follows a run of its own server, whichever server ran before.
run() {
  local before after line program=a
  [ "$loads" = own ] && program="$6"
  if [ "$warmup" -gt 0 ]; then "load_$1" "$2" "$4" "$5" "$warmup" "$program" >/dev/null; fi
  before="$(ticks "$3")"
  line="$("load_$1" "$2" "$4" "$5" "$seconds" "$program")"
  after="$(ticks "$3")"
  echo "$line" | awk -v b="$before" -v a="$after" -v t="$tick" -v s="$seconds" '
    { n = $1; o = $2 }
    END {
      split(b, x, " "); split(a, y, " ")
      user = (y[1] - x[1]) / t; sys = (y[2] - x[2]) / t; cpu = user + sys
      printf "%.3f %.3f %.3f %.2f %.1f\n", (o > 0 ? cpu * 1e9 / o : 0), (o > 0 ? user * 1e9 / o : 0),
        (o > 0 ? sys * 1e9 / o : 0), (n > 0 ? cpu * 1e6 / n : 0), o / s / 1e6
    }'
}

echo "# flagship-ab.sh, $(date '+%F %H:%M')"
for t in "$tree_a" "$tree_b"; do
  # (a worktree made by Windows' git names its repository by a Windows path, which Linux's git cannot follow: then
  # the commit and the changes are unknown here - "?" - and the run's notes must say what each tree held)
  if head="$(git -c safe.directory="*" -C "$t" log -1 --format=%h 2>/dev/null)"; then
    changed="$(git -c safe.directory="*" -C "$t" status --porcelain --untracked-files=no 2>/dev/null | wc -l) files changed"
  else
    head="?"; changed="its git unreadable here"
  fi
  echo "- $( [ "$t" = "$tree_a" ] && echo A || echo B ): $t ($head, $changed)"
done
echo "- $(lscpu | awk -F: '/^ *Model name/ {gsub(/^ +/, "", $2); print $2}'), kernel $(uname -r); $workers workers on CPUs $server_cpus, $threads load threads on $client_cpus; QUIC on $io; $rounds rounds of $seconds s; QUICBENCH_GRO=${QUICBENCH_GRO:-0} QUICBENCH_SPIN=${QUICBENCH_SPIN:-0}; LOADS=$loads WARMUP=$warmup"

declare -A results
for scenario in $scenarios; do
  if [ "$scenario" = small ]; then answer=13; connections=64; streams=8; else answer=1048576; connections=8; streams=1; fi
  for pair in $(seq "$pairs"); do
    # The slots: in odd pairs A starts first on the first port, in even pairs B does (the header: a slot's factor
    # cancels within a couple). Both start before either is measured, so neither's start is in a run's ticks.
    if [ $((pair % 2)) -eq 1 ]; then port_a=18391; port_b=18392; first=a; else port_a=18392; port_b=18391; first=b; fi
    if [ "$first" = a ]; then
      start a "$port_a" "$answer"; pid_a=$!; start b "$port_b" "$answer"; pid_b=$!
    else
      start b "$port_b" "$answer"; pid_b=$!; start a "$port_a" "$answer"; pid_a=$!
    fi
    pids+=("$pid_a" "$pid_b")
    ready 18391
    ready 18392
    echo
    echo "- pair $pair: $( [ "$first" = a ] && echo "A first" || echo "B first" ) (A on $port_a, B on $port_b)"
    for r in $(seq "$rounds"); do
      order="a b"; [ $((r % 2)) -eq 0 ] && order="b a"
      for protocol in $protocols; do
        for name in $order; do
          if [ "$name" = a ]; then port=$port_a; pid=$pid_a; else port=$port_b; pid=$pid_b; fi
          line="$(run "$protocol" "$port" "$pid" "$connections" "$streams" "$name")"
          results["$scenario|$protocol|$name"]+="$line;"
          results["$scenario|$protocol|$name|$pair"]+="$line;"
          echo "- pair $pair round $r $scenario $protocol $name: $line"
        done
      done
    done
    for p in "$pid_a" "$pid_b"; do kill -TERM "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done
    pids=()
  done
done

# median FIELD "f1 f2 ...;...": the median of a field over the runs.
median() {
  echo "$2" | tr ';' '\n' | awk -v f="$1" 'NF { print $f }' | sort -g |
    awk '{ v[NR] = $1 } END { print (NR % 2 ? v[(NR + 1) / 2] : (v[NR / 2] + v[NR / 2 + 1]) / 2) }'
}
# ratios A B: each round's B/A, one a line, from two run lists of one pair (runs in the same order: round by round).
ratios() {
  paste -d' ' <(echo "$1" | tr ';' '\n' | awk 'NF { print $1 }') <(echo "$2" | tr ';' '\n' | awk 'NF { print $1 }') |
    awk '{ printf "%.4f\n", ($1 > 0 ? $2 / $1 : 0) }'
}
# middle: the median of the numbers on its input, one a line.
middle() { sort -g | awk '{ v[NR] = $1 } END { print (NR % 2 ? v[(NR + 1) / 2] : (v[NR / 2] + v[NR / 2 + 1]) / 2) }'; }
echo
echo "| scenario | protocol | A ns/octet (user, sys) | B ns/octet (user, sys) | B/A of the medians | each pair's B/A (slot) | each couple's B/A |"
echo "|---|---|---:|---:|---:|---|---|"
for scenario in $scenarios; do
  for protocol in $protocols; do
    a="${results["$scenario|$protocol|a"]}"
    b="${results["$scenario|$protocol|b"]}"
    per_pair=""
    per_couple=""
    previous=""
    for pair in $(seq "$pairs"); do
      m="$(ratios "${results["$scenario|$protocol|a|$pair"]}" "${results["$scenario|$protocol|b|$pair"]}" | middle)"
      per_pair+="$(printf '%s%.3f (%s)' "$( [ -n "$per_pair" ] && echo ', ' )" "$m" "$( [ $((pair % 2)) -eq 1 ] && echo "A first" || echo "B first" )")"
      if [ $((pair % 2)) -eq 0 ]; then
        # The couple's estimate: the geometric mean of its two pairs' medians - each build once in each slot.
        per_couple+="$(awk -v x="$previous" -v y="$m" -v lead="$( [ -n "$per_couple" ] && echo ', ' )" 'BEGIN { printf "%s%.3f", lead, sqrt(x * y) }')"
      fi
      previous="$m"
    done
    awk -v s="$scenario" -v p="$protocol" -v a1="$(median 1 "$a")" -v a2="$(median 2 "$a")" -v a3="$(median 3 "$a")" \
      -v b1="$(median 1 "$b")" -v b2="$(median 2 "$b")" -v b3="$(median 3 "$b")" -v pp="$per_pair" -v pc="$per_couple" \
      'BEGIN { printf "| %s | %s | %.3f (%.3f, %.3f) | %.3f (%.3f, %.3f) | %.3f | %s | %s |\n", s, p, a1, a2, a3, b1, b2, b3, (a1 > 0 ? b1 / a1 : 0), pp, pc }'
  done
done
