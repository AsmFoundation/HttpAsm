#!/usr/bin/env bash
# =============================================================================
# h3.sh - M4 step 12's rivals (docs/DESIGN.md M4 step 12f): HttpAsm's server against nginx, h2o, quiche, ngtcp2 and
# OpenSSL over HTTP/3, and against msquic over hq-interop (HTTP/0.9 on QUIC: msquic has no HTTP/3), each server held to
# one CPU, its cost per request, per octet and per connection under the same load.
#
# And, where RIVALS names it, against Kestrel (2026-12-28; the owner: "We need to measure the performance against 4 cores
# c# vs 4 cores asm"): what .NET brings for HTTP/3, C# over msquic, beside a server that is assembly throughout. Neither has
# an application but a handler that writes octets (aspnetcore-bench kestrel-h3; httpasm-serve's is C).
#
# The load is written apart from every server: h2load (nghttp2 1.71.0) with HTTP/3 on ngtcp2 1.26.0, nghttp3 1.19.0 and
# OpenSSL 3.5.9 (benchmarks/h3/build.sh). msquic speaks no HTTP/3, so its pair runs quicbench's hq-interop load
# (benchmarks/quic/quicbench.c) against msquic's quicinteropserver and against HttpAsm's own hq-interop (quicbench's
# server) - our stack's load, but the same for both sides of that pair.
#
# Paired rounds, as benchmarks/flagship-ab.sh found they must be: per round each pair's two servers run one after the
# other, the order alternating round to round (drift hits both alike), each a fresh process pinned to SERVER_CPU, the
# load pinned to CLIENT_CPUS. Per run: the server's CPU time (utime + stime, its threads included, /proc/PID/stat) over
# the whole load run, divided by what the load completed - meaningful whatever limits the run, the load or the
# loopback included - and its share of the run's wall time (CPU %: near 100 the server was the limit, below it the load
# was, and a server that waits batches less, so its cost a unit is the dearer for it). Per pair and scenario the verdict
# is the geometric mean of the rounds' ratios, rival / HttpAsm (above 1: HttpAsm cheaper), with every round's ratio
# beside it, and each side's median rate.
#
# Scenarios (SCENARIOS, default "small large connect serial"; each pair runs those its rival takes):
#   small    GET of a 128-octet body, CONNECTIONS connections x STREAMS streams kept full: CPU us a request (and
#            requests/s). Measured 2026-12-11: 4 load threads (16 x 16) drove httpasm-serve to 208,000 requests/s at a
#            third of its CPU and ngtcp2's osslserver to 455,000 at all of it - the load, not the server, was the limit -
#            so the default load is 8 threads, 32 x 32 (618,000 and 470,000 then). RIVAL_CONNECTIONS gives the rival's
#            side a number of its own, where another load suits it better. Kestrel answers most over few connections
#            (tried on 2026-12-29 on four cores of a Xeon E5-2690 v2: 54,756 a second over 4 and 46,819 over 32), over
#            which HttpAsm's server waits for the load (147,765 over 4, at a ninth of its CPU, and 705,992 over 32)
#   large    GET of a 1 MiB body, LARGE_CONNECTIONS x LARGE_STREAMS: CPU ns an octet of the answers' bodies (and MB/s)
#   connect  CONNECT_COUNT connections of one request each, created at CONNECT_RATE a tenth of a second (h2load -r):
#            CPU us a connection - a handshake and its one request. All at once (h2load -c N -n N alone) 200 took a
#            second whatever the server: the burst of two-datagram ClientHellos overflowed the server's socket and the
#            lost ones waited out the client's probe timeout - a measure of the kernel's buffer, not of the server
#   serial   CONNECT_SERIAL connections one after another, a load process each (h2load -c 1 -n 1): CPU us a connection;
#            OpenSSL's pair runs this one alone - its demo server (demos/http3) holds one connection at a time, closing
#            the previous one when the next arrives, so two at once fail
# msquic's pair (quicbench's load) runs small and large: quicbench opens its connections once.
#
# Every server answers the same bodies: HttpAsm's httpasm-serve from memory (GET /bytes/N, tests/interop/serve.c - its
# one worker: --workers 1), the file servers the same octets from files in the run's folder (in the page cache after the
# first run); nginx with one worker process, no access log, GSO on, and no limit on a connection's requests (its default
# keepalive_requests, 1,000, ends each connection mid-run, and h2load counts the streams it cut as failed); h2o one
# thread; the others single-threaded by design, msquic's workers held to the one CPU by the affinity. One ECDSA P-256
# chain for all (the interop's test PKI); h2load verifies nothing.
#
# msquic gives its threads an affinity of their own, every processor, so taskset does not hold Kestrel (benchmarks/
# httpclient/httpclient.sh found it, 2026-12-23): as root, with systemd and cgroup v2, it goes into a scope of SERVER_CPU's
# processors, which no thread leaves. Without them the script refuses that pair: its Kestrel would run on the load's too.
#
# Several cores (SERVER_WORKERS, default 1; the owner's "Measure four cores and suggest them", 2026-12-12): each server
# held to SERVER_CPU's list - one CPU of each physical core, say 2,4,6,8, their hyperthread siblings left idle - with as
# many workers: httpasm-serve's --workers, quicbench serve's workers (HttpAsm's side of msquic's pair), nginx's worker
# processes under its master (their CPU summed with the master's: ticks reads the process and its children), h2o's
# threads, msquic's workers by the affinity alone, .NET's by the processors that it finds. quiche's, ngtcp2's and
# OpenSSL's servers are one-thread examples, so a run with several workers refuses them in RIVALS. The load must grow with
# the server - more threads on more CPUs (CLIENT_CPUS, THREADS, CONNECTIONS) - and the CPU% column tells whether it did.
#
# The path: a network namespace of its own (httpasm-h3) whose loopback has an Ethernet's MTU, 1,500 octets (MTU; 0
# runs on the host's loopback as it is). Linux's loopback MTU is 65,536, and a server that takes its path's MTU from
# the kernel then sends datagrams no real path carries: measured 2026-12-11, nginx answered 1 MiB bodies in UDP
# datagrams of 14,828 octets on average over the host's loopback - 2.6 GB/s at 0.36 ns an octet, its per-packet costs
# spread over ten times the octets - where HttpAsm's DPLPMTUD stops at its configured 1,500 (1,433 on average). The
# namespace takes sudo (ip netns); the script re-runs itself inside it as the same user, and the namespace stays (its
# loopback set again at each run).
#
# Usage (on Linux, in WSL from Windows; the worktree's Release library and benchmarks/h3/build.sh's rivals built, and
# tests/interop/run.sh run once for its PKI and its OpenSSL demo server - ossl_server):
#   benchmarks/h3.sh [rounds] [seconds]   (default 5 rounds of 8 s; seconds are small's and large's)
# Environment: RIVALS (default "nginx h2o quiche ngtcp2 openssl msquic"), SCENARIOS, SERVER_CPU (default 2; a list for
# several workers), SERVER_WORKERS (default 1), CLIENT_CPUS (default 8-15), THREADS (load threads, default 8), CONNECTIONS
# (32), RIVAL_CONNECTIONS (default CONNECTIONS), STREAMS (32), LARGE_CONNECTIONS (4), LARGE_STREAMS (2), CONNECT_COUNT
# (2000), CONNECT_RATE (50 a tenth of a second: 500 connections/s), CONNECT_SERIAL (500), MTU (1500).
# HTTPASM_LIB is the folder of another libhttpasm.so than the tree's (a published package's), MEASURED what the report calls
# the version. For Kestrel: DOTNET, the dotnet command (default $HOME/.dotnet/dotnet); BENCH, aspnetcore-bench.dll (default
# the tree's Release build); MSQUIC, the folder of libmsquic.so.2 where the system has none; WARMUP (default 8), the seconds
# of load that nobody measures before each of its runs; SLICE, the systemd slice for its scopes.
# Nothing else may load the machine meanwhile: the runs share its cores and caches. On one that others use too, QUIET,
# PATIENCE, QUIET_ASK and QUIET_HOST have every run wait for a quiet moment, and made again where others walked into it
# (quiet.sh; a QUIET_ASK may tell this script's own work from theirs by SLICE).
# Output: markdown on stdout - every run, then each pair's verdict per scenario.
# =============================================================================
set -euo pipefail

mtu="${MTU:-1500}"
if [ "$mtu" != 0 ] && [ -z "${H3_INSIDE:-}" ]; then
  # Into the namespace: made once, its loopback up at the MTU, then this script again inside it as this user, with
  # this environment (H3_INSIDE marks the second run).
  sudo ip netns list | grep -qw httpasm-h3 || sudo ip netns add httpasm-h3
  sudo ip netns exec httpasm-h3 ip link set lo mtu "$mtu" up
  exec sudo ip netns exec httpasm-h3 sudo -u "$(id -un)" env H3_INSIDE=1 PATH="$PATH" HOME="$HOME" \
    RIVALS="${RIVALS:-}" SCENARIOS="${SCENARIOS:-}" SERVER_CPU="${SERVER_CPU:-}" SERVER_WORKERS="${SERVER_WORKERS:-}" \
    CLIENT_CPUS="${CLIENT_CPUS:-}" \
    THREADS="${THREADS:-}" CONNECTIONS="${CONNECTIONS:-}" RIVAL_CONNECTIONS="${RIVAL_CONNECTIONS:-}" \
    STREAMS="${STREAMS:-}" LARGE_CONNECTIONS="${LARGE_CONNECTIONS:-}" \
    LARGE_STREAMS="${LARGE_STREAMS:-}" CONNECT_COUNT="${CONNECT_COUNT:-}" CONNECT_RATE="${CONNECT_RATE:-}" \
    CONNECT_SERIAL="${CONNECT_SERIAL:-}" MTU="$mtu" HTTPASM_LIB="${HTTPASM_LIB:-}" MEASURED="${MEASURED:-}" \
    DOTNET="${DOTNET:-}" DOTNET_ROOT="${DOTNET_ROOT:-}" BENCH="${BENCH:-}" MSQUIC="${MSQUIC:-}" WARMUP="${WARMUP:-}" \
    SLICE="${SLICE:-}" QUIET="${QUIET:-}" PATIENCE="${PATIENCE:-900}" QUIET_ASK="${QUIET_ASK:-}" \
    QUIET_HOST="${QUIET_HOST:-3}" bash "${BASH_SOURCE[0]}" "$@"
fi

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Open files: the soft limit raised to the hard one for every server and load this run starts. msquic's
# quicinteropserver opens its file for each request it answers, and with four workers' worth of streams at once (128 x 32
# on 2026-12-12) the usual 1,024 ran out: it answered 1,671,519 requests with 89,337,264 octets where 128 each were due.
ulimit -n "$(ulimit -Hn)"
rounds="${1:-5}"
seconds="${2:-8}"
rivals="${RIVALS:-nginx h2o quiche ngtcp2 openssl msquic}"
scenarios="${SCENARIOS:-small large connect serial}"
server_cpu="${SERVER_CPU:-2}"
workers="${SERVER_WORKERS:-1}"
client_cpus="${CLIENT_CPUS:-8-15}"
threads="${THREADS:-8}"
connections="${CONNECTIONS:-32}"
rival_connections="${RIVAL_CONNECTIONS:-$connections}"
streams="${STREAMS:-32}"
large_connections="${LARGE_CONNECTIONS:-4}"
large_streams="${LARGE_STREAMS:-2}"
connect_count="${CONNECT_COUNT:-2000}"
connect_rate="${CONNECT_RATE:-50}"
connect_serial="${CONNECT_SERIAL:-500}"
cache="$HOME/.cache/httpasm"
riv="$cache/h3rivals"
pki="$cache/interop/pki"
lib="${HTTPASM_LIB:-$repo/src/HttpAsm/bin/Release/libc/linux-x64}"
h2load="$riv/h2load/nghttp2-1.71.0/src/h2load"
run_dir="$cache/h3bench"
www="$run_dir/www"

[ -f "$lib/libhttpasm.so" ] || { echo "h3.sh: $lib/libhttpasm.so is missing: build Release first" >&2; exit 2; }
[ -x "$h2load" ] || { echo "h3.sh: h2load is not built: run benchmarks/h3/build.sh" >&2; exit 2; }
[ -f "$pki/ecdsa.crt" ] || { echo "h3.sh: the test PKI is missing: run tests/interop/run.sh once" >&2; exit 2; }
# Several workers: the one-thread examples would be measured at one core beside servers of several - no pair at all.
if [ "$workers" -gt 1 ]; then
  for r in $rivals; do
    case "$r" in quiche|ngtcp2|openssl)
      echo "h3.sh: $r's server runs one thread: leave it out of RIVALS with SERVER_WORKERS=$workers" >&2; exit 2 ;;
    esac
  done
fi
# .NET's side: its command, the program and msquic, asked for before anything runs
dotnet="${DOTNET:-$HOME/.dotnet/dotnet}"
bench="${BENCH:-$repo/benchmarks/aspnetcore/App/bin/Release/net10.0/aspnetcore-bench.dll}"
scope=(systemd-run --scope -q ${SLICE:+--slice="$SLICE"} -p AllowedCPUs="$server_cpu" --)
if [[ " $rivals " == *" kestrel "* ]]; then
  [ -x "$dotnet" ] && [ -f "$bench" ] \
    || { echo "h3.sh: kestrel needs $dotnet and $bench: build benchmarks/aspnetcore/App in Release" >&2; exit 2; }
  # (nproc says what the scope really allows: WSL's systemd makes one that holds nothing, and Kestrel had 21 processors
  # where it was given four, 2026-12-28)
  [ "$("${scope[@]}" nproc 2>/dev/null)" = "$(taskset -c "$server_cpu" nproc)" ] \
    || { echo "h3.sh: kestrel needs root, systemd and cgroup v2: only a scope's CPU set holds msquic's threads" >&2; exit 2; }
fi
mkdir -p "$run_dir" "$www"
# quiet, disturbed and quiet_report: waiting for a quiet machine, and measuring again what others walked into. What they
# keep is this run's alone.
work="$run_dir/quiet"
rm -rf "${work:?}"
mkdir -p "$work"
# shellcheck source=benchmarks/quiet.sh
. "$repo/benchmarks/quiet.sh"
# The hold FIFO, a server's stdin that never brings a character or its end: this shell keeps it open for reading and
# writing (fd 9, never written; Linux opens a FIFO O_RDWR without waiting), so a server reading it (msquic's
# quicinteropserver waits on stdin to exit) blocks for good, and nothing is left behind when the server is stopped.
[ -p "$run_dir/hold" ] || { rm -f "$run_dir/hold"; mkfifo "$run_dir/hold"; }
exec 9<>"$run_dir/hold"

# Our two programs, built against the worktree's Release library: httpasm-serve (HTTP/3) and quicbench (hq-interop,
# msquic's pair; -Wno-unused-function as benchmarks/flagship.sh builds it: tests/native/quic_peer.h's helpers are
# static, and quicbench calls only some of them).
cc -O2 -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -I "$repo/src/HttpAsm/include" "$repo/tests/interop/serve.c" \
  -L "$lib" -l:libhttpasm.so -Wl,-rpath,"$lib" -lpthread -o "$run_dir/serve"
cc -O2 -std=c11 -D_GNU_SOURCE -Wall -Wextra -Werror -Wno-unused-function -I "$repo/src/HttpAsm/include" \
  -I "$repo/tests/native" "$repo/benchmarks/quic/quicbench.c" -L "$lib" -l:libhttpasm.so -Wl,-rpath,"$lib" -lpthread \
  -o "$run_dir/quicbench"

# The bodies: 128 octets and 1 MiB of 'x', as httpasm-serve's /bytes/N answers them.
head -c 128 /dev/zero | tr '\0' x > "$www/s128"
head -c 1048576 /dev/zero | tr '\0' x > "$www/s1m"

pid=""
# stop: the server of the run ended (SIGTERM; SIGKILL after 5 s), so the next starts on an idle machine.
stop() {
  [ -n "$pid" ] || return 0
  kill -TERM "$pid" 2>/dev/null || true
  for _ in $(seq 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
  kill -KILL "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  pid=""
}
trap stop EXIT

# free_port: a port no socket of either kind holds now.
free_port() { python3 -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'; }

# udp_ready PORT: waits (10 s at most) for a UDP socket bound to PORT (the server's QUIC side), 1 when none came - of
# either family: msquic binds dual-stack IPv6 sockets ([::]:PORT, taking 127.0.0.1's datagrams too), which only
# /proc/net/udp6 lists.
udp_ready() {
  local hex
  hex="$(printf '%04X' "$1")"
  for _ in $(seq 100); do
    awk -v p=":$hex" 'FNR > 1 && substr($2, length($2) - 4) == p { found = 1 } END { exit !found }' /proc/net/udp \
      /proc/net/udp6 && return 0
    sleep 0.1
  done
  return 1
}

# start NAME PORT SCENARIO: the server NAME on PORT (127.0.0.1), pinned to SERVER_CPU, in the background (pid set); its
# own configuration in the run folder. SCENARIO picks quicbench's answer size (it answers every request alike).
start() {
  local name="$1" port="$2" scenario="$3" conf
  local log="$run_dir/$name.log"
  case "$name" in
    httpasm)
      taskset -c "$server_cpu" "$run_dir/serve" --port "$port" --cert "$pki/ecdsa.crt" --key "$pki/ecdsa.key" --h3 on \
        --workers "$workers" > "$log" 2>&1 & ;;
    nginx)
      mkdir -p "$run_dir/nginx/logs" "$run_dir/nginx/tmp"
      conf="$run_dir/nginx/nginx.conf"
      # One worker: nginx's one process does it all (no master). Several: a master and its worker processes, which
      # ticks sums (the workers are the master's children); the master itself only waits.
      local master="master_process off;"
      [ "$workers" -gt 1 ] && master="master_process on;"
      cat > "$conf" <<CONF
daemon off;
$master
worker_processes $workers;
pid $run_dir/nginx/nginx.pid;
error_log $run_dir/nginx/error.log warn;
events { worker_connections 8192; }
http {
  access_log off;
  keepalive_requests 1000000000;
  keepalive_timeout 600s;
  client_body_temp_path $run_dir/nginx/tmp/body; proxy_temp_path $run_dir/nginx/tmp/proxy;
  fastcgi_temp_path $run_dir/nginx/tmp/fastcgi; uwsgi_temp_path $run_dir/nginx/tmp/uwsgi; scgi_temp_path $run_dir/nginx/tmp/scgi;
  server {
    listen 127.0.0.1:$port quic reuseport;
    listen 127.0.0.1:$port ssl;
    http3 on;
    quic_gso on;
    ssl_certificate $pki/ecdsa.crt;
    ssl_certificate_key $pki/ecdsa.key;
    ssl_protocols TLSv1.3;
    root $www;
  }
}
CONF
      taskset -c "$server_cpu" "$riv/nginx/nginx-1.30.8/objs/nginx" -c "$conf" -p "$run_dir/nginx" > "$log" 2>&1 & ;;
    h2o)
      conf="$run_dir/h2o.conf"
      cat > "$conf" <<CONF
num-threads: $workers
listen: &tcp
  host: 127.0.0.1
  port: $port
  ssl:
    certificate-file: $pki/ecdsa.crt
    key-file: $pki/ecdsa.key
listen:
  <<: *tcp
  type: quic
hosts:
  default:
    paths:
      /:
        file.dir: $www
CONF
      taskset -c "$server_cpu" "$riv/h2o/build/h2o" -c "$conf" > "$log" 2>&1 & ;;
    quiche)
      taskset -c "$server_cpu" "$riv/quiche/quiche-7ccccc7b7f4bd4ec6bc70219fdbe491024f5cb0b/target/release/quiche-server" \
        --listen "127.0.0.1:$port" --root "$www" --cert "$pki/ecdsa.crt" --key "$pki/ecdsa.key" --no-retry \
        > "$log" 2>&1 & ;;
    ngtcp2)
      taskset -c "$server_cpu" "$riv/osslserver/ngtcp2-1.26.0/examples/osslserver" --htdocs="$www" -q 127.0.0.1 "$port" \
        "$pki/ecdsa.key" "$pki/ecdsa.crt" > "$log" 2>&1 & ;;
    openssl)
      (cd "$www" && FILEPREFIX="$www/" exec taskset -c "$server_cpu" "$cache/interop/ossl-h3-server" "$port" \
        "$pki/ecdsa.crt" "$pki/ecdsa.key") > "$log" 2>&1 & ;;
    msquic)
      # (quicinteropserver prints "Press Enter to exit." and returns at its stdin's first character or its end: its
      # stdin is the hold FIFO, which never brings either - see the setup above)
      taskset -c "$server_cpu" "$riv/msquic/quicinteropserver" -listen:127.0.0.1 "-port:$port" "-root:$www" \
        "-file:$pki/ecdsa.crt" "-key:$pki/ecdsa.key" < "$run_dir/hold" > "$log" 2>&1 & ;;
    kestrel)
      # (tier-1 code at once where a method is hot: every run is a fresh process, and .NET would wait 100 ms behind the
      # last new method before it counts calls. The runs' load warms it: load, below.)
      LD_LIBRARY_PATH="${MSQUIC:-}${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" DOTNET_TC_CallCountingDelayMs=0 DOTNET_NOLOGO=1 \
        "${scope[@]}" "$dotnet" "$bench" kestrel-h3 "$port" "$pki/ecdsa.crt" "$pki/ecdsa.key" > "$log" 2>&1 & ;;
    httpasm-hq)
      local answer=128
      [ "$scenario" = large ] && answer=1048576
      taskset -c "$server_cpu" "$run_dir/quicbench" serve "$port" "$workers" epoll "$answer" > "$log" 2>&1 & ;;
    *) echo "h3.sh: no server named $name" >&2; exit 2 ;;
  esac
  pid=$!
  udp_ready "$port" || { echo "h3.sh: $name did not bind UDP port $port:" >&2; head -c 1500 "$log" >&2; exit 1; }
}

# path NAME SCENARIO: the target a server answers the scenario's body at.
path() {
  case "$1:$2" in
    httpasm:large|kestrel:large) echo "/bytes/1048576" ;;
    httpasm:*|kestrel:*) echo "/bytes/128" ;;
    *:large) echo "/s1m" ;;
    *) echo "/s128" ;;
  esac
}

tick="$(getconf CLK_TCK)"
# ticks PID: "utime stime" of the process (its threads included) and of its children (nginx's worker processes under its
# master), in clock ticks (fields 14 and 15), summed. A child that is gone counts nothing: every server's workers live
# through the load run, read before and after it.
ticks() {
  local p
  for p in "$1" $(cat /proc/"$1"/task/*/children 2>/dev/null); do
    sed -E 's/^[0-9]+ \(.*\) //' "/proc/$p/stat" 2>/dev/null | awk '{print $12, $13}'
  done | awk '{ u += $1; s += $2 } END { print u + 0, s + 0 }'
}

# load NAME PORT SCENARIO: one load run against the server NAME; prints "units octets failed" - what the run completed
# (requests, or for connect and serial the connections), the answers' body octets, and the requests that failed
# (h2load's "failed" and "errored", serial's runs that did not succeed; a run with any is no measurement).
load() {
  local name="$1" port="$2" scenario="$3" target text
  target="$(path "$name" "$scenario")"
  if [ "$name" = msquic ] || [ "$name" = httpasm-hq ]; then
    # quicbench opens THREADS x PER connections: no more threads than connections, so large's 4 stay 4 (8 threads
    # of one connection each made 8, and twice the streams in flight that the octets' check allows for).
    local c="$connections" s="$streams" qt="$threads"
    [ "$scenario" = large ] && { c="$large_connections"; s="$large_streams"; }
    [ "$qt" -gt "$c" ] && qt="$c"
    local per=$(( (c + qt - 1) / qt ))
    QUICBENCH_TARGET="$target" taskset -c "$client_cpus" "$run_dir/quicbench" load "$port" "$qt" "$per" "$s" "$seconds" \
      2>/dev/null | awk '/^quicbench:/ { printf "%.0f %.0f 0\n", $2, $4; found = 1 } END { if (!found) print "0 0 1" }'
    return
  fi
  if [ "$scenario" = serial ]; then
    # One connection after another, a load process each: the server never holds two at once.
    local ok=0 bad=0 octets=0 one
    for _ in $(seq 1 "$connect_serial"); do
      one="$(taskset -c "$client_cpus" "$h2load" --alpn-list=h3 -c 1 -n 1 -m 1 "https://127.0.0.1:$port$target" 2>&1 \
        | awk '/^requests:/ { r = $8 } /^traffic:/ { for (i = 1; i <= NF; i++) if ($i == "data") { d = $(i - 1); gsub(/[()]/, "", d) } }
               END { printf "%.0f %.0f\n", r, d }')"
      if [ "${one% *}" = 1 ]; then ok=$((ok + 1)); octets=$((octets + ${one#* })); else bad=$((bad + 1)); fi
    done
    echo "$ok $octets $bad"
    return
  fi
  # (h2load refuses more threads than clients: a thread a connection at most)
  local lt="$threads"
  case "$scenario" in
    small) [ "$lt" -gt "$connections" ] && lt="$connections"
           text="$(taskset -c "$client_cpus" "$h2load" --alpn-list=h3 -t "$lt" -c "$connections" -m "$streams" \
             -D "$seconds" "https://127.0.0.1:$port$target" 2>&1)" ;;
    large) [ "$lt" -gt "$large_connections" ] && lt="$large_connections"
           text="$(taskset -c "$client_cpus" "$h2load" --alpn-list=h3 -t "$lt" -c "$large_connections" \
             -m "$large_streams" -D "$seconds" "https://127.0.0.1:$port$target" 2>&1)" ;;
    connect) text="$(taskset -c "$client_cpus" "$h2load" --alpn-list=h3 -t "$threads" -c "$connect_count" \
               -n "$connect_count" -m 1 -r "$connect_rate" --rate-period=100ms "https://127.0.0.1:$port$target" 2>&1)" ;;
  esac
  echo "$text" | awk '
    /^requests:/ { r = $8; f = $10 + $12 }
    /^traffic:/ { for (i = 1; i <= NF; i++) if ($i == "data") { d = $(i - 1); gsub(/[()]/, "", d) } }
    END { printf "%.0f %.0f %.0f\n", r, d, (r == "" ? 1 : f) }'
}

# warm NAME PORT SCENARIO: a load of the scenario that nobody measures, WARMUP seconds long (default 8; new connections
# for connect as for the others: their code is what gets warm)
warm() {
  local seconds="${WARMUP:-8}"
  if [ "$3" = connect ]; then
    connect_count=$((connect_rate * 10 * seconds)) load "$1" "$2" connect > /dev/null
  else
    load "$1" "$2" "$3" > /dev/null
  fi
}

# body SCENARIO: the octets of one answer's body - what every completed request must have brought.
body() { case "$1" in large) echo 1048576 ;; *) echo 128 ;; esac; }

# measure NAME SCENARIO: one run - the server NAME started fresh, the load once, the server stopped; prints "rate cost
# cpu%": requests/s (connect, serial: connections/s; large: MB/s), the server's CPU a unit (us a request or a connection;
# large: ns an octet), and its CPU's share of the run's wall time. A run with failed requests, or whose answers' octets
# are not the requests' bodies - one body each, give or take the requests in flight when a timed run's window closed
# (h2load counts a cut answer's octets; quicbench, its window's) - ends the benchmark: its cost would be a broken
# server's, or an error page's.
measure() {
  local name="$1" scenario="$2" port before after line inflight=0
  local t0 t1
  while :; do
    port="$(free_port)"
    start "$name" "$port" "$scenario"
    # .NET compiles a method again once it was called often: a run without this would measure the compiler. The others
    # are what they are from their first request on.
    [ "$name" = kestrel ] && warm "$name" "$port" "$scenario"
    quiet
    before="$(ticks "$pid")"
    t0="$(date +%s.%N)"
    line="$(load "$name" "$port" "$scenario")"
    t1="$(date +%s.%N)"
    after="$(ticks "$pid")"
    stop
    disturbed "$(awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.0f", b - a }')" || break
  done
  [ "$scenario" = small ] && inflight=$((connections * streams))
  [ "$scenario" = large ] && inflight=$((large_connections * large_streams))
  echo "$line" | awk -v b="$before" -v a="$after" -v t="$tick" -v s="$seconds" -v sc="$scenario" -v t0="$t0" -v t1="$t1" \
      -v n="$name" -v body="$(body "$scenario")" -v inflight="$inflight" '
    { u = $1; o = $2; f = $3 }
    END {
      if (f > 0 || u == 0) { printf "FAILED %s %s: %s units, %s failed\n", n, sc, u, f; exit 1 }
      if (o < (u - inflight) * body || o > (u + inflight) * body) {
        printf "FAILED %s %s: %s octets of answers for %s requests of %s octets\n", n, sc, o, u, body; exit 1
      }
      split(b, x, " "); split(a, y, " ")
      cpu = ((y[1] - x[1]) + (y[2] - x[2])) / t
      wall = (sc == "connect" || sc == "serial") ? t1 - t0 : s
      # (the share by the time that the load really took: with connections that come slowly it is more than was asked
      # for, and Kestrel had 518 % of four processors, 2026-12-28)
      share = cpu * 100 / (t1 - t0)
      if (sc == "large") printf "%.1f %.3f %.0f\n", o / wall / 1e6, cpu * 1e9 / o, share
      else printf "%.0f %.2f %.0f\n", u / wall, cpu * 1e6 / u, share
    }'
}

# theirs RIVAL SCENARIO: measure for the rival's side, with small's connections of its own (load and measure read the
# variable, which bash hands down to what a function calls)
theirs() {
  local connections="$rival_connections"
  measure "$1" "$2"
}

# middle NUMBER...: the one in the middle, the lower of two (by sort: asort is GNU awk's alone, and Debian's is another)
middle() { printf '%s\n' "$@" | sort -g | awk '{ v[NR] = $1 } END { print v[int((NR + 1) / 2)] }'; }

unit() { case "$1" in large) echo "ns/octet" ;; connect|serial) echo "us/connection" ;; *) echo "us/request" ;; esac; }
rate_unit() { case "$1" in large) echo "MB/s" ;; connect|serial) echo "connections/s" ;; *) echo "requests/s" ;; esac; }

echo "# h3.sh, $(date '+%F %H:%M')"
measured="${MEASURED:-$(git -c safe.directory='*' -C "$repo" describe --always --dirty 2>/dev/null || echo '?')}"
echo "- tree: $repo ($measured); $(lscpu | awk -F: '/^ *Model name/ {gsub(/^ +/, "", $2); print $2}'), kernel $(uname -r)"
echo "- servers on CPU $server_cpu ($workers worker$([ "$workers" -gt 1 ] && echo s) each), the load on $client_cpus ($threads threads); $rounds rounds of $seconds s; $("$h2load" --version 2>&1 | head -1)"
echo "- the path: loopback, MTU $(cat /sys/class/net/lo/mtu)$([ -n "${H3_INSIDE:-}" ] && echo ", in the network namespace httpasm-h3")"
if [[ " $rivals " == *" kestrel "* ]]; then
  echo "- kestrel: ASP.NET Core $("$dotnet" --list-runtimes | awk '/AspNetCore.App/ {v = $2} END {print v}') over" \
    "$(basename "$(readlink -f "${MSQUIC:-/usr/lib/x86_64-linux-gnu}/libmsquic.so.2")"), held to its processors by a" \
    "scope's CPU set, ${WARMUP:-8} s of the same load before each of its runs"
fi
echo "- small: $connections x $streams streams$([ "$rival_connections" = "$connections" ] || echo ", the rival's $rival_connections x $streams"); large: $large_connections x $large_streams; connect: $connect_count connections, $connect_rate a tenth of a second; serial: $connect_serial connections"
echo
for rival in $rivals; do
  ours=httpasm
  [ "$rival" = msquic ] && ours=httpasm-hq
  for scenario in $scenarios; do
    # The scenarios each rival takes (the header says why): OpenSSL's demo server serial alone, msquic's pair no
    # connections of their own, the others all but serial (connect measures what serial would, under a steady rate).
    case "$rival:$scenario" in
      openssl:serial|msquic:small|msquic:large) ;;
      openssl:*|msquic:*|*:serial) continue ;;
    esac
    echo "## $rival against $ours, $scenario ($(unit "$scenario"))"
    echo
    echo "| round | $ours $(rate_unit "$scenario") | $ours $(unit "$scenario") | $ours CPU % | $rival $(rate_unit "$scenario") | $rival $(unit "$scenario") | $rival CPU % | ratio |"
    echo "|---:|---:|---:|---:|---:|---:|---:|---:|"
    ratios=""; ours_rates=""; rival_rates=""
    for r in $(seq 1 "$rounds"); do
      # (A failed run ends the benchmark with its line on stderr: measure's FAILED would otherwise vanish into the
      # command substitution as set -e stops the script.)
      if [ $((r % 2)) -eq 1 ]; then
        a="$(measure "$ours" "$scenario")" || { echo "$a" >&2; exit 1; }
        b="$(theirs "$rival" "$scenario")" || { echo "$b" >&2; exit 1; }
      else
        b="$(theirs "$rival" "$scenario")" || { echo "$b" >&2; exit 1; }
        a="$(measure "$ours" "$scenario")" || { echo "$a" >&2; exit 1; }
      fi
      read -r a_rate a_cost a_cpu <<< "$a"
      read -r b_rate b_cost b_cpu <<< "$b"
      ratio="$(awk -v x="$a_cost" -v y="$b_cost" 'BEGIN { printf "%.3f", y / x }')"
      echo "| $r | $a_rate | $a_cost | $a_cpu | $b_rate | $b_cost | $b_cpu | $ratio |"
      ratios="$ratios $ratio"; ours_rates="$ours_rates $a_rate"; rival_rates="$rival_rates $b_rate"
    done
    echo
    # shellcheck disable=SC2086 # the rates are words on purpose
    echo "$ratios" | awk -v r="$rival" -v o="$ours" -v sc="$scenario" -v om="$(middle $ours_rates)" \
        -v rm="$(middle $rival_rates)" '{
      g = 0; lo = 1e9; hi = 0
      for (i = 1; i <= NF; i++) { g += log($i); if ($i < lo) lo = $i; if ($i > hi) hi = $i }
      printf "**%s / %s, %s: %.3f** (geometric mean of %d rounds, %.3f to %.3f; median rates %s against %s)\n\n",
        r, o, sc, exp(g / NF), NF, lo, hi, om, rm
    }'
  done
done
quiet_report
