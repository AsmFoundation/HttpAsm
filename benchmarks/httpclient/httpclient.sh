#!/usr/bin/env bash
# =============================================================================
# httpclient.sh - phase C0's measurements (docs/DESIGN.md, section 7, "M5's client";
# benchmarks/httpclient/README.md): what .NET's own SocketsHttpHandler costs a request, against the
# client's own cost with no network (an in-memory handler) and the floor of .NET's socket I/O for the
# same exchange (raw sockets, no HTTP library), and what each of HttpAsmHandler's engines costs for the
# same requests.
#
# Usage (on Linux, from the repository root; WSL on the owner's PC):
#   dotnet build benchmarks/httpclient/Client -c Release -p:DisableTransitiveProjectReferences=true
#   benchmarks/httpclient/httpclient.sh [seconds per run, default 8]
# Environment: ROUNDS (default 5), CLIENT_CPU (default 2: one CPU, "1 core everywhere"), SERVER_CPUS
# (default 8-11), SERVER_WORKERS (default 4), WARMUP (seconds before each run's timed window, default 8: every run is a fresh
# process, and .NET compiles a method again once it was called often, on the core that the requests use too. Until 2026-12-29 it
# was 2, which left .NET's handler over TLS on one core of a Xeon E5-2690 v2 at 8,099 requests a second; behind 5, 10 and 20 it
# made 12,408, 12,260 and 12,503. On four such cores 2 were enough), KINDS (default "sockets alone raw blocking workers"; a kind written
# LABEL:KIND@DIR runs KIND from the bench output in DIR, with that build's handler and library, reported as LABEL - rival
# builds in the same rounds; sockets must stay among the kinds, as every ratio's baseline), SERVE (a
# prebuilt httpasm-serve, for a host without a C compiler; default: built here from tests/interop/serve.c),
# SCENARIOS (default "small large serial slow"), DOTNET (default $HOME/.dotnet/dotnet), MEASURED (the commit the report
# names; default git describe's - which fails in WSL inside a git worktree made on Windows, whose .git file holds a
# Windows path: pass the commit from Windows' git then, or the report says "?").
#
# The scenarios: small, GET /bytes/128 with 32 requests in flight; large, GET /bytes/1048576 with 4;
# serial, GET /bytes/128 one at a time (each exchange's whole round trip on the client's CPU); slow, GET /later/50
# with 256 in flight - httpasm-serve answers each 50 ms after it came (5 octets, from a thread of its own), so the
# origin allows 256 / 0.05 s = 5,120 requests a second, and a kind that cannot keep 256 requests waiting at once
# falls short of it: there the requests/s column says more than the cost (added 2026-12-14, after the first C0 runs:
# the blocking engine holds a thread-pool thread for each request in flight, which none of the other scenarios
# asks of it). Not in the default list: mixed, 8 in flight cycling through one GET /bytes/1048576 and seven
# GET /bytes/128 - a buffer kept for the large answer, or given back and grown again, shows its cost there (C1's
# buffer study, 2026-12-14); upload, 4 in flight each POSTing 1 MiB to /sink (httpasm-serve counts the octets and
# answers the count, checked by the bench) - the request's side, its cost per uploaded octet; small-upload, 32 in
# flight each POSTing 1 KiB there - an API's typical body, its cost per request; upload-4k, upload-16k and upload-64k,
# 16 in flight each, the sizes between, per request; connect (C1, 2026-12-16), 8 in flight each on a connection of
# its own (Connection: close) - with TLS=on, a full handshake and the chain's validation a request - per request.
# (M5's client, C2, 2026-12-18: the owner's pick of 2026-12-17, "measure both") Four scenarios read the body as a
# stream, the response taken at its head (HTTPCLIENT_BENCH_READ: the read buffer's size): stream-16k and stream-64k,
# one GET /bytes/67108864 at a time read in 16 or 64 KiB; streams, 32 GET /bytes/1048576 at once read in 64 KiB;
# slow-reader, one GET /bytes/16777216 read in 64 KiB with 1 ms after each read (HTTPCLIENT_BENCH_READ_DELAY_MS), a
# reader slower than the network - each per octet; workers streams the body (since the owner's pick of 2026-12-18:
# the reads through a 256 KiB read-ahead, HttpClient's buffering in fill reads). raw reads only whole bodies and is
# refused there.
# (C2's streamed uploads, 2026-12-18) upload-stream and upload-chunked, 1 MiB POSTed to /sink with 4 in flight as a
# StreamContent - over a MemoryStream (Content-Length) or over a stream hiding its length (chunked) - and
# small-upload-stream and small-upload-chunked, 1 KiB with 32 in flight: the request's side of a content that writes
# itself, which HttpAsmHandler's workers stream in pieces; raw is refused there.
# (C5, 2026-12-26) flushes, 1,000,000 octets in messages of 100, a flush behind each, 4 requests in flight, and flushes-1,
# 10,000 octets in messages of one: what a message costs that is to be heard at once - a stream of gRPC's, a log -, per octet; raw is
# refused there.
# (C2: Expect: 100-continue, 2026-12-18) expect, 1 KiB as a ByteArrayContent with 32 in flight, and expect-stream, 1 MiB
# as a StreamContent over a MemoryStream with 4 in flight, every request expecting 100 (Continue)
# (HTTPCLIENT_BENCH_EXPECT): its head first and its body after httpasm-serve's 100 - a round trip more a request, for
# every handler; raw is refused there.
# TLS=on (C1's https, 2026-12-16): every scenario over https - the bench's makecert writes a P-256 root and a leaf for
# localhost and 127.0.0.1 into the work folder, httpasm-serve presents the leaf (--cert/--key, ALPN http/1.1 alone),
# and every kind trusts that root alone (HTTPCLIENT_BENCH_TRUST: SocketsHttpHandler through CustomRootTrust with no
# revocation check, HttpAsmHandler through HttpAsmTlsOptions.TrustedRoots), so both validate the same chain. Kept-alive
# connections make the steady state's records the cost, the handshakes falling in the warm-up; raw has no TLS and is
# refused in an https run.
# H2=on (M5's client, C3e, 2026-12-19): every request HTTP/2 alone (HTTPCLIENT_BENCH_H2: version 2.0 under
# RequestVersionExact) - by prior knowledge in the clear (httpasm-serve takes h2c on the same port), or with TLS=on over
# ALPN's h2, which httpasm-serve then offers alone. KINDS defaults to "sockets workers workers-perworker":
# SocketsHttpHandler's HTTP/2 (one connection per origin, its default) against the two connection models of
# HttpAsmHandler's workers engine (one per origin, its default since C3e's measurement; one per worker,
# workers-perworker); raw and blocking speak HTTP/1.1 alone and are refused (workers-multi and sockets-multi, not by
# default, add EnableMultipleHttp2Connections). WORKERS (default 1, HTTPCLIENT_BENCH_WORKERS) is the workers kinds'
# worker count: with one, on the client's
# one CPU, the two models are the same work - their ratio is the run's own noise -, so they differ only when CLIENT_CPU
# lists as many CPUs as WORKERS says (taskset takes a list: CLIENT_CPU=0-3 WORKERS=4).
# H3=on (C4g, 2026-12-23): every request HTTP/3 alone (HTTPCLIENT_BENCH_H3: version 3.0 under RequestVersionExact), over
# TLS=on's certificates, which it implies: httpasm-serve takes QUIC on the same port (--h3 on). KINDS defaults to "sockets
# workers"; raw and blocking are refused. sockets' HTTP/3 is .NET's System.Net.Quic over msquic: MSQUIC names the folder
# of its libmsquic.so.2 where the system has none (put first on the bench's LD_LIBRARY_PATH; the report names the file).
# The URLs name localhost there: .NET 10.0.3 over Microsoft's msquic 2.6.5 completes no handshake with a server named by
# its IP address, whichever server it is (QUIC_STATUS_TLS_ERROR; aioquic's as ours, 2026-12-23). A host may give that name
# two addresses, of which .NET's QUIC dials the first alone and HttpAsmHandler the IPv4 one. Both must dial the one the
# server listens on, 127.0.0.1, so where localhost is ::1 first the script stops: run it in a mount namespace with a hosts
# file of its own (README.md, "Running it"). (.NET's DOTNET_SYSTEM_NET_DISABLEIPV6=1 is no way out: it has no QUIC then.)
# msquic gives its threads an affinity of their own, every CPU, so taskset does not hold them: the first run on worker1
# had .NET busy 1.3 CPUs of the one it was given (2026-12-23). As root, with systemd and cgroup v2, each client of an
# HTTP/3 run therefore goes into a scope of CLIENT_CPU's CPUs (systemd-run -p AllowedCPUs), which no thread leaves;
# elsewhere the report says that .NET was not held. httpasm-serve's QUIC connections get 1,024 packets in flight there,
# as HttpAsmHandler's own have: at the library's 256 the server bounded the 1 MiB answers, not the client (worker1,
# 2026-12-23, one core: HttpAsmHandler's worker busy 0.65 of its CPU at 172 answers a second, and 0.93 at 202 with 1,024;
# four cores: 148 and 242, .NET's handler 165 and 188).
# PROXY=<uri> (C5, 2026-12-25): every scenario goes through this proxy, http:// or socks5://, for both handlers. It is started
# outside and stays (squid, microsocks: PROXY_NAME says which, for the report), on CPUs that are not the client's. With TLS=on each
# connection is a tunnel, so connect costs a request the way through the proxy beside its handshake, and small what a kept tunnel
# adds: nothing should. In the clear an http:// proxy reads every request; the scenario forward is that with httpasm-serve as the proxy.
# PROXY=default (C5, 2026-12-25): neither handler is told anything of proxies, so both ask the system's for each request, as they do for a
# program that says nothing. Without PROXY both are told that there is none. (With http_proxy and its like unset all go directly, either way.)
# CONNECTIONS=N (C5, 2026-12-25): a program that allows N connections to its server (MaxConnectionsPerServer, MaxConnectionsPerOrigin), in every scenario; without it neither handler has
# a limit. crowd is made for it: GET /bytes/128 with 256 in flight; and crowd-64k: GET /bytes/65536 with 128. Give the client as many CPUs as WORKERS says (CLIENT_CPU): a low limit has one
# worker carry them all.
# DECOMPRESS (C5, 2026-12-24; default 1): how HttpAsmHandler is told to undo content codings where a scenario has them (gzip, br, small-asked and the
# rest: scenario_args): 1, by its setting, as SocketsHttpHandler is told; default, by leaving that setting alone, which undoes them too, by the rule the
# handler has while nobody set anything. SocketsHttpHandler undoes nothing unasked, so it is set in both.
# CHUNKED=on (C5, 2026-12-26): answers that name no length, in chunks of 16 KiB, for every scenario that asks for /bytes/N; the others are refused. httpasm-serve always names the length, so the server is
# chunkserve.c, beside this script, on SERVER_CPUS, a thread for each connection. With TLS=on nginx (which must be installed) stands before it there, takes its chunks off and writes its own over TLS. HTTP/1.1 alone: no
# other version has chunks. Until this no run had asked what an answer costs whose framing has to be taken out: two to three times what it cost over .NET's handler.
# The server: httpasm-serve (tests/interop/serve.c) in the clear, built here against the worktree's
# Release library, its workers on SERVER_CPUS: four CPUs against the client's one, so it is never the
# limit.
# The figures: the client process's CPU time per request (us), and per octet for large (ns), over each
# run's timed window after its warm-up; requests and octets as the client counted them, every answer
# checked (status 200, exactly the octets asked for) - a run with any failure stops the script. Each
# round runs every kind once, the order reversed every other round; a kind's verdict is the geometric
# mean over the rounds of SocketsHttpHandler's cost over its own (above 1: it costs less).
# Beside the verdict, where each kind's CPU went, over all its rounds (getrusage, every thread): how busy
# the client's one CPU was (CPU over wall time: 1.00 means it never idled - a kind that spins while it
# waits shows it, so in serial, where the client waits on every round trip, a busy kind's cost is its
# round trip rather than its work), the kernel's share of that CPU, and per request the minor page
# faults and the context switches, voluntary (a thread that blocked) and involuntary.
# COUNT=on (C5, 2026-12-25): beside all that, the instructions a request takes, the client's own and the kernel's for it,
# counted by perf stat over the timed window alone. For a machine that is not quiet: what others run beside it shares
# the client's caches and its core's other half, so its CPU time a request swings by half and more from round to round, while the
# instructions stay within a few in a hundred - once the JIT has settled, which takes longer there (WARMUP=10): after 2 s
# one kind's took 19,900 to 42,000 a request. They are no time: a ratio of them says who does less, not who is faster by how
# much, and the kernel's part still depends on how many answers a wake finds. PERF names the command (default "perf";
# "sudo -n perf" where the machine lets root alone count: kernel.perf_event_paranoid above 1).
# TIMES=N (2026-12-28; default 1): every scenario has N times its requests in flight, serial excepted. For a client of N cores (CLIENT_CPU, WORKERS): 32 requests keep one core busy, and four
# cores would wait for eight each. With several cores requests a second tell more than the cost does, for a handler may leave cores idle where one connection carries everything: each
# scenario has both, and how many processors each kind kept busy.
# SERVER_GC=on (2026-12-28): the collector that ASP.NET Core applications have, for every kind. The bench's own is the workstation's, which stops all cores for one heap. The server's has up to one for each core, but only one at
# first: since .NET 9 it adds others as it sees fit, by what the program makes it do. So two kinds may run with different numbers of heaps (four with .NET's handler and one with ours, answers of 1 MiB on four cores, 2026-12-29),
# and DOTNET_GCDynamicAdaptationMode=0 gives both all of them from the start.
# Nothing else may load the machine meanwhile. On one that others use too QUIET, PATIENCE, QUIET_ASK and QUIET_HOST have every measurement wait for a quiet moment, and made again where
# others walked into it (../quiet.sh); a run takes its warm-up and its window. SLICE names the systemd slice into which H3's scopes go, for a QUIET_ASK that tells this script's own work from
# others' by it. On Windows' WSL the machine includes Windows itself, which no
# tool inside WSL sees: check its load first (typeperf's Processor(_Total) less vmmemWSL's share).
#
# Output: benchmarks/results/<date>-<hhmm>-httpclient.md (also printed).
# =============================================================================
set -euo pipefail

seconds="${1:-8}"
rounds="${ROUNDS:-5}"
warmup="${WARMUP:-8}"
client_cpu="${CLIENT_CPU:-2}"
server_cpus="${SERVER_CPUS:-8-11}"
server_workers="${SERVER_WORKERS:-4}"
tls="${TLS:-off}"
case "$tls" in on|off) ;; *) echo "httpclient.sh: TLS is on or off, not $tls" >&2; exit 2 ;; esac
# (C3e) HTTP/2 alone, and the workers kinds' worker count (the header says when the two models differ)
h2="${H2:-off}"
case "$h2" in on|off) ;; *) echo "httpclient.sh: H2 is on or off, not $h2" >&2; exit 2 ;; esac
workers="${WORKERS:-1}"
case "$workers" in ''|*[!0-9]*|0) echo "httpclient.sh: WORKERS is a count of 1 or more, not $workers" >&2; exit 2 ;; esac
# (2026-12-28) A client of several cores: its requests in flight, and its collector (the header)
times="${TIMES:-1}"
case "$times" in ''|*[!0-9]*|0) echo "httpclient.sh: TIMES is a count of 1 or more, not $times" >&2; exit 2 ;; esac
server_gc="${SERVER_GC:-off}"
case "$server_gc" in on) export DOTNET_gcServer=1 ;; off) ;; *) echo "httpclient.sh: SERVER_GC is on or off, not $server_gc" >&2; exit 2 ;; esac
# (C4g) HTTP/3 alone, over TLS always
h3="${H3:-off}"
case "$h3" in on|off) ;; *) echo "httpclient.sh: H3 is on or off, not $h3" >&2; exit 2 ;; esac
# (C5) Answers in chunks: a server of its own (the header)
chunked="${CHUNKED:-off}"
case "$chunked" in on|off) ;; *) echo "httpclient.sh: CHUNKED is on or off, not $chunked" >&2; exit 2 ;; esac
if [ "$chunked" = on ]; then
  [ "$h2$h3" = offoff ] || { echo "httpclient.sh: chunks are HTTP/1.1's: CHUNKED=on goes with neither H2 nor H3" >&2; exit 2; }
  [ "$tls" = off ] || command -v nginx > /dev/null || { echo "httpclient.sh: CHUNKED=on with TLS=on needs nginx" >&2; exit 2; }
fi
msquic="the system's libmsquic"
host=127.0.0.1
if [ "$h3" = on ]; then
  host=localhost
  first="$(getent ahosts localhost | awk 'NR == 1 { print $1 }')"
  [ "$first" = 127.0.0.1 ] || { echo "httpclient.sh: localhost is $first first here, the one address .NET's QUIC dials, and HttpAsmHandler dials 127.0.0.1: run it with a hosts file of its own (benchmarks/httpclient/README.md)" >&2; exit 2; }
  [ "$h2" = off ] || { echo "httpclient.sh: H2 and H3 are a run each" >&2; exit 2; }
  tls=on
  if [ -n "${MSQUIC:-}" ]; then
    [ -f "$MSQUIC/libmsquic.so.2" ] || { echo "httpclient.sh: no libmsquic.so.2 in MSQUIC=$MSQUIC" >&2; exit 2; }
    msquic="$(basename "$(readlink -f "$MSQUIC/libmsquic.so.2")") (SHA-256 $(sha256sum "$MSQUIC/libmsquic.so.2" | cut -c1-12))"
    export LD_LIBRARY_PATH="$MSQUIC${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
  fi
  export HTTPCLIENT_BENCH_H3=1
fi
if [ "$h3" = on ]; then
  kinds="${KINDS:-sockets workers}"
elif [ "$h2" = on ]; then
  kinds="${KINDS:-sockets workers workers-perworker}"
else
  kinds="${KINDS:-sockets alone raw blocking workers}"
fi
if [ "$tls" = on ]; then
  for k in $kinds; do
    case "$k" in raw|*:raw@*) echo "httpclient.sh: raw has no TLS: leave it out of KINDS when TLS=on" >&2; exit 2 ;; esac
  done
fi
if [ "$h2" = on ] || [ "$h3" = on ]; then
  for k in $kinds; do
    case "$k" in raw|*:raw@*|blocking|*:blocking@*)
      echo "httpclient.sh: $k speaks HTTP/1.1 alone: leave it out of KINDS when H2=on or H3=on" >&2; exit 2 ;;
    esac
  done
fi
export HTTPCLIENT_BENCH_WORKERS="$workers"
connections="${CONNECTIONS:-}"
case "$connections" in *[!0-9]*|0) echo "httpclient.sh: CONNECTIONS is a count of 1 or more, not $connections" >&2; exit 2 ;; esac
export HTTPCLIENT_BENCH_CONNECTIONS="$connections"
# (C4g) How a client is kept on its CPUs: taskset, or, over HTTP/3 where the host lets it, a scope's CPU set (the header)
keep=(taskset -c "$client_cpu")
kept="taskset"
if [ "$h3" = on ]; then
  if [ "$(id -u)" = 0 ] && [ "$(systemd-run --scope -q ${SLICE:+--slice="$SLICE"} -p AllowedCPUs="$client_cpu" -- nproc 2> /dev/null)" = "$(taskset -c "$client_cpu" nproc)" ]; then
    keep=(systemd-run --scope -q ${SLICE:+--slice="$SLICE"} -p AllowedCPUs="$client_cpu" --)
    kept="a cgroup's CPU set, which holds msquic's threads too"
  else
    kept="taskset, which msquic's threads leave: sockets may use other CPUs as well"
  fi
fi
[ "$h2" = on ] && export HTTPCLIENT_BENCH_H2=1
scenarios="${SCENARIOS:-small large serial slow}"
dotnet="${DOTNET:-$HOME/.dotnet/dotnet}"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
measured="${MEASURED:-$(git -c safe.directory='*' -C "$repo" -c core.autocrlf=input describe --always --dirty 2>/dev/null || echo '?')}"
lib="$repo/src/HttpAsm/bin/Release/libc/linux-x64"
bench="$repo/benchmarks/httpclient/Client/bin/Release/net10.0/httpclient-bench.dll"
for f in "$lib/libhttpasm.so" "$bench" "$dotnet"; do
  [ -e "$f" ] || { echo "httpclient.sh: $f is missing (see Usage)" >&2; exit 2; }
done
# (C5) COUNT=on: every client runs with a perf stat attached to it. counted COMMAND...: the command, and beside it perf with
# its events off, which the client turns on and off itself (HTTPCLIENT_BENCH_COUNT), its counts in counts.txt, one a
# line. perf ends by itself once the client has; the status is the client's.
count="${COUNT:-off}"
case "$count" in on|off) ;; *) echo "httpclient.sh: COUNT is on or off, not $count" >&2; exit 2 ;; esac
perf="${PERF:-perf}"
counted() {
  local client status=0
  rm -f "$work/commands" "$work/answers" "$work/counts.txt"
  mkfifo "$work/commands" "$work/answers"
  HTTPCLIENT_BENCH_COUNT="$work/commands,$work/answers" "$@" &
  client=$!
  $perf stat -x, -o "$work/counts.txt" -e instructions:u,instructions:k -p "$client" -D -1 --control "fifo:$work/commands,$work/answers" > /dev/null 2> "$work/perf.err" &
  wait "$client" || status=$?
  wait
  return "$status"
}
if [ "$count" = on ]; then
  # Tried here, for a client waits for its perf: one that may not count, or a virtual CPU without counters, would hold the first run for good.
  [ "$($perf stat -x, -e instructions:u,instructions:k true 2>&1 | grep -c '^[0-9][0-9]*,')" = 2 ] \
    || { echo "httpclient.sh: COUNT=on, and \"$perf stat\" counts no instructions here (is it installed? may this user count - kernel.perf_event_paranoid, or PERF=\"sudo -n perf\"? has the CPU counters?)" >&2; exit 2; }
  keep=(counted "${keep[@]}")
fi
work="$(mktemp -d)"
mkdir -p "$repo/benchmarks/results"
report="$repo/benchmarks/results/$(date +%F-%H%M)-httpclient.md"
# quiet, disturbed and quiet_report: waiting for a quiet machine, and measuring again what others walked into
# shellcheck source=benchmarks/quiet.sh
. "$repo/benchmarks/quiet.sh"
# The JIT promotes hot methods at once instead of after its default delay: on one core under load the default
# leaves .NET running unoptimized code for seconds (this repository's CRC-32C lesson); the same for every kind.
export DOTNET_TC_CallCountingDelayMs=0 DOTNET_NOLOGO=1 DOTNET_CLI_TELEMETRY_OPTOUT=1

# The server: httpasm-serve against the worktree's Release library, in the clear (no certificate: HTTP/1.1 and h2c) -
# built here, or given prebuilt (SERVE: for a measuring host without a C compiler, one that is not the build host; it
# must link the same library, its rpath at a copy of it). A prebuilt one runs where it is: an rpath of $ORIGIN finds
# the library beside it only there (copied into the work folder, it found none - the first try on worker1).
server="httpasm-serve's $server_workers workers"
if [ -n "${SERVE:-}" ]; then
  serve="$SERVE"
elif [ "$chunked" = on ]; then
  serve="$work/chunkserve"
  server="chunkserve"
  cc -O2 -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -pthread "$repo/benchmarks/httpclient/chunkserve.c" -o "$serve"
else
  serve="$work/serve"
  cc -O2 -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -I "$repo/src/HttpAsm/include" "$repo/tests/interop/serve.c" \
    -L "$lib" -l:libhttpasm.so -Wl,-rpath,"$lib" -lpthread -o "$serve"
fi
port=$(( 20000 + RANDOM % 20000 ))
# (C5) The coded contents, where a scenario asks for one: the orders of a shop as JSON, from a fixed seed, coded as servers do it. FILES names a
# folder made before instead, for a measuring host without python3, gzip, brotli and zstd: json-1m and json-16k, each with .gz, .zz, .br and .zst.
serve_files=()
case " $scenarios " in *gzip*|*" br"*|*zstd*|*deflate*|*json*)
  files="${FILES:-$work/files}"
  if [ -z "${FILES:-}" ]; then
    mkdir -p "$files"
    python3 - "$files" <<'MAKE' || { echo "httpclient.sh: the contents could not be made" >&2; exit 1; }
import json, random, sys, zlib
r = random.Random(20261224)
words = "blue green steel paper cotton glass small large round flat lamp chair table shelf cable frame cover case stand box".split()
for name, size in (("json-1m", 1 << 20), ("json-16k", 1 << 14)):
    text = "["
    while len(text) < size:
        text += json.dumps({"id": r.randrange(10**9), "name": " ".join(r.sample(words, 3)), "price": round(r.uniform(1, 900), 2), "stock": r.randrange(500), "tags": r.sample(words, 2),
                            "added": f"2026-{r.randrange(1, 13):02}-{r.randrange(1, 29):02}T{r.randrange(24):02}:{r.randrange(60):02}:00Z"}) + ","
    data = text[:size].encode()
    open(f"{sys.argv[1]}/{name}", "wb").write(data)
    open(f"{sys.argv[1]}/{name}.zz", "wb").write(zlib.compress(data, 6))
MAKE
    for f in json-1m json-16k; do gzip -6 -n -k "$files/$f"; brotli -q 5 -k "$files/$f"; zstd -q -3 -k "$files/$f"; done || { echo "httpclient.sh: gzip, brotli or zstd is missing (or give FILES)" >&2; exit 1; }
  fi
  serve_files=(--files "$files") ;;
esac
# (C1's https) TLS=on: the certificates made by the bench itself (the measuring host may have no openssl), the server
# presenting the leaf with http/1.1 alone over ALPN, the clients trusting the root (exported for every run below).
scheme=http
serve_tls=()
curl_tls=()
if [ "$tls" = on ]; then
  "$dotnet" "$bench" makecert "$work/tls" || { echo "httpclient.sh: makecert failed" >&2; exit 1; }
  scheme=https
  serve_tls=(--cert "$work/tls/server.pem" --key "$work/tls/server.key" --alpn http/1.1)
  curl_tls=(--cacert "$work/tls/ca.pem")
  # (C3e) H2=on over TLS: the server offers h2 alone, and the readiness probe below asks for it too (a curl offering
  # http/1.1 alone would find no protocol in common)
  if [ "$h2" = on ]; then
    serve_tls=(--cert "$work/tls/server.pem" --key "$work/tls/server.key" --alpn h2)
    curl_tls+=(--http2)
  fi
  # (C4g) H3=on: HTTP/3 beside what TCP offers, which the readiness probe asks (the port's two sides open together)
  [ "$h3" = on ] && serve_tls=(--cert "$work/tls/server.pem" --key "$work/tls/server.key" --h3 on --flight 1024)
  export HTTPCLIENT_BENCH_TRUST="$work/tls/ca.pem"
fi
behind=""
if [ "$chunked" = on ] && [ "$tls" = on ]; then
  # (C5) nginx at the port the clients know, chunkserve behind it at the next one. proxy_buffers: room for an answer to run ahead in, so that nginx waits for neither side.
  taskset -c "$server_cpus" "$serve" --port $(( port + 1 )) > "$work/behind.log" 2>&1 &
  behind=$!
  server="nginx $(nginx -v 2>&1 | grep -o '[0-9][0-9.]*' | head -1) before chunkserve"
  mkdir "$work/nginx"
  cat > "$work/nginx/nginx.conf" <<CONF
worker_processes $server_workers;
daemon off;
error_log $work/serve.log warn;
pid $work/nginx/pid;
events { worker_connections 1024; }
http {
  access_log off;
  client_body_temp_path $work/nginx/body; proxy_temp_path $work/nginx/proxy; fastcgi_temp_path $work/nginx/f; uwsgi_temp_path $work/nginx/u; scgi_temp_path $work/nginx/s;
  upstream behind { server 127.0.0.1:$(( port + 1 )); keepalive 64; }
  server {
    listen 127.0.0.1:$port ssl;
    ssl_certificate $work/tls/server.pem;
    ssl_certificate_key $work/tls/server.key;
    keepalive_requests 1000000;
    location / { proxy_pass http://behind; proxy_http_version 1.1; proxy_set_header Connection ""; proxy_buffers 16 32k; proxy_max_temp_file_size 0; }
  }
}
CONF
  taskset -c "$server_cpus" nginx -c "$work/nginx/nginx.conf" 2>> "$work/serve.log" &
else
  taskset -c "$server_cpus" "$serve" --port "$port" --bind 127.0.0.1 --workers "$server_workers" "${serve_tls[@]}" "${serve_files[@]}" > "$work/serve.log" 2>&1 &
fi
serve_pid=$!
# Stop the server whatever ends the script, and leave with the script's own status: a killed server's would end this trap before the folder is gone (set -e).
trap 'status=$?; kill "$serve_pid" $behind 2>/dev/null || true; wait "$serve_pid" $behind 2>/dev/null || true; rm -rf "$work"; exit $status' EXIT
for _ in $(seq 100); do
  curl -4 -sf "${curl_tls[@]}" "$scheme://$host:$port/bytes/1" > /dev/null 2>&1 && break
  kill -0 "$serve_pid" 2>/dev/null || { echo "httpclient.sh: the server did not start" >&2; cat "$work/serve.log" >&2; exit 1; }
  sleep 0.1
done

# scenario_args NAME: "<path> <in flight> <expected octets> [<octets each request uploads>]" (the last: 0, a GET, when
# absent), then (C1, C2) "<close|keep> <read size> <ms after each read> <upload content>" where a scenario needs them.
scenario_args() {
  case "$1" in
    small) echo "/bytes/128 32 128" ;;
    large) echo "/bytes/1048576 4 1048576" ;;
    serial) echo "/bytes/128 1 128" ;;
    slow) echo "/later/50 256 5" ;;             # httpasm-serve's /later/MS answers "later" MS ms after the request
    crowd) echo "/bytes/128 256 128" ;;         # (C5) more requests at once than a program allows connections (CONNECTIONS)
    crowd-64k) echo "/bytes/65536 128 65536" ;;
    # One 1 MiB answer among seven of 128 octets, each loop cycling through the eight from its own place: a buffer
    # that grows for the large answer and is kept, or given back and grown again, shows its cost here.
    mixed) echo "/bytes/1048576,/bytes/128,/bytes/128,/bytes/128,/bytes/128,/bytes/128,/bytes/128,/bytes/128 8 128" ;;
    # (C1's write side) 1 MiB POSTed to /sink, which answers the count in decimal ("1048576": 7 octets): the request's
    # side alone, its cost per uploaded octet.
    upload) echo "/sink 4 7 1048576" ;;
    # (C1's write side) 1 KiB POSTed to /sink ("1024": 4 octets), 32 in flight as small's GETs: an API's typical
    # request body, where a copy costs little and a body lent rather than copied must not cost more.
    small-upload) echo "/sink 32 4 1024" ;;
    # (C1's write side) The sizes between: where lending a body to the worker starts to cost less than copying it -
    # 4, 16 and 64 KiB POSTed to /sink, 16 in flight (answers "4096", "16384", "65536").
    upload-4k) echo "/sink 16 4 4096" ;;
    upload-16k) echo "/sink 16 5 16384" ;;
    upload-64k) echo "/sink 16 5 65536" ;;
    # (C2: streamed uploads, 2026-12-18) The same /sink, the body a StreamContent: over a MemoryStream (stream: its
    # length known, Content-Length; HttpAsmHandler's workers stream it in 1 MiB pieces, a write of 1 MiB or more lent
    # as it is) or over a stream hiding its length (chunked, every handler) - 1 MiB with 4 in flight, and 1 KiB with 32.
    # raw sends only bytes: leave it out.
    upload-stream) echo "/sink 4 7 1048576 keep 0 0 stream" ;;
    upload-chunked) echo "/sink 4 7 1048576 keep 0 0 chunked" ;;
    small-upload-stream) echo "/sink 32 4 1024 keep 0 0 stream" ;;
    small-upload-chunked) echo "/sink 32 4 1024 keep 0 0 chunked" ;;
    # (C5) Messages of so many octets, a flush behind each.
    flushes) echo "/sink 4 7 1000000 keep 0 0 flushed-100" ;;
    flushes-1) echo "/sink 4 5 10000 keep 0 0 flushed-1" ;;
    # (C2: Expect: 100-continue) The ninth field: every request expects 100 (Continue) (HTTPCLIENT_BENCH_EXPECT).
    expect) echo "/sink 32 4 1024 keep 0 0 bytes expect" ;;
    expect-stream) echo "/sink 4 7 1048576 keep 0 0 stream expect" ;;
    # (C1, 2026-12-16) Every request on a connection of its own (Connection: close), 8 in flight: a connection's
    # whole life a request - with TLS=on, a full handshake and the chain's validation each. raw has no such mode.
    connect) echo "/bytes/128 8 128 0 close" ;;
    # (C2) Bodies read as streams: "<path> <in flight> <expected> <upload> keep <read size> <ms after each read>"
    # (keep: no Connection: close - a placeholder that holds the fields after it in place).
    stream-16k) echo "/bytes/67108864 1 67108864 0 keep 16384 0" ;;
    stream-64k) echo "/bytes/67108864 1 67108864 0 keep 65536 0" ;;
    streams) echo "/bytes/1048576 32 1048576 0 keep 65536 0" ;;
    slow-reader) echo "/bytes/16777216 1 16777216 0 keep 65536 1" ;;
    # (C5) What lies above the connection: the tenth field names what both handlers are set to beside their defaults. gzip, br, zstd and deflate: a
    # JSON text of 1 MiB coded once by the reference tools (gzip -6, brotli -q 5, zstd -3), decoded by the client, its cost an octet of
    # text; -16k: one of 16 KiB with 32 in flight, an API's answers. plain-json: the same text as it is, what decoding adds to.
    # Leave sockets out of zstd: .NET 10 has no decoder for it (.NET 11 does), and its handler hands the coded octets over.
    gzip|br|zstd|deflate) echo "/coded/$1/json-1m 4 1048576 0 keep 0 0 bytes none decompress" ;;
    gzip-16k|br-16k|zstd-16k) echo "/coded/${1%-16k}/json-16k 32 16384 0 keep 0 0 bytes none decompress" ;;
    plain-json) echo "/coded/identity/json-1m 4 1048576" ;;
    # small and plain-json again with the codings asked for, of a server that sends none: what asking and looking costs an answer that is not coded.
    small-asked) echo "/bytes/128 32 128 0 keep 0 0 bytes none decompress" ;;
    plain-json-asked) echo "/coded/identity/json-1m 4 1048576 0 keep 0 0 bytes none decompress" ;;
    # redirect: every request sent on once. cookie: one cookie kept, sent with every request. private: credentials sent ahead.
    redirect) echo "/hop/1 32 128" ;;
    cookie) echo "/cookie 32 128" ;;
    private) echo "/private 32 128 0 keep 0 0 bytes none credentials" ;;
    # digest: the same by Digest, which .NET's handler never sends ahead. -asked: PreAuthenticate off, so that both handlers have each request refused
    # first. unasked: small, with credentials that nobody asks for: what having some costs a request.
    private-asked) echo "/private 32 128 0 keep 0 0 bytes none asked" ;;
    digest) echo "/digest 32 128 0 keep 0 0 bytes none credentials" ;;
    digest-asked) echo "/digest 32 128 0 keep 0 0 bytes none asked" ;;
    unasked) echo "/bytes/128 32 128 0 keep 0 0 bytes none credentials" ;;
    # forward: small, through an HTTP proxy in the clear - the server itself, which answers for every origin (serve.c's header).
    forward) echo "/bytes/128 32 128 0 keep 0 0 bytes none proxy" ;;
    *) echo "httpclient.sh: no scenario named $1" >&2; exit 2 ;;
  esac
}

raw="$work/runs.tsv"
: > "$raw"
counts="$work/counts.tsv"
: > "$counts"
for round in $(seq "$rounds"); do
  order="$kinds"
  # Every other round runs the kinds in reverse, so a drift over the round hits each kind from both sides.
  [ $(( round % 2 )) -eq 0 ] && order="$(echo "$kinds" | tr ' ' '\n' | tac | tr '\n' ' ')"
  for scenario in $scenarios; do
    read -r path inflight expected upload close readsize readdelay content expect above < <(scenario_args "$scenario")
    [ "$scenario" = serial ] || inflight=$(( inflight * times ))
    [ "$chunked" = off ] || case "$path ${upload:-0}" in /bytes/*" 0") ;; *) echo "httpclient.sh: CHUNKED=on has /bytes/N alone: leave $scenario out" >&2; exit 2 ;; esac
    for token in $order; do
      # A kind may name a build of its own - LABEL:KIND@DIR runs KIND from DIR/httpclient-bench.dll, a whole bench
      # output with its own HttpAsm.Net.Http and libhttpasm.so beside it, and reports it as LABEL - so rival builds
      # of the handler and the library run side by side in the same rounds (C1's buffer study, 2026-12-14). A plain
      # token is a kind of the default bench, reported by its own name.
      kind="$token"; label="$token"; dll="$bench"
      case "$token" in
        *:*@*) label="${token%%:*}"; rest="${token#*:}"; kind="${rest%%@*}"; dll="${rest#*@}/httpclient-bench.dll" ;;
      esac
      [ -e "$dll" ] || { echo "httpclient.sh: $dll is missing (kind $token)" >&2; exit 2; }
      # The bench's exit status is read here, not left to set -e: an assignment from a failing command substitution
      # would end the script at once - silently, before the message below and with the bench's stderr deleted by the
      # EXIT trap (2026-12-13: the first C0 run stopped so at the blocking kind with no word of why).
      code=0
      closeflag=""
      [ "${close:-}" = close ] && closeflag=1
      expectflag=""
      [ "${expect:-}" = expect ] && expectflag=1
      decompressflag=""; credentialsflag=""; proxyurl="${PROXY:-}"
      case "${above:-}" in decompress) decompressflag="${DECOMPRESS:-1}" ;; credentials) credentialsflag=1 ;; asked) credentialsflag=asked ;; proxy) proxyurl="http://$host:$port" ;; esac
      # (2026-12-28) Once, or until nobody walked into it (../quiet.sh). A run that failed is not made again: it ends the script below.
      while :; do
        quiet
        line="$(HTTPCLIENT_BENCH_DECOMPRESS="$decompressflag" HTTPCLIENT_BENCH_CREDENTIALS="$credentialsflag" HTTPCLIENT_BENCH_PROXY="$proxyurl" HTTPCLIENT_BENCH_CLOSE="$closeflag" HTTPCLIENT_BENCH_EXPECT="$expectflag" HTTPCLIENT_BENCH_UPLOAD="${upload:-0}" HTTPCLIENT_BENCH_READ="${readsize:-0}" \
          HTTPCLIENT_BENCH_READ_DELAY_MS="${readdelay:-0}" HTTPCLIENT_BENCH_UPLOAD_CONTENT="${content:-bytes}" "${keep[@]}" "$dotnet" "$dll" "$kind" "$scheme://$host:$port$path" \
          "$inflight" "$seconds" "$expected" "$warmup" 2> "$work/err")" || code=$?
        [ "$code" = 0 ] && disturbed $(( seconds + warmup )) || break
      done
      read -r _ requests octets failures cpu wall user sys minflt nvcsw nivcsw alloc gen0 gen1 gen2 <<< "$line"
      # A line without the usage and heap fields is a bench older than this script (built before 2026-12-14): its run
      # is no use to the report's usage table, so it stops here rather than print zeros there.
      if [ "$code" != 0 ] || [ "${failures:-1}" != 0 ] || [ "${requests:-0}" = 0 ] || [ -z "${gen2:-}" ]; then
        echo "httpclient.sh: $label failed in $scenario (round $round, exit $code): $line" >&2
        cat "$work/err" >&2
        exit 1
      fi
      printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$round" "$scenario" "$label" "$requests" \
        "$octets" "$cpu" "$wall" "$user" "$sys" "$minflt" "$nvcsw" "$nivcsw" "$alloc" "$gen0" "$gen1" "$gen2" >> "$raw"
      if [ "$count" = on ]; then
        # (C5) round, scenario, kind, requests, then the two counts; a run without both is none.
        awk -F, -v OFS='\t' -v round="$round" -v scenario="$scenario" -v label="$label" -v requests="$requests" '
          $3 ~ /^instructions:u/ { own = $1 } $3 ~ /^instructions:k/ { kernel = $1 }
          END { if (own !~ /^[0-9]+$/ || kernel !~ /^[0-9]+$/) exit 1; print round, scenario, label, requests, own, kernel }' "$work/counts.txt" >> "$counts" \
          || { echo "httpclient.sh: perf counted nothing of $label in $scenario (round $round):" >&2; cat "$work/counts.txt" "$work/perf.err" >&2; exit 1; }
      fi
      echo "round $round $scenario $label: $requests requests, $cpu s CPU" >&2
    done
  done
done

{
  echo "# httpclient.sh, $(date '+%F %H:%M')"
  [ "$h3" = on ] && echo "- over HTTP/3 alone (H3=on): version 3.0 under RequestVersionExact for every kind, https to httpasm-serve's P-256 leaf over QUIC (1,024 packets in flight a connection), every kind trusting the bench's root alone; sockets over $msquic; the workers kinds with $workers worker(s)"
  [ "$chunked" = on ] && echo "- answers in chunks of 16 KiB, no length named (CHUNKED=on), from chunkserve.c"
  [ "$tls" = on ] && [ "$h3" = off ] && echo "- over TLS (TLS=on): https to the server's P-256 leaf, $([ "$h2" = on ] && echo h2 || echo http/1.1) over ALPN, every kind trusting the bench's root alone"
  [ "$h2" = on ] && echo "- over HTTP/2 alone (H2=on): version 2.0 under RequestVersionExact for every kind ($([ "$tls" = on ] && echo "ALPN's h2" || echo "prior knowledge in the clear")); the workers kinds with $workers worker(s) - workers one HTTP/2 connection per origin (its default), workers-perworker one per worker"
  [ -n "$connections" ] && echo "- at most $connections connection(s) to the server at once (CONNECTIONS); the workers kinds with $workers worker(s)"
  if [ "${PROXY:-}" = default ]; then echo "- both handlers ask the system for a proxy at each request; http_proxy: ${http_proxy:-none}"
  elif [ -n "${PROXY:-}" ]; then echo "- every request through a proxy, ${PROXY%%:*}://${PROXY_NAME:+ ($PROXY_NAME)}"; fi
  echo "- tree: $repo ($measured); $(lscpu | awk -F: '/^ *Model name/ {gsub(/^ +/, "", $2); print $2}'), kernel $(uname -r)"
  [ "$times" = 1 ] || echo "- $times times each scenario's requests in flight (TIMES), serial excepted: a client of several cores"
  [ "$server_gc" = off ] || echo "- every kind with the server's garbage collector (SERVER_GC), $([ "${DOTNET_GCDynamicAdaptationMode:-1}" = 0 ] && echo "a heap for each core from the start (DOTNET_GCDynamicAdaptationMode=0)" || echo "as it comes: one heap at first, up to one for each core")"
  quiet_report
  echo "- the client on CPU $client_cpu ($kept), $server on $server_cpus; $rounds rounds of $seconds s after a $warmup s warm-up; $("$dotnet" --list-runtimes | grep -m1 'Microsoft.NETCore.App 10\.' | cut -d' ' -f1-2) (the bench's net10.0)"
  echo
  for scenario in $scenarios; do
    unit="us/request"; scale=1000000; per=requests
    case "$scenario" in large|upload|flushes|flushes-1|stream-16k|stream-64k|streams|slow-reader|gzip|br|zstd|deflate|plain-json|plain-json-asked) unit="ns/octet"; scale=1000000000; per=octets ;; esac
    echo "## $scenario ($unit of the client's CPU)"
    echo
    echo "| round | kind | requests/s | cost | ratio (sockets / kind) |"
    echo "|---:|---|---:|---:|---:|"
    awk -F'\t' -v s="$scenario" -v scale="$scale" -v per="$per" '
      $2 == s { c = $6 * scale / (per == "octets" ? $5 : $4); cost[$1, $3] = c; rate[$1, $3] = $4 / $7; seen[$1]; kinds[$3] }
      END {
        for (r in seen) for (k in kinds) if ((r, k) in cost)
          printf "| %s | %s | %.0f | %.3f | %.3f |\n", r, k, rate[r, k], cost[r, k], cost[r, "sockets"] / cost[r, k]
      }' "$raw" | sort -t'|' -k2,2n -k3,3
    echo
    awk -F'\t' -v s="$scenario" -v scale="$scale" -v per="$per" '
      $2 == s { c = $6 * scale / (per == "octets" ? $5 : $4); cost[$1, $3] = c; rate[$1, $3] = $4 / $7; seen[$1]; kinds[$3] }
      END {
        for (k in kinds) {
          n = 0; logsum = 0; lo = 1e300; hi = 0; ratesum = 0; slow = 1e300; fast = 0
          for (r in seen) if ((r, k) in cost && (r, "sockets") in cost) {
            q = cost[r, "sockets"] / cost[r, k]; logsum += log(q); n++
            if (q < lo) lo = q; if (q > hi) hi = q
            q = rate[r, k] / rate[r, "sockets"]; ratesum += log(q)
            if (q < slow) slow = q; if (q > fast) fast = q
          }
          if (n) printf "- **%s, %s: %.3f** (geometric mean of %d rounds of sockets / %s, %.3f to %.3f); requests/s, %s / sockets: **%.3f** (%.3f to %.3f)\n", k, s, exp(logsum / n), n, k, lo, hi, k, exp(ratesum / n), slow, fast
        }
      }' "$raw" | sort
    # The verdicts are a list, one a line, sorted by kind: printed with a blank line after each, as they were until
    # 2026-12-14, the sort gathered the blank lines above them and left the verdicts as one Markdown paragraph.
    echo
    # Where the CPU went, each kind's rounds summed: the counters are summed before dividing, so a round with more
    # requests weighs more, as it did on the CPU.
    # The managed heap's columns (since 2026-12-14, C1's buffer study): what a request allocated, and the collections
    # of each generation per 1,000 requests - a kind's faults turned out to be the collector freeing and recommitting
    # large-object memory, which these attribute.
    echo "| kind | requests/s, all rounds | busy (CPU / wall) | kernel's share | minor faults / request | voluntary switches / request | involuntary / request | KiB allocated / request | GCs per 1,000 requests (gen0/1/2) |"
    echo "|---|---:|---:|---:|---:|---:|---:|---:|---:|"
    awk -F'\t' -v s="$scenario" '
      $2 == s { k = $3; kinds[k]; req[k] += $4; cpu[k] += $6; wall[k] += $7; user[k] += $8; sys[k] += $9
                flt[k] += $10; vol[k] += $11; inv[k] += $12; al[k] += $13; g0[k] += $14; g1[k] += $15; g2[k] += $16 }
      END {
        for (k in kinds)
          printf "| %s | %.0f | %.2f | %.2f | %.2f | %.2f | %.2f | %.1f | %.1f / %.1f / %.1f |\n", k, req[k] / wall[k], cpu[k] / wall[k], \
            (user[k] + sys[k] > 0 ? sys[k] / (user[k] + sys[k]) : 0), flt[k] / req[k], vol[k] / req[k], inv[k] / req[k], \
            al[k] / req[k] / 1024, 1000 * g0[k] / req[k], 1000 * g1[k] / req[k], 1000 * g2[k] / req[k]
      }' "$raw" | sort
    echo
    if [ "$count" = on ]; then
      # (C5) All rounds' instructions over all rounds' requests, and the least and the most of one round.
      echo "| kind | its own instructions / request | least to most | the kernel's / request | least to most | sockets' own / its own |"
      echo "|---|---:|---:|---:|---:|---:|"
      awk -F'\t' -v s="$scenario" '
        $2 == s { k = $3; kinds[k]; req[k] += $4; own[k] += $5; ker[k] += $6; o = $5 / $4; n = $6 / $4
                  if (!(k in olo) || o < olo[k]) olo[k] = o; if (o > ohi[k]) ohi[k] = o; if (!(k in nlo) || n < nlo[k]) nlo[k] = n; if (n > nhi[k]) nhi[k] = n }
        END {
          for (k in kinds)
            printf "| %s | %.0f | %.0f to %.0f | %.0f | %.0f to %.0f | %s |\n", k, own[k] / req[k], olo[k], ohi[k], ker[k] / req[k], nlo[k], nhi[k], \
              ("sockets" in kinds) ? sprintf("%.2f", own["sockets"] / req["sockets"] / (own[k] / req[k])) : "-"
        }' "$counts" | sort
      echo
    fi
  done
} | tee "$report"
echo "httpclient.sh: report written to $report" >&2
