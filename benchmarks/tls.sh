#!/usr/bin/env bash
# =============================================================================
# tls.sh - HttpAsm's HTTPS against nginx and h2o, one worker each (docs/DESIGN.md M2 step 6g:
# handshakes per second and bulk throughput, single-threaded, against OpenSSL in nginx and h2o;
# OpenSSL alone is the bench suite's: benchmarks/bench.sh --suite tls).
#
# Usage (on Linux, from the repository root, nothing else running):
#   dotnet build src/HttpAsm/HttpAsm.asmproj -c Release
#   benchmarks/tls.sh [seconds per run, default 10]
# Environment: ROUNDS (default 3), SERVER_CPU (default 0: each server's one worker pinned there),
# CLIENT_CPUS (default 8-15), SCENARIOS (default "handshakes h1 h2 bulk": a subset runs alone, as
# an A/B of a change that can touch only one of them), LIB_B (a directory holding another build's libhttpasm.so - a copy
# of the Release library before a change, say: it is served too, as "httpasm-b", in the same
# interleaved rounds, so a change to the HTTPS layer is judged against its own baseline round by
# round, as benchmarks/ab.sh judges cleartext changes). Needs nginx, h2o, wrk and h2load
# (nghttp2-client), and openssl.
#
# The servers, each with one worker thread on SERVER_CPU, TLS 1.3 only, the same ECDSA P-256 key
# and certificate (made here), its tickets on:
#   httpasm  tests/interop/serve.c (httpasm-serve --workers 1), built here against the Release
#            library: GET / a small page, GET /bytes/N N octets from memory;
#   nginx    1.24 on the system's OpenSSL 3.0: return 200 for /, a 1 MiB file for /1m;
#   h2o      2.2.5 on the same OpenSSL: a small file for /, the 1 MiB file for /1m.
# The clients (wrk and h2load, on OpenSSL 3.0) offer X25519 first, so every handshake is
# X25519 with ECDSA P-256 and TLS_AES_128_GCM_SHA256.
#
# Scenarios:
#   handshakes   wrk -t8 -c64, "Connection: close": every request on a new TLS connection - a
#                full handshake each (wrk keeps no session), the small page: what a handshake
#                costs the server;
#   h1           wrk -t8 -c64 keep-alive over TLS, the small page;
#   h2           h2load -t8 -c32 -m16 over TLS (ALPN h2), the small page;
#   bulk         h2load --h1 -t4 -c8 -m1 over TLS, 1 MiB responses: the record layer's
#                throughput (MB/s per server CPU second).
# Two numbers per run, as run.sh's: requests per second, and the server's CPU time per request
# (utime + stime of all its processes from /proc) - the second the one that compares single
# workers fairly when a client or the machine limits a run. Each round runs every server once
# per scenario, interleaved; the report gives medians and the CPU range over the rounds, and the
# machine, the versions and the settings.
#
# Output: benchmarks/results/<date>-<hhmm>-tls.md (also printed).
# =============================================================================
set -euo pipefail

seconds="${1:-10}"
rounds="${ROUNDS:-3}"
scenarios="${SCENARIOS:-handshakes h1 h2 bulk}"
for s in $scenarios; do
  case "$s" in handshakes|h1|h2|bulk) ;; *) echo "tls.sh: SCENARIOS: no scenario $s" >&2; exit 2 ;; esac
done
server_cpu="${SERVER_CPU:-0}"
client_cpus="${CLIENT_CPUS:-8-15}"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
measured="$(git -C "$repo" -c core.autocrlf=input describe --always --dirty)"
work="$(mktemp -d)"
mkdir -p "$repo/benchmarks/results"
report="$repo/benchmarks/results/$(date +%F-%H%M)-tls.md"
lib="$repo/src/HttpAsm/bin/Release/libc/linux-x64"
[ -f "$lib/libhttpasm.so" ] || { echo "tls.sh: $lib/libhttpasm.so is missing: build Release first" >&2; exit 2; }

pids=()
# cleanup: on any exit, stops every server this script started (SIGTERM) and removes the scratch
# directory, so no server outlives a failed run.
cleanup() {
  for p in "${pids[@]}"; do kill -TERM "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "${work:?}"
}
trap cleanup EXIT

# ---- the key, the certificate, the files, httpasm-serve
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/key.pem" 2>/dev/null
openssl req -new -x509 -key "$work/key.pem" -out "$work/cert.pem" -days 30 -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null
mkdir -p "$work/www"
printf 'Hello, World!' > "$work/www/index.html"
head -c 1048576 /dev/zero | tr '\0' 'x' > "$work/www/1m"
cc -O2 -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -I "$repo/src/HttpAsm/include" "$repo/tests/interop/serve.c" \
  -L "$lib" -l:libhttpasm.so -Wl,-rpath,"$lib" -lpthread -o "$work/serve"
# (LIB_B: the same program linked against the other build; its rpath, not LD_LIBRARY_PATH, picks
# the library, so the two servers can never load each other's)
if [ -n "${LIB_B:-}" ]; then
  [ -f "$LIB_B/libhttpasm.so" ] || { echo "tls.sh: LIB_B=$LIB_B holds no libhttpasm.so" >&2; exit 2; }
  cc -O2 -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -I "$repo/src/HttpAsm/include" "$repo/tests/interop/serve.c" \
    -L "$LIB_B" -l:libhttpasm.so -Wl,-rpath,"$LIB_B" -lpthread -o "$work/serve-b"
fi

# ---- the servers, one worker each on SERVER_CPU
taskset -c "$server_cpu" "$work/serve" --port 19081 --workers 1 --cert "$work/cert.pem" --key "$work/key.pem" \
  >"$work/httpasm.log" 2>&1 &
pids+=($!); pid_httpasm=$!
if [ -n "${LIB_B:-}" ]; then
  taskset -c "$server_cpu" "$work/serve-b" --port 19087 --workers 1 --cert "$work/cert.pem" --key "$work/key.pem" \
    >"$work/httpasm-b.log" 2>&1 &
  pids+=($!); pid_httpasm_b=$!
fi

mkdir -p "$work/nginx/logs" "$work/nginx/tmp"
cat >"$work/nginx/nginx.conf" <<EOF
worker_processes 1;
pid $work/nginx/nginx.pid;
error_log $work/nginx/logs/error.log warn;
events { worker_connections 8192; }
http {
  access_log off;
  keepalive_requests 1000000;
  client_body_temp_path $work/nginx/tmp/body; proxy_temp_path $work/nginx/tmp/proxy;
  fastcgi_temp_path $work/nginx/tmp/fastcgi; uwsgi_temp_path $work/nginx/tmp/uwsgi; scgi_temp_path $work/nginx/tmp/scgi;
  ssl_protocols TLSv1.3;
  ssl_certificate $work/cert.pem;
  ssl_certificate_key $work/key.pem;
  ssl_session_tickets on;
  server {
    listen 19083 ssl http2;
    http2_max_concurrent_streams 128;
    location = / { default_type text/plain; return 200 "Hello, World!"; }
    location = /1m { root $work/www; }
  }
}
EOF
taskset -c "$server_cpu" nginx -p "$work/nginx" -c "$work/nginx/nginx.conf" -g "daemon off;" >"$work/nginx.log" 2>&1 &
pids+=($!); pid_nginx=$!

cat >"$work/h2o.conf" <<EOF
listen:
  port: 19085
  ssl:
    certificate-file: $work/cert.pem
    key-file: $work/key.pem
    minimum-version: TLSv1.3
num-threads: 1
pid-file: $work/h2o.pid
error-log: $work/h2o.err
http2-max-concurrent-requests-per-connection: 128
hosts:
  default:
    paths:
      /:
        file.dir: $work/www
EOF
taskset -c "$server_cpu" h2o -c "$work/h2o.conf" >"$work/h2o.log" 2>&1 &
pids+=($!); pid_h2o=$!

ports=(19081 19083 19085)
[ -n "${LIB_B:-}" ] && ports+=(19087)
for port in "${ports[@]}"; do
  for _ in $(seq 100); do
    curl -sk -o /dev/null "https://localhost:$port/" && break
    sleep 0.1
  done
done

# cpu_ticks PID: utime + stime of the process and its children (nginx's worker), in ticks.
cpu_ticks() {
  local total=0 p
  for p in "$1" $(pgrep -P "$1" || true); do
    if [ -r "/proc/$p/stat" ]; then
      total=$((total + $(sed -E 's/^[0-9]+ \(.*\) //' "/proc/$p/stat" | awk '{print $12 + $13}')))
    fi
  done
  echo "$total"
}
tick="$(getconf CLK_TCK)"

# run SCENARIO PORT PID BIG: prints "requests/s cpu-µs-per-request" (BIG: the 1 MiB path).
run() {
  local scenario="$1" port="$2" pid="$3" big="$4" before after rps requests text
  before="$(cpu_ticks "$pid")"
  case "$scenario" in
    handshakes)
      text="$(taskset -c "$client_cpus" wrk -t8 -c64 -d"${seconds}s" -H "Connection: close" "https://localhost:$port/")"
      rps="$(echo "$text" | awk '/Requests\/sec/ {print $2}')"
      requests="$(echo "$text" | awk '/requests in/ {print $1}')" ;;
    h1)
      text="$(taskset -c "$client_cpus" wrk -t8 -c64 -d"${seconds}s" "https://localhost:$port/")"
      rps="$(echo "$text" | awk '/Requests\/sec/ {print $2}')"
      requests="$(echo "$text" | awk '/requests in/ {print $1}')" ;;
    h2)
      text="$(taskset -c "$client_cpus" h2load -t8 -c32 -m16 -D "$seconds" "https://localhost:$port/")"
      rps="$(echo "$text" | awk '/^finished in/ {print $4}')"
      requests="$(echo "$text" | awk '/^requests:/ {print $8}')" ;;
    bulk)
      text="$(taskset -c "$client_cpus" h2load --h1 -t4 -c8 -m1 -D "$seconds" "https://localhost:$port$big")"
      rps="$(echo "$text" | awk '/^finished in/ {print $4}')"
      requests="$(echo "$text" | awk '/^requests:/ {print $8}')" ;;
  esac
  after="$(cpu_ticks "$pid")"
  awk -v r="$rps" -v n="$requests" -v d="$((after - before))" -v t="$tick" \
    'BEGIN { printf "%.0f %.2f\n", r, (n > 0 ? d / t * 1e6 / n : 0) }'
}

declare -A results
servers=("httpasm:19081:$pid_httpasm:/bytes/1048576" "nginx:19083:$pid_nginx:/1m" "h2o:19085:$pid_h2o:/1m")
[ -n "${LIB_B:-}" ] && servers+=("httpasm-b:19087:$pid_httpasm_b:/bytes/1048576")
for round in $(seq "$rounds"); do
  for scenario in $scenarios; do
    for entry in "${servers[@]}"; do
      IFS=: read -r name port pid big <<<"$entry"
      line="$(run "$scenario" "$port" "$pid" "$big")"
      results["$scenario|$name"]+="$line;"
      echo "round $round  $scenario  $name  $line" >&2
    done
  done
done

# median FIELD "a b;c d;...": the median of field 1 (req/s) or 2 (µs/request) over the rounds.
median() {
  echo "$2" | tr ';' '\n' | awk -v f="$1" 'NF { print $f }' | sort -g | awk '{ v[NR] = $1 } END { print (NR % 2 ? v[(NR + 1) / 2] : (v[NR / 2] + v[NR / 2 + 1]) / 2) }'
}

# range FIELD "a b;c d;...": "lowest-highest" of a field over the rounds.
range() {
  echo "$2" | tr ';' '\n' | awk -v f="$1" 'NF { print $f }' | sort -g | awk 'NR == 1 { lo = $1 } { hi = $1 } END { print lo "-" hi }'
}

{
  echo "# HttpAsm HTTPS benchmark (one worker each), $(date '+%F %H:%M')"
  echo
  echo "- Machine: $(lscpu | awk -F: '/^ *Model name/ {gsub(/^ +/, "", $2); print $2}'), $(nproc) logical CPUs; kernel $(uname -r)"
  echo "- Servers: one worker each on CPU $server_cpu; load generators on CPUs $client_cpus"
  echo "- Versions: HttpAsm $measured, $(nginx -v 2>&1 | sed 's/.*: //') and $(h2o --version | head -1) on $(openssl version | awk '{print $1 " " $2}'), $(wrk -v 2>&1 | head -1 | awk '{print "wrk " $2}'), h2load $(h2load --version | awk '{print $2}')"
  echo "- TLS 1.3, X25519, ECDSA P-256, TLS_AES_128_GCM_SHA256 (what the clients' OpenSSL 3.0 offers first)"
  echo "- $rounds rounds of ${seconds} s per server and scenario, interleaved; medians, and the CPU range over the rounds"
  echo
  echo "| scenario | server | requests/s | CPU µs/request | CPU range | vs nginx (CPU) |"
  echo "|---|---|---:|---:|---:|---:|"
  for scenario in $scenarios; do
    base="$(median 2 "${results["$scenario|nginx"]}")"
    for entry in "${servers[@]}"; do
      IFS=: read -r name _ _ _ <<<"$entry"
      rps="$(median 1 "${results["$scenario|$name"]}")"
      cpu="$(median 2 "${results["$scenario|$name"]}")"
      echo "| $scenario | $name | $rps | $cpu | $(range 2 "${results["$scenario|$name"]}") | $(awk -v a="$cpu" -v b="$base" 'BEGIN { printf "%.2fx less", (a > 0 ? b / a : 0) }') |"
    done
  done
  echo
  echo "bulk: 1 MiB a request, so CPU µs/request is µs per MiB; MB/s per server CPU second = 1,048,576 / that."
  echo
  if [ -n "${LIB_B:-}" ]; then
    # the paired verdict: each round's CPU per request of the baseline (httpasm-b, LIB_B's build)
    # over this build's, the two measured in the same round (the machine's drift cancels)
    echo "httpasm against httpasm-b ($LIB_B), round by round (CPU µs/request of httpasm-b over httpasm's: above 1, this build is cheaper):"
    echo
    echo "| scenario | each round | median |"
    echo "|---|---|---:|"
    for scenario in $scenarios; do
      ratios="$(paste -d' ' <(echo "${results["$scenario|httpasm"]}" | tr ';' '\n' | awk 'NF { print $2 }') \
                              <(echo "${results["$scenario|httpasm-b"]}" | tr ';' '\n' | awk 'NF { print $2 }') \
                | awk '{ printf "%.3f\n", ($1 > 0 ? $2 / $1 : 0) }')"
      echo "| $scenario | $(echo "$ratios" | tr '\n' ' ' | sed 's/ $//') | $(echo "$ratios" | sort -g | awk '{ v[NR] = $1 } END { print (NR % 2 ? v[(NR + 1) / 2] : (v[NR / 2] + v[NR / 2 + 1]) / 2) }') |"
    done
    echo
  fi
  echo "Every round (requests/s, CPU µs/request):"
  echo
  for key in $(printf '%s\n' "${!results[@]}" | sort); do
    echo "- $key: $(echo "${results[$key]}" | sed 's/;$//; s/;/; /g')"
  done
} | tee "$report"
echo "report: $report" >&2
