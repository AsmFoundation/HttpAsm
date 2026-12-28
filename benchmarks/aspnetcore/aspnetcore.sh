#!/usr/bin/env bash
# =============================================================================
# aspnetcore.sh - the ASP.NET Core server's measurements (docs/DESIGN.md, section 7, "M5's server,
# pulled forward"; benchmarks/aspnetcore/README.md): what Kestrel costs per request against the
# app's own cost, what HttpAsm's server costs for the same app, and which of its models and
# hand-off rivals costs least.
#
# Usage (on Linux, from the repository root; WSL on the owner's PC):
#   dotnet build benchmarks/aspnetcore/App -c Release      (on the host: Windows or Linux)
#   dotnet build samples/Hello/Hello.asmproj -c Release    (and the library, Release)
#   benchmarks/aspnetcore/aspnetcore.sh [seconds per run, default 10]
# Environment: ROUNDS (default 5), SERVER_CPUS (default 0: one core, "1 core everywhere"),
# CLIENT_CPUS (default 8-15), DOTNET (default $HOME/.dotnet/dotnet), SERVERS (a space-separated
# subset of the server names below, default all of them), MEASURED (what the report calls the version
# measured; default git describe's), HTTPASM_LIB (the folder of the libhttpasm.so that httpasm runs on;
# default the tree's: with an app built from the packages, theirs), HTTPASM_BASE_LIB (a folder holding
# another libhttpasm.so: httpasm-base runs samples/Hello on it, the paired A/B of a library change
# on the plain native path, and aspnet-<model>-base-minimal the app, the same change behind ASP.NET
# Core; without it they are left out), HTTPASM_BASE_APP (in its place, the output folder of this app as
# another commit built it: aspnet-<model>-base-minimal is that commit's server, its .NET side and its
# library), HTTPASM_BASE_NAME (what the report calls the base, its
# commit for instance; default the folder's name), and for a machine that others use too QUIET, PATIENCE,
# QUIET_ASK and QUIET_HOST: ../quiet.sh.
#
# The measurements, every round, interleaved:
#   httpasm           samples/Hello, a worker for each of the server's processors: HttpAsm's network
#                     side (and the kernel's) for a plaintext answer of a handler in assembly, with no app
#                     and no .NET at all.
#   httpasm-base      the same on $HTTPASM_BASE_LIB's library (the A/B of a library change).
#   kestrel-<app>     Kestrel serving the app (benchmarks/aspnetcore/App): minimal (minimal APIs
#                     with routing: GET / as a string result, GET /json) or raw (one middleware).
#   kestrel-tuned-minimal, kestrel-inlined-minimal  (only where SERVERS names them) Kestrel at its best,
#                     for whoever asks whether it was: tuned as .NET's own TechEmpower entry has it
#                     (its transport setting and its three variables, read there on 2026-12-28), and with
#                     the application on the thread that reads the socket, the counterpart of inlined.
#   aspnet-<model>-<app>  HttpAsm's ASP.NET Core server serving the same app: inlined (the Inlined
#                     model), ring (SinglethreadDecoupled, its worker's taker running the app) or
#                     ringpool (SinglethreadDecoupled with OffloadToThreadPool). P0's other hand-offs
#                     were measured and deleted (README.md, "The models").
#   aspnet-<model>-base-minimal  the same server and app on $HTTPASM_BASE_LIB's library: the app's
#                     folder copied, its libhttpasm.so exchanged. The .NET side is this tree's, so
#                     a base library must have the exports that it calls. Or $HTTPASM_BASE_APP as it is.
#   alone-<app>       the app driven in-process with no server and no network (AloneServer): its
#                     own CPU per request, the floor every server pays.
# Kestrel's share of a request = kestrel-X - alone-X. The best HttpAsm's server can do = httpasm +
# alone-X; what a model or rival adds on top of that is its hand-off's and the managed layer's cost.
# Scenarios over sockets, as benchmarks/run.sh runs them: h1 (wrk -c256, keep-alive), h1-pipelined
# (h2load --h1 -c256 -m16), h2 (h2load -c64 -m32, h2c with prior knowledge), and json-h1 for the
# minimal app's /json. CPU per request = utime + stime of the server process from /proc over the
# run, divided by the requests the load generator counted. Times the requests a second that is how many
# processors a server kept busy: where it is less than it was given, something else was the limit - the
# load generator, or what cannot run side by side -, and its requests a second are the least it can do.
#
# Output: benchmarks/results/<date>-<hhmm>-aspnetcore.md (tables and environment), also printed.
# =============================================================================
set -euo pipefail

seconds="${1:-10}"
rounds="${ROUNDS:-5}"
server_cpus="${SERVER_CPUS:-0}"
client_cpus="${CLIENT_CPUS:-8-15}"
dotnet="${DOTNET:-$HOME/.dotnet/dotnet}"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
base_name="${HTTPASM_BASE_NAME:-$(basename "${HTTPASM_BASE_LIB:-${HTTPASM_BASE_APP:-none}}")}"
# The version measured (see run.sh: core.autocrlf=input keeps a Windows checkout from reading dirty).
measured="${MEASURED:-$(git -C "$repo" -c core.autocrlf=input describe --always --dirty)}"
# How many processors the servers have: the workers of httpasm, and what the report says.
width="$(taskset -c "$server_cpus" nproc)"
work="$(mktemp -d)"
mkdir -p "$repo/benchmarks/results"
report="$repo/benchmarks/results/$(date +%F-%H%M)-aspnetcore.md"

hello="$repo/samples/Hello/bin/Release/libc/linux-x64/hello"
lib="${HTTPASM_LIB:-$repo/src/HttpAsm/bin/Release/libc/linux-x64}"
app="$repo/benchmarks/aspnetcore/App/bin/Release/net10.0/aspnetcore-bench.dll"
for f in "$hello" "$lib/libhttpasm.so" "$app" "$dotnet"; do
  [ -e "$f" ] || { echo "aspnetcore.sh: $f is missing (see Usage)" >&2; exit 2; }
done
# The JIT promotes hot methods at once instead of after its default delay: on one core under load
# the default leaves .NET running unoptimized code for seconds (this repository's CRC-32C lesson).
export DOTNET_TC_CallCountingDelayMs=0 DOTNET_NOLOGO=1 DOTNET_CLI_TELEMETRY_OPTOUT=1

# The base behind the same app: a copy of the app's folder with that library in place of ours, or the
# folder that another commit built.
base_app=""
if [ -n "${HTTPASM_BASE_APP:-}" ]; then
  [ -z "${HTTPASM_BASE_LIB:-}" ] || { echo "aspnetcore.sh: HTTPASM_BASE_LIB and HTTPASM_BASE_APP name one base each: give one of them" >&2; exit 2; }
  base_app="$HTTPASM_BASE_APP"
  [ -e "$base_app/$(basename "$app")" ] || { echo "aspnetcore.sh: $base_app/$(basename "$app") is missing" >&2; exit 2; }
fi
if [ -n "${HTTPASM_BASE_LIB:-}" ]; then
  [ -e "$HTTPASM_BASE_LIB/libhttpasm.so" ] || { echo "aspnetcore.sh: $HTTPASM_BASE_LIB/libhttpasm.so is missing" >&2; exit 2; }
  cp -r "$(dirname "$app")" "$work/app-base"
  mapfile -t copies < <(find "$work/app-base" -name libhttpasm.so)
  # (none found would measure this tree's library twice and call one of them the base)
  [ "${#copies[@]}" -gt 0 ] || { echo "aspnetcore.sh: the app's folder holds no libhttpasm.so to exchange" >&2; exit 2; }
  for f in "${copies[@]}"; do cp "$HTTPASM_BASE_LIB/libhttpasm.so" "$f"; done
  base_app="$work/app-base"
fi

# The servers: name, HTTP/1.1 port, h2c port, and how to start it (the app's arguments, "native" for
# samples/Hello, "base" and the app's arguments: the base's folder, or "with", variables of its
# environment with commas between them, and the app's arguments). HttpAsm's
# servers speak h2c on their HTTP/1.1 port.
all_servers=(
  "httpasm:18181:18181:native"
  "httpasm-base:18182:18182:native-base"
  "kestrel-minimal:18190:18191:kestrel minimal 18190 18191"
  "kestrel-raw:18192:18193:kestrel raw 18192 18193"
  "kestrel-tuned-minimal:18194:18195:with DOTNET_GCDynamicAdaptationMode=0,DOTNET_ReadyToRun=0,DOTNET_HillClimbing_Disable=1 kestrel minimal 18194 18195 tuned"
  "kestrel-inlined-minimal:18196:18197:with DOTNET_SYSTEM_NET_SOCKETS_INLINE_COMPLETIONS=1 kestrel minimal 18196 18197 inlined"
  "aspnet-inlined-minimal:18200:18200:httpasm minimal 18200 inlined"
  "aspnet-inlined-raw:18201:18201:httpasm raw 18201 inlined"
  "aspnet-ring-minimal:18208:18208:httpasm minimal 18208 decoupled ring"
  "aspnet-ring-raw:18210:18210:httpasm raw 18210 decoupled ring"
  "aspnet-ringpool-minimal:18209:18209:httpasm minimal 18209 decoupled ringpool"
  "aspnet-inlined-base-minimal:18220:18220:base httpasm minimal 18220 inlined"
  "aspnet-ring-base-minimal:18221:18221:base httpasm minimal 18221 decoupled ring"
  "aspnet-ringpool-base-minimal:18222:18222:base httpasm minimal 18222 decoupled ringpool"
)
servers=()
for entry in "${all_servers[@]}"; do
  name="${entry%%:*}"
  # The A/B's base runs only when one was given, and on the plain native path only when it is a library.
  if [[ "$name-" == *-base-* ]] && [ -z "$base_app" ]; then continue; fi
  if [ "$name" = httpasm-base ] && [ -z "${HTTPASM_BASE_LIB:-}" ]; then continue; fi
  # Kestrel's other two are for the question that they answer.
  if [[ "$name" == kestrel-*-minimal ]] && [ -z "${SERVERS:-}" ]; then continue; fi
  if [ -z "${SERVERS:-}" ] || [[ " $SERVERS " == *" $name "* ]]; then servers+=("$entry"); fi
done

pids=()
declare -A pid_of
# cleanup: on any exit, stops every server this script started and removes the scratch directory.
cleanup() {
  for p in "${pids[@]}"; do kill -TERM "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "${work:?}"
}
trap cleanup EXIT

# ---- the servers ---------------------------------------------------------------
for entry in "${servers[@]}"; do
  IFS=: read -r name h1 h2 how <<<"$entry"
  if [ "$how" = native ]; then
    LD_LIBRARY_PATH="$lib" HELLO_PORT="$h1" HELLO_WORKERS="$width" taskset -c "$server_cpus" "$hello" >"$work/$name.log" 2>&1 &
  elif [ "$how" = native-base ]; then
    LD_LIBRARY_PATH="$HTTPASM_BASE_LIB" HELLO_PORT="$h1" HELLO_WORKERS="$width" taskset -c "$server_cpus" "$hello" >"$work/$name.log" 2>&1 &
  elif [[ "$how" == "base "* ]]; then
    # shellcheck disable=SC2086 # the app's arguments are words on purpose
    taskset -c "$server_cpus" "$dotnet" "$base_app/$(basename "$app")" ${how#base } >"$work/$name.log" 2>&1 &
  elif [[ "$how" == "with "* ]]; then
    read -r _ variables arguments <<<"$how"
    # shellcheck disable=SC2086 # the variables and the app's arguments are words on purpose
    env ${variables//,/ } taskset -c "$server_cpus" "$dotnet" "$app" $arguments >"$work/$name.log" 2>&1 &
  else
    # shellcheck disable=SC2086 # the app's arguments are words on purpose
    taskset -c "$server_cpus" "$dotnet" "$app" $how >"$work/$name.log" 2>&1 &
  fi
  pids+=($!)
  pid_of[$name]=$!
done
# holds NAME PORT: whether the server started here as NAME listens on the port, and nobody else does. Every run of this script has the same ports. Where another one is at work, or waits for a quiet moment,
# ours end as they start, or, as HttpAsm's listeners share a port with others of the same user, get a part of the connections: what is measured is then somebody else's version on the processors that they
# chose. (It happened on 2026-12-28. All requests a second looked right; only the processor time, asked of a process that was gone, was 0.) A listener whose process ss does not name is another user's.
holds() {
  ss -H -ltnp "sport = :$2" | awk -v own="pid=${pid_of[$1]}," '{ all++; if (index($0, own)) mine++ } END { exit !(all > 0 && all == mine) }'
}
# Wait until each answers (.NET servers take a moment to start), over HTTP/1.1 and h2c, and until it is ours that does.
for entry in "${servers[@]}"; do
  IFS=: read -r name h1 h2 how <<<"$entry"
  for _ in $(seq 100); do curl -s -o /dev/null "http://127.0.0.1:$h1/" && break; sleep 0.1; done
  for _ in $(seq 100); do curl -s --http2-prior-knowledge -o /dev/null "http://127.0.0.1:$h2/" && break; sleep 0.1; done
  for port in "$h1" "$h2"; do
    # (a .NET server finds its port taken a second after a stranger's has answered)
    for _ in $(seq 50); do holds "$name" "$port" && continue 2; sleep 0.1; done
    echo "aspnetcore.sh: $name does not have port $port to itself: another run's servers are there, or it did not start. Its last words: $(tail -3 "$work/$name.log" | cut -c1-300)" >&2
    exit 1
  done
done
# What each answers, for the report: the header lines that differ between servers.
answers="$(for entry in "${servers[@]}"; do IFS=: read -r name h1 _ _ <<<"$entry"; echo "  - $name: $(curl -s -i "http://127.0.0.1:$h1/" | tr -d '\r' | grep -i -E '^(content-type|content-length|transfer-encoding|server):' | tr '\n' ' ')"; done)"

# quiet, disturbed and quiet_report: waiting for a quiet machine, and measuring again what others walked into
# shellcheck source=benchmarks/quiet.sh
. "$repo/benchmarks/quiet.sh"

# cpu_ticks PID: utime + stime of the process (every thread's), in ticks.
cpu_ticks() {
  sed -E 's/^[0-9]+ \(.*\) //' "/proc/$1/stat" | awk '{print $12 + $13}'
}
tick="$(getconf CLK_TCK)"

# load SCENARIO PORT PATH SECONDS: runs the load generator, prints "requests/s requests".
load() {
  local scenario="$1" port="$2" path="$3" secs="$4" text
  case "$scenario" in
    h1|json-h1)
      text="$(taskset -c "$client_cpus" wrk -t8 -c256 -d"${secs}s" "http://127.0.0.1:$port$path")"
      echo "$(echo "$text" | awk '/Requests\/sec/ {print $2}') $(echo "$text" | awk '/requests in/ {print $1}')" ;;
    h1-pipelined)
      text="$(taskset -c "$client_cpus" h2load --h1 -t8 -c256 -m16 -D "$secs" "http://127.0.0.1:$port$path")"
      echo "$(echo "$text" | awk '/^finished in/ {print $4}') $(echo "$text" | awk '/^requests:/ {print $8}')" ;;
    h2)
      text="$(taskset -c "$client_cpus" h2load -t8 -c64 -m32 -D "$secs" "http://127.0.0.1:$port$path")"
      echo "$(echo "$text" | awk '/^finished in/ {print $4}') $(echo "$text" | awk '/^requests:/ {print $8}')" ;;
  esac
}

# run SCENARIO PORT PATH PID: one measured run; prints "requests/s cpu-µs-per-request".
run() {
  local before after rps requests
  while :; do
    quiet
    before="$(cpu_ticks "$4")"
    read -r rps requests < <(load "$1" "$2" "$3" "$seconds")
    after="$(cpu_ticks "$4")"
    disturbed "$seconds" || break
  done
  awk -v r="$rps" -v n="$requests" -v d="$((after - before))" -v t="$tick" \
    'BEGIN { printf "%.0f %.3f\n", r, (n > 0 ? d / t * 1e6 / n : 0) }'
}

# alone APP PATH: the app driven in-process on the server CPUs; prints "requests/s cpu-µs-per-request".
alone() {
  local line requests cpu
  while :; do
    quiet
    line="$(taskset -c "$server_cpus" "$dotnet" "$app" alone "$1" "$2" "$seconds")"
    disturbed "$seconds" || break
  done
  requests="$(echo "$line" | awk '{print $1}')"
  cpu="$(echo "$line" | awk '{print $2}')"
  echo "$line" | cut -d' ' -f3- >"$work/alone-$1${2//\//_}.sample"
  awk -v n="$requests" -v s="$seconds" -v c="$cpu" 'BEGIN { printf "%.0f %.3f\n", n / s, c }'
}

# Warm-up: every .NET server under load once per protocol, so the rounds measure tier-1 code.
for entry in "${servers[@]}"; do
  IFS=: read -r name h1 h2 how <<<"$entry"
  [[ "$how" == native* ]] && continue         # assembly: nothing to warm
  load h1 "$h1" / 3 >/dev/null
  load h2 "$h2" / 3 >/dev/null
  [[ "$name" == *-minimal ]] && load json-h1 "$h1" /json 3 >/dev/null
done

declare -A results
for round in $(seq "$rounds"); do
  for scenario in h1 h1-pipelined h2 json-h1; do
    for entry in "${servers[@]}"; do
      IFS=: read -r name h1 h2 how <<<"$entry"
      path=/; port="$h1"
      [ "$scenario" = h2 ] && port="$h2"
      if [ "$scenario" = json-h1 ]; then
        [[ "$name" == *-minimal ]] || continue     # only the minimal app has /json
        path=/json
      fi
      line="$(run "$scenario" "$port" "$path" "${pid_of[$name]}")"
      results["$scenario|$name"]+="$line;"
      echo "round $round  $scenario  $name  $line" >&2
    done
  done
  for entry in "minimal:/" "raw:/" "minimal:/json"; do
    IFS=: read -r kind path <<<"$entry"
    line="$(alone "$kind" "$path")"
    results["alone|$kind$path"]+="$line;"
    echo "round $round  alone  $kind$path  $line" >&2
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
# busy "a b;c d;...": how many processors the server kept busy, the median over the rounds: requests a second times the CPU time of one.
busy() {
  echo "$1" | tr ';' '\n' | awk 'NF { print $1 * $2 / 1e6 }' | sort -g | awk '{ v[NR] = $1 } END { printf "%.2f\n", (NR % 2 ? v[(NR + 1) / 2] : (v[NR / 2] + v[NR / 2 + 1]) / 2) }'
}
# rate_ratio A B: "median, lowest to highest" over the rounds of A's requests a second divided by B's, paired as in ratio_median.
rate_ratio() {
  paste -d' ' <(echo "$1" | tr ';' '\n' | awk 'NF { print $1 }') <(echo "$2" | tr ';' '\n' | awk 'NF { print $1 }') \
    | awk '$2 > 0 { print $1 / $2 }' | sort -g | awk '{ v[NR] = $1 } END { if (NR == 0) print "- | -"; else printf "%.2fx | %.2f-%.2f\n", (NR % 2 ? v[(NR + 1) / 2] : (v[NR / 2] + v[NR / 2 + 1]) / 2), v[1], v[NR] }'
}
# ratio_median A B: the median over the rounds of A's CPU per request divided by B's (paired: round
# i of A with round i of B), so drift between rounds cancels instead of widening the comparison.
ratio_median() {
  paste -d' ' <(echo "$1" | tr ';' '\n' | awk 'NF { print $2 }') <(echo "$2" | tr ';' '\n' | awk 'NF { print $2 }') \
    | awk '$2 > 0 { print $1 / $2 }' | sort -g | awk '{ v[NR] = $1 } END { if (NR == 0) print "-"; else printf "%.2f\n", (NR % 2 ? v[(NR + 1) / 2] : (v[NR / 2] + v[NR / 2 + 1]) / 2) }'
}

{
  echo "# ASP.NET Core server, $(date '+%F %H:%M')"
  echo
  echo "- Machine: $(lscpu | awk -F: '/^ *Model name/ {gsub(/^ +/, "", $2); print $2}'), $(nproc) logical CPUs; kernel $(uname -r)"
  echo "- Servers and the in-process runs on CPU $server_cpus ($([ "$width" = 1 ] && echo "one core" || echo "$width of them")); load generators on CPUs $client_cpus"
  echo "- Versions: HttpAsm $measured; ASP.NET Core $("$dotnet" --list-runtimes | awk '/AspNetCore.App/ {v = $2} END {print v}'); $(wrk -v 2>&1 | head -1 | awk '{print "wrk " $2}'), h2load $(h2load --version | awk '{print $2}')"
  if [ -n "${HTTPASM_BASE_LIB:-}" ]; then echo "- The base library: $base_name"; fi
  if [ -n "${HTTPASM_BASE_APP:-}" ]; then echo "- The base, HttpAsm's ASP.NET Core server with its library: $base_name"; fi
  quiet_report
  echo "- $rounds rounds of ${seconds} s per measurement, interleaved; medians, the CPU range over the rounds, and paired ratios (round by round); DOTNET_TC_CallCountingDelayMs=0 and a warm-up"
  echo "- What each server answers to GET /:"
  echo "$answers"
  echo "- The in-process answers: minimal / = $(cat "$work/alone-minimal_.sample"); raw / = $(cat "$work/alone-raw_.sample"); minimal /json = $(cat "$work/alone-minimal_json.sample")"
  echo
  echo "| scenario | measurement | requests/s | CPU µs/request | CPU range | processors busy |"
  echo "|---|---|---:|---:|---:|---:|"
  for key in $(printf '%s\n' "${!results[@]}" | sort); do
    IFS='|' read -r scenario name <<<"$key"
    echo "| $scenario | $name | $(median 1 "${results[$key]}") | $(median 2 "${results[$key]}") | $(range 2 "${results[$key]}") | $(busy "${results[$key]}") |"
  done
  if [ -n "${results["h1|httpasm-base"]:-}" ]; then
    echo
    echo "The library's change on the plain native path: samples/Hello on \$HTTPASM_BASE_LIB's library (base)"
    echo "and on the tree's (paired: the median of the round-by-round ratios; above 1.00x the tree is cheaper):"
    echo
    echo "| scenario | base CPU µs/request | tree CPU µs/request | base / tree (paired) |"
    echo "|---|---:|---:|---:|"
    for scenario in h1 h1-pipelined h2; do
      b="$(median 2 "${results["$scenario|httpasm-base"]}")"
      t="$(median 2 "${results["$scenario|httpasm"]}")"
      r="$(ratio_median "${results["$scenario|httpasm-base"]}" "${results["$scenario|httpasm"]}")"
      echo "| $scenario | $b | $t | ${r}x |"
    done
  fi
  echo
  echo "Kestrel's share = Kestrel's CPU per request - the same app alone; the best HttpAsm's server could"
  echo "cost = HttpAsm's network side (httpasm) + the app alone, before its hand-off (-: httpasm was not measured):"
  echo
  echo "| scenario | app | Kestrel | app alone | Kestrel's share | httpasm + app alone | Kestrel / that |"
  echo "|---|---|---:|---:|---:|---:|---:|"
  # (without httpasm among SERVERS nothing is known of the best possible: until 2026-12-28 it was taken for free then, and the
  # reports of four processors say that Kestrel costs 52 times as much as that)
  for scenario in h1 h1-pipelined h2 json-h1; do
    net="${results["${scenario/json-h1/h1}|httpasm"]:-}"; [ -z "$net" ] || net="$(median 2 "$net")"
    for kind in minimal raw; do
      [ "$scenario" = json-h1 ] && [ "$kind" = raw ] && continue
      [ -n "${results["$scenario|kestrel-$kind"]:-}" ] || continue
      apath="$kind/"; [ "$scenario" = json-h1 ] && apath="minimal/json"
      k="$(median 2 "${results["$scenario|kestrel-$kind"]}")"
      a="$(median 2 "${results["alone|$apath"]}")"
      awk -v s="$scenario" -v app="$kind" -v k="$k" -v a="$a" -v n="$net" \
        'BEGIN { printf "| %s | %s | %.3f | %.3f | %.3f (%.0f%%) | %s | %s |\n", s, app, k, a, k - a, 100 * (k - a) / k, n == "" ? "-" : sprintf("%.3f", n + a), n == "" ? "-" : sprintf("%.2fx", k / (n + a)) }'
    done
  done
  echo
  echo "Requests a second beside Kestrel's, both on the same $width processor(s) (paired: the median of the round-by-round"
  echo "ratios, and the least and the most of them). httpasm has no app: its handler is assembly."
  echo
  echo "| scenario | server | Kestrel, requests/s | processors busy | it, requests/s | processors busy | it / Kestrel (paired) | over the rounds |"
  echo "|---|---|---:|---:|---:|---:|---:|---:|"
  for scenario in h1 json-h1 h2 h1-pipelined; do
    k="${results["$scenario|kestrel-minimal"]:-}"
    [ -n "$k" ] || continue
    for name in httpasm aspnet-inlined-minimal aspnet-ring-minimal aspnet-ringpool-minimal kestrel-tuned-minimal kestrel-inlined-minimal; do
      s="${results["$scenario|$name"]:-}"
      [ -n "$s" ] || continue
      echo "| $scenario | $name | $(median 1 "$k") | $(busy "$k") | $(median 1 "$s") | $(busy "$s") | $(rate_ratio "$s" "$k") |"
    done
  done
  echo
  echo "HttpAsm's ASP.NET Core server against Kestrel on the same app (paired: the median of the round-by-round"
  echo "ratios of CPU per request), and what it adds above the best possible (httpasm + the app alone):"
  echo
  echo "| scenario | server | CPU µs/request | Kestrel / it (paired) | above httpasm + app alone |"
  echo "|---|---|---:|---:|---:|"
  for scenario in h1 h1-pipelined h2 json-h1; do
    net="${results["${scenario/json-h1/h1}|httpasm"]:-}"; [ -z "$net" ] || net="$(median 2 "$net")"
    for entry in "${servers[@]}"; do
      IFS=: read -r name _ _ _ <<<"$entry"
      [[ "$name" == aspnet-* ]] || continue
      [ -n "${results["$scenario|$name"]:-}" ] || continue
      kind="${name##*-}"
      apath="$kind/"; [ "$scenario" = json-h1 ] && apath="minimal/json"
      c="$(median 2 "${results["$scenario|$name"]}")"
      a="$(median 2 "${results["alone|$apath"]}")"
      r="$(ratio_median "${results["$scenario|kestrel-$kind"]:-}" "${results["$scenario|$name"]}")"
      awk -v s="$scenario" -v n="$name" -v c="$c" -v r="$r" -v a="$a" -v net="$net" \
        'BEGIN { printf "| %s | %s | %.3f | %sx | %s |\n", s, n, c, r, net == "" ? "-" : sprintf("%+.3f", c - (net + a)) }'
    done
  done
  if [ -n "$base_app" ]; then
    echo
    if [ -n "${HTTPASM_BASE_LIB:-}" ]; then
      echo "The library's change behind ASP.NET Core: the same server and app on the base library and on the tree's"
    else
      echo "The server's change: the same app on the base's ASP.NET Core server, with its library, and on the tree's"
    fi
    echo "(paired: the median of the round-by-round ratios of CPU per request; above 1.00x the tree is cheaper):"
    echo
    echo "| scenario | server | base CPU µs/request | tree CPU µs/request | base / tree (paired) | base requests/s | tree requests/s |"
    echo "|---|---|---:|---:|---:|---:|---:|"
    for scenario in h1 h1-pipelined h2 json-h1; do
      for model in inlined ring ringpool; do
        b="${results["$scenario|aspnet-$model-base-minimal"]:-}"
        t="${results["$scenario|aspnet-$model-minimal"]:-}"
        [ -n "$b" ] && [ -n "$t" ] || continue
        echo "| $scenario | aspnet-$model-minimal | $(median 2 "$b") | $(median 2 "$t") | $(ratio_median "$b" "$t")x | $(median 1 "$b") | $(median 1 "$t") |"
      done
    done
  fi
  echo
  echo "Every round (requests/s, CPU µs/request):"
  echo
  for key in $(printf '%s\n' "${!results[@]}" | sort); do
    echo "- $key: $(echo "${results[$key]}" | sed 's/;$//; s/;/; /g')"
  done
} | tee "$report"
echo "report: $report" >&2
