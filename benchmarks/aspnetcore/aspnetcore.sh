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
# subset of the server names below, default all of them), HTTPASM_BASE_LIB (a folder holding
# another libhttpasm.so: httpasm-base runs samples/Hello on it, the paired A/B of a library change
# on the plain native path, and aspnet-<model>-base-minimal the app, the same change behind ASP.NET
# Core; without it they are left out), HTTPASM_BASE_APP (in its place, the output folder of this app as
# another commit built it: aspnet-<model>-base-minimal is that commit's server, its .NET side and its
# library), HTTPASM_BASE_NAME (what the report calls the base, its
# commit for instance; default the folder's name), QUIET (for a machine that others use too: every
# measurement waits until they keep fewer than so many processors busy, and the report says how
# quiet it was; not set: nothing waits), PATIENCE (with QUIET: the seconds that all these waits
# may take together, default 900; after them a measurement starts in whatever noise there is),
# QUIET_ASK (with QUIET, in a virtual machine: a command that prints how many processors others keep
# busy on the host, which the guest cannot see: ../host-load.sh; it should tell the most of the last
# seconds, as many as a run takes and one more. Nothing printed counts as busy. A measurement then waits
# for both, and one that the host's others walked into is made again, within PATIENCE), QUIET_HOST (how
# many of the host's processors they may keep busy, default 3: ../server/README.md has what that costs).
#
# The measurements, every round, interleaved:
#   httpasm           samples/Hello, one worker: HttpAsm's network side (and the kernel's) for a
#                     plaintext answer, with no app at all.
#   httpasm-base      the same on $HTTPASM_BASE_LIB's library (the A/B of a library change).
#   kestrel-<app>     Kestrel serving the app (benchmarks/aspnetcore/App): minimal (minimal APIs
#                     with routing: GET / as a string result, GET /json) or raw (one middleware).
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
# run, divided by the requests the load generator counted.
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
measured="$(git -C "$repo" -c core.autocrlf=input describe --always --dirty)"
work="$(mktemp -d)"
mkdir -p "$repo/benchmarks/results"
report="$repo/benchmarks/results/$(date +%F-%H%M)-aspnetcore.md"

hello="$repo/samples/Hello/bin/Release/libc/linux-x64/hello"
lib="$repo/src/HttpAsm/bin/Release/libc/linux-x64"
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
# samples/Hello, or "base" and the app's arguments: the base's folder). HttpAsm's
# servers speak h2c on their HTTP/1.1 port.
all_servers=(
  "httpasm:18181:18181:native"
  "httpasm-base:18182:18182:native-base"
  "kestrel-minimal:18190:18191:kestrel minimal 18190 18191"
  "kestrel-raw:18192:18193:kestrel raw 18192 18193"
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
    LD_LIBRARY_PATH="$lib" HELLO_PORT="$h1" HELLO_WORKERS=1 taskset -c "$server_cpus" "$hello" >"$work/$name.log" 2>&1 &
  elif [ "$how" = native-base ]; then
    LD_LIBRARY_PATH="$HTTPASM_BASE_LIB" HELLO_PORT="$h1" HELLO_WORKERS=1 taskset -c "$server_cpus" "$hello" >"$work/$name.log" 2>&1 &
  elif [[ "$how" == "base "* ]]; then
    # shellcheck disable=SC2086 # the app's arguments are words on purpose
    taskset -c "$server_cpus" "$dotnet" "$base_app/$(basename "$app")" ${how#base } >"$work/$name.log" 2>&1 &
  else
    # shellcheck disable=SC2086 # the app's arguments are words on purpose
    taskset -c "$server_cpus" "$dotnet" "$app" $how >"$work/$name.log" 2>&1 &
  fi
  pids+=($!)
  pid_of[$name]=$!
done
# Wait until each answers (.NET servers take a moment to start), over HTTP/1.1 and h2c.
for entry in "${servers[@]}"; do
  IFS=: read -r name h1 h2 how <<<"$entry"
  for _ in $(seq 100); do curl -s -o /dev/null "http://127.0.0.1:$h1/" && break; sleep 0.1; done
  for _ in $(seq 100); do curl -s --http2-prior-knowledge -o /dev/null "http://127.0.0.1:$h2/" && break; sleep 0.1; done
done
# What each answers, for the report: the header lines that differ between servers.
answers="$(for entry in "${servers[@]}"; do IFS=: read -r name h1 _ _ <<<"$entry"; echo "  - $name: $(curl -s -i "http://127.0.0.1:$h1/" | tr -d '\r' | grep -i -E '^(content-type|content-length|transfer-encoding|server):' | tr '\n' ' ')"; done)"

# host_busy: whether others keep QUIET_HOST of the host's processors busy, or nobody knows. Without a
# QUIET_ASK never. What it was told goes to $work/told, a - for nothing.
host_busy() {
  [ -n "${QUIET_ASK:-}" ] || return 1
  local said
  said="$(eval "$QUIET_ASK" 2>/dev/null)"
  echo "${said:--}" >"$work/told"
  [ -z "$said" ] || awk -v x="$said" -v q="${QUIET_HOST:-3}" 'BEGIN { exit !(x >= q) }'
}

# quiet: with QUIET, returns once the rest of the machine keeps fewer than so many of its processors
# busy, and the host's others as few as QUIET_HOST has it, with a look every second, or once the patience
# is used up. What the last look saw goes to
# $work/busy, for the report. The measurements run in subshells, where a variable's change is lost: what
# is left of the patience is kept in a file.
quiet() {
  [ -n "${QUIET:-}" ] || return 0
  local left now a b
  left="$(cat "$work/patience" 2>/dev/null || echo "${PATIENCE:-900}")"
  while :; do
    read -r a </proc/stat; sleep 0.1; read -r b </proc/stat
    now="$(printf '%s\n%s\n' "$a" "$b" | awk -v n="$(nproc --all)" '
      { all = 0; for (i = 2; i <= NF; i++) all += $i; idle = $5 + $6 }
      NR == 1 { all1 = all; idle1 = idle }
      END { printf "%.1f", (1 - (idle - idle1) / (all - all1)) * n }')"
    awk -v x="$now" -v q="$QUIET" 'BEGIN { exit !(x < q) }' && ! host_busy && break
    [ "$left" -gt 0 ] || break
    left=$((left - 1)); sleep 1
  done
  echo "$left" >"$work/patience"
  echo "$now" >>"$work/busy"
}

# disturbed: asked right behind a measurement: whether the host's others walked into it and there is
# patience to make it again, which this counts, and takes its seconds off. One that stands has what others
# did meanwhile written to $work/host.
disturbed() {
  local left
  left="$(cat "$work/patience" 2>/dev/null || echo 0)"
  if host_busy && [ "$left" -gt 0 ]; then
    echo "$((left - seconds))" >"$work/patience"
    echo >>"$work/again"
    return 0
  fi
  [ -z "${QUIET_ASK:-}" ] || cat "$work/told" >>"$work/host"
  return 1
}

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
    disturbed || break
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
    disturbed || break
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
  width="$(taskset -c "$server_cpus" nproc)"
  echo "- Servers and the in-process runs on CPU $server_cpus ($([ "$width" = 1 ] && echo "one core" || echo "$width of them")); load generators on CPUs $client_cpus"
  echo "- Versions: HttpAsm $measured; ASP.NET Core $("$dotnet" --list-runtimes | awk '/AspNetCore.App/ {v = $2} END {print v}'); $(wrk -v 2>&1 | head -1 | awk '{print "wrk " $2}'), h2load $(h2load --version | awk '{print $2}')"
  if [ -n "${HTTPASM_BASE_LIB:-}" ]; then echo "- The base library: $base_name"; fi
  if [ -n "${HTTPASM_BASE_APP:-}" ]; then echo "- The base, HttpAsm's ASP.NET Core server with its library: $base_name"; fi
  if [ -n "${QUIET:-}" ]; then
    echo "- The machine is shared: each measurement waited until others kept fewer than $QUIET processors busy (${PATIENCE:-900} s altogether at the most). As they began, others kept busy: $(
      sort -g "$work/busy" | awk '{ v[NR] = $1 } END { printf "median %.1f, at the most %.1f", v[int((NR + 1) / 2)], v[NR] }') of $(nproc --all)"
  fi
  if [ -n "${QUIET_ASK:-}" ]; then
    echo "- It is a virtual machine, and its host was asked too: a measurement in which others kept ${QUIET_HOST:-3} of the host's processors busy was made again ($(cat "$work/again" 2>/dev/null | wc -l) were). Through those that stand they kept busy: $(
      sort -g "$work/host" | awk '$1 == "-" { unknown++; next } { v[++n] = $1 } END { printf "median %.1f, at the most %.1f", v[int((n + 1) / 2)], v[n]; if (unknown) printf ", and for %d of them nobody knows", unknown }')"
  fi
  echo "- $rounds rounds of ${seconds} s per measurement, interleaved; medians, the CPU range over the rounds, and paired ratios (round by round); DOTNET_TC_CallCountingDelayMs=0 and a warm-up"
  echo "- What each server answers to GET /:"
  echo "$answers"
  echo "- The in-process answers: minimal / = $(cat "$work/alone-minimal_.sample"); raw / = $(cat "$work/alone-raw_.sample"); minimal /json = $(cat "$work/alone-minimal_json.sample")"
  echo
  echo "| scenario | measurement | requests/s | CPU µs/request | CPU range |"
  echo "|---|---|---:|---:|---:|"
  for key in $(printf '%s\n' "${!results[@]}" | sort); do
    IFS='|' read -r scenario name <<<"$key"
    echo "| $scenario | $name | $(median 1 "${results[$key]}") | $(median 2 "${results[$key]}") | $(range 2 "${results[$key]}") |"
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
