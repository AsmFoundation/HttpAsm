#!/usr/bin/env bash
# =============================================================================
# cost.sh - what one request costs the asynchronous upstream client, the library of this tree beside those of other commits (cost.c sends the requests, tests/interop/serve.c
# answers them, over loopback). For a change to a path that every request takes: whoever needs nothing of it should not pay for it, over any protocol, on an open connection or a new one.
#
# Usage: benchmarks/upstream/cost.sh count NAME=COMMIT...    the client's own instructions a request, by valgrind's callgrind: the whole process, user space alone. Two runs of different
#                                                            length, and the difference of their totals over that of their requests, so nothing of the start or the end is in it.
#                                                            Exact and repeatable, on a busy machine too. A dash: that library cannot send such a request.
#        benchmarks/upstream/cost.sh time NAME=COMMIT...     microseconds a request, the client's CPU time and the wall's: paired rounds, the libraries in turns, the order turned from one round to
#                                                            the next. The first library is the one that the others are compared with. Needs a quiet machine. And how many connections were
#                                                            open at the end of a run.
# COMMIT is anything git knows, or "here": the tree as it lies there. A commit's library is built once (benchmarks/.build/cost, not kept by git).
#
#   ROUNDS=15          time: how many rounds
#   TOTAL=60000        time: requests of a run on open connections (a tenth of that where each is a dial)
#   CLIENT_CPU=, SERVER_CPU=   time: the CPU of the client's worker, and the server's; by default the last two that this process may use. A list (0-3,8) for rows with more workers
#   SERVER_WORKERS=1   the server's workers
#   PORT=21433         the first of two ports
#   KINDS="..."        only these rows: MODE/INFLIGHT[/close][/auth][/pin][/workers=N][/forward|/connect|/connects|/socks5], cost.c's words. The last four are ways through a proxy: of
#                      httpasm-serve's own, or of relay.c's, which serves one connection at a time - so one in flight over HTTP/1.1, and no bound over HTTP/2.
#   KINDS=proxies      (C5) the rows that say what a proxy costs: a request and a dial, each without one and then through each kind of it
# Needs Linux on x64, the .NET SDK, cc and openssl; count: valgrind.
# Exit status: 0; 1 when something did not build, start or answer as it should; 2 for a wrong call.
# =============================================================================
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$here" || exit 2
step="${1:-}"; shift || true
case "$step" in count|time) ;; *) sed -n '2,22p' "$0"; exit 2 ;; esac
[ $# -gt 0 ] || { sed -n '2,22p' "$0"; exit 2; }
work="$here/benchmarks/.build/cost"; port="${PORT:-21433}"
mkdir -p "$work"
export NuGetAudit=false
[ "${KINDS:-}" = proxies ] && KINDS="h1/1 h1/1/forward h1/1/connect h1s/1 h1s/1/connect h1s/1/connects h2c/32 h2c/32/connect h2s/32 h2s/32/connect h1/1/close h1/1/close/forward h1/1/close/connect h1/1/close/socks5 h1s/1/close h1s/1/close/connect h1s/1/close/connects"

# library NAME COMMIT: that commit's library, header and client program in $work/NAME. What was built from the same commit before is kept; "here" is built anew.
library() {
  local dir="$work/$1" commit
  if [ "$2" = here ]; then
    dotnet build src/HttpAsm -c Release -nologo -v q > "$work/$1.log" 2>&1 || { grep -m3 error "$work/$1.log"; return 1; }
    mkdir -p "$dir/include"
    cp src/HttpAsm/bin/Release/libc/linux-x64/libhttpasm.so "$dir/"; cp src/HttpAsm/include/*.h "$dir/include/"
    echo here > "$dir/commit"
  else
    commit=$(git rev-parse --verify "$2^{commit}") || return 1
    if [ "$(cat "$dir/commit" 2>/dev/null)" != "$commit" ]; then
      rm -rf "${dir:?}"; mkdir -p "$dir/tree" "$dir/include"
      git archive "$commit" src global.json Directory.Build.props LICENSE README.md | tar xf - -C "$dir/tree"
      dotnet build "$dir/tree/src/HttpAsm" -c Release -nologo -v q > "$work/$1.log" 2>&1 || { grep -m3 error "$work/$1.log"; return 1; }
      cp "$dir/tree/src/HttpAsm/bin/Release/libc/linux-x64/libhttpasm.so" "$dir/"; cp "$dir/tree/src/HttpAsm/include/"*.h "$dir/include/"
      rm -rf "${dir:?}/tree"
      echo "$commit" > "$dir/commit"
    fi
  fi
  cc -O2 -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -I "$dir/include" benchmarks/upstream/cost.c -L "$dir" -l:libhttpasm.so -Wl,-rpath,"$dir" -lpthread -o "$dir/cost"
}
names=()
library .server here || { echo "cost.sh: this tree's library does not build" >&2; exit 1; }       # (the server's: the same for all, for only the client is to differ)
for pair in "$@"; do
  case "$pair" in *?=?*) ;; *) echo "cost.sh: NAME=COMMIT, not \"$pair\"" >&2; exit 2 ;; esac
  library "${pair%%=*}" "${pair#*=}" || { echo "cost.sh: the library of ${pair#*=} does not build" >&2; exit 1; }
  names+=("${pair%%=*}")
done

ours="$work/.server"
cc -O2 -std=c11 -D_DEFAULT_SOURCE -I "$ours/include" tests/interop/serve.c -L "$ours" -l:libhttpasm.so -Wl,-rpath,"$ours" -lpthread -o "$work/serve" || exit 1
[ -f "$work/key.pem" ] || openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/key.pem" -out "$work/cert.pem" -subj /CN=localhost -days 30 2>/dev/null || exit 1
mapfile -t cpus < <(taskset -pc $$ | sed 's/.*: //' | tr ',' '\n' | awk -F- '{ for (i = $1; i <= ($2 == "" ? $1 : $2); i++) print i }')
server_cpu="${SERVER_CPU:-${cpus[-1]}}"; client_cpu="${CLIENT_CPU:-${cpus[-2]:-${cpus[-1]}}}"
taskset -c "$server_cpu" "$work/serve" --port "$port" --workers "${SERVER_WORKERS:-1}" > "$work/serve1.log" 2>&1 & one=$!
taskset -c "$server_cpu" "$work/serve" --port $((port + 1)) --workers "${SERVER_WORKERS:-1}" --cert "$work/cert.pem" --key "$work/key.pem" --h3 on --flight 4096 > "$work/serve2.log" 2>&1 & two=$!
relays=()
trap 'kill $one $two "${relays[@]}" 2>/dev/null; wait $one $two "${relays[@]}" 2>/dev/null' EXIT
for _ in $(seq 100); do grep -q listening "$work/serve1.log" && grep -q listening "$work/serve2.log" && break; sleep 0.1; done
kill -0 $one 2>/dev/null && kill -0 $two 2>/dev/null || { cat "$work/serve1.log" "$work/serve2.log" >&2; exit 1; }

# (C5) The proxies, where a row wants them: relay.c's, each a process of its own that goes to one of the two servers, on this tree's library. through[WAY,ORIGIN] is its port.
declare -A through
relay() { # WAY ORIGIN ARGUMENTS...
  local way=$1 origin=$2; shift 2
  taskset -c "$server_cpu" "$work/relay" "$@" > "$work/relay-$way-$origin.txt" 2>> "$work/errors.txt" & relays+=($!)
  for _ in $(seq 100); do [ -s "$work/relay-$way-$origin.txt" ] && break; sleep 0.1; done
  through[$way,$origin]=$(cat "$work/relay-$way-$origin.txt")
  [ -n "${through[$way,$origin]}" ] || { echo "cost.sh: no proxy" >&2; exit 1; }
}
case "${KINDS:-}" in *connect*|*socks5*)
  cc -O2 -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -I "$ours/include" benchmarks/upstream/relay.c -L "$ours" -l:libhttpasm.so -Wl,-rpath,"$ours" -lpthread -o "$work/relay" || exit 1
  for origin in "$port" $((port + 1)); do
    relay connect "$origin" http "$origin"; relay connects "$origin" http "$origin" "$work/cert.pem" "$work/key.pem"; relay socks5 "$origin" socks5 "$origin"
  done ;;
esac

# run NAME KIND TOTAL [PREFIX...]: the client of a library sends that many requests of a kind; its line (wall and CPU, microseconds a request, and connections), or a dash where the library cannot.
run() {
  local name=$1 kind=$2 total=$3 mode inflight at word more=(); shift 3
  IFS=/ read -r -a words <<< "$kind"; mode=${words[0]}; inflight=${words[1]}
  case $mode in h1|h2c) at=$port ;; *) at=$((port + 1)) ;; esac
  for word in "${words[@]:2}"; do case $word in connect|connects|socks5) more+=("$word=${through[$word,$at]}") ;; *) more+=("$word") ;; esac; done
  "$@" "$work/$name/cost" "$at" "$total" "$inflight" "$mode" "${more[@]}"
}
status=0
if [ "$step" = count ]; then
  kinds="${KINDS:-h1/1 h1/32 h1s/1 h1s/32 h2c/1 h2c/32 h2s/1 h2s/32 h3/1 h3/32 h1/32/auth h1s/32/auth h2c/32/auth h2s/32/auth h3/32/auth h1/32/pin h1/1/close h1s/1/close}"
  # count NAME KIND TOTAL: the instructions of one whole run.
  count() {
    run "$1" "$2" "$3" timeout 600 valgrind --tool=callgrind --callgrind-out-file=/dev/null > "$work/last.txt" 2>&1; local code=$?
    [ $code = 3 ] && { echo -; return; }
    [ $code = 0 ] || { echo "cost.sh: $1, $2: exit $code" >&2; tail -3 "$work/last.txt" >&2; echo failed; return; }
    grep -oP 'Collected : \K[0-9]+' "$work/last.txt"
  }
  printf '| Instructions a request |'; printf ' %s |' "${names[@]}"; echo
  printf '|---|'; printf -- '---:|%.0s' "${names[@]}"; echo
  for kind in $kinds; do
    few=1000; many=5000; case $kind in */close*) few=100; many=500 ;; esac         # (a dial over TLS is some hundred times a request)
    printf '| %s |' "$kind"
    for name in "${names[@]}"; do
      a=$(count "$name" "$kind" $few); b=$(count "$name" "$kind" $many)
      case "$a$b" in *failed*) printf ' failed |'; status=1 ;; *-*) printf ' - |' ;; *) printf ' %s |' $(( (b - a) / (many - few) )) ;; esac
    done
    echo
  done
else
  kinds="${KINDS:-h1/32 h1s/32 h2c/32 h3/32 h1/32/auth h2c/32/auth h3/32/auth h1/8/close}"
  total="${TOTAL:-60000}"; rows="$work/rows.txt"; : > "$rows"
  echo "client on CPU $client_cpu, server on CPU $server_cpu; $(uptime)"
  for ((r = 0; r < ${ROUNDS:-15}; r++)); do
    order=("${names[@]:$((r % ${#names[@]}))}" "${names[@]:0:$((r % ${#names[@]}))}")                     # (each library is the first one in its turn)
    for kind in $kinds; do
      n=$total; case $kind in */close*) n=$((total / 10)) ;; esac
      for name in "${order[@]}"; do echo "$r $kind $name $(run "$name" "$kind" "$n" taskset -c "$client_cpu" 2>> "$work/errors.txt" || echo failed)" >> "$rows"; done
    done
  done
  python3 - "$rows" "${names[@]}" <<'PY' || status=1
"""Medians, and each library against the first one round by round: the ratio's median, its lowest and its highest."""
import statistics
import sys

names = sys.argv[2:]
runs, bad = {}, 0
for line in open(sys.argv[1]):
    r, kind, name, *rest = line.split()
    if len(rest) != 3:
        bad += 1
        continue
    runs.setdefault(kind, {})[int(r), name] = float(rest[0]), float(rest[1]), int(rest[2])
for which, title in ((1, "CPU"), (0, "Wall")):
    print(f"\n| {title} time a request, us | " + " | ".join(names) + " | " + " | ".join(f"{n} over {names[0]}" for n in names[1:]) + " |")
    print("|---|" + "---:|" * (2 * len(names) - 1))
    for kind, each in runs.items():
        rounds = sorted({r for r, _ in each})
        cells = [f"{statistics.median(each[r, n][which] for r in rounds if (r, n) in each):.3f}" if any((r, n) in each for r in rounds) else "-" for n in names]
        for n in names[1:]:
            pairs = [each[r, n][which] / each[r, names[0]][which] for r in rounds if (r, n) in each and (r, names[0]) in each]
            cells.append(f"{statistics.median(pairs):.3f} ({min(pairs):.3f} to {max(pairs):.3f})" if pairs else "-")
        print(f"| {kind} | " + " | ".join(cells) + " |")
print("\n| Connections open at the end, median (range) | " + " | ".join(names) + " |")
print("|---|" + "---:|" * len(names))
for kind, each in runs.items():
    counts = [[v[2] for (_, n), v in each.items() if n == name] for name in names]
    print(f"| {kind} | " + " | ".join(f"{statistics.median(c):g} ({min(c)} to {max(c)})" if c else "-" for c in counts) + " |")
if bad:
    print(f"{bad} runs failed", file=sys.stderr)
    sys.exit(1)
PY
fi
exit $status
