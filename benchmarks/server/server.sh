#!/usr/bin/env bash
# =============================================================================
# server.sh - what the server costs: the memory of a connection, the cycles of a request, those of an answer that another thread gives, and the time that requests take; this tree's library beside those of other
# commits. For a change to what every connection has or every request takes.
#
# Usage: benchmarks/server/server.sh memory NAME=COMMIT...                              KiB of resident memory for one connection: idle, after a large answer, and with a client that does not read (memory.py)
#        benchmarks/server/server.sh cycles NAME=COMMIT NAME=COMMIT [SCENARIO...]       cycles, instructions and system calls a request, in paired turns (cycles.py, which says what a scenario is; h3v-128 is a
#                                                                                       whole visit over HTTP/3)
#        benchmarks/server/server.sh answers NAME=COMMIT NAME=COMMIT [SCENARIO...]      the same where another thread than the worker gives every answer (ringserve.c)
#        benchmarks/server/server.sh latency NAME=COMMIT... [LOAD...]                   how long requests take that come at a rate of their own, to handlers that are quick, slow or both (latency.py, which says what
#                                                                                       a load is; workserve.c, openload.c)
# COMMIT is anything git knows, or "here": the tree as it lies there. A commit's library is built once (benchmarks/.build/server, not kept by git); the programs are this tree's, built against each library with
# that library's own header.
#
#   OPTIONS="..."   more for the Python program, e.g. OPTIONS="--connections 1000" or OPTIONS="--states idle"
# memory says the same on a busy machine; the others wait for quiet moments, ten minutes altogether at the most, and say how quiet it was. latency needs two processors that nobody else gets, of two cores.
# Needs Linux on x64, git, the .NET SDK, cc, python3 and openssl; cycles and answers: h2load, and perf as root.
# Exit status: 0; 1 when something did not build, start or answer as it should; 2 for a wrong call.
# =============================================================================
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$here" || exit 2
usage() { sed -n '2,20p' "$0"; exit 2; }
step="${1:-}"; shift || usage
case "$step" in memory|cycles|answers|latency) ;; *) usage ;; esac
work="$here/benchmarks/.build/server"
mkdir -p "$work"
export NuGetAudit=false

# library COMMIT: that commit's library and header, and the four programs against it, in a folder that is named by the commit (so what a run that goes on beside this one uses is never exchanged under it), which it
# leaves in $dir. What was built from the same commit before is kept; "here" is built anew. Returns 1, with the build's first errors printed, when it does not build.
library() {
  local commit
  if [ "$1" = here ]; then
    dir="$work/here"
    dotnet build src/HttpAsm -c Release -nologo -v q > "$work/build.log" 2>&1 || { grep -m3 error "$work/build.log"; return 1; }
    mkdir -p "$dir/include"
    cp src/HttpAsm/bin/Release/libc/linux-x64/libhttpasm.so "$dir/"; cp src/HttpAsm/include/*.h "$dir/include/"
  else
    commit=$(git rev-parse --verify "$1^{commit}") || return 1
    dir="$work/${commit:0:12}"
    if [ ! -e "$dir/libhttpasm.so" ]; then
      rm -rf "${dir:?}"; mkdir -p "$dir/tree" "$dir/include"
      git archive "$commit" src global.json Directory.Build.props LICENSE README.md | tar xf - -C "$dir/tree"
      dotnet build "$dir/tree/src/HttpAsm" -c Release -nologo -v q > "$work/build.log" 2>&1 || { grep -m3 error "$work/build.log"; return 1; }
      cp "$dir/tree/src/HttpAsm/include/"*.h "$dir/include/"; cp "$dir/tree/src/HttpAsm/bin/Release/libc/linux-x64/libhttpasm.so" "$dir/"
      rm -rf "${dir:?}/tree"
    fi
  fi
  program tests/interop/serve.c serve "$dir" && program benchmarks/server/ringserve.c ringserve "$dir" && program benchmarks/server/h3client.c h3client "$dir" && program benchmarks/server/workserve.c workserve "$dir"
}

# program SOURCE NAME DIR: one C program of this tree against the library and the header in DIR.
program() {
  cc -O2 -std=c11 -D_DEFAULT_SOURCE -I "$3/include" -I tests/native "$1" -L "$3" -l:libhttpasm.so -Wl,-rpath,"$3" -lpthread -o "$3/$2"
}

case "$step" in answers) served=ringserve ;; latency) served=workserve ;; *) served=serve ;; esac
servers=()
while [[ "${1:-}" == *?=?* ]]; do
  library "${1#*=}" || { echo "server.sh: the library of ${1#*=} does not build" >&2; exit 1; }
  servers+=("${1%%=*}=$dir/$served")
  shift
done
[ "${#servers[@]}" -gt 0 ] || usage

# What the figures belong to, for whoever files them: the machine, and each name's commit.
echo "- $(lscpu | awk -F: '/^ *Model name/ {gsub(/^ +/, "", $2); print $2}'), $(nproc) processors, kernel $(uname -r); $(uptime | sed 's/^ *//')"
for each in "${servers[@]}"; do
  commit="$(basename "$(dirname "${each#*=}")")"
  [ "$commit" = here ] && commit="$(git -c core.autocrlf=input describe --always --dirty)"
  echo "- ${each%%=*}: $commit"
done
echo
# shellcheck disable=SC2086 # OPTIONS are words on purpose
case "$step" in
  memory) [ $# -eq 0 ] || usage; python3 benchmarks/server/memory.py --h3client "$dir/h3client" ${OPTIONS:-} "${servers[@]}" ;;    # (the last library's, for all of them: the clients are not measured)
  cycles) [ "${#servers[@]}" -eq 2 ] || usage; [ $# -gt 0 ] || set -- h1-128 h1p-128 h2-128 h2s-128 h1-128-tls h2-128-tls h1-65536 h2-1048576; python3 benchmarks/server/cycles.py --h3client "$dir/h3client" ${OPTIONS:-} "${servers[@]}" "$@" ;;
  answers) [ "${#servers[@]}" -eq 2 ] || usage; [ $# -gt 0 ] || set -- h1-128 h1p-128 h2-128 h2s-128; python3 benchmarks/server/cycles.py --taker ${OPTIONS:-} "${servers[@]}" "$@" ;;
  latency)
    # (rates that keep one processor of a Xeon E5-2690 v2 busy for a quarter to nine tenths; another machine wants others)
    [ $# -gt 0 ] || set -- 0@20000 0@50000 0@65000 10@28000 20@20000 50@7500 0+1000:10@20000 0+5000:10@6000 0+2000:100@2500
    cc -O2 -std=c11 -D_DEFAULT_SOURCE benchmarks/server/openload.c -lm -o "$work/openload" || exit 1
    python3 benchmarks/server/latency.py --client "$work/openload" ${OPTIONS:-} "${servers[@]}" "$@" ;;
esac
