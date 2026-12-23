#!/usr/bin/env bash
# =============================================================================
# leaks.sh COMMAND [ARG...] - runs a command with tests/native/leaks.c preloaded, and says which blocks libhttpasm.so asked for
# and nobody freed by the end: how many, how many octets, and the function that asked for them.
#
#   bash tests/native/leaks.sh dotnet HttpAsm.Tests.dll -class HttpAsm.Tests.ServerTests
#
# HTTPASM_LEAKS_OVER names an allocator to preload behind the tracker: tests/run-linux.sh's run_heap gives glibc's checked one, so
# that one run looks for leaks, double frees and stray pointers alike.
#
# What it finds is not always the library's fault: a server, client or upstream the command never destroyed, or a deferred
# exchange it never answered, keeps its memory rightly. The test suite leaves none.
#
# Exit status: the command's when that is not 0; else 1 when anything was left, or when no process of the command loaded
# libhttpasm.so (nothing was followed then, and a clean answer would mean nothing); else 0. Needs cc, nm and python3.
# =============================================================================
set -uo pipefail

[ $# -gt 0 ] || { echo "usage: leaks.sh COMMAND [ARG...]" >&2; exit 2; }
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT
cc -O2 -std=c11 -Wall -Wextra -Werror -fPIC -shared -o "$work/leaks.so" "$here/leaks.c" -ldl -lpthread || exit 2

status=0
env LD_PRELOAD="$work/leaks.so${HTTPASM_LEAKS_OVER:+:$HTTPASM_LEAKS_OVER}" HTTPASM_LEAKS="$work/left" "$@" || status=$?
if ! ls "$work"/left.* > /dev/null 2>&1; then
  # (a process that died by a signal writes no report: its status says so already)
  echo "leaks.sh: no process of the command ended with libhttpasm.so loaded: nothing was followed" >&2
  [ $status -eq 0 ] && status=1
  exit $status
fi
python3 - "$work"/left.* << 'PY' || { [ $status -eq 0 ] && status=1; }
"""Each process's report, its places named by the library's own symbols (the hidden ones too)."""
import bisect
import subprocess
import sys

names, left = {}, 0
for path in sys.argv[1:]:
    lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
    library = lines[0].removeprefix("library ")
    for line in lines[1:]:
        left += 1
        count, octets, place = line.split(" ", 2)
        if "+0x" in place:
            if library not in names:
                table = subprocess.run(["nm", library], capture_output=True, text=True).stdout.splitlines()
                names[library] = sorted((int(p[0], 16), p[2]) for p in map(str.split, table) if len(p) == 3 and p[1] in "tT")
            at = int(place.split("+")[1], 16)
            i = bisect.bisect_right([n[0] for n in names[library]], at) - 1
            if i >= 0:
                place = f"{names[library][i][1]} + {at - names[library][i][0]:#x} ({place})"
        print(f"leaks.sh: {count} blocks of {octets} octets in all were never freed, asked for at {place}", file=sys.stderr)
sys.exit(1 if left else 0)
PY
exit $status
