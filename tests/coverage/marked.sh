#!/usr/bin/env bash
# =============================================================================
# marked.sh CONFIGURATION - whether a build of the Coverage or the Fuzz configuration marked every source of the library.
#
# instrument.cs stands in for NASM in both. What is not HttpAsm's own it passes on as it is, for the SDK assembles stubs of its own too. If it takes a source of
# ours for one of those, the build succeeds all the same: the coverage gate judges a library without those marks, and the fuzzers have nothing to steer by there.
# AsmFoundation.Sdk 0.4.0 began to name a source from its project's folder, which no longer said whose it was, so every source passed for a stub (2026-12-28):
# the coverage build failed at its link, for want of a single mark, and the fuzzers ran blind without a word.
#
# Usage: tests/coverage/marked.sh Coverage|Fuzz     (tests/coverage/run.sh and tests/fuzz/run.sh, behind their builds)
# Exit status: 0; 1 with the sources that have no map; 2 for a wrong call.
# =============================================================================
set -uo pipefail
export LC_ALL=C             # (comm compares by octets, and so must sort)

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
case "${1:-}" in Coverage|Fuzz) ;; *) sed -n '2,13p' "$0"; exit 2 ;; esac

# A map's first line names its source, by the whole path that the build knew it by.
missing="$(comm -23 \
  <(cd "$here" && find src/HttpAsm.Core src/HttpAsm -name '*.asm' -not -path '*/obj/*' -not -path '*/bin/*' | sort) \
  <(find "$here/src/HttpAsm.Core/obj/$1" "$here/src/HttpAsm/obj/$1" -name '*.covmap' -exec head -qn 1 {} + 2> /dev/null | cut -f2 | sed 's#.*/src/#src/#' | sort))"
[ -z "$missing" ] && exit 0
echo "marked.sh: $(wc -l <<< "$missing") sources have no marks in the $1 build:" >&2
head -n 20 <<< "$missing" >&2
exit 1
