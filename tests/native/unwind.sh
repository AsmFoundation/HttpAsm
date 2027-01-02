#!/usr/bin/env bash
# =============================================================================
# unwind.sh - whether a debugger can walk the stack out of every instruction of libhttpasm.so: some of this folder's programs under the judge (tests/native/unwind.c), which steps through the library in them.
#
# These come to the most instructions in the least time. Where src/HttpAsm/debug.cs reads a stack wrongly, that is in a few lines which leave the usual way, so the judge has to come to many places rather than often to one,
# and how many it came to is counted over all of them: a run that saw little proves little, and fails. What it does not come to is code for other processors than this one, and ways that only a fault or a rare message takes;
# there debug.cs is alone with its own check, which needs all ways to an instruction to agree.
#
# What the programs say of themselves counts for nothing here. The library is a thousand times slower under the judge, and some of them have clocks; without it they have run before this.
#
# Usage: tests/native/unwind.sh BIN [SECONDS]
#   BIN       where tests/native/build.sh put the programs, and unwind.so
#   SECONDS   how long each of them has, 45 unless said; four run at a time. tiers, which has one routine after the other, has twice as long beside them
# Exit status: 0; 1 where a stack was not as it should be, a program showed nothing, or all of them together came to fewer than LEAST different instructions.
# =============================================================================
set -uo pipefail

bin="$(cd "${1:?unwind.sh: where are the programs?}" && pwd)"
seconds="${2:-45}"
LEAST=120000
[ -f "$bin/unwind.so" ] || { echo "unwind.sh: $bin/unwind.so is missing: tests/native/build.sh makes it, for a library that has a table" >&2; exit 1; }
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT

# judged SECONDS PROGRAM [ARGUMENTS]: runs it under the judge, and leaves in $work/<its name>.failed why it cannot be passed, where that is so. What a child process of its came to counts as its own.
judged() {
  local seconds="$1" name="$2" out code=0
  shift 2
  out="$work/$name"
  # (twice the time and half a minute: one that hangs for all that is ended by a signal, which is a failure)
  UNWIND_SECONDS="$seconds" UNWIND_SEEN="$work/seen" LD_PRELOAD="$bin/unwind.so" timeout $((2 * seconds + 30)) "$bin/$name" "$@" > "$out" 2>&1 || code=$?
  # A line of the judge's may stand behind half a one of the program's.
  grep -aoE 'unwind: [0-9]+ instructions .*' "$out" > "$out.said"
  grep -aoE 'unwind: before .*' "$out" | head -5 > "$out.failed"
  if [ "$code" -ge 97 ]; then
    { echo "exit status $code"; grep -aoE 'unwind: .*' "$out" | grep -v ' instructions ' | tail -3; } >> "$out.failed"
  elif ! grep -qE 'unwind: [1-9]' "$out.said"; then
    { echo "no instruction of the library's was looked at (exit status $code)"; tail -c 600 "$out"; } >> "$out.failed"
  fi
  [ -s "$out.failed" ] || rm -f "$out.failed"
}
export -f judged
export work bin

{ echo "$((2 * seconds)) tiers"; for program in 'faults sites' stack registers leftovers cuts fallback relay; do echo "$seconds $program"; done; } | xargs -P 4 -I{} bash -c 'judged {}'

status=0
for failed in "$work"/*.failed; do
  [ -f "$failed" ] || continue
  status=1
  echo "unwind.sh: $(basename "$failed" .failed):" >&2
  cut -c1-400 "$failed" >&2
done
stepped="$(cat "$work"/*.said | awk '{ n += $2 } END { printf "%d", n }')"
different=0
[ -f "$work/seen" ] && different="$(tr -dc '\001' < "$work/seen" | wc -c)"
echo "unwind.sh: $stepped instructions of the library's stepped through, $different different ones: $([ "$status" = 0 ] && echo "from each the stack was walked as it should be" || echo "NOT every stack was as it should be")"
if [ "$different" -lt "$LEAST" ]; then
  echo "unwind.sh: $different different instructions, and a run that proves something comes to $LEAST at least: more SECONDS, or a program that steps through less than it did" >&2
  status=1
fi
exit "$status"
