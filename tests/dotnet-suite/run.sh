#!/usr/bin/env bash
# =============================================================================
# run.sh - .NET's own tests of its HttpClient handlers, run against HttpAsmHandler, and beside them the same tests with .NET's own handler: whatever .NET's passes and ours does not is either a defect or a
# difference that somebody decided on, and verdicts.tsv has the reason of each (compare.py reads it).
#
# .NET's team keeps these tests in a shared folder so that they can run against more than one handler: its SocketsHttpHandler, WinHTTP's, the phones'. They are compiled here as they are, out of a clone at
# the tag of the runtime they run on (v10.0.16); no file of .NET's is in this repository. Shims.cs says how HttpAsmHandler comes under .NET's names, and what a shim may do; Certificates.cs has the
# certificates that the tests' servers show.
#
# Usage (on Linux, from anywhere): tests/dotnet-suite/run.sh [PATTERN]        PATTERN: an egrep pattern of the classes to run; default: every one
# Environment: RUNTIME, the clone (default: refs/dotnet in this repository's root, cloned there when it is not); HANDLERS (default "dotnet httpasm"); JOBS, classes at a time (default: half the CPUs);
#   STALL, how many seconds one test may take before it counts as hung (default 75: .NET's own wait 60 for what must happen); DOTNET (default: dotnet); SKIP_BUILD=1; HTTPASM_SUITE_ENGINE=blocking and HTTPASM_SUITE_WORKERS=N (Shims.cs); LD_LIBRARY_PATH with a libmsquic.so.2 for the
#   tests over HTTP/3, whose servers are .NET's: without one .NET skips them.
# Output: results/HANDLER/CLASS.log beside this file (git ignores them), and compare.py's report on standard output.
# Exit status: 0 when every difference has its reason, 1 when one has not, 2 for what kept the tests from running.
#
# Every class has a process of its own: a test that hangs keeps no other class waiting. It is noted as hung, and the class goes on in a new process with the methods that have not been run (a test of many cases that hung in
# one of them loses those behind it).
# Not run: what .NET itself leaves out on Linux (tests of other platforms, those with an open issue); its "outer loop", which needs .NET's servers on the Internet (tests/interop/sites.cs asks other people's); and .NET's own
# telemetry (LEAVE_OUT, an egrep pattern of classes: "Metrics|Diagnostics|Telemetry"), which HttpAsmHandler has none of before C6: each of those tests would wait its minute for a measurement that nobody takes.
# =============================================================================
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; root="$(cd "$here/../.." && pwd)"
tag=v10.0.16
runtime="${RUNTIME:-$root/refs/dotnet}"
handlers="${HANDLERS:-dotnet httpasm}"
jobs="${JOBS:-$(( ($(nproc) + 1) / 2 ))}"
export STALL="${STALL:-75}" DOTNET="${DOTNET:-dotnet}"
pattern="${1:-.}"
leave_out="${LEAVE_OUT:-Metrics|Diagnostics|Telemetry}"

# The clone: a sparse one of the folders that the project files name (some 100 MB with its history left out).
if [ ! -f "$runtime/src/libraries/Common/tests/TestUtilities/TestUtilities.csproj" ]; then
  if [ ! -d "$runtime/.git" ]; then
    git clone -q --depth 1 --branch "$tag" --filter=blob:none --sparse https://github.com/dotnet/runtime "$runtime" || exit 2
  fi
  git -C "$runtime" sparse-checkout add src/libraries/Common/src src/libraries/Common/tests src/libraries/System.Net.Http/tests || exit 2
fi
[ "$(git -C "$runtime" describe --tags 2>/dev/null)" = "$tag" ] || { echo "run.sh: $runtime is not at $tag" >&2; exit 2; }

if [ -z "${SKIP_BUILD:-}" ]; then
  for handler in $handlers; do
    "$DOTNET" build "$here/HttpAsm.DotNetSuite.csproj" -c Release -p:HandlerUnderTest="$handler" -p:Runtime="$runtime/" -v q --nologo > "$here/build-$handler.log" 2>&1 \
      || { grep -E 'error' "$here/build-$handler.log" | sort -u | head -30; echo "run.sh: the build over $handler's handler failed" >&2; exit 2; }
  done
fi
console="$(ls "${NUGET_PACKAGES:-$HOME/.nuget/packages}"/microsoft.dotnet.xunitconsolerunner/*/tools/net/xunit.console.dll 2>/dev/null | tail -1)"
[ -n "$console" ] || { echo "run.sh: xunit's console runner is not among the packages" >&2; exit 2; }
export here console

# one HANDLER CLASS: the class in a process of its own, and in another one from behind each test that hung, forty times at the most.
one() {
  local handler="$1" class="$2" bin="$here/bin/$1/HttpAsm.DotNetSuite.$1" log="$here/results/$1/$2.log" leave=() round hung process method
  : > "$log"
  for round in $(seq 1 40); do
    ( cd "$here/bin/$handler" && exec "$DOTNET" exec --runtimeconfig "$bin.runtimeconfig.json" --depsfile "$bin.deps.json" "$console" "$bin.dll" -class "$class" -nologo -nocolor -verbose -parallel none \
        -notrait category=OuterLoop -notrait category=failing -notrait category=nonnetcoreapptests -notrait category=nonlinuxtests "${leave[@]}" ) > "$log.$round" 2>&1 &
    process=$!; hung=
    # The console writes a line when a test begins and one when it ends: a log that stays as it is has a test in it that does not end.
    while kill -0 $process 2>/dev/null; do
      sleep 1
      if [ $(( $(date +%s) - $(stat -c %Y "$log.$round") )) -gt "$STALL" ]; then hung=1; pkill -KILL -P $process 2>/dev/null; kill -KILL $process 2>/dev/null; break; fi
    done
    wait $process 2>/dev/null
    cat "$log.$round" >> "$log"
    if [ -z "$hung" ]; then
      # (a process that died has said no summary)
      grep -q 'TEST EXECUTION SUMMARY' "$log.$round" || echo "[DIED] $class, its process in the test: $(python3 -X utf8 "$here/compare.py" hung "$log.$round")" >> "$log"
      rm -f "$log.$round"; return
    fi
    hung="$(python3 -X utf8 "$here/compare.py" hung "$log.$round")"
    if [ -z "$hung" ]; then echo "[STUCK] $class said nothing for $STALL s outside of any test" >> "$log"; rm -f "$log.$round"; return; fi
    echo "[HUNG] $hung" >> "$log"
    while read -r method; do leave+=(-nomethod "$method"); done < <(python3 -X utf8 "$here/compare.py" methods "$log.$round")
    rm -f "$log.$round"
  done
  echo "[GAVE UP] $class: forty tests hung" >> "$log"
}
export -f one

for handler in $handlers; do
  mkdir -p "$here/results/$handler"
  "$DOTNET" "$here/bin/$handler/HttpAsm.DotNetSuite.$handler.dll" > "$here/results/$handler.classes" || exit 2
  cut -f1 "$here/results/$handler.classes" | grep -E "$pattern" | grep -vE "$leave_out" | while read -r class; do rm -f "$here/results/$handler/$class.log"; echo "$class"; done \
    | xargs -P "$jobs" -I{} bash -c "one $handler '{}'"
done
python3 -X utf8 "$here/compare.py" report "$here/results" "$here/verdicts.tsv" $handlers
