#!/usr/bin/env bash
# =============================================================================
# run.sh - .NET's own tests of its HttpClient handlers, run against HttpAsmHandler, and beside them the same tests with .NET's own handler: whatever .NET's passes and ours does not is either a defect or a
# difference that somebody decided on, and verdicts.tsv has the reason of each (compare.py reads it).
#
# .NET's team keeps these tests in a shared folder so that they can run against more than one handler: its SocketsHttpHandler, WinHTTP's, the phones'. They are compiled here as they are, out of a clone at
# the tag of the runtime they run on (v10.0.16); no file of .NET's is in this repository. Shims.cs says how HttpAsmHandler comes under .NET's names, and what a shim may do; Certificates.cs has the
# certificates that the tests' servers show; Heard.cs notes which exceptions the tests were given.
#
# Usage (on Linux, from anywhere): tests/dotnet-suite/run.sh [PATTERN]        PATTERN: an egrep pattern of the classes to run; default: every one
# Environment: RUNTIME, the clone (default: refs/dotnet in this repository's root, cloned there when it is not); JOBS, classes at a time (default: half the CPUs); STALL, how many seconds one test may take before it counts as
#   hung (default 75: .NET's own wait 60 for what must happen); METHOD, methods' names, a * in them for anything, with blanks between, to run those alone; VERSIONS, the versions of HTTP whose classes run
#   ("1.1 -", "2.0", "3.0"; "-" stands for a class that asks for none; default: all); DOTNET (default: dotnet); SKIP_BUILD=1; LD_LIBRARY_PATH with a libmsquic.so.2 for the tests over HTTP/3, whose servers are .NET's: without one
#   .NET skips them;
#   HANDLERS (default "dotnet httpasm"), what runs, one after the other: dotnet, .NET's own handler, the control; httpasm, ours with one worker, as the tests' servers want it that take one connection; httpasm-N, ours with N
#   workers, for what shows only when requests and connections are spread; httpasm-uring and httpasm-uring-N, the same on io_uring; httpasm-blocking, ours over the blocking engine, for which the classes are left out that it cannot pass (BLOCKING_OUT); httpasm-broken,
#   none at all, for every request fails (Shims.cs, Broken): what passes over it proves nothing by itself (compare.py, vacuous). Without dotnet among them ours is held to the control's last results, and where there are none, to
#   control.tsv, which has what .NET's handler passes (compare.py says how it is made);
#   AGAIN=N (default 0): what fails without a reason is run up to N times more, alone, over the handler and over .NET's own, and is a fault only where it fails again and .NET's never does: a few of these tests fail now and
#   then by themselves, on a busy machine above all, and CI must not be red for them;
#   LOOP (default "inner outer"), .NET's two sorts of tests: the inner loop is what its team runs at every change, the outer one what waits for seconds or asks a server on the Internet. That server is .NET's own and runs here,
#   beside the tests (server/); the few that ask other people's are left out (INTERNET).
# Output: results/HANDLER/CLASS.log and CLASS.outer.log beside this file (git ignores them), and compare.py's report on standard output, about the classes that PATTERN fits.
# Exit status: 0 when every difference has its reason (with AGAIN: or is no fault), 1 when one has not, 2 for what kept the tests from running.
#
# Every class has a process of its own: a test that hangs keeps no other class waiting. It is noted as hung, and the class goes on in a new process with the methods that have not been run (a test of many cases that hung in
# one of them loses those behind it).
# Not run: what .NET itself leaves out on Linux (tests of other platforms, those with an open issue), and .NET's own telemetry (LEAVE_OUT, an egrep pattern of classes), which HttpAsmHandler has none of before C6: each of
# those tests would wait its minute for a measurement that nobody takes.
# =============================================================================
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; root="$(cd "$here/../.." && pwd)"
tag=v10.0.16; commit=e90aefe1c96f1632dd6892fb72fc179ef60d64a6      # (a tag can be moved, a commit cannot)
runtime="${RUNTIME:-$root/refs/dotnet}"
handlers="${HANDLERS:-dotnet httpasm}"
loops="${LOOP:-inner outer}"
jobs="${JOBS:-$(( ($(nproc) + 1) / 2 ))}"
export STALL="${STALL:-75}" DOTNET="${DOTNET:-dotnet}" METHOD="${METHOD:-}"
pattern="${1:-.}"
leave_out="${LEAVE_OUT:-Metrics|Diagnostics|Telemetry}"

# The classes whose tests hand their handler a connection of their own, by a callback or through a proxy, or look at an answer before it is whole: the blocking engine goes through no proxy (Relay.cs is one) and hands an answer
# over once it has it all, so each of them would only wait for its minute to pass. (HTTP/2's and HTTP/3's classes are left out by the version that they ask for.)
blocking_out="${BLOCKING_OUT:-StreamConformance|ZeroByteRead|ConnectCallback|PlaintextStreamFilter|Socks|_Proxy_|DefaultProxy|Connect_Test|ConnectionUpgrade}"

# The outer loop's tests that ask hosts of other people's: the methods, as xunit's console wants them.
export INTERNET="*.Public_Interop_* *.GetAsync_UnicodeHostName_* *.GetAsync_SupportedSSLVersion_Succeeds *.GetAsync_UnsupportedSSLVersion_Throws *.NoCallback_RevokedCertificate_* *.GetAsync_SetAutomaticDecompression_ContentDecompressed_Deflate *_SelectedSites_Test.*"

# way HANDLER: which build a handler's name stands for, in $build, and what Shims.cs is to hear of the rest of it.
way() {
  build="${1%%-*}"; unset HTTPASM_SUITE_ENGINE HTTPASM_SUITE_WORKERS HTTPASM_SUITE_IO
  case "$1" in
    dotnet|httpasm) ;;
    httpasm-blocking) export HTTPASM_SUITE_ENGINE=blocking ;;
    httpasm-broken) export HTTPASM_SUITE_ENGINE=broken ;;
    *) [[ "$1" =~ ^httpasm(-uring)?(-([1-9][0-9]*))?$ ]] || { echo "run.sh: no handler is called $1: dotnet, httpasm, httpasm-N, httpasm-uring, httpasm-uring-N, httpasm-blocking or httpasm-broken" >&2; return 2; }
       [ -z "${BASH_REMATCH[1]}" ] || export HTTPASM_SUITE_IO=uring
       [ -z "${BASH_REMATCH[3]}" ] || export HTTPASM_SUITE_WORKERS="${BASH_REMATCH[3]}" ;;
  esac
}
builds=
for handler in $handlers; do way "$handler" || exit 2; [[ " $builds " == *" $build "* ]] || builds="$builds $build"; done

# The clone: a sparse one of the folders that the project files name (some 100 MB with its history left out).
if [ ! -f "$runtime/src/libraries/Common/tests/TestUtilities/TestUtilities.csproj" ]; then
  if [ ! -d "$runtime/.git" ]; then
    git clone -q --depth 1 --branch "$tag" --filter=blob:none --sparse https://github.com/dotnet/runtime "$runtime" || exit 2
  fi
  git -C "$runtime" sparse-checkout add src/libraries/Common/src src/libraries/Common/tests src/libraries/System.Net.Http/tests || exit 2
fi
[ "$(git -C "$runtime" rev-parse HEAD 2>/dev/null)" = "$commit" ] || { echo "run.sh: $runtime is not at $tag, $commit" >&2; exit 2; }

# compile NAME PROJECT [PROPERTY]...: a build whose errors are said; the rest of what it says is in build-NAME.log.
compile() {
  local name="$1" project="$2"; shift 2
  "$DOTNET" build "$here/$project" -c Release -p:Runtime="$runtime/" "$@" -v q --nologo > "$here/build-$name.log" 2>&1 \
    || { grep -E 'error' "$here/build-$name.log" | sort -u | head -30; echo "run.sh: the build of $name failed" >&2; exit 2; }
}
if [ -z "${SKIP_BUILD:-}" ]; then
  for build in $builds; do compile "$build" HttpAsm.DotNetSuite.csproj -p:HandlerUnderTest="$build"; done
  [[ "$loops" != *outer* ]] || compile server server/EchoServer.csproj
fi
console="$(ls "${NUGET_PACKAGES:-$HOME/.nuget/packages}"/microsoft.dotnet.xunitconsolerunner/*/tools/net/xunit.console.dll 2>/dev/null | tail -1)"
[ -n "$console" ] || { echo "run.sh: xunit's console runner is not among the packages" >&2; exit 2; }
export here console

# The server beside the tests, for the outer loop: a root for its certificate and theirs, and then the addresses that it writes down once it listens.
if [[ "$loops" == *outer* ]]; then
  beside="$(mktemp -d)"; trap 'kill "${server:-}" 2>/dev/null; rm -rf "${beside:?}"' EXIT
  mkdir -p "$here/results"
  export HTTPASM_SUITE_ROOT="$beside/root.pfx"
  "$DOTNET" "$here/bin/$build/HttpAsm.DotNetSuite.$build.dll" root "$HTTPASM_SUITE_ROOT" || exit 2
  "$DOTNET" "$here/bin/server/HttpAsm.DotNetSuite.Server.dll" "$beside/addresses" > "$here/results/server.log" 2>&1 &
  server=$!
  for _ in $(seq 1 600); do [ -f "$beside/addresses" ] && break; kill -0 "$server" 2>/dev/null || break; sleep 0.1; done
  [ -f "$beside/addresses" ] || { echo "run.sh: the server beside the tests did not start:" >&2; tail -20 "$here/results/server.log" >&2; exit 2; }
  . "$beside/addresses"
fi

# one HANDLER BUILD LOOP CLASS: the class in a process of its own, and in another one from behind each test that hung, forty times at the most.
one() {
  local folder="$here/bin/$2" class="$4" log="$here/results/$1/$4.log" which=(-notrait category=OuterLoop) leave=() round hung process method
  local bin="$folder/HttpAsm.DotNetSuite.$2"
  # (servers.py: the tests of these classes count the WINDOW_UPDATEs that the servers pass over else)
  case "$class" in *Http2FlowControl*|*Http2KeepAlivePing*) export HTTPASM_SUITE_WINDOWS=seen ;; *) unset HTTPASM_SUITE_WINDOWS ;; esac
  # (without globbing: the names have a * in them)
  set -f
  if [ "$3" = outer ]; then
    log="${log%.log}.outer.log"; which=(-trait category=OuterLoop)
    for method in $INTERNET; do leave+=(-nomethod "$method"); done
  fi
  # (The console runs what fits any of -class and -method: a class' name and one of its methods would be the whole class.)
  if [ -z "$METHOD" ]; then which+=(-class "$class"); else for method in $METHOD; do which+=(-method "$class.${method##*.}"); done; fi
  set +f
  echo "[SERVERS] ${DOTNET_TEST_HTTPHOST:-} ${DOTNET_TEST_SECUREHTTPHOST:-} ${DOTNET_TEST_HTTP2HOST:-}" > "$log"
  for round in $(seq 1 40); do
    ( cd "$folder" && exec "$DOTNET" exec --runtimeconfig "$bin.runtimeconfig.json" --depsfile "$bin.deps.json" "$console" "$bin.dll" -nologo -nocolor -verbose -parallel none \
        "${which[@]}" -notrait category=failing -notrait category=nonnetcoreapptests -notrait category=nonlinuxtests "${leave[@]}" ) > "$log.$round" 2>&1 &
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

# retry HANDLER BUILD TIMES LINE: the methods of one log again, TIMES times or until each of them has failed once more, which settles it (a test that hangs would take its minute each time); LINE is the log's name, a tab and
# their names (compare.py, open). The logs go into HANDLER.again1, HANDLER.again2 and so on.
retry() {
  local log="${4%%$'\t'*}" methods="${4#*$'\t'}" loop=inner try
  [[ "$log" != *.outer ]] || loop=outer
  for try in $(seq 1 "$3"); do
    mkdir -p "$here/results/$1.again$try"
    METHOD="$methods" one "$1.again$try" "$2" "$loop" "${log%.outer}"
    ! python3 -X utf8 "$here/compare.py" failed "$here/results/$1.again$try/$log.log" $methods || break
  done
}
export -f one retry

for handler in $handlers; do
  way "$handler" || exit 2
  mkdir -p "$here/results/$handler"
  "$DOTNET" "$here/bin/$build/HttpAsm.DotNetSuite.$build.dll" > "$here/results/$handler.classes" || exit 2
  # (The third column is the version of HTTP that a class' requests ask for.)
  only="${VERSIONS:-1.1 2.0 3.0 -}"; out="$leave_out"
  [ "$handler" != httpasm-blocking ] || { only="${only//[23].0/}"; out="$leave_out|$blocking_out"; }
  # (long.tsv: the classes that take minutes go first, in its order, or a long one that began last would have the whole run wait for it)
  awk -F'\t' -v only=" $only " 'index(only, " " $3 " ") { print $1 }' "$here/results/$handler.classes" | grep -E "$pattern" | grep -vE "$out" \
    | awk 'FNR == NR { if ($0 !~ /^#/) { split($0, row, "\t"); at[row[2]] = ++long }; next } $0 in at { front[at[$0]] = $0; next } { rest[++others] = $0 }
           END { for (i = 1; i <= long; i++) if (i in front) print front[i]; for (i = 1; i <= others; i++) print rest[i] }' "$here/long.tsv" - > "$here/results/$handler.run"
  for loop in $loops; do
    suffix=; [ "$loop" = inner ] || suffix=.outer
    while read -r class; do rm -f "$here/results/$handler/$class$suffix.log"; echo "$class"; done < "$here/results/$handler.run" | xargs -P "$jobs" -I{} bash -c "one $handler $build $loop '{}'"
  done
done
python3 -X utf8 "$here/compare.py" report "$here/results" "$here/verdicts.tsv" "$pattern" $handlers; status=$?
[ "$status" = 1 ] && [ "${AGAIN:-0}" -gt 0 ] || exit "$status"

# What has no reason once more, and as often over .NET's own handler, whose build is made now if it is not there. More than fifty classes of it are no chance, and nobody waits for their hangs again.
status=0
for handler in $handlers; do
  [ "$handler" != dotnet ] || continue
  open="$here/results/$handler.open"
  python3 -X utf8 "$here/compare.py" open "$here/results" "$here/verdicts.tsv" "$pattern" "$handler" > "$open"
  [ -s "$open" ] || continue
  if [ "$(wc -l < "$open")" -gt 50 ]; then echo "$handler: tests without a reason in $(wc -l < "$open") classes: not tried again"; status=1; continue; fi
  [ -f "$here/bin/dotnet/HttpAsm.DotNetSuite.dotnet.dll" ] || compile dotnet HttpAsm.DotNetSuite.csproj -p:HandlerUnderTest=dotnet
  for over in "$handler" dotnet; do
    way "$over" || exit 2
    rm -rf "${here:?}/results/$over.again"*
    xargs -d '\n' -P "$jobs" -I{} bash -c 'retry "$@"' retry "$over" "$build" "$AGAIN" {} < "$open"
  done
  python3 -X utf8 "$here/compare.py" again "$here/results" "$here/verdicts.tsv" "$pattern" "$handler" || status=1
done
exit "$status"
