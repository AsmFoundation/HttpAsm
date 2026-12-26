#!/bin/bash
# test.sh CLASS[.METHOD]... - on a runner of GitHub's, in the tree: compiles what these test classes need (subset.py: their files alone, no analyzers; the whole project where that does not build), then runs
# them on epoll and on io_uring. IO=epoll or IO=uring: one backend alone. BUILD_ONLY=1: no run. TIMES=N: N rounds, each reported. LINES_MAX: how many lines of the failures are shown.
set -u
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
p=tests/HttpAsm.Tests/HttpAsm.Tests.csproj
args=(); classes=()
for t in "$@"; do
  t="${t#HttpAsm.Tests.}"      # (a class by its whole name is one too)
  case "$t" in *.*) args+=(-method "HttpAsm.Tests.$t") ;; *) args+=(-class "HttpAsm.Tests.$t") ;; esac
  classes+=("${t%%.*}")
done
mkdir -p .c5run
started=$SECONDS
say() { sed "s#$PWD/##g" "$1" | grep -E 'error|warning' | grep -v ' 0 Error\| 0 Warning' | sort -u | cut -c1-300 | head -"${2:-60}"; }
how=(-c Release -v q --nologo -clp:NoSummary -p:RunAnalyzers=false -p:NuGetAudit=false)
built=1
if files=$(python3 "$here/subset.py" . .c5run/subset.targets "${classes[@]}"); then
  dotnet build $p "${how[@]}" -p:CustomAfterMicrosoftCommonTargets="$PWD/.c5run/subset.targets" > .c5run/build.txt 2>&1; built=$?
  [ $built = 0 ] || echo "(with $files it does not build; the whole project then. The first error: $(say .c5run/build.txt 1))"
fi
if [ $built != 0 ]; then
  dotnet build $p "${how[@]}" > .c5run/build.txt 2>&1; built=$?; files="the whole project"
fi
[ $built = 0 ] || { say .c5run/build.txt; echo "BUILD FAILED"; exit 1; }
echo "built in $((SECONDS - started)) s: $files"
[ -z "${BUILD_ONLY:-}" ] || exit 0
out="$PWD/.c5run"; cd tests/HttpAsm.Tests/bin/Release/net10.0 || exit 1
status=0
one() {
  local io="$1"; shift
  env "$@" dotnet HttpAsm.Tests.dll "${args[@]}" > "$out/test-$io.txt" 2>&1; local s=$?
  [ $s = 0 ] || status=$s
  sed 's/\x1b\[[0-9;]*m//g' "$out/test-$io.txt" | grep 'Total:' | sed "s/^ */$io: /" || echo "$io: no total: the run ended early (status $s)"
  ! sed 's/\x1b\[[0-9;]*m//g' "$out/test-$io.txt" | grep -qE 'Total: 0\b' || { echo "$io: NOTHING RAN: no test has these names"; status=4; }      # (an empty run ends well by itself)
  sed 's/\x1b\[[0-9;]*m//g' "$out/test-$io.txt" | grep -A14 '\[FAIL\]' | grep -v 'Reflection\|Invoker\|InvokeStub' | cut -c1-260 | head -"${LINES_MAX:-80}"
}
for _ in $(seq 1 "${TIMES:-1}"); do
  [ "${IO:-both}" = uring ] || one epoll X=1
  [ "${IO:-both}" = epoll ] || one uring HTTPASM_TEST_IO=uring HTTPASM_REQUIRE_URING=1
done
exit $status
