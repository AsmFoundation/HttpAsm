#!/bin/bash
# lane.sh NAME - one lane of a proof run on a runner of GitHub's: the line of lanes.txt beside this file that begins with "NAME|" says what it is.
#   NAME|lib|SPEC.py|I|N[|WORKERS]          mutants of the library: every N-th of SPEC, from the I-th on (mutants.sh)
#   NAME|cs|LIST.py|CLASS,CLASS...|I|N      mutants of the handler's C#: every N-th of LIST, judged by those test classes (controls.py)
#   NAME|test|CLASS[.METHOD] CLASS...|IO    test classes on one backend (epoll, uring) or both
#   NAME|sh|FILE[|ARGUMENTS]                a script as it is, in the tree
#   NAME|fuzz|SECONDS|FUZZER FUZZER...      fuzzers, one after the other, each at the runner's tiers
set -u
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
line=$(grep -m1 "^$1|" "$here/lanes.txt") || { echo "lane.sh: no lane $1"; exit 2; }
IFS='|' read -r _ kind a b c d e <<< "$line"
export NuGetAudit=false DOTNET_CLI_USE_MSBUILD_SERVER=0
echo "##LANE $line"; echo "$(grep -m1 'model name' /proc/cpuinfo), $(nproc) CPUs"
case "$kind" in
  lib) SLICE="$b/$c" bash "$here/mutants.sh" "$here/$a" "${d:-3}" ;;
  cs) [ "$b" != - ] || b=$(python3 -c 'import runpy, sys; print(",".join(runpy.run_path(sys.argv[1])["CLASSES"]))' "$here/$a"); IFS=, read -ra classes <<< "$b"; BUILD_ONLY=1 bash "$here/test.sh" "${classes[@]}" || exit 3; python3 "$here/controls.py" "$here/$a" "$b" "$c/$d" ;;
  test) read -ra classes <<< "$a"; IO="${b:-both}" bash "$here/test.sh" "${classes[@]}" ;;
  sh) bash "$here/$a" $b ;;
  fuzz) read -ra names <<< "$b"; bash "$here/fuzz.sh" "$a" "${names[@]}" ;;
  *) echo "lane.sh: no kind $kind"; exit 2 ;;
esac
status=$?
echo "##END $1 with $status"
exit $status
